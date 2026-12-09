//! Deterministic echo-loop stripping, narrow secret redaction, and `raw` truncation (`ING-02`, `ING-03`).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

const RAW_MAX_STORED_BYTES: usize = 65_536;
const RAW_TRUNC_MARKER: &str = "\n[...truncated by kernel...]\n"; // 29 bytes
const RAW_HALF_BYTES: usize = 32_752; // 32_752 + 29 + 32_752 = 65_533 <= 65_536

struct CompiledPatterns {
    echo_blocks: Vec<Regex>,
    redactors: Vec<(Regex, &'static str)>,
}

fn patterns() -> &'static CompiledPatterns {
    static PATTERNS: OnceLock<CompiledPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let must = |pat: &str| {
            // Static compile-time constant regexes verified by tests; fallback impossible in practice.
            Regex::new(pat).unwrap_or_else(|_| {
                // Match nothing on impossible error without panicking.
                #[allow(clippy::expect_used)]
                Regex::new(r"\A\b\z").expect("valid fallback regex")
            })
        };

        let echo_blocks = vec![
            must(r"(?is)<mem-recall\b[^>]*>.*?</mem-recall>"),
            must(r"(?is)<memkernel-recall\b[^>]*>.*?</memkernel-recall>"),
            must(r"(?is)<debrief-recall\b[^>]*>.*?</debrief-recall>"),
            must(r"(?s)<!--\s*MEM L0 TOC\b.*?<!--\s*/MEM L0 TOC\s*-->"),
            must(r"(?s)<!--\s*MEMKERNEL L0 TOC\b.*?-->"),
        ];

        let redactors: Vec<(Regex, &'static str)> = vec![
            // Private key PEM blocks (both complete and truncated/unclosed PEM blocks)
            (
                must(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
                "[REDACTED:PRIVATE_KEY]",
            ),
            (
                must(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,}"),
                "[REDACTED:PRIVATE_KEY]",
            ),
            // Provider API keys & tokens (Anthropic first so sk-ant- is matched whole)
            (must(r"sk-ant-[A-Za-z0-9_-]{20,}"), "[REDACTED:TOKEN]"),
            (must(r"sk-[A-Za-z0-9_-]{20,}"), "[REDACTED:TOKEN]"),
            (
                must(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
                "[REDACTED:TOKEN]",
            ),
            (must(r"gh[pousr]_[A-Za-z0-9]{36}"), "[REDACTED:TOKEN]"),
            (must(r"github_pat_[A-Za-z0-9_]{22,}"), "[REDACTED:TOKEN]"),
            (must(r"glpat-[A-Za-z0-9_-]{20,}"), "[REDACTED:TOKEN]"),
            (must(r"npm_[A-Za-z0-9]{36}"), "[REDACTED:TOKEN]"),
            (must(r"AKIA[0-9A-Z]{16}"), "[REDACTED:TOKEN]"),
            (must(r"xox[abeprs]-[A-Za-z0-9-]{10,}"), "[REDACTED:TOKEN]"),
            (must(r"AIza[0-9A-Za-z_-]{35}"), "[REDACTED:TOKEN]"),
            (
                must(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
                "[REDACTED:TOKEN]",
            ),
            // Bearer / Basic auth headers (skip already-redacted placeholders)
            (
                must(r#"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s"'\[][^\s"']*"#),
                "${1}[REDACTED:AUTH]",
            ),
            // Env-style UPPER_SNAKE assignments (case-sensitive, line start, skip already-redacted `[REDACTED:...]`)
            (
                must(
                    r#"(?m)^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=]\s*)(?:"[^"\n\[]{8,}"|'[^'\n\[]{8,}'|[^\s"'#\[]{8,})"#,
                ),
                "${1}[REDACTED:SECRET]",
            ),
            // Quoted config values (>= 16 non-space chars, skip already-redacted `[REDACTED:...]`)
            (
                must(
                    r#"(?i)(["']?\b[\w.-]*(?:secret|token|api_?key|password|passwd|private_?key|access_?key)[\w.-]*["']?\s*[:=]\s*)(?:"[^"\s\[]{16,}"|'[^'\s\[]{16,}')"#,
                ),
                r#"${1}"[REDACTED:SECRET]""#,
            ),
            // URLs with embedded userinfo
            (
                must(r"(https?|postgres|postgresql|mysql|redis|mongodb)://[^/\s:@\[]+:[^/\s@]+@"),
                "${1}://[REDACTED:CRED]@",
            ),
        ];

        CompiledPatterns {
            echo_blocks,
            redactors,
        }
    })
}

/// Strip `<mem-recall>` / legacy recall wrappers and Zone 1 TOC comments (`ING-02`).
pub(crate) fn strip_echo_str(input: &str) -> String {
    let mut current = input.to_owned();
    for re in &patterns().echo_blocks {
        if re.is_match(&current) {
            current = re.replace_all(&current, "").into_owned();
        }
    }
    current
}

/// Recursively strip echo blocks from all string leaves of a JSON value (`ING-02`).
pub(crate) fn strip_echo_json(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(strip_echo_str(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(strip_echo_json).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), strip_echo_json(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Apply narrow deterministic secret redaction to `input`, returning `(redacted, count)` (`ING-03`).
pub(crate) fn redact_secrets_str(input: &str) -> (String, usize) {
    let mut current = input.to_owned();
    let mut count = 0usize;
    for (re, replacement) in &patterns().redactors {
        let matches = re.find_iter(&current).count();
        if matches > 0 {
            count += matches;
            current = re.replace_all(&current, *replacement).into_owned();
        }
    }
    (current, count)
}

/// Recursively redact secrets from all string values of a JSON value (`ING-03`).
pub(crate) fn redact_secrets_json(value: &Value) -> (Value, usize) {
    match value {
        Value::String(s) => {
            let (redacted, c) = redact_secrets_str(s);
            (Value::String(redacted), c)
        }
        Value::Array(arr) => {
            let mut total = 0usize;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let (v, c) = redact_secrets_json(item);
                total += c;
                out.push(v);
            }
            (Value::Array(out), total)
        }
        Value::Object(map) => {
            let mut total = 0usize;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let (rv, c) = redact_secrets_json(v);
                total += c;
                out.insert(k.clone(), rv);
            }
            (Value::Object(out), total)
        }
        other => (other.clone(), 0),
    }
}

/// Truncate oversized `raw` payload to `<= 65_536` UTF-8 bytes including the kernel marker (`ING-03`).
pub(crate) fn truncate_raw(raw: &str) -> String {
    if raw.len() <= RAW_MAX_STORED_BYTES {
        return raw.to_owned();
    }
    let mut head_end = RAW_HALF_BYTES.min(raw.len());
    while head_end > 0 && !raw.is_char_boundary(head_end) {
        head_end -= 1;
    }

    let mut tail_start = raw.len().saturating_sub(RAW_HALF_BYTES);
    while tail_start < raw.len() && !raw.is_char_boundary(tail_start) {
        tail_start += 1;
    }

    let mut out =
        String::with_capacity(head_end + RAW_TRUNC_MARKER.len() + (raw.len() - tail_start));
    out.push_str(&raw[..head_end]);
    out.push_str(RAW_TRUNC_MARKER);
    out.push_str(&raw[tail_start..]);
    out
}
