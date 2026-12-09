//! Deterministic code-identifier tokenizer shared by Ingest (`ING-04`) and Search (`SRC-01`).

use std::collections::BTreeSet;

const MAX_ENTITY_EXTRA_TOKENS: usize = 256;

const STOPWORDS: &[&str] = &[
    "the", "a", "an", "is", "are", "was", "were", "to", "of", "in", "for", "on", "with", "at",
    "by", "from", "it", "this", "that", "and", "or", "can", "you", "do", "we", "my", "me",
    "please",
];

fn is_outer_trim_char(c: char) -> bool {
    matches!(
        c,
        ',' | ';'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '"'
            | '\''
            | '`'
            | '?'
            | '!'
            | '<'
            | '>'
            | '|'
            | '*'
            | '='
            | '+'
            | '~'
            | '^'
            | '%'
            | '$'
            | '#'
            | '@'
            | '&'
    )
}

fn is_path_or_delim(c: char) -> bool {
    matches!(c, '/' | '\\' | '.' | ':' | '-' | '_')
}

fn keep_token(tok: &str) -> bool {
    let char_count = tok.chars().count();
    if char_count == 0 {
        return false;
    }
    if char_count == 1 {
        return tok.bytes().all(|b| b.is_ascii_digit());
    }
    true
}

/// Split a single delimiter-free identifier along `camelCase` / `PascalCase` boundaries (`ING-04`).
///
/// Rules:
/// - Split at lowercase -> uppercase (`verifySession` -> `verify`, `Session`)
/// - Split at the last uppercase letter of an uppercase run followed by a lowercase letter
///   (`JWTAuthError` -> `JWT`, `Auth`, `Error`; `HTTPServer` -> `HTTP`, `Server`)
/// - Never split letter <-> digit (`v2`, `sha256` stay whole)
pub fn split_camel_case(ident: &str) -> Vec<String> {
    let chars: Vec<char> = ident.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let mut start = 0usize;

    for i in 1..chars.len() {
        let prev = chars[i - 1];
        let curr = chars[i];
        let next = chars.get(i + 1).copied();

        let lower_to_upper = prev.is_lowercase() && curr.is_uppercase();
        let acronym_end =
            prev.is_uppercase() && curr.is_uppercase() && next.is_some_and(char::is_lowercase);

        if lower_to_upper || acronym_end {
            let slice: String = chars[start..i].iter().collect();
            if !slice.is_empty() {
                parts.push(slice);
            }
            start = i;
        }
    }
    let tail: String = chars[start..].iter().collect();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

/// Tokenize text according to `ING-04`, preserving compound tokens and splitting delimiters + camelCase.
pub fn tokenize_identifiers(text: &str) -> Vec<String> {
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();

    let mut push_unique = |tok: String| {
        if !keep_token(&tok) {
            return;
        }
        let lower = tok.to_lowercase();
        if seen_lower.insert(lower) {
            out.push(tok);
        }
    };

    for raw_word in text.split_whitespace() {
        let trimmed = raw_word
            .trim_matches(is_outer_trim_char)
            .trim_end_matches(['.', ':', ';', ',']);
        if trimmed.is_empty() {
            continue;
        }

        // Preserve original compound token if it contains alphanumeric chars.
        if trimmed.chars().any(char::is_alphanumeric) {
            push_unique(trimmed.to_owned());
        }

        // Split on /, \, ., :, -, _
        for seg in trimmed.split(is_path_or_delim) {
            let clean = seg.trim_matches(is_outer_trim_char);
            if clean.is_empty() || !clean.chars().any(char::is_alphanumeric) {
                continue;
            }
            // If segment has internal camelCase splits, also push the segment and its subparts.
            let camel_parts = split_camel_case(clean);
            if camel_parts.len() > 1 {
                push_unique(clean.to_owned());
                for part in camel_parts {
                    push_unique(part);
                }
            } else {
                push_unique(clean.to_owned());
            }
        }
    }

    out
}

/// Build the final `entities` column for ingest (`ING-04`): existing entities + capped extracted tokens.
pub(crate) fn enrich_entities(entities: &str, title: &str, body: &str) -> String {
    let mut existing_seen: BTreeSet<String> = BTreeSet::new();
    for tok in tokenize_identifiers(entities) {
        existing_seen.insert(tok.to_lowercase());
    }

    let mut combined = String::with_capacity(entities.len() + title.len() + body.len() + 2);
    combined.push_str(entities);
    combined.push(' ');
    combined.push_str(title);
    combined.push(' ');
    combined.push_str(body);

    let extracted = tokenize_identifiers(&combined);
    let mut extras = Vec::new();
    for tok in extracted {
        let lower = tok.to_lowercase();
        if existing_seen.insert(lower) {
            extras.push(tok);
            if extras.len() >= MAX_ENTITY_EXTRA_TOKENS {
                break;
            }
        }
    }

    if extras.is_empty() {
        entities.trim().to_owned()
    } else if entities.trim().is_empty() {
        extras.join(" ")
    } else {
        format!("{} {}", entities.trim(), extras.join(" "))
    }
}

/// Parsed search query tokens (`SRC-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryTokens {
    /// Lowercased terms for FTS5 matching and term-overlap scoring.
    pub raw_terms: Vec<String>,
    /// Whole compound tokens (paths, basenames, snake_case, camelCase) — NEVER split sub-tokens.
    pub code_tokens: Vec<String>,
}

fn has_internal_camel_transition(s: &str) -> bool {
    split_camel_case(s).len() > 1
}

fn is_compound_code_token(s: &str) -> bool {
    // Compound code tokens contain path/symbol delimiters (/, \, ., :, _) OR internal camelCase transitions.
    // Hyphen-only prose words (like "auto-retries") are excluded unless they also contain another code delimiter or camelCase.
    s.chars().any(char::is_alphanumeric)
        && (s.chars().any(|c| matches!(c, '/' | '\\' | '.' | ':' | '_'))
            || has_internal_camel_transition(s))
}

/// Extract `raw_terms` and `code_tokens` from a search or Gate query (`SRC-01`).
pub(crate) fn extract_query_tokens(query: &str) -> QueryTokens {
    let mut code_seen: BTreeSet<String> = BTreeSet::new();
    let mut code_tokens: Vec<String> = Vec::new();

    for raw_word in query.split_whitespace() {
        let trimmed = raw_word
            .trim_matches(is_outer_trim_char)
            .trim_end_matches(['.', ':', ';', ',']);
        if trimmed.is_empty() {
            continue;
        }
        if is_compound_code_token(trimmed) {
            let lower = trimmed.to_lowercase();
            if keep_token(&lower) && code_seen.insert(lower.clone()) {
                code_tokens.push(lower);
            }
            if trimmed.contains('/') || trimmed.contains('\\') {
                let norm = trimmed.replace('\\', "/");
                if let Some(base) = norm.rsplit('/').next()
                    && !base.is_empty()
                    && base.chars().count() >= 4
                {
                    let base_lower = base.to_lowercase();
                    if keep_token(&base_lower) && code_seen.insert(base_lower.clone()) {
                        code_tokens.push(base_lower);
                    }
                }
            }
        }
    }

    let all_tokens = tokenize_identifiers(query);
    let mut raw_seen: BTreeSet<String> = BTreeSet::new();
    let mut all_lower: Vec<String> = Vec::new();
    for tok in all_tokens {
        let lower = tok.to_lowercase();
        if lower.chars().count() >= 2 && raw_seen.insert(lower.clone()) {
            all_lower.push(lower);
        }
    }

    let non_stop: Vec<String> = all_lower
        .iter()
        .filter(|t| !STOPWORDS.contains(&t.as_str()))
        .cloned()
        .collect();

    let raw_terms = if non_stop.is_empty() {
        all_lower
    } else {
        non_stop
    };

    QueryTokens {
        raw_terms,
        code_tokens,
    }
}

/// Lowercased token set of a haystack (`entities + title` or `tags + title`) for `SRC-03` entity boost.
pub(crate) fn haystack_token_set(primary: &str, secondary: &str) -> BTreeSet<String> {
    let mut combined = String::with_capacity(primary.len() + secondary.len() + 1);
    combined.push_str(primary);
    combined.push(' ');
    combined.push_str(secondary);

    let mut set = BTreeSet::new();
    for tok in tokenize_identifiers(&combined) {
        let lower = tok.to_lowercase();
        set.insert(lower.clone());
        if lower.contains('/') || lower.contains('\\') {
            let norm = lower.replace('\\', "/");
            if let Some(base) = norm.rsplit('/').next()
                && !base.is_empty()
                && base.chars().count() >= 4
            {
                set.insert(base.to_owned());
            }
        }
    }
    set
}

/// Extract distinctive compound/path citation tokens for deterministic `TRC-02` citation matching.
pub(crate) fn extract_citation_tokens(
    title: &str,
    body: &str,
    tags_or_entities: &str,
) -> Vec<String> {
    let combined = format!("{title} {tags_or_entities} {body}");
    let qt = extract_query_tokens(&combined);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for tok in qt.code_tokens {
        if tok.len() >= 4 && seen.insert(tok.clone()) {
            out.push(tok);
            if out.len() >= 12 {
                break;
            }
        }
    }
    out
}

/// Lowercase word set used for lexical Jaccard similarity in MMR (`SRC-04`).
pub(crate) fn lexical_word_set(title: &str, body: &str) -> BTreeSet<String> {
    let mut combined = String::with_capacity(title.len() + body.len() + 1);
    combined.push_str(title);
    combined.push(' ');
    combined.push_str(body);
    tokenize_identifiers(&combined)
        .into_iter()
        .map(|t| t.to_lowercase())
        .filter(|t| t.chars().count() >= 2)
        .collect()
}

/// Compute Jaccard similarity between two lowercase word sets (`SRC-04`).
pub(crate) fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Build an FTS5 phrase expression from a compound token's alphanumeric parts (`SRC-01`).
pub(crate) fn fts5_phrase_for_compound(tok: &str) -> Option<String> {
    let parts: Vec<&str> = tok
        .split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let escaped = parts.join(" ").replace('"', "\"\"");
    Some(format!("\"{escaped}\""))
}

/// Escape a single FTS5 token safely by double-quoting (`SRC-01`).
pub(crate) fn fts5_escape_term(tok: &str) -> Option<String> {
    let cleaned: String = tok
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || !trimmed.chars().any(char::is_alphanumeric) {
        return None;
    }
    let escaped = trimmed.replace('"', "\"\"");
    Some(format!("\"{escaped}\""))
}
