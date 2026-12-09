//! Two-Zone KV-cache Zone 1 `L0 TOC` compiler with pull-verified Pin invalidation (`ZON-01`, `ZON-02`, `CON-10`).

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql, hex_lower};
use crate::scopes::scope_chain_hash;
use crate::seams::Clock;
use crate::search::compact_snippet;
use crate::sessions::{WarmZone1Row, Zone1WriteUpdate, read_warm_zone1};
use crate::tokenizer::tokenize_identifiers;
use crate::traces::citation_counts_last_30_days;
use crate::types::{
    GatePolicy, ItemId, OverflowWarning, RequestContext, ScopeId, Sha256Hex, TokenCount,
    Zone1Packet,
};
use crate::verify_invariant;

const ZONE1_MAX_TOKENS: u32 = 800;
const ZONE1_PIN_BUDGET_TOKENS: u32 = 680;
const ZONE1_SCOPE_LABEL_MAX_BYTES: usize = 96;

/// Format raw count to leading power-of-ten bucket (`CON-10`, `P6`).
pub(crate) fn bucket_count(n: usize) -> String {
    match n {
        0 => "0".to_owned(),
        1..=9 => "1+".to_owned(),
        10..=99 => "10+".to_owned(),
        100..=999 => "100+".to_owned(),
        1_000..=9_999 => "1k+".to_owned(),
        10_000..=99_999 => "10k+".to_owned(),
        100_000..=999_999 => "100k+".to_owned(),
        _ => "1m+".to_owned(),
    }
}

struct PinnedRow {
    id: ItemId,
    scope_id: ScopeId,
    kind: String,
    title: String,
    body: String,
}

/// Prepare Zone 1 `L0 TOC` without committing to `session_state` yet (`ZON-01`, `ZON-02`).
pub(crate) fn prepare_zone1(
    handle: &SandboxedReadHandle,
    writer: &Connection,
    ctx: &RequestContext,
    resolved_scopes: &[(ScopeId, usize)],
    force_cold_refresh: bool,
    policy: &GatePolicy,
    clock: &dyn Clock,
) -> Result<(Zone1Packet, Option<Zone1WriteUpdate>), KernelError> {
    let now_ms = clock.now_ms();
    let current_chain_hash = scope_chain_hash(resolved_scopes);

    // Check existing session_state for warm-cache stability & pull-verified Pin invalidation (ZON-02).
    // On a warm turn we pull-verify ONLY the previously rendered Pin IDs (zero full Pin body scan!).
    let mut critical_invalidation = false;
    if let Some(ref sid) = ctx.session_id {
        let existing = read_warm_zone1(writer, sid)?;

        if let Some(WarmZone1Row {
            zone1_hash: Some(existing_hash_raw),
            pins_json,
            scope_chain_hash: existing_chain_hash,
            last_turn_at,
        }) = existing
        {
            let existing_pins: Vec<ItemId> = serde_json::from_str::<Vec<String>>(&pins_json)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|s| ItemId::parse(s).ok())
                .collect();

            // Pull-verified Pin invalidation (ZON-02, RT-29): check only previously rendered pin IDs.
            let pin_vanished = any_rendered_pin_missing(handle, &existing_pins)?;
            if pin_vanished {
                critical_invalidation = true;
            }

            // Full scope-chain change check (ZON-02, RT-26).
            let chain_changed = existing_chain_hash.as_deref() != Some(current_chain_hash.as_str());

            // Cold-cache TTL measured from last_turn_at (ZON-02).
            let ttl_ms = i64::try_from(policy.cold_cache_ttl_sec)
                .unwrap_or(300)
                .saturating_mul(1000);
            let cache_expired =
                last_turn_at.is_some_and(|lt| now_ms.0.saturating_sub(lt) >= ttl_ms);

            if !force_cold_refresh && !pin_vanished && !chain_changed && !cache_expired {
                let hash = Sha256Hex::parse(existing_hash_raw)?;
                return Ok((
                    Zone1Packet {
                        toc_markdown: String::new(),
                        token_count: TokenCount(0),
                        zone1_hash: hash,
                        pinned_ids: existing_pins,
                        recompiled: false,
                        critical_invalidation: false,
                        overflow_warning: None,
                    },
                    None,
                ));
            }
        }
    }

    // Recompile Zone 1 deterministically (ZON-01, CON-10).
    let pinned_rows = load_visible_pinned(handle)?;
    let scope_chain_label = format_bounded_scope_label(resolved_scopes);

    let header_placeholder = format!(
        "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: 000000000000) -->\n## Hard Invariants\n"
    );
    let footer = "\n<!-- /MEM L0 TOC -->";

    // Pack pinned items greedily within <= 680 tokens (reserving >= 120 tokens for Memory Map).
    let mut invariant_lines: Vec<String> = Vec::new();
    let mut included_pinned_ids: Vec<ItemId> = Vec::new();
    let mut omitted_pinned_ids: Vec<ItemId> = Vec::new();

    let mut running_text = header_placeholder.clone();
    for pin in &pinned_rows {
        let compact_body = compact_snippet(&pin.body, 200);
        let compact_title = compact_snippet(&pin.title, 100);
        let line = if compact_body.is_empty() {
            format!(
                "- [{} · {} · {}] {}",
                pin.kind, pin.scope_id, pin.id, compact_title
            )
        } else {
            format!(
                "- [{} · {} · {}] {}: {}",
                pin.kind, pin.scope_id, pin.id, compact_title, compact_body
            )
        };

        let mut candidate_text = running_text.clone();
        candidate_text.push_str(&line);
        candidate_text.push('\n');

        if TokenCount::estimate(&candidate_text).0 <= ZONE1_PIN_BUDGET_TOKENS {
            running_text = candidate_text;
            invariant_lines.push(line);
            included_pinned_ids.push(pin.id.clone());
        } else {
            omitted_pinned_ids.push(pin.id.clone());
        }
    }

    let map_lines = build_memory_map(handle, resolved_scopes)?;
    let mut active_map_lines = map_lines;

    // Assemble complete lines strictly within <= 800 tokens (never truncating mid-line so pinned_ids == rendered pins).
    let body_section = loop {
        let inv_str = if invariant_lines.is_empty() {
            "- (none)".to_owned()
        } else {
            invariant_lines.join("\n")
        };
        let map_str = if active_map_lines.is_empty() {
            "- (none)".to_owned()
        } else {
            active_map_lines.join("\n")
        };
        let body = format!("## Hard Invariants\n{inv_str}\n\n## Memory Map\n{map_str}");
        let full_probe = format!(
            "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: 000000000000) -->\n{body}{footer}"
        );
        if TokenCount::estimate(&full_probe).0 <= ZONE1_MAX_TOKENS {
            break body;
        }
        if active_map_lines.len() > 1 {
            active_map_lines.pop();
        } else if !invariant_lines.is_empty() {
            invariant_lines.pop();
            if let Some(removed_id) = included_pinned_ids.pop() {
                omitted_pinned_ids.insert(0, removed_id);
            }
        } else if !active_map_lines.is_empty() {
            active_map_lines.clear();
        } else {
            break body;
        }
    };

    // Canonical hash over placeholder TOC + full scope_chain_hash so header hash_12 == &zone1_hash[..12] consistently.
    let canonical_input = format!(
        "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: 000000000000) -->\n{body_section}{footer}"
    );
    let zone1_hash = sha256_hex(canonical_input.as_bytes());
    let hash_12 = &zone1_hash.as_str()[..12];
    let toc_markdown = format!(
        "<!-- MEM L0 TOC (scope: {scope_chain_label} · hash: {hash_12}) -->\n{body_section}{footer}"
    );
    let token_count = TokenCount::estimate(&toc_markdown);
    verify_invariant!(
        token_count.0 <= ZONE1_MAX_TOKENS,
        "Zone 1 L0 TOC exceeded 800 token cap: {}",
        token_count.0
    );

    let overflow_warning = if !omitted_pinned_ids.is_empty() {
        let cite_counts = citation_counts_last_30_days(writer, now_ms)?;
        let mut ranked: Vec<(usize, ItemId)> = pinned_rows
            .iter()
            .map(|p| {
                let c = cite_counts.get(p.id.as_str()).copied().unwrap_or(0);
                (c, p.id.clone())
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let suggested_unpin_ids = ranked.into_iter().take(5).map(|(_, id)| id).collect();
        Some(OverflowWarning {
            omitted_pinned_ids,
            suggested_unpin_ids,
        })
    } else {
        None
    };

    let staged_update = if let Some(ref sid) = ctx.session_id {
        let primary_scope = resolved_scopes
            .first()
            .map(|(s, _)| s.clone())
            .unwrap_or_else(|| ctx.binding.primary.clone());
        let pins_json = serde_json::to_string(
            &included_pinned_ids
                .iter()
                .map(ItemId::as_str)
                .collect::<Vec<_>>(),
        )?;
        Some(Zone1WriteUpdate {
            session_id: sid.clone(),
            primary_scope,
            author_id: ctx.author_id.as_str().to_owned(),
            zone1_hash: zone1_hash.clone(),
            pins_json,
            scope_chain_hash: current_chain_hash,
            now_ms,
        })
    } else {
        None
    };

    Ok((
        Zone1Packet {
            toc_markdown,
            token_count,
            zone1_hash,
            pinned_ids: included_pinned_ids,
            recompiled: true,
            critical_invalidation,
            overflow_warning,
        },
        staged_update,
    ))
}

/// Pull-verify ONLY the previously rendered `zone1_pinned_ids_json` IDs (`ZON-02`, `RT-29`).
fn any_rendered_pin_missing(
    handle: &SandboxedReadHandle,
    rendered_pins: &[ItemId],
) -> Result<bool, KernelError> {
    if rendered_pins.is_empty() {
        return Ok(false);
    }
    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT 1 FROM scoped_items WHERE id = ?1 AND pinned = 1",
    ))?;
    for pid in rendered_pins {
        let present: bool = stmt
            .query_row(params![pid.as_str()], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if !present {
            return Ok(true);
        }
    }
    Ok(false)
}

fn format_bounded_scope_label(resolved_scopes: &[(ScopeId, usize)]) -> String {
    let full = resolved_scopes
        .iter()
        .map(|(s, _)| s.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if full.len() <= ZONE1_SCOPE_LABEL_MAX_BYTES {
        return full;
    }
    let primary = resolved_scopes
        .first()
        .map(|(s, _)| s.as_str())
        .unwrap_or("unknown");
    let primary_cut = compact_snippet(primary, 64);
    let extra_count = resolved_scopes.len().saturating_sub(1);
    if extra_count > 0 {
        format!("{primary_cut} (+{extra_count} scopes)")
    } else {
        primary_cut
    }
}

fn load_visible_pinned(handle: &SandboxedReadHandle) -> Result<Vec<PinnedRow>, KernelError> {
    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT id, scope_id, kind, title, body
         FROM scoped_items
         WHERE pinned = 1
         ORDER BY scope_depth ASC, updated_at DESC, id ASC",
    ))?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id_raw, scope_raw, kind, title, body) = row?;
        out.push(PinnedRow {
            id: ItemId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            kind,
            title,
            body,
        });
    }
    Ok(out)
}

fn build_memory_map(
    handle: &SandboxedReadHandle,
    resolved_scopes: &[(ScopeId, usize)],
) -> Result<Vec<String>, KernelError> {
    let mut lines = Vec::with_capacity(resolved_scopes.len());
    for (scope_id, _) in resolved_scopes {
        let item_count: i64 = handle
            .prepare_trusted(TrustedSql(
                "SELECT COUNT(*) FROM scoped_items WHERE scope_id = ?1",
            ))?
            .query_row(params![scope_id.as_str()], |r| r.get(0))?;
        let event_count: i64 = handle
            .prepare_trusted(TrustedSql(
                "SELECT COUNT(*) FROM scoped_events WHERE scope_id = ?1",
            ))?
            .query_row(params![scope_id.as_str()], |r| r.get(0))?;

        let mut freq: BTreeMap<String, usize> = BTreeMap::new();
        {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT tags FROM scoped_items WHERE scope_id = ?1 AND tags != ''",
            ))?;
            let rows = stmt.query_map(params![scope_id.as_str()], |r| r.get::<_, String>(0))?;
            for row in rows {
                let tags = row?;
                for tok in tokenize_identifiers(&tags) {
                    let lower = tok.to_lowercase();
                    if lower.len() >= 2 {
                        *freq.entry(lower).or_insert(0) += 1;
                    }
                }
            }
        }
        if freq.is_empty() {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT entities FROM scoped_events WHERE scope_id = ?1 AND entities != '' ORDER BY id ASC LIMIT 200",
            ))?;
            let rows = stmt.query_map(params![scope_id.as_str()], |r| r.get::<_, String>(0))?;
            for row in rows {
                let ent = row?;
                for tok in tokenize_identifiers(&ent).into_iter().take(5) {
                    let lower = tok.to_lowercase();
                    if lower.len() >= 2 {
                        *freq.entry(lower).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut top_tags: Vec<(usize, String)> =
            freq.into_iter().map(|(tok, c)| (c, tok)).collect();
        top_tags.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let top_5: Vec<String> = top_tags.into_iter().take(5).map(|(_, t)| t).collect();

        let item_bucket = bucket_count(usize::try_from(item_count.max(0)).unwrap_or(0));
        let event_bucket = bucket_count(usize::try_from(event_count.max(0)).unwrap_or(0));
        let scope_disp = compact_snippet(scope_id.as_str(), 48);
        if top_5.is_empty() {
            lines.push(format!(
                "- {scope_disp}: {item_bucket} items, {event_bucket} events"
            ));
        } else {
            lines.push(format!(
                "- {scope_disp}: {item_bucket} items, {event_bucket} events ({})",
                top_5.join(", ")
            ));
        }
    }
    Ok(lines)
}

fn sha256_hex(bytes: &[u8]) -> Sha256Hex {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let hex = hex_lower(&hasher.finalize());
    Sha256Hex::parse(hex).unwrap_or_else(|_| {
        #[allow(clippy::expect_used)]
        Sha256Hex::parse("0".repeat(64)).expect("valid zero sha256")
    })
}
