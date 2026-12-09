//! Curated L0/L1 Item writes, near-duplicate check, blast-radius governance, approval, and quarantine (`TNT-03`..`TNT-07`).

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value};

use crate::error::KernelError;
use crate::ingest::{AuditEvent, append_audit_event_in_tx};
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::sanitize::{redact_secrets_json, redact_secrets_str, strip_echo_json, strip_echo_str};
use crate::scopes::validate_scope_in_binding;
use crate::seams::{Clock, Entropy};
use crate::sessions::is_session_tainted_in_tx;
use crate::tokenizer::{extract_query_tokens, fts5_escape_term};
use crate::traces::{NewTrace, insert_trace, purge_expired_traces};
use crate::types::{
    AnchorId, EpochMs, HumanApproval, InboxRequest, ItemId, ItemRecord, ItemStatus, KernelConfig,
    QuarantineReport, SaveItemReceipt, SaveItemRequest, SaveKindClass, SaveTracePayload, ScopeId,
    SimilarItemHit, TraceOpKind, TrustTier, UnboundSessionPolicy,
};

const MAX_LINEAGE_DEPTH: usize = 64;
const MAX_QUARANTINE_BFS_DEPTH: usize = 8;
const ITEM_TITLE_MAX_BYTES: usize = 4 * 1024;
const ITEM_BODY_MAX_BYTES: usize = 256 * 1024;
const ITEM_TAGS_MAX_BYTES: usize = 8 * 1024;
const ITEM_META_MAX_BYTES: usize = 64 * 1024;
const ITEM_ROOT_ID_MAX_BYTES: usize = 512;
const ITEM_MAX_SOURCE_IDS: usize = 128;

const RESERVED_ITEM_META_KEYS: &[&str] = &[
    "pending_approval",
    "requested_pinned",
    "quarantine_reason",
    "quarantine_cause",
    "review_cause",
    "relies_on",
    "derived_from",
];

/// Execute `Kernel::save_item` (`TNT-03`..`TNT-06`) and commit its `op_kind = "save"` trace atomically.
#[allow(clippy::too_many_arguments)]
pub(crate) fn save_item(
    writer: &mut Connection,
    db_path: &Path,
    config: &KernelConfig,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
    req: &SaveItemRequest,
    start_us: u64,
) -> Result<SaveItemReceipt, KernelError> {
    // 1. Validate kind, size caps (M2 / P7), & binding.
    if req.kind.trim().is_empty()
        || req.kind.len() > 64
        || req.kind.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(KernelError::InvalidInput(
            "item kind must be 1..=64 non-control characters".to_owned(),
        ));
    }
    if req.title.len() > ITEM_TITLE_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item title exceeds {ITEM_TITLE_MAX_BYTES} bytes"
        )));
    }
    if req.body.len() > ITEM_BODY_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item body exceeds {ITEM_BODY_MAX_BYTES} bytes"
        )));
    }
    if req.tags.len() > ITEM_TAGS_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item tags exceed {ITEM_TAGS_MAX_BYTES} bytes"
        )));
    }
    if let Some(ref rid) = req.root_id {
        if rid.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "item root_id must not be empty when supplied".to_owned(),
            ));
        }
        if rid.len() > ITEM_ROOT_ID_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "item root_id exceeds {ITEM_ROOT_ID_MAX_BYTES} bytes"
            )));
        }
    }
    if req.source_ids.len() > ITEM_MAX_SOURCE_IDS {
        return Err(KernelError::PayloadTooLarge(format!(
            "item source_ids exceeds {ITEM_MAX_SOURCE_IDS} entries"
        )));
    }
    if req.supersedes_id.is_some() && req.corrects_id.is_some() {
        return Err(KernelError::InvalidInput(
            "cannot set both supersedes_id and corrects_id".to_owned(),
        ));
    }
    if !req.meta.is_object() {
        return Err(KernelError::InvalidInput(
            "item meta must be a JSON object".to_owned(),
        ));
    }

    // Validate target scope is inside caller's Scope Binding (CON-08 / RT-25).
    let bound_chain = validate_scope_in_binding(writer, &req.scope, &req.ctx.binding)?;
    let new_scope_depth = bound_chain
        .iter()
        .find(|(id, _)| id == &req.scope)
        .map(|(_, d)| *d)
        .unwrap_or(usize::MAX);

    // 2. Sanitize title, body, tags, meta (ING-02 + ING-03) and strip kernel-reserved meta keys (TNT-05).
    let (clean_title, _) = redact_secrets_str(&strip_echo_str(&req.title));
    let (clean_body, _) = redact_secrets_str(&strip_echo_str(&req.body));
    let (clean_tags, _) = redact_secrets_str(&strip_echo_str(&req.tags));
    let (mut clean_meta, _) = redact_secrets_json(&strip_echo_json(&req.meta));
    if let Some(map) = clean_meta.as_object_mut() {
        for key in RESERVED_ITEM_META_KEYS {
            map.remove(*key);
        }
    }

    if clean_title.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "item title must not be empty after sanitization".to_owned(),
        ));
    }

    // 3. Read-only pre-checks on SandboxedReadHandle:
    //    - Validate supersedes_id / corrects_id target visibility within caller Scope Binding (STO-08)
    //    - similar_active (TNT-04)
    //    - visibility-filtered corrects_id dependents (TNT-06)
    let read_handle =
        SandboxedReadHandle::open(db_path, &bound_chain, config.busy_timeout_ms, entropy)?;
    let lineage_target = req.supersedes_id.as_ref().or(req.corrects_id.as_ref());
    let target_visible_info: Option<(TrustTier, usize)> = if let Some(target_id) = lineage_target {
        let row: Option<(String, i64)> = read_handle
            .prepare_trusted(TrustedSql(
                "SELECT i.trust_tier, s.depth
                 FROM items i
                 JOIN _ctx_scopes s ON s.scope_id = i.scope_id
                 LEFT JOIN tombstones t ON t.target_id = i.id
                 WHERE i.id = ?1
                   AND t.target_id IS NULL
                   AND i.trust_tier != 'tainted'
                   AND i.status = 'active'",
            ))?
            .query_row(params![target_id.as_str()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()?;
        let Some((trust_str, depth_i)) = row else {
            return Err(KernelError::ItemNotFound(target_id.to_string()));
        };
        Some((
            TrustTier::parse_db(&trust_str)?,
            usize::try_from(depth_i.max(0)).unwrap_or(0),
        ))
    } else {
        None
    };

    let exclude_id = lineage_target.map(ItemId::as_str);
    let similar_active = find_similar_active(&read_handle, &clean_title, &clean_tags, exclude_id)?;

    let dependent_item_ids = if let Some(ref bad_id) = req.corrects_id {
        find_visible_dependents(&read_handle, writer, bad_id)?
    } else {
        Vec::new()
    };
    drop(read_handle);

    // 4. Atomic write transaction.
    let now_ms = clock.now_ms();
    let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    // Verify target scope exists and read its `protected` flag.
    let scope_protected: bool = tx
        .query_row(
            "SELECT protected FROM scopes WHERE id = ?1",
            params![req.scope.as_str()],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .optional()?
        .ok_or_else(|| KernelError::ScopeNotFound(req.scope.to_string()))?;

    // Verify lineage chain has no cycles (TNT-03).
    if let Some(target_id) = lineage_target {
        check_lineage_acyclic(&tx, target_id)?;
    }

    // Determine session taint status.
    let session_tainted: bool = if let Some(ref sid) = req.ctx.session_id {
        is_session_tainted_in_tx(&tx, sid)?
    } else {
        false
    };

    let channel_tier = config
        .channel_trust
        .classify(&req.ctx.channel, &req.ctx.author_id);

    // Governance decision (TNT-05).
    let mut quarantined_by_taint = false;
    let mut requires_human_approval = false;

    let (trust_tier, status, pinned) = if req.approval.is_some() {
        // Explicit HumanApproval overrides Case A/B.
        (TrustTier::Trusted, ItemStatus::Active, req.pinned)
    } else if session_tainted || channel_tier == TrustTier::Tainted {
        // Case A: Tainted session or channel -> Quarantine + Tainted (always set requested_pinned = req.pinned, H3).
        quarantined_by_taint = true;
        if let Some(map) = clean_meta.as_object_mut() {
            map.insert(
                "quarantine_reason".to_owned(),
                Value::String("session_taint".to_owned()),
            );
            map.insert("requested_pinned".to_owned(), Value::Bool(req.pinned));
        }
        (TrustTier::Tainted, ItemStatus::Quarantined, false)
    } else if req.ctx.session_id.is_none()
        && config.unbound_session_policy == UnboundSessionPolicy::Quarantine
    {
        // Unbound session fails closed into Case B Quarantine inbox (TNT-05).
        requires_human_approval = true;
        if let Some(map) = clean_meta.as_object_mut() {
            map.insert("pending_approval".to_owned(), Value::Bool(true));
            map.insert("requested_pinned".to_owned(), Value::Bool(req.pinned));
            map.insert(
                "quarantine_reason".to_owned(),
                Value::String("unbound_session".to_owned()),
            );
        }
        (TrustTier::Provisional, ItemStatus::Quarantined, false)
    } else {
        let is_high_blast =
            req.pinned || (matches!(req.kind.as_str(), "rule" | "principle") && scope_protected);
        if is_high_blast {
            // Case B: High-blast-radius write without HumanApproval -> non-blocking Quarantine.
            requires_human_approval = true;
            if let Some(map) = clean_meta.as_object_mut() {
                map.insert("pending_approval".to_owned(), Value::Bool(true));
                map.insert("requested_pinned".to_owned(), Value::Bool(req.pinned));
            }
            (TrustTier::Provisional, ItemStatus::Quarantined, false)
        } else {
            // Case C: Clean session & permitted ordinary write -> zero approval friction.
            (channel_tier, ItemStatus::Active, false)
        }
    };

    // Store relies_on in meta_json if provided (TNT-06).
    if !req.relies_on.is_empty()
        && let Some(map) = clean_meta.as_object_mut()
    {
        let arr: Vec<Value> = req
            .relies_on
            .iter()
            .map(|id| Value::String(id.as_str().to_owned()))
            .collect();
        map.insert("relies_on".to_owned(), Value::Array(arr));
    }

    // Account for BOTH trust dominance AND scope-depth precedence (STO-08).
    let shadowing_blocked = match target_visible_info {
        Some((t_trust, t_depth)) => {
            status != ItemStatus::Active
                || trust_tier == TrustTier::Tainted
                || new_scope_depth > t_depth
                || (t_trust == TrustTier::Trusted && trust_tier != TrustTier::Trusted)
        }
        None => false,
    };

    let item_id = ItemId::generate(clock, entropy);
    let root_id = req
        .root_id
        .clone()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| item_id.as_str().to_owned());

    let source_ids_json = serde_json::to_string(&req.source_ids)?;
    let meta_json = serde_json::to_string(&clean_meta)?;
    if meta_json.len() > ITEM_META_MAX_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "item meta_json exceeds {ITEM_META_MAX_BYTES} bytes"
        )));
    }

    tx.execute(
        "INSERT INTO items(
           id, scope_id, kind, pinned, status, trust_tier, root_id, title, body, tags,
           supersedes_id, corrects_id, source_ids, meta_json, updated_at
         ) VALUES (
           ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
         )",
        params![
            item_id.as_str(),
            req.scope.as_str(),
            req.kind,
            i64::from(pinned),
            status.as_str(),
            trust_tier.as_str(),
            root_id,
            clean_title,
            clean_body,
            clean_tags,
            req.supersedes_id.as_ref().map(ItemId::as_str),
            req.corrects_id.as_ref().map(ItemId::as_str),
            source_ids_json,
            meta_json,
            now_ms.0,
        ],
    )?;

    // Optional initial anchors persisted atomically.
    for anchor in &req.anchors {
        if anchor.verifier.is_empty() || anchor.verifier.len() > 64 {
            return Err(KernelError::InvalidInput(
                "anchor verifier must be 1..=64 characters".to_owned(),
            ));
        }
        let anchor_id = AnchorId::generate(clock, entropy);
        let ref_json = serde_json::to_string(&anchor.ref_json)?;
        let fp = anchor
            .fingerprint
            .as_ref()
            .map(crate::types::Sha256Hex::as_str)
            .unwrap_or("");
        tx.execute(
            "INSERT INTO anchors(id, item_id, verifier, ref_json, fingerprint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                anchor_id.as_str(),
                item_id.as_str(),
                anchor.verifier,
                ref_json,
                fp,
                now_ms.0
            ],
        )?;
    }

    // Atomically record `op_kind = "save"` telemetry inside the same BEGIN IMMEDIATE transaction (`TRC-01`).
    // Never copy free-form caller `kind` verbatim; classify into a closed set, and suppress quarantined IDs.
    let save_meta = serde_json::to_string(&SaveTracePayload {
        kind_class: SaveKindClass::classify(&req.kind),
        status,
        trust_tier,
        pinned,
        quarantined_by_taint,
        requires_human_approval,
        shadowing_blocked,
        similar_active_count: similar_active.len(),
    })?;
    let emitted: Vec<String> = if status == ItemStatus::Quarantined {
        Vec::new()
    } else {
        vec![item_id.as_str().to_owned()]
    };
    let elapsed_ms = clock.monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
    insert_trace(
        &tx,
        NewTrace {
            scope_id: &req.scope,
            channel: &req.ctx.channel,
            model_id: &config.default_model_id,
            op_kind: TraceOpKind::Save,
            latency_ms: elapsed_ms,
            zone1_hash: None,
            gate_fired: false,
            injected_tokens: 0,
            emitted_ids: &emitted,
            candidates_json: Some(save_meta),
        },
        clock,
        entropy,
    )?;

    tx.commit()?;
    purge_expired_traces(writer, config.trace_retention_days, now_ms)?;

    Ok(SaveItemReceipt {
        item: ItemRecord {
            id: item_id,
            scope_id: req.scope.clone(),
            kind: req.kind.clone(),
            pinned,
            status,
            trust_tier,
            root_id,
            title: clean_title,
            body: clean_body,
            tags: clean_tags,
            supersedes_id: req.supersedes_id.clone(),
            corrects_id: req.corrects_id.clone(),
            source_ids: req.source_ids.clone(),
            meta: clean_meta,
            updated_at: now_ms,
        },
        similar_active,
        dependent_item_ids,
        quarantined_by_taint,
        requires_human_approval,
        shadowing_blocked,
    })
}

fn check_lineage_acyclic(conn: &Connection, start: &ItemId) -> Result<(), KernelError> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut cur = Some(start.as_str().to_owned());
    let mut depth = 0usize;
    while let Some(id) = cur {
        if !visited.insert(id.clone()) || depth >= MAX_LINEAGE_DEPTH {
            return Err(KernelError::LineageCycle(format!(
                "lineage cycle or max depth exceeded at '{id}'"
            )));
        }
        let next: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT supersedes_id, corrects_id FROM items WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        cur = next.and_then(|(s, c)| s.or(c));
        depth += 1;
    }
    Ok(())
}

fn find_similar_active(
    handle: &SandboxedReadHandle,
    title: &str,
    tags: &str,
    exclude_id: Option<&str>,
) -> Result<Vec<SimilarItemHit>, KernelError> {
    let combined = format!("{title} {tags}");
    let qt = extract_query_tokens(&combined);
    let mut terms = Vec::new();
    for t in qt.raw_terms.iter().take(12) {
        if let Some(esc) = fts5_escape_term(t) {
            terms.push(esc);
        }
    }
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let match_expr = terms.join(" OR ");
    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT i.id, i.scope_id, i.kind, i.title
         FROM items_fts f
         JOIN scoped_items i ON i.id = f.id
         WHERE items_fts MATCH ?1
         ORDER BY bm25(items_fts, 0.0, 4.0, 3.0, 2.0) ASC, i.id ASC
         LIMIT 6",
    ))?;
    let rows = stmt.query_map(params![match_expr], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id_raw, scope_raw, kind, title) = row?;
        if exclude_id == Some(id_raw.as_str()) {
            continue;
        }
        out.push(SimilarItemHit {
            item_id: ItemId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            kind,
            title,
        });
        if out.len() >= 5 {
            break;
        }
    }
    Ok(out)
}

/// Visibility-filtered dependent discovery on `corrects_id` (`TNT-06`, `RT-28`).
fn find_visible_dependents(
    handle: &SandboxedReadHandle,
    writer: &Connection,
    bad_id: &ItemId,
) -> Result<Vec<ItemId>, KernelError> {
    let bad_meta: Option<(String, String)> = writer
        .query_row(
            "SELECT root_id, source_ids FROM items WHERE id = ?1",
            params![bad_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((bad_root, bad_sources_raw)) = bad_meta else {
        return Ok(Vec::new());
    };
    let bad_sources: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&bad_sources_raw)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT id, root_id, source_ids, meta_json FROM scoped_items WHERE id != ?1 ORDER BY id ASC",
    ))?;
    let rows = stmt.query_map(params![bad_id.as_str()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;

    let mut deps = Vec::new();
    for row in rows {
        let (id_raw, root_id, src_json, meta_json) = row?;
        let mut matched = root_id == bad_root;

        if !matched && let Ok(meta_val) = serde_json::from_str::<Value>(&meta_json) {
            for key in ["relies_on", "derived_from"] {
                if let Some(arr) = meta_val.get(key).and_then(Value::as_array)
                    && arr.iter().any(|v| v.as_str() == Some(bad_id.as_str()))
                {
                    matched = true;
                    break;
                }
            }
        }

        if !matched
            && !bad_sources.is_empty()
            && let Ok(srcs) = serde_json::from_str::<Vec<String>>(&src_json)
            && srcs.iter().any(|s| bad_sources.contains(s))
        {
            matched = true;
        }

        if matched {
            deps.push(ItemId::parse(id_raw)?);
        }
    }
    Ok(deps)
}

/// List quarantined items for the non-blocking `mem inbox` workflow (`TNT-07`).
pub(crate) fn list_quarantined(
    conn: &Connection,
    req: &InboxRequest,
) -> Result<Vec<ItemRecord>, KernelError> {
    let limit = i64::try_from(if req.limit == 0 { 50 } else { req.limit }).unwrap_or(50);
    let mut out = Vec::new();

    if let Some(ref scope_id) = req.scope_id {
        let mut stmt = conn.prepare(
            "SELECT i.id, i.scope_id, i.kind, i.pinned, i.status, i.trust_tier, i.root_id,
                    i.title, i.body, i.tags, i.supersedes_id, i.corrects_id, i.source_ids,
                    i.meta_json, i.updated_at
             FROM items i
             LEFT JOIN tombstones t ON t.target_id = i.id
             WHERE i.status = 'quarantined' AND t.target_id IS NULL AND i.scope_id = ?1
             ORDER BY i.updated_at DESC, i.id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![scope_id.as_str(), limit], row_to_item_record)?;
        for r in rows {
            out.push(r??);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT i.id, i.scope_id, i.kind, i.pinned, i.status, i.trust_tier, i.root_id,
                    i.title, i.body, i.tags, i.supersedes_id, i.corrects_id, i.source_ids,
                    i.meta_json, i.updated_at
             FROM items i
             LEFT JOIN tombstones t ON t.target_id = i.id
             WHERE i.status = 'quarantined' AND t.target_id IS NULL
             ORDER BY i.updated_at DESC, i.id ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], row_to_item_record)?;
        for r in rows {
            out.push(r??);
        }
    }

    Ok(out)
}

/// Promote a quarantined item under `HumanApproval` (`TNT-07`).
pub(crate) fn approve_item(
    conn: &mut Connection,
    item_id: &ItemId,
    pin: bool,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<ItemRecord, KernelError> {
    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let row = tx
        .query_row(
            "SELECT id, scope_id, kind, pinned, status, trust_tier, root_id,
                    title, body, tags, supersedes_id, corrects_id, source_ids,
                    meta_json, updated_at
             FROM items WHERE id = ?1",
            params![item_id.as_str()],
            row_to_item_record,
        )
        .optional()?;

    let Some(item_res) = row else {
        return Err(KernelError::ItemNotFound(item_id.to_string()));
    };
    let mut item = item_res?;

    // Require status == Quarantined AND not tombstoned (TNT-07 / OPEN-04).
    let is_tombstoned: bool = tx
        .query_row(
            "SELECT 1 FROM tombstones WHERE target_id = ?1",
            params![item_id.as_str()],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if is_tombstoned {
        return Err(KernelError::InvalidInput(format!(
            "cannot approve tombstoned item '{}'",
            item_id
        )));
    }
    if item.status != ItemStatus::Quarantined {
        return Err(KernelError::InvalidInput(format!(
            "item '{}' is not quarantined (status={:?})",
            item_id, item.status
        )));
    }

    let requested_pinned = item
        .meta
        .get("requested_pinned")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let final_pinned = pin || requested_pinned || item.pinned;

    if let Some(map) = item.meta.as_object_mut() {
        map.remove("pending_approval");
        map.remove("quarantine_reason");
        map.remove("requested_pinned");
    }
    let meta_json = serde_json::to_string(&item.meta)?;

    tx.execute(
        "UPDATE items
         SET status = 'active', trust_tier = 'trusted', pinned = ?2, meta_json = ?3, updated_at = ?4
         WHERE id = ?1",
        params![
            item.id.as_str(),
            i64::from(final_pinned),
            meta_json,
            now_ms.0
        ],
    )?;

    // Record audit Event (`kind = "item_approved"`, `TNT-07`).
    let audit_body = format!("Approved item {} ({})", item.id, approval.reason());
    let audit_meta = serde_json::json!({
        "item_id": item.id.as_str(),
        "pin": final_pinned,
        "reason": approval.reason(),
    })
    .to_string();
    append_audit_event_in_tx(
        &tx,
        AuditEvent {
            scope_id: item.scope_id.as_str(),
            author_id: approval.approver(),
            session_id: None,
            kind: "item_approved",
            entities: item.id.as_str(),
            title: "item_approved",
            body: &audit_body,
            meta_json: &audit_meta,
        },
        now_ms,
        clock,
        entropy,
    )?;

    tx.commit()?;

    item.status = ItemStatus::Active;
    item.trust_tier = TrustTier::Trusted;
    item.pinned = final_pinned;
    item.updated_at = now_ms;
    Ok(item)
}

/// Quarantine an item and cascade to copies & relying dependents (`TNT-07`).
pub(crate) fn quarantine_item(
    conn: &mut Connection,
    item_id: &ItemId,
    reason: &str,
    clock: &dyn Clock,
) -> Result<QuarantineReport, KernelError> {
    if reason.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "quarantine reason must not be empty".to_owned(),
        ));
    }

    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let target_row: Option<(String, String, String)> = tx
        .query_row(
            "SELECT root_id, source_ids, meta_json FROM items WHERE id = ?1",
            params![item_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((target_root_id, target_sources_raw, target_meta_raw)) = target_row else {
        return Err(KernelError::ItemNotFound(item_id.to_string()));
    };

    let target_sources: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&target_sources_raw)
        .unwrap_or_default()
        .into_iter()
        .collect();

    // 1. Quarantine target.
    let mut target_meta: Value =
        serde_json::from_str(&target_meta_raw).unwrap_or_else(|_| Value::Object(Map::new()));
    if let Some(map) = target_meta.as_object_mut() {
        map.insert(
            "quarantine_reason".to_owned(),
            Value::String(reason.to_owned()),
        );
    }
    tx.execute(
        "UPDATE items SET status = 'quarantined', pinned = 0, meta_json = ?2, updated_at = ?3
         WHERE id = ?1",
        params![
            item_id.as_str(),
            serde_json::to_string(&target_meta)?,
            now_ms.0
        ],
    )?;

    // 2. Retire same-root echo copies (`id != target.id`), excluding legitimate superseding items (TNT-07 step 5).
    let copy_ids: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT id FROM items
             WHERE root_id = ?1
               AND id != ?2
               AND status != 'retired'
               AND (supersedes_id IS NULL OR supersedes_id != ?2)
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![&target_root_id, item_id.as_str()], |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    let mut retired_copies = Vec::new();
    for cid in &copy_ids {
        tx.execute(
            "UPDATE items SET status = 'retired', pinned = 0, updated_at = ?2 WHERE id = ?1",
            params![cid, now_ms.0],
        )?;
        retired_copies.push(ItemId::parse(cid.clone())?);
    }

    // Load remaining candidate items for BFS relying-dependent discovery and evidence sibling flagging.
    let all_items: Vec<(String, Option<String>, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT id, supersedes_id, source_ids, meta_json FROM items WHERE id != ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![item_id.as_str()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    // 3. Transitive BFS (depth <= 8) over items whose `relies_on`/`derived_from` contains an affected ID,
    // excluding items with `supersedes_id == target.id` (Supersession protection!).
    let mut affected: BTreeSet<String> = BTreeSet::new();
    affected.insert(item_id.as_str().to_owned());
    for cid in &copy_ids {
        affected.insert(cid.clone());
    }

    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    for id in &affected {
        queue.push_back((id.clone(), 0));
    }

    let mut quarantined_dep_set: BTreeSet<String> = BTreeSet::new();
    while let Some((curr, depth)) = queue.pop_front() {
        if depth >= MAX_QUARANTINE_BFS_DEPTH {
            continue;
        }
        for (cand_id, supersedes_id, _srcs, meta_raw) in &all_items {
            if affected.contains(cand_id) {
                continue;
            }
            if supersedes_id.as_deref() == Some(item_id.as_str()) {
                continue;
            }
            let Ok(meta_val) = serde_json::from_str::<Value>(meta_raw) else {
                continue;
            };
            let relies = ["relies_on", "derived_from"].iter().any(|k| {
                meta_val
                    .get(*k)
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(curr.as_str())))
            });
            if relies {
                let mut updated_meta = meta_val;
                if let Some(map) = updated_meta.as_object_mut() {
                    map.insert(
                        "quarantine_cause".to_owned(),
                        Value::String(item_id.as_str().to_owned()),
                    );
                }
                tx.execute(
                    "UPDATE items SET status = 'quarantined', pinned = 0, meta_json = ?2, updated_at = ?3
                     WHERE id = ?1",
                    params![cand_id, serde_json::to_string(&updated_meta)?, now_ms.0],
                )?;
                affected.insert(cand_id.clone());
                quarantined_dep_set.insert(cand_id.clone());
                queue.push_back((cand_id.clone(), depth + 1));
            }
        }
    }

    // 4. Evidence siblings (overlapping non-empty source_ids, not already affected or superseding target).
    let mut flagged_for_review = Vec::new();
    if !target_sources.is_empty() {
        for (cand_id, supersedes_id, srcs_raw, meta_raw) in &all_items {
            if affected.contains(cand_id) || supersedes_id.as_deref() == Some(item_id.as_str()) {
                continue;
            }
            let Ok(srcs) = serde_json::from_str::<Vec<String>>(srcs_raw) else {
                continue;
            };
            if srcs.iter().any(|s| target_sources.contains(s)) {
                let mut updated_meta: Value =
                    serde_json::from_str(meta_raw).unwrap_or_else(|_| Value::Object(Map::new()));
                if let Some(map) = updated_meta.as_object_mut() {
                    map.insert(
                        "review_cause".to_owned(),
                        Value::String(item_id.as_str().to_owned()),
                    );
                }
                tx.execute(
                    "UPDATE items SET meta_json = ?2, updated_at = ?3 WHERE id = ?1",
                    params![cand_id, serde_json::to_string(&updated_meta)?, now_ms.0],
                )?;
                flagged_for_review.push(ItemId::parse(cand_id.clone())?);
            }
        }
    }

    tx.commit()?;

    let mut quarantined_dependents = Vec::with_capacity(quarantined_dep_set.len());
    for id in quarantined_dep_set {
        quarantined_dependents.push(ItemId::parse(id)?);
    }

    Ok(QuarantineReport {
        target_id: item_id.clone(),
        retired_copies,
        quarantined_dependents,
        flagged_for_review,
    })
}

pub(crate) fn row_to_item_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ItemRecord, KernelError>> {
    let id_raw: String = row.get(0)?;
    let scope_raw: String = row.get(1)?;
    let kind: String = row.get(2)?;
    let pinned_int: i64 = row.get(3)?;
    let status_raw: String = row.get(4)?;
    let trust_raw: String = row.get(5)?;
    let root_id: String = row.get(6)?;
    let title: String = row.get(7)?;
    let body: String = row.get(8)?;
    let tags: String = row.get(9)?;
    let supersedes_raw: Option<String> = row.get(10)?;
    let corrects_raw: Option<String> = row.get(11)?;
    let source_ids_raw: String = row.get(12)?;
    let meta_raw: String = row.get(13)?;
    let updated_at: i64 = row.get(14)?;

    Ok((|| {
        let source_ids: Vec<String> = serde_json::from_str(&source_ids_raw)?;
        let meta: Value = serde_json::from_str(&meta_raw)?;
        Ok(ItemRecord {
            id: ItemId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            kind,
            pinned: pinned_int != 0,
            status: ItemStatus::parse_db(&status_raw)?,
            trust_tier: TrustTier::parse_db(&trust_raw)?,
            root_id,
            title,
            body,
            tags,
            supersedes_id: supersedes_raw.map(ItemId::parse).transpose()?,
            corrects_id: corrects_raw.map(ItemId::parse).transpose()?,
            source_ids,
            meta,
            updated_at: EpochMs(updated_at),
        })
    })())
}
