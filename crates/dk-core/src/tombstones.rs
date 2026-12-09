//! Tombstone erasure (`ForgetMode::Hide`) and physical byte scrub (`ForgetMode::Purge`, `STO-09`, ADR-0007).

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::KernelError;
use crate::ingest::{AuditEvent, append_audit_event_in_tx};
use crate::seams::{Clock, Entropy};
use crate::types::{
    ForgetMode, GateCandidatesPayload, HumanApproval, SearchTracePayload, SliceTracePayload,
    TombstoneRecord, TombstoneTarget, TraceOpKind,
};

/// Execute `Kernel::forget` for `Hide` or `Purge` (`STO-09`, ADR-0007).
pub(crate) fn forget_target(
    conn: &mut Connection,
    target: &TombstoneTarget,
    mode: ForgetMode,
    reason: &str,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TombstoneRecord, KernelError> {
    if reason.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "forget reason must not be empty".to_owned(),
        ));
    }

    // Must be applied outside any transaction so freed SQLite pages are zeroed on purge.
    if mode == ForgetMode::Purge {
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
    }

    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let (target_scope_id, purge_audit_event_id) = match target {
        TombstoneTarget::Event(event_id) => {
            let row: Option<(i64, String, String, String, String, String)> = tx
                .query_row(
                    "SELECT rowid, scope_id, entities, title, body, raw FROM events WHERE id = ?1",
                    params![event_id.as_str()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;

            let Some((rowid, scope_id, old_entities, old_title, old_body, old_raw)) = row else {
                return Err(KernelError::EventNotFound(event_id.to_string()));
            };

            tx.execute(
                "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(target_id) DO NOTHING",
                params![event_id.as_str(), now_ms.0, reason],
            )?;

            if mode == ForgetMode::Purge {
                // Remove old terms from external-content events_fts, then re-register empty rowid so
                // external-content integrity-check (`rank = 1`) stays 100% synchronized with zero tokens.
                tx.execute(
                    "INSERT INTO events_fts(events_fts, rowid, id, entities, title, body, raw)
                     VALUES ('delete', ?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        rowid,
                        event_id.as_str(),
                        old_entities,
                        old_title,
                        old_body,
                        old_raw
                    ],
                )?;
                tx.execute(
                    "UPDATE events
                     SET entities = '', title = '', body = '', raw = '', meta_json = '{}'
                     WHERE id = ?1",
                    params![event_id.as_str()],
                )?;
                tx.execute(
                    "INSERT INTO events_fts(rowid, id, entities, title, body, raw)
                     VALUES (?1, ?2, '', '', '', '')",
                    params![rowid, event_id.as_str()],
                )?;
                tx.execute(
                    "DELETE FROM event_resources WHERE event_id = ?1",
                    params![event_id.as_str()],
                )?;
                tx.execute("INSERT INTO events_fts(events_fts) VALUES('optimize')", [])?;
            }

            (scope_id, None)
        }
        TombstoneTarget::Item(item_id) => {
            let row: Option<(String, String)> = tx
                .query_row(
                    "SELECT scope_id, status FROM items WHERE id = ?1",
                    params![item_id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let Some((scope_id, status)) = row else {
                return Err(KernelError::ItemNotFound(item_id.to_string()));
            };

            tx.execute(
                "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(target_id) DO NOTHING",
                params![item_id.as_str(), now_ms.0, reason],
            )?;

            // Delete anchors (ON DELETE CASCADE removes anchor_cache).
            tx.execute(
                "DELETE FROM anchors WHERE item_id = ?1",
                params![item_id.as_str()],
            )?;

            // Active items become 'retired'; quarantined items MUST remain 'quarantined' (OPEN-04 / STO-09).
            let new_status = if status == "active" {
                "retired"
            } else {
                status.as_str()
            };

            if mode == ForgetMode::Purge {
                // Title uses "-" (length 1 >= 1 satisfies CHECK, indexes 0 FTS5 tokens, contains 0 user payload).
                // trg_items_au automatically removes old payload terms from items_fts and inserts zero tokens.
                tx.execute(
                    "UPDATE items
                     SET status = ?2, pinned = 0, title = '-', body = '', tags = '',
                         source_ids = '[]', meta_json = '{}', updated_at = ?3
                     WHERE id = ?1",
                    params![item_id.as_str(), new_status, now_ms.0],
                )?;
                tx.execute("INSERT INTO items_fts(items_fts) VALUES('optimize')", [])?;
            } else {
                tx.execute(
                    "UPDATE items SET status = ?2, pinned = 0, updated_at = ?3 WHERE id = ?1",
                    params![item_id.as_str(), new_status, now_ms.0],
                )?;
            }

            (scope_id, None)
        }
    };

    let audit_id = if mode == ForgetMode::Purge {
        // Scrub any trace rows referencing the purged target_id so leaked citation_tokens do not linger (ADR-0007).
        scrub_purged_target_from_traces(&tx, target.as_str())?;

        let ev_id = append_audit_event_in_tx(
            &tx,
            AuditEvent {
                scope_id: &target_scope_id,
                author_id: approval.approver(),
                session_id: None,
                kind: "purged",
                entities: "",
                title: "purged",
                body: "",
                meta_json: "{}",
            },
            now_ms,
            clock,
            entropy,
        )?;
        Some(ev_id)
    } else {
        purge_audit_event_id
    };

    let deleted_at: i64 = tx.query_row(
        "SELECT deleted_at FROM tombstones WHERE target_id = ?1",
        params![target.as_str()],
        |r| r.get(0),
    )?;
    let stored_reason: String = tx.query_row(
        "SELECT reason FROM tombstones WHERE target_id = ?1",
        params![target.as_str()],
        |r| r.get(0),
    )?;

    tx.commit()?;

    if mode == ForgetMode::Purge {
        // Verify WAL TRUNCATE checkpoint succeeded (busy == 0) so prior payload bytes are removed from WAL (ADR-0007).
        let checkpoint_res = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        });
        let _ = conn.execute_batch("PRAGMA secure_delete = OFF;");
        let (busy, _log, _checkpointed) = checkpoint_res?;
        if busy != 0 {
            return Err(KernelError::Busy(
                "wal_checkpoint(TRUNCATE) blocked by an active reader during purge; retry once readers close"
                    .to_owned(),
            ));
        }
    }

    Ok(TombstoneRecord {
        target_id: target.as_str().to_owned(),
        mode,
        deleted_at: crate::types::EpochMs(deleted_at),
        reason: stored_reason,
        purge_audit_event_id: audit_id,
    })
}

/// Return the subset of `ids` that already have a row in `tombstones` inside the active write transaction.
/// Used before inserting read/gate traces so an in-flight read can never resurrect purged or hidden IDs/tokens.
pub(crate) fn filter_tombstoned_ids_in_tx(
    tx: &rusqlite::Transaction<'_>,
    ids: &[String],
) -> Result<BTreeSet<String>, KernelError> {
    let mut tombstoned = BTreeSet::new();
    if ids.is_empty() {
        return Ok(tombstoned);
    }
    let mut stmt = tx.prepare("SELECT 1 FROM tombstones WHERE target_id = ?1 LIMIT 1")?;
    for id in ids {
        if stmt
            .query_row(params![id.as_str()], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some()
        {
            tombstoned.insert(id.clone());
        }
    }
    Ok(tombstoned)
}

struct TraceScrubRow {
    trace_id: String,
    op_kind: String,
    emitted_raw: Option<String>,
    cited_opt: Option<i64>,
    cited_raw: Option<String>,
    cand_raw: Option<String>,
}

fn scrub_purged_target_from_traces(
    tx: &rusqlite::Transaction<'_>,
    target_id: &str,
) -> Result<(), KernelError> {
    let like_pat = format!("%{target_id}%");
    let matching: Vec<TraceScrubRow> = {
        let mut stmt = tx.prepare(
            "SELECT trace_id, op_kind, emitted_ids_json, cited, cited_ids_json, candidates_json
             FROM traces
             WHERE emitted_ids_json LIKE ?1
                OR cited_ids_json LIKE ?1
                OR candidates_json LIKE ?1",
        )?;
        let rows = stmt.query_map(params![like_pat], |r| {
            Ok(TraceScrubRow {
                trace_id: r.get(0)?,
                op_kind: r.get(1)?,
                emitted_raw: r.get(2)?,
                cited_opt: r.get(3)?,
                cited_raw: r.get(4)?,
                cand_raw: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    let mut removed_set = BTreeSet::new();
    removed_set.insert(target_id.to_owned());

    for TraceScrubRow {
        trace_id,
        op_kind,
        emitted_raw,
        cited_opt,
        cited_raw,
        cand_raw,
    } in matching
    {
        let new_emitted: Option<String> = emitted_raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
            .map(|ids| {
                ids.into_iter()
                    .filter(|id| id != target_id)
                    .collect::<Vec<_>>()
            })
            .map(|ids| serde_json::to_string(&ids))
            .transpose()?;

        // Remove purged ID from cited_ids_json; if erasure removed the sole cited evidence, clear `cited = NULL`.
        let (new_cited_flag, new_cited_json): (Option<i64>, Option<String>) =
            match cited_raw.as_deref() {
                Some(raw) => {
                    if let Ok(ids) = serde_json::from_str::<Vec<String>>(raw) {
                        let had_target = ids.iter().any(|id| id == target_id);
                        let remaining: Vec<String> =
                            ids.into_iter().filter(|id| id != target_id).collect();
                        if had_target && remaining.is_empty() {
                            (None, None)
                        } else {
                            let flag = if !remaining.is_empty() {
                                Some(1)
                            } else {
                                cited_opt
                            };
                            (flag, Some(serde_json::to_string(&remaining)?))
                        }
                    } else {
                        (None, None)
                    }
                }
                None => (cited_opt, None),
            };

        let new_cand: Option<String> = match cand_raw.as_deref() {
            Some(s) => scrub_candidates_json(&op_kind, s, target_id, &removed_set)?,
            None => None,
        };

        tx.execute(
            "UPDATE traces
             SET emitted_ids_json = COALESCE(?2, emitted_ids_json),
                 cited = ?3,
                 cited_ids_json = ?4,
                 candidates_json = ?5
             WHERE trace_id = ?1",
            params![
                trace_id,
                new_emitted,
                new_cited_flag,
                new_cited_json,
                new_cand
            ],
        )?;
    }
    Ok(())
}

fn scrub_candidates_json(
    op_kind: &str,
    raw: &str,
    target_id: &str,
    removed_set: &BTreeSet<String>,
) -> Result<Option<String>, KernelError> {
    match TraceOpKind::parse(op_kind).ok() {
        Some(TraceOpKind::Gate) => {
            if let Ok(mut payload) = serde_json::from_str::<GateCandidatesPayload>(raw) {
                payload.compact_removing_ids(removed_set);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                Ok(None)
            }
        }
        Some(TraceOpKind::Search) => {
            if let Ok(mut payload) = serde_json::from_str::<SearchTracePayload>(raw) {
                payload
                    .candidates
                    .retain(|c| c.id != target_id && c.root_id != target_id);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                scrub_legacy_candidates_json(raw, target_id)
            }
        }
        Some(TraceOpKind::Slice) => {
            if let Ok(mut payload) = serde_json::from_str::<SliceTracePayload>(raw) {
                payload
                    .candidates
                    .retain(|c| c.id != target_id && c.root_id != target_id);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                scrub_legacy_candidates_json(raw, target_id)
            }
        }
        Some(TraceOpKind::Save) => Ok(None),
        _ => scrub_legacy_candidates_json(raw, target_id),
    }
}

fn scrub_legacy_candidates_json(raw: &str, target_id: &str) -> Result<Option<String>, KernelError> {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Ok(None);
    };
    let Some(arr) = val
        .get_mut("candidates")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return Ok(None);
    };
    arr.retain(|entry| {
        entry.get("id").and_then(serde_json::Value::as_str) != Some(target_id)
            && entry.get("root_id").and_then(serde_json::Value::as_str) != Some(target_id)
    });
    let serialized = serde_json::to_string(&val)?;
    if serialized.contains(target_id) {
        Ok(None)
    } else {
        Ok(Some(serialized))
    }
}
