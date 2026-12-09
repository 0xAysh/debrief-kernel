//! Centralized per-session runtime state (`session_state`) and active turn trace ledger (`session_turns`, Sidecar 5).

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::Value;

use crate::error::KernelError;
use crate::ingest::{AuditEvent, append_audit_event_in_tx};
use crate::seams::{Clock, Entropy};
use crate::traces::{record_turn_outcome_in_tx, update_trace_model_if_unknown_in_tx};
use crate::types::{
    AuthorId, EpochMs, FinalizeTurnReceipt, FinalizeTurnRequest, HumanApproval, ItemId, LamportTs,
    PruneReport, RequestContext, ResourceKey, ScopeId, SessionId, SessionState, SessionTurn,
    Sha256Hex, TraceId, TurnOutcomeReceipt,
};
use crate::verify_invariant;

const MAX_WATCHED_RESOURCES: usize = 256;
const MAX_TURN_TRACES: usize = 256;
const MAX_CURSOR_JSON_BYTES: usize = 4096;

/// Snapshot of Zone 1 warm-cache metadata stored on `session_state` (`ZON-02`).
pub(crate) struct WarmZone1Row {
    pub zone1_hash: Option<String>,
    pub pins_json: String,
    pub scope_chain_hash: Option<String>,
    pub last_turn_at: Option<i64>,
}

/// Staged `session_state` update committed atomically after Zone 1 compilation (`ZON-02`).
pub(crate) struct Zone1WriteUpdate {
    pub session_id: SessionId,
    pub primary_scope: ScopeId,
    pub author_id: String,
    pub zone1_hash: Sha256Hex,
    pub pins_json: String,
    pub scope_chain_hash: Sha256Hex,
    pub now_ms: EpochMs,
}

// ============================================================================
// session_state (Sidecar 3)
// ============================================================================

/// Monotonically mark a session tainted inside an active write transaction (`TNT-02`).
pub(crate) fn mark_session_tainted_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    scope_id: &ScopeId,
    author_id: &AuthorId,
    reason: &str,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    if reason.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "taint reason must not be empty".to_owned(),
        ));
    }
    tx.execute(
        "INSERT INTO session_state(
           session_id, scope_id, author_id, tainted, taint_reason, tainted_at, updated_at
         ) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?5)
         ON CONFLICT(session_id) DO UPDATE SET
           tainted = 1,
           taint_reason = COALESCE(session_state.taint_reason, excluded.taint_reason),
           tainted_at = COALESCE(session_state.tainted_at, excluded.tainted_at),
           updated_at = excluded.updated_at",
        params![
            session_id.as_str(),
            scope_id.as_str(),
            author_id.as_str(),
            reason,
            now_ms.0
        ],
    )?;
    Ok(())
}

/// Check whether `session_id` is currently marked tainted inside an active write transaction (`ING-06`, `TNT-05`).
pub(crate) fn is_session_tainted_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
) -> Result<bool, KernelError> {
    let tainted: Option<i64> = tx
        .query_row(
            "SELECT tainted FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(tainted == Some(1))
}

/// Read the full `SessionState` row for `session_id`.
pub(crate) fn read_session_state(
    conn: &Connection,
    session_id: &SessionId,
) -> Result<SessionState, KernelError> {
    let row = conn
        .query_row(
            "SELECT session_id, scope_id, author_id, tainted, taint_reason, tainted_at,
                    last_watch_lamport_ts, watched_resources_json, zone1_hash,
                    zone1_compiled_at, zone1_pinned_ids_json, scope_chain_hash,
                    last_turn_at, updated_at
             FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                    r.get::<_, i64>(13)?,
                ))
            },
        )
        .optional()?;

    let Some((
        sid,
        scope_raw,
        author_raw,
        tainted_i,
        taint_reason,
        tainted_at,
        watch_ts,
        watched_json,
        zone1_hash_raw,
        zone1_compiled_at,
        zone1_pins_json,
        chain_hash_raw,
        last_turn_at,
        updated_at,
    )) = row
    else {
        return Err(KernelError::InvalidInput(format!(
            "session '{}' not found",
            session_id
        )));
    };

    let watched_strs: Vec<String> = serde_json::from_str(&watched_json)?;
    let mut watched_resources = Vec::with_capacity(watched_strs.len());
    for s in watched_strs {
        watched_resources.push(ResourceKey::parse(s)?);
    }

    let pin_strs: Vec<String> = serde_json::from_str(&zone1_pins_json)?;
    let mut zone1_pinned_ids = Vec::with_capacity(pin_strs.len());
    for s in pin_strs {
        zone1_pinned_ids.push(ItemId::parse(s)?);
    }

    Ok(SessionState {
        session_id: SessionId::parse(sid)?,
        scope_id: ScopeId::parse(scope_raw)?,
        author_id: AuthorId::parse(author_raw)?,
        tainted: tainted_i != 0,
        taint_reason,
        tainted_at: tainted_at.map(EpochMs),
        last_watch_lamport_ts: LamportTs(u64::try_from(watch_ts.max(0)).unwrap_or(0)),
        watched_resources,
        zone1_hash: zone1_hash_raw.map(Sha256Hex::parse).transpose()?,
        zone1_compiled_at: zone1_compiled_at.map(EpochMs),
        zone1_pinned_ids,
        scope_chain_hash: chain_hash_raw.map(Sha256Hex::parse).transpose()?,
        last_turn_at: last_turn_at.map(EpochMs),
        updated_at: EpochMs(updated_at),
    })
}

/// Clear session taint under explicit `HumanApproval` and append `taint_cleared` audit Event (`TNT-02`).
pub(crate) fn clear_session_taint_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<SessionState, KernelError> {
    let now_ms = clock.now_ms();
    let current = read_session_state(tx, session_id)?;
    tx.execute(
        "UPDATE session_state
         SET tainted = 0, taint_reason = NULL, tainted_at = NULL, updated_at = ?2
         WHERE session_id = ?1",
        params![session_id.as_str(), now_ms.0],
    )?;

    let audit_body = format!("Cleared session taint ({})", approval.reason());
    let audit_meta = serde_json::json!({
        "session_id": session_id.as_str(),
        "reason": approval.reason(),
    })
    .to_string();
    append_audit_event_in_tx(
        tx,
        AuditEvent {
            scope_id: current.scope_id.as_str(),
            author_id: approval.approver(),
            session_id: Some(session_id),
            kind: "taint_cleared",
            entities: session_id.as_str(),
            title: "taint_cleared",
            body: &audit_body,
            meta_json: &audit_meta,
        },
        now_ms,
        clock,
        entropy,
    )?;

    let updated = read_session_state(tx, session_id)?;
    verify_invariant!(!updated.tainted, "clear_session_taint must clear tainted");
    Ok(updated)
}

/// Record watched resources for a session (deduplicated, capped at 256; `WCH-02`).
pub(crate) fn record_watched_resources_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    scope_id: &ScopeId,
    author_id: &AuthorId,
    resources: &[ResourceKey],
    now_ms: EpochMs,
) -> Result<SessionState, KernelError> {
    let existing_json: Option<String> = tx
        .query_row(
            "SELECT watched_resources_json FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;

    let mut list: Vec<String> = existing_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    for rk in resources {
        let s = rk.as_str();
        if let Some(pos) = list.iter().position(|existing| existing == s) {
            list.remove(pos);
        }
        list.push(s.to_owned());
    }
    if list.len() > MAX_WATCHED_RESOURCES {
        let drain_count = list.len() - MAX_WATCHED_RESOURCES;
        list.drain(0..drain_count);
    }

    let json_str = serde_json::to_string(&list)?;
    tx.execute(
        "INSERT INTO session_state(
           session_id, scope_id, author_id, watched_resources_json, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(session_id) DO UPDATE SET
           watched_resources_json = excluded.watched_resources_json,
           updated_at = excluded.updated_at",
        params![
            session_id.as_str(),
            scope_id.as_str(),
            author_id.as_str(),
            json_str,
            now_ms.0
        ],
    )?;
    read_session_state(tx, session_id)
}

/// Read warm Zone 1 cache metadata for `session_id` (`ZON-02`).
pub(crate) fn read_warm_zone1(
    conn: &Connection,
    session_id: &SessionId,
) -> Result<Option<WarmZone1Row>, KernelError> {
    let row = conn
        .query_row(
            "SELECT zone1_hash, zone1_pinned_ids_json, scope_chain_hash, last_turn_at
             FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| {
                Ok(WarmZone1Row {
                    zone1_hash: r.get(0)?,
                    pins_json: r.get(1)?,
                    scope_chain_hash: r.get(2)?,
                    last_turn_at: r.get(3)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// Apply a staged Zone 1 `session_state` update inside an active `BEGIN IMMEDIATE` transaction (`ZON-02`).
pub(crate) fn apply_zone1_update_in_tx(
    tx: &Transaction<'_>,
    update: &Zone1WriteUpdate,
) -> Result<(), KernelError> {
    tx.execute(
        "INSERT INTO session_state(
           session_id, scope_id, author_id, zone1_hash, zone1_compiled_at,
           zone1_pinned_ids_json, scope_chain_hash, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?5)
         ON CONFLICT(session_id) DO UPDATE SET
           scope_id = excluded.scope_id,
           zone1_hash = excluded.zone1_hash,
           zone1_compiled_at = excluded.zone1_compiled_at,
           zone1_pinned_ids_json = excluded.zone1_pinned_ids_json,
           scope_chain_hash = excluded.scope_chain_hash,
           updated_at = excluded.updated_at",
        params![
            update.session_id.as_str(),
            update.primary_scope.as_str(),
            update.author_id,
            update.zone1_hash.as_str(),
            update.now_ms.0,
            update.pins_json,
            update.scope_chain_hash.as_str(),
        ],
    )?;
    Ok(())
}

/// Update `session_state.last_turn_at` inside an active `BEGIN IMMEDIATE` transaction (`ZON-02`).
pub(crate) fn touch_last_turn_at_in_tx(
    tx: &Transaction<'_>,
    ctx: &RequestContext,
    primary_scope: &ScopeId,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let Some(ref sid) = ctx.session_id else {
        return Ok(());
    };
    tx.execute(
        "INSERT INTO session_state(session_id, scope_id, author_id, last_turn_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT(session_id) DO UPDATE SET
           last_turn_at = excluded.last_turn_at,
           updated_at = excluded.updated_at",
        params![
            sid.as_str(),
            primary_scope.as_str(),
            ctx.author_id.as_str(),
            now_ms.0
        ],
    )?;
    Ok(())
}

/// Human-approved deletion of old `session_state` rows and matching/orphan `session_turns` rows (`STO-07`).
pub(crate) fn prune_sessions_in_tx(
    tx: &Transaction<'_>,
    older_than_ms: EpochMs,
    include_tainted: bool,
    _approval: &HumanApproval,
) -> Result<PruneReport, KernelError> {
    let report = if include_tainted {
        tx.execute(
            "DELETE FROM session_turns
             WHERE session_id IN (SELECT session_id FROM session_state WHERE updated_at < ?1)",
            params![older_than_ms.0],
        )?;
        let pruned = tx.execute(
            "DELETE FROM session_state WHERE updated_at < ?1",
            params![older_than_ms.0],
        )?;
        PruneReport {
            pruned_sessions: pruned,
            skipped_tainted: 0,
        }
    } else {
        let skipped_tainted: i64 = tx.query_row(
            "SELECT COUNT(*) FROM session_state WHERE updated_at < ?1 AND tainted = 1",
            params![older_than_ms.0],
            |row| row.get(0),
        )?;
        tx.execute(
            "DELETE FROM session_turns
             WHERE session_id IN (
               SELECT session_id FROM session_state WHERE updated_at < ?1 AND tainted = 0
             )",
            params![older_than_ms.0],
        )?;
        let pruned = tx.execute(
            "DELETE FROM session_state WHERE updated_at < ?1 AND tainted = 0",
            params![older_than_ms.0],
        )?;
        PruneReport {
            pruned_sessions: pruned,
            skipped_tainted: usize::try_from(skipped_tainted).unwrap_or(0),
        }
    };

    // Also clean stale orphan `session_turns` rows that have no `session_state` row.
    tx.execute(
        "DELETE FROM session_turns
         WHERE updated_at < ?1
           AND session_id NOT IN (SELECT session_id FROM session_state)",
        params![older_than_ms.0],
    )?;

    Ok(report)
}

// ============================================================================
// session_turns (Sidecar 5)
// ============================================================================

/// Start or reset an unfinalized turn ledger row inside an active write transaction (`CON-02`).
pub(crate) fn start_session_turn_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    turn_id: &str,
    initial_trace_id: &TraceId,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    if turn_id.is_empty() || turn_id.len() > 128 {
        return Err(KernelError::InvalidInput(
            "turn_id must be 1..=128 bytes".to_owned(),
        ));
    }
    let traces_json = serde_json::to_string(&[initial_trace_id.as_str()])?;
    tx.execute(
        "INSERT INTO session_turns(
           session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at
         ) VALUES (?1, ?2, ?3, NULL, 0, ?4)
         ON CONFLICT(session_id) DO UPDATE SET
           turn_id = excluded.turn_id,
           trace_ids_json = excluded.trace_ids_json,
           cursor_json = NULL,
           finalized = 0,
           updated_at = excluded.updated_at",
        params![session_id.as_str(), turn_id, traces_json, now_ms.0],
    )?;
    Ok(())
}

/// Append a mid-turn read trace ID to the session's active turn (deduped, capped at 256 preserving index 0 + newest 255).
/// Starts a fresh unfinalized turn if absent or already finalized.
pub(crate) fn append_session_turn_trace_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    trace_id: &TraceId,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let existing: Option<(String, i64)> = tx
        .query_row(
            "SELECT trace_ids_json, finalized FROM session_turns WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let Some((traces_raw, finalized)) = existing else {
        let turn_id = format!("turn_{}", trace_id.as_str());
        return start_session_turn_in_tx(tx, session_id, &turn_id, trace_id, now_ms);
    };

    if finalized != 0 {
        let turn_id = format!("turn_{}", trace_id.as_str());
        return start_session_turn_in_tx(tx, session_id, &turn_id, trace_id, now_ms);
    }

    let mut trace_ids: Vec<String> = serde_json::from_str(&traces_raw).unwrap_or_default();
    let tid_str = trace_id.as_str();
    if !trace_ids.iter().any(|existing_id| existing_id == tid_str) {
        trace_ids.push(tid_str.to_owned());
        if trace_ids.len() > MAX_TURN_TRACES {
            // Preserve index 0 (initial Gate/turn anchor trace) + newest 255 traces.
            let drop_count = trace_ids.len() - MAX_TURN_TRACES;
            trace_ids.drain(1..=drop_count);
        }
    }

    let updated_json = serde_json::to_string(&trace_ids)?;
    tx.execute(
        "UPDATE session_turns
         SET trace_ids_json = ?2, updated_at = ?3
         WHERE session_id = ?1",
        params![session_id.as_str(), updated_json, now_ms.0],
    )?;
    Ok(())
}

/// Read the active unfinalized turn for `session_id`, or `None` if absent/finalized.
pub(crate) fn read_active_turn(
    conn: &Connection,
    session_id: &SessionId,
) -> Result<Option<SessionTurn>, KernelError> {
    let row: Option<(String, String, String, Option<String>, i64)> = conn
        .query_row(
            "SELECT session_id, turn_id, trace_ids_json, cursor_json, updated_at
             FROM session_turns
             WHERE session_id = ?1 AND finalized = 0",
            params![session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;

    let Some((sid, turn_id, traces_raw, cursor_raw, updated_at)) = row else {
        return Ok(None);
    };

    let raw_ids: Vec<String> = serde_json::from_str(&traces_raw)?;
    let mut trace_ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        trace_ids.push(TraceId::parse(raw)?);
    }

    let cursor: Option<Value> = cursor_raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(Some(SessionTurn {
        session_id: SessionId::parse(sid)?,
        turn_id,
        trace_ids,
        cursor,
        updated_at: EpochMs(updated_at),
    }))
}

/// Store an opaque harness cursor JSON object (`<= 4096` bytes) on the session's active unfinalized turn.
pub(crate) fn set_turn_cursor_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    cursor: &Value,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    if !cursor.is_object() {
        return Err(KernelError::InvalidInput(
            "turn cursor must be a JSON object".to_owned(),
        ));
    }
    let serialized = serde_json::to_string(cursor)?;
    if serialized.len() > MAX_CURSOR_JSON_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "turn cursor exceeds {MAX_CURSOR_JSON_BYTES} bytes"
        )));
    }
    tx.execute(
        "UPDATE session_turns
         SET cursor_json = ?2, updated_at = ?3
         WHERE session_id = ?1 AND finalized = 0",
        params![session_id.as_str(), serialized, now_ms.0],
    )?;
    Ok(())
}

/// Atomically consume a session's active unfinalized turn, backfill `model_id`, and run citation checks.
pub(crate) fn finalize_turn_in_tx(
    tx: &Transaction<'_>,
    req: &FinalizeTurnRequest,
    now_ms: EpochMs,
) -> Result<FinalizeTurnReceipt, KernelError> {
    let validated_model: Option<String> = match req.observed_model.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed == "unknown" {
                None
            } else if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(char::is_control)
            {
                return Err(KernelError::InvalidInput(
                    "observed_model must be 1..=128 printable chars".to_owned(),
                ));
            } else {
                Some(trimmed.to_owned())
            }
        }
    };

    let row: Option<(String, String, Option<String>, i64)> = tx
        .query_row(
            "SELECT turn_id, trace_ids_json, cursor_json, finalized
             FROM session_turns
             WHERE session_id = ?1",
            params![req.session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    let Some((turn_id, traces_raw, cursor_raw, finalized)) = row else {
        return Ok(FinalizeTurnReceipt {
            finalized: false,
            turn_id: None,
            cursor: None,
            evaluated_trace_ids: Vec::new(),
            model_updated_count: 0,
            cited: None,
            outcomes: Vec::new(),
        });
    };

    if finalized != 0 {
        return Ok(FinalizeTurnReceipt {
            finalized: false,
            turn_id: None,
            cursor: None,
            evaluated_trace_ids: Vec::new(),
            model_updated_count: 0,
            cited: None,
            outcomes: Vec::new(),
        });
    }

    let raw_ids: Vec<String> = serde_json::from_str(&traces_raw).unwrap_or_default();
    let cursor: Option<Value> = cursor_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    let mut evaluated_trace_ids: Vec<TraceId> = Vec::new();
    let mut model_updated_count = 0usize;
    let mut any_cited: Option<bool> = None;
    let mut outcomes: Vec<TurnOutcomeReceipt> = Vec::new();
    let has_assistant_text = !req.assistant_text.trim().is_empty();

    for raw_id in raw_ids {
        let Ok(tid) = TraceId::parse(raw_id) else {
            continue;
        };
        if let Some(ref model) = validated_model {
            match update_trace_model_if_unknown_in_tx(tx, &tid, model) {
                Ok(true) => model_updated_count += 1,
                Ok(false) | Err(KernelError::TraceNotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        if has_assistant_text {
            match record_turn_outcome_in_tx(tx, &tid, &req.assistant_text) {
                Ok(receipt) => {
                    any_cited = Some(any_cited.unwrap_or(false) || receipt.cited);
                    evaluated_trace_ids.push(tid);
                    outcomes.push(receipt);
                }
                Err(KernelError::TraceNotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
    }

    tx.execute(
        "UPDATE session_turns
         SET finalized = 1, trace_ids_json = '[]', cursor_json = NULL, updated_at = ?2
         WHERE session_id = ?1",
        params![req.session_id.as_str(), now_ms.0],
    )?;

    Ok(FinalizeTurnReceipt {
        finalized: true,
        turn_id: Some(turn_id),
        cursor,
        evaluated_trace_ids,
        model_updated_count,
        cited: any_cited,
        outcomes,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn in_memory_turns_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE session_turns (
               session_id      TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
               turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
               trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
               cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
               finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
               updated_at      INTEGER NOT NULL
             );",
        )
        .unwrap();
        conn
    }

    fn mk_trace_id(n: u32) -> TraceId {
        TraceId::parse(format!("tr_01J00000000000000000{:06}", n)).unwrap()
    }

    #[test]
    fn append_session_turn_trace_dedups_and_caps_at_256_preserving_index_0() {
        let mut conn = in_memory_turns_conn();
        let sid = SessionId::parse("sess_cap").unwrap();
        let t0 = mk_trace_id(0);
        let t1 = mk_trace_id(1);

        {
            let tx = conn.transaction().unwrap();
            start_session_turn_in_tx(&tx, &sid, "turn_0", &t0, EpochMs(100)).unwrap();
            // Duplicate t0 and duplicate t1 must not create duplicate entries.
            append_session_turn_trace_in_tx(&tx, &sid, &t0, EpochMs(101)).unwrap();
            append_session_turn_trace_in_tx(&tx, &sid, &t1, EpochMs(102)).unwrap();
            append_session_turn_trace_in_tx(&tx, &sid, &t1, EpochMs(103)).unwrap();
            tx.commit().unwrap();
        }
        let active = read_active_turn(&conn, &sid).unwrap().unwrap();
        assert_eq!(active.trace_ids, vec![t0.clone(), t1]);

        // Append up to 260 distinct traces (t2..=t260): cap at 256 preserving t0 + newest 255 (t6..=t260).
        {
            let tx = conn.transaction().unwrap();
            for i in 2..=260 {
                let tid = mk_trace_id(i);
                append_session_turn_trace_in_tx(&tx, &sid, &tid, EpochMs(200 + i64::from(i)))
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        let capped = read_active_turn(&conn, &sid).unwrap().unwrap();
        assert_eq!(capped.trace_ids.len(), MAX_TURN_TRACES);
        assert_eq!(capped.trace_ids[0], t0);
        assert_eq!(capped.trace_ids[1], mk_trace_id(6));
        assert_eq!(capped.trace_ids[255], mk_trace_id(260));
    }
}
