//! Scoped causal L2 Event slice (`Kernel::slice_events`, `CON-08`).

use rusqlite::{OptionalExtension, params};

use crate::diff::row_to_event_record;
use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::types::{EventId, EventRecord, TrustTier};
use crate::verify_invariant;

const MAX_SLICE_WINDOW: usize = 20;

/// Execute `slice_events` on a `SandboxedReadHandle` (`CON-08`).
pub(crate) fn execute_slice(
    handle: &SandboxedReadHandle,
    event_id: &EventId,
    window: usize,
) -> Result<Vec<EventRecord>, KernelError> {
    if window > MAX_SLICE_WINDOW {
        return Err(KernelError::InvalidInput(format!(
            "slice window must be 0..={MAX_SLICE_WINDOW}"
        )));
    }

    let center_opt: Option<EventRecord> = {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
                    external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
                    event_time, ingested_at
             FROM scoped_events
             WHERE id = ?1",
        ))?;
        stmt.query_row(params![event_id.as_str()], row_to_event_record)
            .optional()?
            .transpose()?
    };

    let Some(center) = center_opt else {
        return Err(KernelError::EventNotFound(event_id.to_string()));
    };

    let center_ts = i64::try_from(center.lamport_ts.0).unwrap_or(i64::MAX);
    let win_i64 = i64::try_from(window).unwrap_or(20);

    let mut before: Vec<EventRecord> = Vec::new();
    if window > 0 {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
                    external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
                    event_time, ingested_at
             FROM scoped_events
             WHERE lamport_ts < ?1
             ORDER BY lamport_ts DESC
             LIMIT ?2",
        ))?;
        let rows = stmt.query_map(params![center_ts, win_i64], row_to_event_record)?;
        for r in rows {
            before.push(r??);
        }
        before.reverse();
    }

    let mut after: Vec<EventRecord> = Vec::new();
    if window > 0 {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
                    external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
                    event_time, ingested_at
             FROM scoped_events
             WHERE lamport_ts > ?1
             ORDER BY lamport_ts ASC
             LIMIT ?2",
        ))?;
        let rows = stmt.query_map(params![center_ts, win_i64], row_to_event_record)?;
        for r in rows {
            after.push(r??);
        }
    }

    let mut combined = Vec::with_capacity(before.len() + 1 + after.len());
    combined.extend(before);
    combined.push(center);
    combined.extend(after);

    for ev in &combined {
        verify_invariant!(
            ev.trust_tier != TrustTier::Tainted,
            "slice_events must never emit tainted events"
        );
    }

    Ok(combined)
}
