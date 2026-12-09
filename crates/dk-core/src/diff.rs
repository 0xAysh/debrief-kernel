//! Scoped diff report (`Kernel::diff`, `CON-06`, `CON-11`).

use rusqlite::params;
use serde_json::Value;

use crate::error::KernelError;
use crate::items::row_to_item_record;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::types::{
    AuthorId, ChannelName, DiffReport, EpochMs, EventId, EventRecord, ForgetMode, LamportTs,
    ScopeId, SessionId, TombstoneRecord, TrustTier,
};
use crate::verify_invariant;

/// Read all visible items, events, and tombstones changed at or after `since_ms` (`CON-06`).
pub(crate) fn compute_diff(
    handle: &SandboxedReadHandle,
    since_ms: EpochMs,
) -> Result<DiffReport, KernelError> {
    let mut items = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT id, scope_id, kind, pinned, status, trust_tier, root_id,
                    title, body, tags, supersedes_id, corrects_id, source_ids,
                    meta_json, updated_at
             FROM scoped_items
             WHERE updated_at >= ?1
             ORDER BY scope_depth ASC, updated_at DESC, id ASC",
        ))?;
        let rows = stmt.query_map(params![since_ms.0], row_to_item_record)?;
        for row in rows {
            let item = row??;
            verify_invariant!(
                item.trust_tier != TrustTier::Tainted
                    && item.status == crate::types::ItemStatus::Active,
                "diff must never emit tainted or non-active items"
            );
            items.push(item);
        }
    }

    let mut events = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
                    external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
                    event_time, ingested_at
             FROM scoped_events
             WHERE ingested_at >= ?1
             ORDER BY lamport_ts ASC",
        ))?;
        let rows = stmt.query_map(params![since_ms.0], row_to_event_record)?;
        for row in rows {
            let ev = row??;
            verify_invariant!(
                ev.trust_tier != TrustTier::Tainted,
                "diff must never emit tainted events"
            );
            events.push(ev);
        }
    }

    let mut tombstones = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT t.target_id, t.deleted_at, t.reason
             FROM tombstones t
             WHERE t.deleted_at >= ?1
               AND (
                 EXISTS (SELECT 1 FROM items i JOIN _ctx_scopes s ON s.scope_id = i.scope_id WHERE i.id = t.target_id)
                 OR EXISTS (SELECT 1 FROM events e JOIN _ctx_scopes s ON s.scope_id = e.scope_id WHERE e.id = t.target_id)
               )
             ORDER BY t.deleted_at DESC, t.target_id ASC",
        ))?;
        let rows = stmt.query_map(params![since_ms.0], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (target_id, deleted_at, reason) = row?;
            tombstones.push(TombstoneRecord {
                target_id,
                mode: ForgetMode::Hide,
                deleted_at: EpochMs(deleted_at),
                reason,
                purge_audit_event_id: None,
            });
        }
    }

    Ok(DiffReport {
        since_ms,
        items,
        events,
        tombstones,
    })
}

pub(crate) fn row_to_event_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<EventRecord, KernelError>> {
    let id_raw: String = row.get(0)?;
    let scope_raw: String = row.get(1)?;
    let lamport_i: i64 = row.get(2)?;
    let root_id: String = row.get(3)?;
    let author_raw: String = row.get(4)?;
    let session_raw: Option<String> = row.get(5)?;
    let channel_raw: String = row.get(6)?;
    let external_ref: Option<String> = row.get(7)?;
    let trust_raw: String = row.get(8)?;
    let kind: String = row.get(9)?;
    let entities: String = row.get(10)?;
    let title: String = row.get(11)?;
    let body: String = row.get(12)?;
    let raw: String = row.get(13)?;
    let meta_raw: String = row.get(14)?;
    let event_time: i64 = row.get(15)?;
    let ingested_at: i64 = row.get(16)?;

    Ok((|| {
        let meta: Value = serde_json::from_str(&meta_raw)?;
        let lamport = LamportTs::new_event(u64::try_from(lamport_i).unwrap_or(0))?;
        Ok(EventRecord {
            id: EventId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            lamport_ts: lamport,
            root_id,
            author_id: AuthorId::parse(author_raw)?,
            session_id: session_raw.map(SessionId::parse).transpose()?,
            channel: ChannelName::parse(channel_raw)?,
            external_ref,
            trust_tier: TrustTier::parse_db(&trust_raw)?,
            kind,
            entities,
            title,
            body,
            raw,
            meta,
            event_time: EpochMs(event_time),
            ingested_at: EpochMs(ingested_at),
        })
    })())
}
