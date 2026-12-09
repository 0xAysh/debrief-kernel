//! Trace recording, deterministic `$0` citation tracking, feedback, and retention (`TRC-01`, `TRC-02`, `TRC-04`).

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::Value;

use crate::error::KernelError;
use crate::seams::{Clock, Entropy};
use crate::sessions::append_session_turn_trace_in_tx;
use crate::tombstones::filter_tombstoned_ids_in_tx;
use crate::types::{
    ChannelName, EpochMs, FeedbackReceipt, LatencySummary, ScopeId, SearchTraceCandidate,
    SearchTracePayload, SessionId, SliceTracePayload, TraceCitationEntry, TraceFeedback, TraceId,
    TraceOpKind, TraceRecord, TraceStats, TurnOutcomeReceipt,
};

const MS_PER_DAY: i64 = 86_400_000;

pub(crate) struct NewTrace<'a> {
    pub scope_id: &'a ScopeId,
    pub channel: &'a ChannelName,
    pub model_id: &'a str,
    pub op_kind: TraceOpKind,
    pub latency_ms: f64,
    pub zone1_hash: Option<&'a str>,
    pub gate_fired: bool,
    pub injected_tokens: u32,
    pub emitted_ids: &'a [String],
    pub candidates_json: Option<String>,
}

/// Typed read-operation candidate payload committed by `commit_read_trace`.
pub(crate) enum ReadTracePayload {
    Search {
        total_candidates: usize,
        candidates: Vec<SearchTraceCandidate>,
    },
    Slice {
        candidates: Vec<TraceCitationEntry>,
    },
}

/// Parameters for committing a scoped read trace (`search` or `slice_events`).
pub(crate) struct CommitReadTraceParams<'a> {
    pub scope_id: &'a ScopeId,
    pub channel: &'a ChannelName,
    pub model_id: &'a str,
    pub session_id: Option<&'a SessionId>,
    pub emitted_ids: Vec<String>,
    pub payload: ReadTracePayload,
    pub start_us: u64,
    pub retention_days: u32,
}

/// Revalidate emitted/candidate IDs against `tombstones`, insert the read trace, register it
/// on the active `session_turns` row when `session_id.is_some()`, commit, and lazily purge expired traces.
pub(crate) fn commit_read_trace(
    conn: &mut Connection,
    params: CommitReadTraceParams<'_>,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TraceId, KernelError> {
    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let (op_kind, check_ids) = match &params.payload {
        ReadTracePayload::Search { candidates, .. } => {
            let mut ids: Vec<String> = candidates
                .iter()
                .flat_map(|c| [c.id.clone(), c.root_id.clone()])
                .collect();
            ids.extend(params.emitted_ids.iter().cloned());
            (TraceOpKind::Search, ids)
        }
        ReadTracePayload::Slice { candidates } => {
            let mut ids: Vec<String> = candidates
                .iter()
                .flat_map(|c| [c.id.clone(), c.root_id.clone()])
                .collect();
            ids.extend(params.emitted_ids.iter().cloned());
            (TraceOpKind::Slice, ids)
        }
    };

    let tombstoned = filter_tombstoned_ids_in_tx(&tx, &check_ids)?;
    let live_emitted: Vec<String> = params
        .emitted_ids
        .into_iter()
        .filter(|id| !tombstoned.contains(id))
        .collect();

    let candidates_json = match params.payload {
        ReadTracePayload::Search {
            total_candidates,
            candidates,
        } => {
            let live_candidates: Vec<SearchTraceCandidate> = candidates
                .into_iter()
                .filter(|c| !tombstoned.contains(&c.id) && !tombstoned.contains(&c.root_id))
                .collect();
            serde_json::to_string(&SearchTracePayload {
                total_candidates,
                candidates: live_candidates,
            })?
        }
        ReadTracePayload::Slice { candidates } => {
            let live_candidates: Vec<TraceCitationEntry> = candidates
                .into_iter()
                .filter(|c| !tombstoned.contains(&c.id) && !tombstoned.contains(&c.root_id))
                .collect();
            serde_json::to_string(&SliceTracePayload {
                candidates: live_candidates,
            })?
        }
    };

    let elapsed_ms = clock.monotonic_us().saturating_sub(params.start_us) as f64 / 1000.0;
    let trace_id = insert_trace(
        &tx,
        NewTrace {
            scope_id: params.scope_id,
            channel: params.channel,
            model_id: params.model_id,
            op_kind,
            latency_ms: elapsed_ms,
            zone1_hash: None,
            gate_fired: false,
            injected_tokens: 0,
            emitted_ids: &live_emitted,
            candidates_json: Some(candidates_json),
        },
        clock,
        entropy,
    )?;

    if let Some(sid) = params.session_id {
        append_session_turn_trace_in_tx(&tx, sid, &trace_id, now_ms)?;
    }

    tx.commit()?;
    purge_expired_traces(conn, params.retention_days, now_ms)?;
    Ok(trace_id)
}

/// Persist a Trace row inside the caller's active transaction (`TRC-01`).
/// Call `purge_expired_traces` on the writer connection after commit to enforce `TRC-04` under `secure_delete = ON`.
pub(crate) fn insert_trace(
    conn: &Connection,
    trace: NewTrace<'_>,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TraceId, KernelError> {
    let now_ms = clock.now_ms();
    let trace_id = TraceId::generate(clock, entropy);
    let emitted_json = serde_json::to_string(trace.emitted_ids)?;

    conn.execute(
        "INSERT INTO traces(
           trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
           gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
           candidates_json, feedback, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, ?11, NULL, ?12)",
        params![
            trace_id.as_str(),
            trace.scope_id.as_str(),
            trace.channel.as_str(),
            trace.model_id,
            trace.op_kind.as_str(),
            trace.latency_ms,
            trace.zone1_hash,
            i64::from(trace.gate_fired),
            i64::from(trace.injected_tokens),
            emitted_json,
            trace.candidates_json,
            now_ms.0
        ],
    )?;

    Ok(trace_id)
}

/// Lazily purge expired traces (`TRC-04`) under `PRAGMA secure_delete = ON` so deleted trace
/// bytes do not linger on disk in freed SQLite pages (`ADR-0007`).
pub(crate) fn purge_expired_traces(
    conn: &mut Connection,
    retention_days: u32,
    now_ms: EpochMs,
) -> Result<usize, KernelError> {
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = now_ms
        .0
        .saturating_sub(i64::from(retention_days).saturating_mul(MS_PER_DAY));
    let has_expired: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM traces WHERE created_at < ?1 LIMIT 1",
            params![cutoff],
            |r| r.get(0),
        )
        .optional()?;
    if has_expired.is_none() {
        return Ok(0);
    }
    conn.execute_batch("PRAGMA secure_delete = ON;")?;
    let del_res = (|| -> Result<usize, KernelError> {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let n = tx.execute("DELETE FROM traces WHERE created_at < ?1", params![cutoff])?;
        tx.commit()?;
        Ok(n)
    })();
    let _ = conn.execute_batch("PRAGMA secure_delete = OFF;");
    del_res
}

/// List recent traces (`CON-06`, `CON-11`).
pub(crate) fn list_traces(
    conn: &Connection,
    limit: usize,
    scope_id: Option<&ScopeId>,
) -> Result<Vec<TraceRecord>, KernelError> {
    list_traces_filtered(conn, limit, scope_id, None)
}

/// List recent traces filtered by optional `scope_id` and `op_kind` (`US-24`).
pub(crate) fn list_traces_filtered(
    conn: &Connection,
    limit: usize,
    scope_id: Option<&ScopeId>,
    op_kind: Option<TraceOpKind>,
) -> Result<Vec<TraceRecord>, KernelError> {
    let lim = i64::try_from(if limit == 0 { 50 } else { limit }).unwrap_or(50);
    let mut stmt = conn.prepare(
        "SELECT trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
                gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
                candidates_json, feedback, created_at
         FROM traces
         WHERE (?1 IS NULL OR scope_id = ?1)
           AND (?2 IS NULL OR op_kind = ?2)
         ORDER BY created_at DESC, trace_id DESC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![
            scope_id.map(ScopeId::as_str),
            op_kind.map(TraceOpKind::as_str),
            lim
        ],
        row_to_trace,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r??);
    }
    Ok(out)
}

/// Fetch one trace by exact `TraceId` (`US-24`).
pub(crate) fn get_trace(conn: &Connection, trace_id: &TraceId) -> Result<TraceRecord, KernelError> {
    let row = conn
        .query_row(
            "SELECT trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
                    gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
                    candidates_json, feedback, created_at
             FROM traces
             WHERE trace_id = ?1",
            params![trace_id.as_str()],
            row_to_trace,
        )
        .optional()?;
    match row {
        Some(res) => res,
        None => Err(KernelError::TraceNotFound(trace_id.to_string())),
    }
}

/// Compute aggregate observability telemetry over the last `last_n` matching traces (`US-23`, `US-24`).
pub(crate) fn compute_trace_stats(
    conn: &Connection,
    last_n: usize,
    scope_id: Option<&ScopeId>,
    op_kind: Option<TraceOpKind>,
) -> Result<TraceStats, KernelError> {
    let traces = list_traces_filtered(
        conn,
        if last_n == 0 { 200 } else { last_n },
        scope_id,
        op_kind,
    )?;
    let mut stats = TraceStats {
        total_traces: traces.len(),
        ..TraceStats::default()
    };

    let mut latencies_by_op: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    for tr in &traces {
        *stats.counts_by_op.entry(tr.op_kind.clone()).or_insert(0) += 1;
        *stats
            .counts_by_model
            .entry(tr.model_id.clone())
            .or_insert(0) += 1;
        *stats
            .counts_by_channel
            .entry(tr.channel.as_str().to_owned())
            .or_insert(0) += 1;
        latencies_by_op
            .entry(tr.op_kind.clone())
            .or_default()
            .push(tr.latency_ms);

        match tr.feedback {
            Some(TraceFeedback::Helped) => stats.feedback_helped += 1,
            Some(TraceFeedback::Hurt) => stats.feedback_hurt += 1,
            None => {}
        }

        if tr.op_kind == TraceOpKind::Gate.as_str() {
            stats.gate_total += 1;
            if tr.gate_fired {
                stats.gate_fired += 1;
                stats.total_injected_tokens += u64::from(tr.injected_tokens);
            }
            if let Some(cited) = tr.cited {
                stats.gate_turns_with_outcome += 1;
                if tr.gate_fired {
                    stats.gate_fired_with_outcome += 1;
                    if cited {
                        stats.gate_fired_cited += 1;
                    }
                }
            }
            if let Some(payload) = tr.gate_payload() {
                if let Some(reason) = payload.decision_reason {
                    *stats
                        .gate_decision_counts
                        .entry(reason.label().to_owned())
                        .or_insert(0) += 1;
                }
                match payload.zone1_recompiled {
                    Some(false) => stats.zone1_warm_turns += 1,
                    Some(true) => stats.zone1_recompiled_turns += 1,
                    None => {}
                }
                if payload.zone1_critical_invalidation == Some(true) {
                    stats.zone1_critical_invalidations += 1;
                }
            }
        }
    }

    stats.gate_silence_rate = if stats.gate_total == 0 {
        None
    } else {
        Some((stats.gate_total - stats.gate_fired) as f64 / stats.gate_total as f64)
    };

    stats.avg_injected_tokens_when_fired = if stats.gate_fired == 0 {
        None
    } else {
        Some(stats.total_injected_tokens as f64 / stats.gate_fired as f64)
    };

    stats.gate_citation_rate = if stats.gate_fired_with_outcome == 0 {
        None
    } else {
        Some(stats.gate_fired_cited as f64 / stats.gate_fired_with_outcome as f64)
    };

    let z1_total = stats.zone1_warm_turns + stats.zone1_recompiled_turns;
    stats.zone1_warm_rate = if z1_total == 0 {
        None
    } else {
        Some(stats.zone1_warm_turns as f64 / z1_total as f64)
    };

    for (op, mut samples) in latencies_by_op {
        let summary = summarize_latencies(&mut samples);
        if op == TraceOpKind::Gate.as_str() {
            stats.gate_latency = summary.clone();
        }
        stats.latency_by_op.insert(op, summary);
    }

    Ok(stats)
}

fn summarize_latencies(samples: &mut [f64]) -> LatencySummary {
    if samples.is_empty() {
        return LatencySummary::default();
    }
    samples.sort_by(f64::total_cmp);
    let count = samples.len();
    let sum: f64 = samples.iter().copied().sum();
    let pct = |p: f64| -> f64 {
        if count == 1 {
            return samples[0];
        }
        let pos = p.clamp(0.0, 1.0) * (count - 1) as f64;
        let lo = (pos.floor() as usize).min(count - 1);
        let hi = (pos.ceil() as usize).min(count - 1);
        let frac = pos - lo as f64;
        samples[lo] + frac * (samples[hi] - samples[lo])
    };
    LatencySummary {
        count,
        avg_ms: sum / count as f64,
        p50_ms: pct(0.50),
        p95_ms: pct(0.95),
        p99_ms: pct(0.99),
        max_ms: samples[count - 1],
    }
}

#[derive(Deserialize)]
struct CandidatesEnvelope {
    #[serde(default)]
    candidates: Vec<TraceCitationEntry>,
}

/// Deterministic `$0` citation detection inside an active `BEGIN IMMEDIATE` transaction (`TRC-02`).
pub(crate) fn record_turn_outcome_in_tx(
    tx: &Transaction<'_>,
    trace_id: &TraceId,
    assistant_text: &str,
) -> Result<TurnOutcomeReceipt, KernelError> {
    let row: Option<(Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT emitted_ids_json, candidates_json FROM traces WHERE trace_id = ?1",
            params![trace_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let Some((emitted_raw, candidates_raw)) = row else {
        return Err(KernelError::TraceNotFound(trace_id.to_string()));
    };

    let emitted_ids: Vec<String> = emitted_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let mut token_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(cand_str) = candidates_raw
        && let Ok(env) = serde_json::from_str::<CandidatesEnvelope>(&cand_str)
    {
        for entry in env.candidates {
            token_map.insert(entry.id, entry.citation_tokens);
        }
    }

    let text_lower = assistant_text.to_lowercase();
    let mut cited_ids = Vec::new();

    for id in &emitted_ids {
        let id_matched =
            assistant_text.contains(id.as_str()) || text_lower.contains(&id.to_lowercase());
        let token_matched = token_map.get(id).is_some_and(|toks| {
            toks.iter()
                .any(|tok| tok.len() >= 4 && text_lower.contains(&tok.to_lowercase()))
        });
        if id_matched || token_matched {
            cited_ids.push(id.clone());
        }
    }

    let cited = !cited_ids.is_empty();
    let cited_ids_json = serde_json::to_string(&cited_ids)?;

    tx.execute(
        "UPDATE traces SET cited = ?2, cited_ids_json = ?3 WHERE trace_id = ?1",
        params![trace_id.as_str(), i64::from(cited), cited_ids_json],
    )?;

    Ok(TurnOutcomeReceipt {
        trace_id: trace_id.clone(),
        cited,
        cited_ids,
    })
}

/// Deterministic `$0` citation detection inside `dk-core` (`TRC-02`).
/// Runs inside a single `BEGIN IMMEDIATE` transaction so it can never race with `ForgetMode::Purge`
/// and resurrect scrubbed `cited_ids_json` (`ADR-0007`).
pub(crate) fn record_turn_outcome(
    conn: &mut Connection,
    trace_id: &TraceId,
    assistant_text: &str,
) -> Result<TurnOutcomeReceipt, KernelError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let receipt = record_turn_outcome_in_tx(&tx, trace_id, assistant_text)?;
    tx.commit()?;
    Ok(receipt)
}

/// Record explicit `helped` or `hurt` feedback on a trace (`TRC-03`).
pub(crate) fn record_feedback(
    conn: &Connection,
    trace_id: &TraceId,
    feedback: TraceFeedback,
) -> Result<FeedbackReceipt, KernelError> {
    let op_kind: Option<String> = conn
        .query_row(
            "UPDATE traces SET feedback = ?2 WHERE trace_id = ?1 RETURNING op_kind",
            params![trace_id.as_str(), feedback.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(op_kind) = op_kind else {
        return Err(KernelError::TraceNotFound(trace_id.to_string()));
    };
    let affects_replay = op_kind == TraceOpKind::Gate.as_str();
    Ok(FeedbackReceipt {
        trace_id: trace_id.clone(),
        op_kind,
        feedback,
        affects_replay,
    })
}

/// Backfill `traces.model_id` from `"unknown"` inside an active `BEGIN IMMEDIATE` transaction.
pub(crate) fn update_trace_model_if_unknown_in_tx(
    tx: &Transaction<'_>,
    trace_id: &TraceId,
    model_id: &str,
) -> Result<bool, KernelError> {
    let trimmed = model_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(char::is_control)
        || trimmed == "unknown"
    {
        return Err(KernelError::InvalidInput(
            "model_id must be 1..=128 printable chars and not 'unknown'".to_owned(),
        ));
    }
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM traces WHERE trace_id = ?1",
            params![trace_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(KernelError::TraceNotFound(trace_id.to_string()));
    }
    let updated = tx.execute(
        "UPDATE traces SET model_id = ?2 WHERE trace_id = ?1 AND model_id = 'unknown'",
        params![trace_id.as_str(), trimmed],
    )?;
    Ok(updated > 0)
}

/// Backfill `traces.model_id` when a trace was recorded with `"unknown"` and the turn later
/// observed the actual harness model (e.g. from Claude Code's Stop payload or transcript).
pub(crate) fn update_trace_model_if_unknown(
    conn: &mut Connection,
    trace_id: &TraceId,
    model_id: &str,
) -> Result<bool, KernelError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let updated = update_trace_model_if_unknown_in_tx(&tx, trace_id, model_id)?;
    tx.commit()?;
    Ok(updated)
}

/// Count historical citations per ItemId in `traces` over the last 30 days (`ZON-01` unpin suggestions).
pub(crate) fn citation_counts_last_30_days(
    conn: &Connection,
    now_ms: EpochMs,
) -> Result<BTreeMap<String, usize>, KernelError> {
    let cutoff = now_ms.0.saturating_sub(30 * MS_PER_DAY);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT cited_ids_json FROM traces WHERE created_at >= ?1 AND cited_ids_json IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![cutoff], |r| r.get::<_, String>(0))?;
    for row in rows {
        let raw = row?;
        if let Ok(ids) = serde_json::from_str::<Vec<String>>(&raw) {
            for id in ids {
                *counts.entry(id).or_insert(0) += 1;
            }
        }
    }
    Ok(counts)
}

pub(crate) fn row_to_trace(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<TraceRecord, KernelError>> {
    let trace_id_raw: String = row.get(0)?;
    let scope_raw: String = row.get(1)?;
    let channel_raw: String = row.get(2)?;
    let model_id: String = row.get(3)?;
    let op_kind: String = row.get(4)?;
    let latency_ms: f64 = row.get(5)?;
    let zone1_hash: Option<String> = row.get(6)?;
    let gate_fired_i: i64 = row.get(7)?;
    let injected_tokens_i: i64 = row.get(8)?;
    let emitted_raw: Option<String> = row.get(9)?;
    let cited_opt: Option<i64> = row.get(10)?;
    let cited_ids_raw: Option<String> = row.get(11)?;
    let candidates_raw: Option<String> = row.get(12)?;
    let feedback_raw: Option<String> = row.get(13)?;
    let created_at: i64 = row.get(14)?;

    Ok((|| {
        let emitted_ids: Vec<String> = emitted_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or_default();
        let cited_ids: Vec<String> = cited_ids_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or_default();
        let candidates_json: Option<Value> = candidates_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        let feedback = feedback_raw
            .as_deref()
            .map(TraceFeedback::parse_db)
            .transpose()?;

        Ok(TraceRecord {
            trace_id: TraceId::parse(trace_id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            channel: ChannelName::parse(channel_raw)?,
            model_id,
            op_kind,
            latency_ms,
            zone1_hash,
            gate_fired: gate_fired_i != 0,
            injected_tokens: u32::try_from(injected_tokens_i.max(0)).unwrap_or(0),
            emitted_ids,
            cited: cited_opt.map(|v| v != 0),
            cited_ids,
            candidates_json,
            feedback,
            created_at: EpochMs(created_at),
        })
    })())
}
