//! Offline non-regression `mem replay` engine (`TRC-03`, `RT-30`).

use std::collections::BTreeSet;

use rusqlite::{Connection, params};

use crate::error::KernelError;
use crate::traces::row_to_trace;
use crate::types::{
    GateCandidatesPayload, ReplayReport, ReplayRequest, TraceFeedback, TraceRecord,
};

/// Replay the last `req.last_n` `gate` traces offline against `req.candidate_policy` (`TRC-03`, `RT-30`).
pub(crate) fn replay_traces(
    conn: &Connection,
    req: &ReplayRequest,
) -> Result<ReplayReport, KernelError> {
    let limit = i64::try_from(if req.last_n == 0 { 50 } else { req.last_n }).unwrap_or(50);
    let mut stmt = conn.prepare(
        "SELECT trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
                gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
                candidates_json, feedback, created_at
         FROM traces
         WHERE op_kind = 'gate'
         ORDER BY created_at DESC, trace_id DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], row_to_trace)?;
    let mut traces: Vec<TraceRecord> = Vec::new();
    for r in rows {
        traces.push(r??);
    }

    let total_traces = traces.len();
    let mut baseline_fired = 0usize;
    let mut candidate_fired = 0usize;
    let mut newly_fired_ids = Vec::new();
    let mut newly_silenced_ids = Vec::new();
    let mut dropped_cited_trace_ids = Vec::new();
    let mut helped_retained = 0usize;
    let mut helped_lost = 0usize;
    let mut hurt_baseline = 0usize;
    let mut hurt_retained = 0usize;
    let mut hurt_eliminated = 0usize;
    let mut token_delta_total = 0i64;
    let mut unevaluable_traces = 0usize;
    let mut erasure_excluded_traces = 0usize;

    for tr in &traces {
        // Validate candidate payload and pairwise Jaccard matrix shape (`TRC-03`).
        let payload_opt = tr
            .gate_payload()
            .filter(GateCandidatesPayload::has_valid_pairwise_matrix);

        let Some(payload) = payload_opt else {
            unevaluable_traces += 1;
            continue;
        };

        // Traces modified by ForgetMode::Purge are cleanly excluded from replay evidence
        // so purged items never participate in simulation nor corrupt non-regression metrics.
        if payload.erasure_affected {
            erasure_excluded_traces += 1;
            continue;
        }

        if tr.gate_fired {
            baseline_fired += 1;
        }

        let eval = crate::gate::evaluate_gate_policy(&payload, &req.candidate_policy);
        let cand_fired = eval.gate_fired;
        let replayed_tokens = eval.injected_tokens;

        if cand_fired {
            candidate_fired += 1;
        }
        if !tr.gate_fired && cand_fired {
            newly_fired_ids.push(tr.trace_id.clone());
        } else if tr.gate_fired && !cand_fired {
            newly_silenced_ids.push(tr.trace_id.clone());
        }

        token_delta_total += i64::from(replayed_tokens) - i64::from(tr.injected_tokens);

        // TRC-03 & RT-30: Check both silence of helped/cited traces AND retention of every cited ID.
        let is_helped = tr.feedback == Some(TraceFeedback::Helped) || tr.cited == Some(true);
        let replayed_set: BTreeSet<&str> = eval
            .emitted_indices
            .iter()
            .map(|&idx| payload.candidates[idx].id.as_str())
            .collect();
        let dropped_any_cited = !tr.cited_ids.is_empty()
            && tr
                .cited_ids
                .iter()
                .any(|cid| !replayed_set.contains(cid.as_str()));

        if dropped_any_cited {
            dropped_cited_trace_ids.push(tr.trace_id.clone());
        }

        if (is_helped && !cand_fired) || dropped_any_cited {
            helped_lost += 1;
        } else if is_helped {
            helped_retained += 1;
        }

        let is_hurt = tr.feedback == Some(TraceFeedback::Hurt)
            || (tr.feedback.is_none() && tr.cited == Some(false) && tr.gate_fired);
        if is_hurt && tr.gate_fired {
            hurt_baseline += 1;
            if cand_fired {
                hurt_retained += 1;
            } else {
                hurt_eliminated += 1;
            }
        }
    }

    let evaluable = total_traces
        .saturating_sub(unevaluable_traces)
        .saturating_sub(erasure_excluded_traces);
    let silence_rate_baseline = if evaluable == 0 {
        1.0
    } else {
        evaluable.saturating_sub(baseline_fired) as f64 / evaluable as f64
    };
    let silence_rate_candidate = if evaluable == 0 {
        1.0
    } else {
        evaluable.saturating_sub(candidate_fired) as f64 / evaluable as f64
    };

    // All 4 TRC-03 non-regression conditions must hold, with at least 1 evaluable trace and zero unevaluable traces.
    let cond_helped = helped_lost <= req.max_allowed_helped_loss;
    let cond_hurt = hurt_retained <= hurt_baseline;
    let cond_silence =
        silence_rate_candidate >= (silence_rate_baseline - req.max_silence_drop - 1e-9);
    let cond_tokens = token_delta_total <= req.max_token_delta;

    let passed_non_regression = evaluable > 0
        && unevaluable_traces == 0
        && cond_helped
        && cond_hurt
        && cond_silence
        && cond_tokens;

    Ok(ReplayReport {
        total_traces,
        baseline_fired,
        candidate_fired,
        silence_rate_baseline,
        silence_rate_candidate,
        newly_fired_ids,
        newly_silenced_ids,
        dropped_cited_trace_ids,
        helped_retained,
        helped_lost,
        hurt_eliminated,
        hurt_retained,
        hurt_baseline,
        token_delta_total,
        unevaluable_traces,
        erasure_excluded_traces,
        passed_non_regression,
    })
}
