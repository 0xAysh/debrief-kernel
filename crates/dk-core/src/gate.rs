//! Calibrated `<50 ms` proactive Gate (`GAT-01`..`GAT-03`, `TRC-01`, `ZON-02`).

use rusqlite::Connection;

use crate::error::KernelError;
use crate::sandbox::SandboxedReadHandle;
use crate::seams::{Clock, Entropy};
use crate::search::{
    MmrKey, RetrieveOptions, ScoredCandidate, compact_snippet, retrieve_scored_candidates,
    select_mmr_indices,
};
use crate::sessions::{
    apply_zone1_update_in_tx, start_session_turn_in_tx, touch_last_turn_at_in_tx,
};
use crate::tokenizer::jaccard_similarity;
use crate::tombstones::filter_tombstoned_ids_in_tx;
use crate::traces::{NewTrace, insert_trace, purge_expired_traces};
use crate::types::{
    GateCandidatesPayload, GateDecisionReason, GatePolicy, GateRequest, GateResponse, HitSource,
    KernelConfig, ScopeId, TokenCount, TraceCandidateSummary, TraceOpKind, TrustTier,
};
use crate::verify_invariant;
use crate::zones::prepare_zone1;

const GATE_HARD_CARD_CAP_TOKENS: u32 = 250;
const TRACE_TOP_CANDIDATES: usize = 10;

/// Deterministic output of evaluating a `GatePolicy` over a `GateCandidatesPayload` (`GAT-02`, `TRC-03`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GatePolicyEvaluation {
    pub gate_fired: bool,
    pub decision_reason: GateDecisionReason,
    pub trigger_candidate_id: Option<String>,
    pub emitted_indices: Vec<usize>,
    pub injected_tokens: u32,
}

/// Evaluate exact `GAT-02` firing, lexical MMR selection, and token-budget packing over a candidate payload.
/// Shared by both live `run_gate` and offline `replay_traces` for zero-drift parity.
pub(crate) fn evaluate_gate_policy(
    payload: &GateCandidatesPayload,
    policy: &GatePolicy,
) -> GatePolicyEvaluation {
    if policy.max_hits_in_card == 0 {
        return GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::DisabledByPolicy,
            trigger_candidate_id: None,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        };
    }

    let eligible: Vec<(usize, &TraceCandidateSummary)> = payload
        .candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.pinned)
        .collect();
    let Some(&(top_orig_idx, top)) = eligible.first() else {
        return GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::NoCandidates,
            trigger_candidate_id: None,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        };
    };

    if top.score < policy.score_threshold {
        return GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::BelowThreshold {
                top_score: top.score,
                threshold: policy.score_threshold,
            },
            trigger_candidate_id: None,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        };
    }

    let decision_reason = if top.has_exact_entity_hit {
        GateDecisionReason::FiredExactEntity {
            top_score: top.score,
            threshold: policy.score_threshold,
        }
    } else if eligible.len() == 1 {
        GateDecisionReason::FiredUncontested {
            top_score: top.score,
            threshold: policy.score_threshold,
        }
    } else {
        let second_unrelated = eligible
            .iter()
            .skip(1)
            .filter(|&&(orig_idx, _)| payload.pairwise_jaccard_at(top_orig_idx, orig_idx) < 0.30)
            .map(|&(_, c)| c.score)
            .fold(None::<f64>, |acc, s| {
                Some(acc.map_or(s, |prev| prev.max(s)))
            });
        match second_unrelated {
            None => GateDecisionReason::FiredUncontested {
                top_score: top.score,
                threshold: policy.score_threshold,
            },
            Some(s2) => {
                let margin = top.score - s2;
                if margin >= policy.margin_threshold {
                    GateDecisionReason::FiredMarginCleared {
                        top_score: top.score,
                        second_unrelated_score: s2,
                        margin,
                        margin_threshold: policy.margin_threshold,
                    }
                } else {
                    return GatePolicyEvaluation {
                        gate_fired: false,
                        decision_reason: GateDecisionReason::MarginTooSmall {
                            top_score: top.score,
                            second_unrelated_score: s2,
                            margin,
                            margin_threshold: policy.margin_threshold,
                        },
                        trigger_candidate_id: None,
                        emitted_indices: Vec::new(),
                        injected_tokens: 0,
                    };
                }
            }
        }
    };

    let selected_positions = select_mmr_indices(
        eligible.len(),
        policy.max_hits_in_card,
        policy.mmr_lambda,
        |pos| {
            let cand = eligible[pos].1;
            MmrKey {
                score: cand.score,
                scope_depth: cand.scope_depth,
                id: &cand.id,
            }
        },
        |pos_a, pos_b| payload.pairwise_jaccard_at(eligible[pos_a].0, eligible[pos_b].0),
    );

    let cap = policy.max_card_tokens.min(GATE_HARD_CARD_CAP_TOKENS);
    let mut emitted_indices = Vec::new();
    let injected_tokens = if let Some(overhead_bytes) = payload.card_overhead_bytes
        && selected_positions
            .iter()
            .all(|&pos| eligible[pos].1.byte_cost.is_some())
    {
        let mut used_bytes = overhead_bytes;
        for pos in selected_positions {
            let (orig_idx, cand) = eligible[pos];
            let b_cost = cand.byte_cost.unwrap_or(cand.token_cost.saturating_mul(4));
            let next_bytes = used_bytes.saturating_add(b_cost);
            if next_bytes.div_ceil(4) <= cap {
                used_bytes = next_bytes;
                emitted_indices.push(orig_idx);
            }
        }
        if emitted_indices.is_empty() {
            0
        } else {
            used_bytes.div_ceil(4)
        }
    } else {
        let overhead = if payload.card_overhead_tokens > 0 {
            payload.card_overhead_tokens
        } else {
            16
        };
        let mut used = overhead;
        for pos in selected_positions {
            let (orig_idx, cand) = eligible[pos];
            let cost = cand.token_cost.max(1);
            if used.saturating_add(cost) <= cap {
                used = used.saturating_add(cost);
                emitted_indices.push(orig_idx);
            }
        }
        if emitted_indices.is_empty() { 0 } else { used }
    };

    let trigger_candidate_id = Some(top.id.clone());
    if emitted_indices.is_empty() {
        GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::TokenBudgetExceeded {
                max_card_tokens: cap,
            },
            trigger_candidate_id,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        }
    } else {
        GatePolicyEvaluation {
            gate_fired: true,
            decision_reason,
            trigger_candidate_id,
            emitted_indices,
            injected_tokens,
        }
    }
}

/// Execute `Kernel::run_gate` (`GAT-01`..`GAT-03`, `ZON-02`, `TRC-01`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_gate(
    handle: &SandboxedReadHandle,
    writer: &mut Connection,
    resolved_scopes: &[(ScopeId, usize)],
    req: &GateRequest,
    config: &KernelConfig,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
    start_us: u64,
) -> Result<GateResponse, KernelError> {
    let policy = &config.gate_policy;
    let primary_scope = resolved_scopes
        .first()
        .map(|(s, _)| s)
        .unwrap_or(&req.scope_chain.primary);

    // 1. Prepare Zone 1 WITHOUT committing yet (committed atomically with last_turn_at & trace).
    let (zone1_pkt, zone1_write_update) = prepare_zone1(
        handle,
        writer,
        &req.ctx,
        resolved_scopes,
        req.force_cold_refresh,
        policy,
        clock,
    )?;
    let zone1_hash_str = zone1_pkt.zone1_hash.as_str().to_owned();
    let zone1_recompiled = zone1_pkt.recompiled;
    let zone1_critical_invalidation = zone1_pkt.critical_invalidation;
    let zone1_out = if zone1_recompiled {
        Some(zone1_pkt)
    } else {
        None
    };

    // 2. Build combined Gate query from prompt + open_files hints (GAT-02).
    let mut query = req.prompt.clone();
    if !req.open_files.is_empty() {
        query.push(' ');
        query.push_str(&req.open_files.join(" "));
    }

    // Retrieve candidates (SQL-level Pin exclusion & same-session Event exclusion).
    let all_candidates = retrieve_scored_candidates(
        handle,
        &RetrieveOptions {
            query: &query,
            kind: None,
            include_events: true,
            include_items: true,
            compact: true,
            exclude_session_id: req.ctx.session_id.as_ref(),
            exclude_pinned_items: true,
        },
    )?;

    // Restrict BOTH live Gate decisions and Trace candidates to the EXACT same top-10 universe
    // so live Gate and offline `mem replay` always agree 100% under the same policy.
    let eval_candidates = &all_candidates[..all_candidates.len().min(TRACE_TOP_CANDIDATES)];

    // 3. Compute wrapper XML overhead for Gate card.
    let wrapper_open = format!(
        "<mem-recall op=\"gate\" scope=\"{}\">\n",
        primary_scope.as_str()
    );
    let wrapper_close = "</mem-recall>";
    let wrapper_overhead_bytes = wrapper_open.len().saturating_add(wrapper_close.len());
    let card_overhead_tokens =
        u32::try_from(wrapper_overhead_bytes.div_ceil(4)).unwrap_or(u32::MAX);
    let card_overhead_bytes = u32::try_from(wrapper_overhead_bytes).unwrap_or(u32::MAX);

    // 4. Single pass over `eval_candidates`: format each line once and build TRC-01 candidate summaries.
    let mut formatted_lines = Vec::with_capacity(eval_candidates.len());
    let mut summaries = Vec::with_capacity(eval_candidates.len());
    for cand in eval_candidates {
        let line = format_gate_line(cand);
        let line_bytes_usize = line.len().saturating_add(1);
        let line_bytes = u32::try_from(line_bytes_usize).unwrap_or(u32::MAX);
        let line_tokens = u32::try_from(line_bytes_usize.div_ceil(4)).unwrap_or(u32::MAX);
        formatted_lines.push(line);
        summaries.push(TraceCandidateSummary {
            id: cand.hit.id.clone(),
            source: cand.hit.source,
            score: cand.hit.score,
            raw_bm25: cand.hit.raw_bm25,
            bm25_norm: cand.hit.bm25_norm,
            entity_boost: cand.hit.entity_boost,
            scope_bonus: cand.hit.scope_bonus,
            kind_bonus: cand.hit.kind_bonus,
            trust_mult: cand.hit.trust_mult,
            anchor_mult: cand.hit.anchor_mult,
            scope_depth: cand.hit.scope_depth,
            anchor_status: cand.hit.anchor_status,
            has_exact_entity_hit: cand.hit.has_exact_entity_hit,
            token_cost: line_tokens,
            byte_cost: Some(line_bytes),
            root_id: cand.hit.root_id.clone(),
            citation_tokens: cand.citation_tokens.clone(),
            pinned: cand.hit.pinned,
        });
    }

    // 5. Compute upper-triangular pairwise lexical Jaccard matrix once.
    let mut pairwise_jaccard = Vec::with_capacity(GateCandidatesPayload::expected_pair_count(
        eval_candidates.len(),
    ));
    for i in 0..eval_candidates.len() {
        for j in (i + 1)..eval_candidates.len() {
            pairwise_jaccard.push(jaccard_similarity(
                &eval_candidates[i].word_set,
                &eval_candidates[j].word_set,
            ));
        }
    }

    // 6. Evaluate Gate policy via unified `evaluate_gate_policy` and assemble Zone 2 XML if firing.
    let mut payload = GateCandidatesPayload {
        candidates: summaries,
        pairwise_jaccard,
        card_overhead_tokens,
        card_overhead_bytes: Some(card_overhead_bytes),
        decision_reason: None,
        trigger_candidate_id: None,
        zone1_recompiled: Some(zone1_recompiled),
        zone1_critical_invalidation: Some(zone1_critical_invalidation),
        erasure_affected: false,
    };

    let eval = evaluate_gate_policy(&payload, policy);
    payload.decision_reason = Some(eval.decision_reason);
    payload.trigger_candidate_id = eval.trigger_candidate_id;

    let gate_fired = eval.gate_fired;
    let mut zone2_xml: Option<String> = None;
    let mut emitted_ids: Vec<String> = Vec::with_capacity(eval.emitted_indices.len());
    let mut injected_tokens = TokenCount(0);

    if gate_fired {
        let mut xml = String::from(&wrapper_open);
        for &idx in &eval.emitted_indices {
            let cand = &eval_candidates[idx];
            verify_invariant!(
                cand.hit.trust_tier != TrustTier::Tainted,
                "Gate must never emit tainted candidate"
            );
            xml.push_str(&formatted_lines[idx]);
            xml.push('\n');
            emitted_ids.push(cand.hit.id.clone());
        }
        xml.push_str(wrapper_close);

        injected_tokens = TokenCount::estimate(&xml);
        verify_invariant!(
            injected_tokens.0 <= GATE_HARD_CARD_CAP_TOKENS,
            "Gate recall card exceeded 250-token hard cap: {}",
            injected_tokens.0
        );
        verify_invariant!(
            injected_tokens.0 == eval.injected_tokens,
            "live Gate XML token count must match evaluate_gate_policy"
        );
        zone2_xml = Some(xml);
    }

    // 7. Single atomic BEGIN IMMEDIATE commit of Zone 1 update + last_turn_at + revalidated trace.
    let now_ms = clock.now_ms();
    let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(ref update) = zone1_write_update {
        apply_zone1_update_in_tx(&tx, update)?;
    }
    touch_last_turn_at_in_tx(&tx, &req.ctx, primary_scope, now_ms)?;

    // Revalidate all candidate/emitted IDs inside the write transaction so a concurrent ForgetMode::Purge
    // between read-handle close and BEGIN IMMEDIATE can never be resurrected in the trace.
    let mut trace_emitted_ids = emitted_ids.clone();
    let check_ids: Vec<String> = payload
        .candidates
        .iter()
        .flat_map(|c| [c.id.clone(), c.root_id.clone()])
        .collect();
    let tombstoned = filter_tombstoned_ids_in_tx(&tx, &check_ids)?;
    if !tombstoned.is_empty() {
        payload.compact_removing_ids(&tombstoned);
        trace_emitted_ids.retain(|id| !tombstoned.contains(id));
    }
    let candidates_json = serde_json::to_string(&payload)?;

    let elapsed_ms = clock.monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
    let trace_id = insert_trace(
        &tx,
        NewTrace {
            scope_id: primary_scope,
            channel: &req.ctx.channel,
            model_id: &config.default_model_id,
            op_kind: TraceOpKind::Gate,
            latency_ms: elapsed_ms,
            zone1_hash: Some(&zone1_hash_str),
            gate_fired,
            injected_tokens: injected_tokens.0,
            emitted_ids: &trace_emitted_ids,
            candidates_json: Some(candidates_json),
        },
        clock,
        entropy,
    )?;
    if let Some(ref sid) = req.ctx.session_id {
        let turn_id = format!("turn_{}", trace_id.as_str());
        start_session_turn_in_tx(&tx, sid, &turn_id, &trace_id, now_ms)?;
    }
    tx.commit()?;
    purge_expired_traces(writer, config.trace_retention_days, now_ms)?;

    Ok(GateResponse {
        zone1: zone1_out,
        zone2_xml,
        emitted_ids,
        injected_tokens,
        gate_fired,
        trace_id,
    })
}

fn format_gate_line(cand: &ScoredCandidate) -> String {
    let title = compact_snippet(&cand.hit.title, 90);
    let body = compact_snippet(&cand.hit.body, 140);
    match cand.hit.source {
        HitSource::Item => {
            let slice_hint = cand
                .hit
                .source_ids
                .first()
                .map(|s| format!("; slice {s}"))
                .unwrap_or_default();
            if body.is_empty() {
                format!(
                    "[RECALL · {}] {}: {}{}",
                    cand.hit.id, cand.hit.kind, title, slice_hint
                )
            } else {
                format!(
                    "[RECALL · {}] {}: {} ({}{})",
                    cand.hit.id, cand.hit.kind, title, body, slice_hint
                )
            }
        }
        HitSource::Event => {
            if body.is_empty() {
                format!(
                    "[RECALL · {}] {}: {} (slice {})",
                    cand.hit.id, cand.hit.kind, title, cand.hit.id
                )
            } else {
                format!(
                    "[RECALL · {}] {}: {} — {} (slice {})",
                    cand.hit.id, cand.hit.kind, title, body, cand.hit.id
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_candidate(
        id: &str,
        score: f64,
        has_exact_entity_hit: bool,
        pinned: bool,
        token_cost: u32,
        byte_cost: Option<u32>,
    ) -> TraceCandidateSummary {
        TraceCandidateSummary {
            id: id.to_owned(),
            source: HitSource::Item,
            score,
            raw_bm25: -2.0,
            bm25_norm: 0.33,
            entity_boost: if has_exact_entity_hit { 0.35 } else { 0.0 },
            scope_bonus: 0.15,
            kind_bonus: 0.10,
            trust_mult: 1.0,
            anchor_mult: 1.0,
            scope_depth: 0,
            anchor_status: None,
            has_exact_entity_hit,
            token_cost,
            byte_cost,
            root_id: id.to_owned(),
            citation_tokens: Vec::new(),
            pinned,
        }
    }

    fn mk_payload(
        candidates: Vec<TraceCandidateSummary>,
        pairwise_jaccard: Vec<f64>,
        card_overhead_tokens: u32,
        card_overhead_bytes: Option<u32>,
    ) -> GateCandidatesPayload {
        GateCandidatesPayload {
            candidates,
            pairwise_jaccard,
            card_overhead_tokens,
            card_overhead_bytes,
            decision_reason: None,
            trigger_candidate_id: None,
            zone1_recompiled: None,
            zone1_critical_invalidation: None,
            erasure_affected: false,
        }
    }

    #[test]
    fn evaluate_gate_policy_covers_all_eight_decision_reasons() {
        let default_policy = GatePolicy::default();

        // 1. DisabledByPolicy
        let disabled_policy = GatePolicy {
            max_hits_in_card: 0,
            ..default_policy.clone()
        };
        let p_one = mk_payload(
            vec![mk_candidate("c0", 0.90, true, false, 20, Some(80))],
            Vec::new(),
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_one, &disabled_policy);
        assert!(!ev.gate_fired);
        assert_eq!(ev.decision_reason, GateDecisionReason::DisabledByPolicy);
        assert_eq!(ev.trigger_candidate_id, None);
        assert!(ev.emitted_indices.is_empty());
        assert_eq!(ev.injected_tokens, 0);

        // 2. NoCandidates (empty)
        let p_empty = mk_payload(Vec::new(), Vec::new(), 15, Some(60));
        let ev = evaluate_gate_policy(&p_empty, &default_policy);
        assert!(!ev.gate_fired);
        assert_eq!(ev.decision_reason, GateDecisionReason::NoCandidates);
        assert_eq!(ev.trigger_candidate_id, None);

        // 3. BelowThreshold
        let p_low = mk_payload(
            vec![mk_candidate("c0", 0.40, true, false, 20, Some(80))],
            Vec::new(),
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_low, &default_policy);
        assert!(!ev.gate_fired);
        assert_eq!(
            ev.decision_reason,
            GateDecisionReason::BelowThreshold {
                top_score: 0.40,
                threshold: default_policy.score_threshold,
            }
        );
        assert_eq!(ev.trigger_candidate_id, None);

        // 4. MarginTooSmall (unrelated pair Jaccard 0.10 < 0.30, margin 0.05 < 0.10)
        let p_margin_small = mk_payload(
            vec![
                mk_candidate("c0", 0.65, false, false, 20, Some(80)),
                mk_candidate("c1", 0.60, false, false, 20, Some(80)),
            ],
            vec![0.10],
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_margin_small, &default_policy);
        assert!(!ev.gate_fired);
        assert!(matches!(
            ev.decision_reason,
            GateDecisionReason::MarginTooSmall {
                top_score,
                second_unrelated_score,
                margin,
                margin_threshold,
            } if (top_score - 0.65).abs() < 1e-12
                && (second_unrelated_score - 0.60).abs() < 1e-12
                && (margin - 0.05).abs() < 1e-12
                && (margin_threshold - default_policy.margin_threshold).abs() < 1e-12
        ));
        assert_eq!(ev.trigger_candidate_id, None);

        // 5. TokenBudgetExceeded (firing rule passes, cap too small -> preserves trigger_candidate_id)
        let tiny_cap = GatePolicy {
            max_card_tokens: 20,
            ..default_policy.clone()
        };
        let ev = evaluate_gate_policy(&p_one, &tiny_cap);
        assert!(!ev.gate_fired);
        assert_eq!(
            ev.decision_reason,
            GateDecisionReason::TokenBudgetExceeded {
                max_card_tokens: 20,
            }
        );
        assert_eq!(ev.trigger_candidate_id.as_deref(), Some("c0"));
        assert!(ev.emitted_indices.is_empty());
        assert_eq!(ev.injected_tokens, 0);

        // 6. FiredExactEntity (fires even with close unrelated candidate)
        let p_exact = mk_payload(
            vec![
                mk_candidate("c0", 0.65, true, false, 20, Some(80)),
                mk_candidate("c1", 0.64, false, false, 20, Some(80)),
            ],
            vec![0.05],
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_exact, &default_policy);
        assert!(ev.gate_fired);
        assert_eq!(
            ev.decision_reason,
            GateDecisionReason::FiredExactEntity {
                top_score: 0.65,
                threshold: default_policy.score_threshold,
            }
        );
        assert_eq!(ev.trigger_candidate_id.as_deref(), Some("c0"));
        assert_eq!(ev.emitted_indices, vec![0, 1]);
        assert_eq!(ev.injected_tokens, (60u32 + 80 + 80).div_ceil(4));

        // 7a. FiredUncontested (single eligible candidate)
        let p_single = mk_payload(
            vec![mk_candidate("c0", 0.70, false, false, 20, Some(80))],
            Vec::new(),
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_single, &default_policy);
        assert!(ev.gate_fired);
        assert_eq!(
            ev.decision_reason,
            GateDecisionReason::FiredUncontested {
                top_score: 0.70,
                threshold: default_policy.score_threshold,
            }
        );
        assert_eq!(ev.emitted_indices, vec![0]);

        // 7b. FiredUncontested (all other candidates have Jaccard >= 0.30, so no unrelated competitor)
        let p_related = mk_payload(
            vec![
                mk_candidate("c0", 0.70, false, false, 20, Some(80)),
                mk_candidate("c1", 0.69, false, false, 20, Some(80)),
            ],
            vec![0.45],
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_related, &default_policy);
        assert!(ev.gate_fired);
        assert_eq!(
            ev.decision_reason,
            GateDecisionReason::FiredUncontested {
                top_score: 0.70,
                threshold: default_policy.score_threshold,
            }
        );

        // 8. FiredMarginCleared (unrelated pair Jaccard 0.10 < 0.30, margin 0.20 >= 0.10)
        let p_margin_ok = mk_payload(
            vec![
                mk_candidate("c0", 0.80, false, false, 20, Some(80)),
                mk_candidate("c1", 0.60, false, false, 20, Some(80)),
            ],
            vec![0.10],
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&p_margin_ok, &default_policy);
        assert!(ev.gate_fired);
        assert!(matches!(
            ev.decision_reason,
            GateDecisionReason::FiredMarginCleared {
                top_score,
                second_unrelated_score,
                margin,
                margin_threshold,
            } if (top_score - 0.80).abs() < 1e-12
                && (second_unrelated_score - 0.60).abs() < 1e-12
                && (margin - 0.20).abs() < 1e-12
                && (margin_threshold - default_policy.margin_threshold).abs() < 1e-12
        ));
        assert_eq!(ev.emitted_indices, vec![0, 1]);
    }

    #[test]
    fn evaluate_gate_policy_legacy_token_packing_and_pinned_filtering() {
        let policy = GatePolicy::default();

        // Legacy payload without byte_cost or card_overhead_bytes; card_overhead_tokens == 0 falls back to 16,
        // and candidate token_cost == 0 falls back to 1.
        let legacy_zero_overhead = mk_payload(
            vec![
                mk_candidate("c0", 0.80, true, false, 0, None),
                mk_candidate("c1", 0.70, false, false, 25, None),
            ],
            vec![0.10],
            0,
            None,
        );
        let ev = evaluate_gate_policy(&legacy_zero_overhead, &policy);
        assert!(ev.gate_fired);
        assert_eq!(ev.emitted_indices, vec![0, 1]);
        assert_eq!(ev.injected_tokens, 16 + 1 + 25);

        // Legacy payload with explicit card_overhead_tokens > 0.
        let legacy_explicit = mk_payload(
            vec![mk_candidate("c0", 0.80, true, false, 30, None)],
            Vec::new(),
            12,
            None,
        );
        let ev = evaluate_gate_policy(&legacy_explicit, &policy);
        assert!(ev.gate_fired);
        assert_eq!(ev.injected_tokens, 12 + 30);

        // Pinned top candidate is skipped; second candidate becomes trigger and emitted_indices preserves original index 1.
        let pinned_first = mk_payload(
            vec![
                mk_candidate("pin_top", 0.99, true, true, 20, Some(80)),
                mk_candidate("unpinned_1", 0.80, false, false, 20, Some(80)),
                mk_candidate("unpinned_2", 0.55, false, false, 20, Some(80)),
            ],
            vec![0.90, 0.90, 0.10],
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&pinned_first, &policy);
        assert!(ev.gate_fired);
        assert_eq!(ev.trigger_candidate_id.as_deref(), Some("unpinned_1"));
        assert_eq!(ev.emitted_indices, vec![1, 2]);
        assert!(matches!(
            ev.decision_reason,
            GateDecisionReason::FiredMarginCleared { .. }
        ));

        // All candidates pinned -> NoCandidates.
        let all_pinned = mk_payload(
            vec![mk_candidate("pin_only", 0.99, true, true, 20, Some(80))],
            Vec::new(),
            15,
            Some(60),
        );
        let ev = evaluate_gate_policy(&all_pinned, &policy);
        assert!(!ev.gate_fired);
        assert_eq!(ev.decision_reason, GateDecisionReason::NoCandidates);
    }
}
