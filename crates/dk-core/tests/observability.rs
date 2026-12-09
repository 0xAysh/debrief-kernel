#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use dk_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, EpochMs, FinalizeTurnRequest, ForgetMode,
    GateCandidatesPayload, GateDecisionReason, GatePolicy, GateRequest, HumanApproval,
    IngestRequest, Kernel, KernelConfig, KernelError, OsClock, ReplayRequest, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest, SessionId, SliceRequest,
    TombstoneTarget, TraceFeedback, TraceId, TraceOpKind, read_pid_session_file,
    resolve_harness_pid_from, resolve_mem_home_from, write_pid_session_file,
};
use dk_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel(model_id: &str) -> (TempDir, Kernel<SimClock, SimWorkspaceFs, SimEntropy>) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let mut config = KernelConfig::for_db(db_path);
    config.default_model_id = model_id.to_owned();
    let kernel = Kernel::open(
        config,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, kernel)
}

fn ctx_for(scope: &str, sid: &str, channel: &str) -> RequestContext {
    RequestContext {
        session_id: Some(SessionId::parse(sid).unwrap()),
        author_id: AuthorId::parse("alice:human").unwrap(),
        channel: ChannelName::parse(channel).unwrap(),
        binding: ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
        workspace_root: None,
    }
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "obs-test").unwrap()
}

fn ensure_scope(kernel: &Kernel<SimClock, SimWorkspaceFs, SimEntropy>, name: &str) -> ScopeId {
    let scope = ScopeId::parse(name).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    scope
}

#[test]
fn gate_decision_reasons_zone1_telemetry_save_traces_and_stats() {
    let (_dir, kernel) = open_test_kernel("claude-opus-5-5");
    let scope = ensure_scope(&kernel, "repo:obs");
    let ctx = ctx_for("repo:obs", "sess_obs", "claude-code");

    // 1. save_item atomically records an `op_kind = "save"` trace without copying free-form kind.
    let saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "anti_pattern".to_owned(),
            title: "Never retry verifySession in src/auth/session.ts".to_owned(),
            body: "Causes PgBouncer pool exhaustion".to_owned(),
            tags: "verifySession src/auth/session.ts".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();

    let save_traces = kernel
        .list_traces_filtered(10, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();
    assert_eq!(save_traces.len(), 1);
    assert_eq!(save_traces[0].model_id, "claude-opus-5-5");
    assert_eq!(
        save_traces[0].emitted_ids,
        vec![saved.item.id.as_str().to_owned()]
    );

    // 2. Gate turn 1 (cold Zone 1, fired via exact entity hit).
    let g1 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "refactor verifySession in src/auth/session.ts".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(g1.gate_fired);
    let t1 = kernel.get_trace(&g1.trace_id).unwrap();
    let p1: GateCandidatesPayload =
        serde_json::from_value(t1.candidates_json.clone().unwrap()).unwrap();
    assert!(matches!(
        p1.decision_reason,
        Some(GateDecisionReason::FiredExactEntity { .. })
    ));
    assert_eq!(
        p1.trigger_candidate_id.as_deref(),
        Some(saved.item.id.as_str())
    );
    assert_eq!(p1.zone1_recompiled, Some(true));
    assert_eq!(p1.zone1_critical_invalidation, Some(false));
    assert!(!p1.erasure_affected);

    // Mark turn 1 cited + helped.
    let out1 = kernel
        .record_turn_outcome(&g1.trace_id, "Updated verifySession carefully.")
        .unwrap();
    assert!(out1.cited);
    kernel
        .record_feedback(&g1.trace_id, TraceFeedback::Helped)
        .unwrap();

    // 3. Gate turn 2 (warm Zone 1, silent NoCandidates).
    let g2 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "completely unrelated weather forecast".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!g2.gate_fired);
    let t2 = kernel.get_trace(&g2.trace_id).unwrap();
    let p2: GateCandidatesPayload =
        serde_json::from_value(t2.candidates_json.clone().unwrap()).unwrap();
    assert_eq!(p2.decision_reason, Some(GateDecisionReason::NoCandidates));
    assert_eq!(p2.trigger_candidate_id, None);
    assert_eq!(p2.zone1_recompiled, Some(false));

    // 4. Gate turn 3 (warm Zone 1, silent BelowThreshold on a weak body-only hit).
    let g3 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "pgbouncer pool".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!g3.gate_fired);
    let t3 = kernel.get_trace(&g3.trace_id).unwrap();
    let p3: GateCandidatesPayload =
        serde_json::from_value(t3.candidates_json.clone().unwrap()).unwrap();
    assert!(matches!(
        p3.decision_reason,
        Some(GateDecisionReason::BelowThreshold { .. })
    ));
    assert_eq!(p3.zone1_recompiled, Some(false));

    // 5. Verify TraceStats aggregates silence rate, citation rate, denominators, Zone 1 reuse, and op filter.
    let stats = kernel.trace_stats(50, Some(&scope), None).unwrap();
    assert_eq!(stats.gate_total, 3);
    assert_eq!(stats.gate_fired, 1);
    assert!((stats.gate_silence_rate.unwrap() - (2.0 / 3.0)).abs() < 1e-6);
    assert!(stats.avg_injected_tokens_when_fired.unwrap() > 0.0);
    assert_eq!(stats.gate_fired_with_outcome, 1);
    assert_eq!(stats.gate_citation_rate, Some(1.0));
    assert_eq!(stats.feedback_helped, 1);
    assert_eq!(stats.feedback_hurt, 0);
    assert_eq!(stats.zone1_warm_turns, 2);
    assert_eq!(stats.zone1_recompiled_turns, 1);
    assert!((stats.zone1_warm_rate.unwrap() - (2.0 / 3.0)).abs() < 1e-6);
    assert_eq!(stats.counts_by_op.get("save"), Some(&1));
    assert_eq!(stats.counts_by_op.get("gate"), Some(&3));
    assert_eq!(stats.counts_by_model.get("claude-opus-5-5"), Some(&4));
    assert_eq!(
        stats.gate_decision_counts.get("fired_exact_entity"),
        Some(&1)
    );
    assert_eq!(stats.gate_decision_counts.get("no_candidates"), Some(&1));
    assert_eq!(stats.gate_decision_counts.get("below_threshold"), Some(&1));

    // Filtering by `--op save` BEFORE LIMIT returns None for Gate rates instead of 100% silence.
    let save_only = kernel
        .trace_stats(1, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();
    assert_eq!(save_only.total_traces, 1);
    assert_eq!(save_only.gate_total, 0);
    assert_eq!(save_only.gate_silence_rate, None);
    assert_eq!(save_only.avg_injected_tokens_when_fired, None);
    assert_eq!(save_only.gate_citation_rate, None);
}

#[test]
fn save_trace_drops_freeform_kind_hides_quarantined_id_and_purge_scrubs_search_and_save_traces() {
    let (dir, kernel) = open_test_kernel("gpt-6.2-sol");
    let scope = ensure_scope(&kernel, "repo:obs-purge");

    let secret_kind = "SECRET_FREEFORM_KIND_9988";
    let canary = "canary_search_trace_token_449911";
    let ctx = ctx_for("repo:obs-purge", "sess_p", "cli");

    // 1. Quarantined save (unapproved pin) must NOT expose item ID or freeform kind in save trace.
    let q_saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: secret_kind.to_owned(),
            title: "Quarantined secret note".to_owned(),
            body: "Should not expose ID in traces".to_owned(),
            tags: String::new(),
            pinned: true,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: None,
        })
        .unwrap();
    assert!(q_saved.requires_human_approval);
    let q_save_traces = kernel
        .list_traces_filtered(10, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();
    assert_eq!(q_save_traces.len(), 1);
    assert!(
        q_save_traces[0].emitted_ids.is_empty(),
        "quarantined item ID must not be exposed in ordinary save trace"
    );
    let q_meta_str = q_save_traces[0]
        .candidates_json
        .as_ref()
        .unwrap()
        .to_string();
    assert!(
        !q_meta_str.contains(secret_kind),
        "freeform kind must never be copied into save trace: {q_meta_str}"
    );
    assert!(q_meta_str.contains("\"kind_class\":\"other\""));

    // 2. Active save + search stores lowercased canary in search trace BEFORE purge.
    let saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: format!("Secret {canary}"),
            body: format!("Payload containing {canary}"),
            tags: canary.to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();

    let s = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: canary.to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(s.hits.len(), 1);
    let before_trace = kernel.get_trace(&s.trace_id).unwrap();
    let before_json = before_trace.candidates_json.as_ref().unwrap().to_string();
    assert!(
        before_json.contains(canary),
        "expected lowercased citation token in search trace before purge: {before_json}"
    );

    // 3. Purge MUST scrub canary from item, search trace, save trace, AND raw store.db + store.db-wal bytes!
    kernel
        .forget(
            TombstoneTarget::Item(saved.item.id.clone()),
            ForgetMode::Purge,
            "purge leaked search canary",
            approval(),
        )
        .unwrap();

    let after_trace = kernel.get_trace(&s.trace_id).unwrap();
    assert!(after_trace.emitted_ids.is_empty());
    let after_json = after_trace.candidates_json.as_ref().unwrap().to_string();
    assert!(
        !after_json.contains(canary) && !after_json.contains(saved.item.id.as_str()),
        "search trace must remove purged candidate completely: {after_json}"
    );

    // Save trace for the purged active item must also have its candidates_json cleared (not COALESCE preserved).
    let save_traces_after = kernel
        .list_traces_filtered(10, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();
    let active_save_trace = &save_traces_after[0];
    assert!(active_save_trace.emitted_ids.is_empty());
    assert_eq!(active_save_trace.candidates_json, None);

    let db_bytes = std::fs::read(dir.path().join("store.db")).unwrap();
    assert!(
        !db_bytes
            .windows(canary.len())
            .any(|w| w == canary.as_bytes()),
        "canary leaked in store.db after purge"
    );
    let wal_path = dir.path().join("store.db-wal");
    if wal_path.exists() {
        let wal_bytes = std::fs::read(&wal_path).unwrap();
        assert!(
            !wal_bytes
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "canary leaked in store.db-wal after purge"
        );
    }
}

#[test]
fn purge_compacts_gate_trace_clears_sole_cited_and_excludes_from_replay() {
    let (_dir, kernel) = open_test_kernel("claude-opus-5-5");
    let scope = ensure_scope(&kernel, "repo:obs-gate-purge");
    let ctx = ctx_for("repo:obs-gate-purge", "sess_gp", "cli");

    let item1 = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "purgeme_gate_symbol alpha handler".to_owned(),
            body: "Alpha handler details for purgeme_gate_symbol".to_owned(),
            tags: "purgeme_gate_symbol".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();

    let _item2 = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "purgeme_gate_symbol beta metrics".to_owned(),
            body: "Beta metrics details for purgeme_gate_symbol".to_owned(),
            tags: "purgeme_gate_symbol".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();

    // Gate fires with both candidates; assistant cites ONLY item1.
    let g1 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "inspect purgeme_gate_symbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(g1.gate_fired);
    let outcome = kernel
        .record_turn_outcome(&g1.trace_id, &format!("Used {}", item1.item.id))
        .unwrap();
    assert!(outcome.cited);

    // Purge item1: Gate trace must compact candidates & matrix, mark erasure_affected=true, and clear cited=None.
    kernel
        .forget(
            TombstoneTarget::Item(item1.item.id.clone()),
            ForgetMode::Purge,
            "erase sensitive item1",
            approval(),
        )
        .unwrap();

    let scrubbed = kernel.get_trace(&g1.trace_id).unwrap();
    assert_eq!(
        scrubbed.cited, None,
        "erasing the sole cited ID must clear cited to None"
    );
    assert!(scrubbed.cited_ids.is_empty());
    let payload: GateCandidatesPayload =
        serde_json::from_value(scrubbed.candidates_json.unwrap()).unwrap();
    assert!(payload.erasure_affected);
    assert!(
        !payload
            .candidates
            .iter()
            .any(|c| c.id == item1.item.id.as_str()),
        "purged candidate must be removed from Gate payload"
    );
    let n = payload.candidates.len();
    assert_eq!(payload.pairwise_jaccard.len(), n * n.saturating_sub(1) / 2);

    // Replay with ONLY this erasure-affected trace has 0 evaluable traces -> passed_non_regression == false!
    let rep_only_erased = kernel
        .replay_traces(ReplayRequest::new(10, GatePolicy::default()))
        .unwrap();
    assert_eq!(rep_only_erased.erasure_excluded_traces, 1);
    assert_eq!(rep_only_erased.unevaluable_traces, 0);
    assert!(
        !rep_only_erased.passed_non_regression,
        "replay with 0 evaluable traces must not report passed=true"
    );

    // Add one clean Gate trace; replay now excludes the erased trace and passes on the clean trace!
    let _g2 = kernel
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "inspect purgeme_gate_symbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    let rep_mixed = kernel
        .replay_traces(ReplayRequest::new(10, GatePolicy::default()))
        .unwrap();
    assert_eq!(rep_mixed.total_traces, 2);
    assert_eq!(rep_mixed.erasure_excluded_traces, 1);
    assert_eq!(rep_mixed.unevaluable_traces, 0);
    assert!(rep_mixed.passed_non_regression);
}

#[test]
fn slice_traces_support_symbol_citations_and_missing_trace_returns_exit_4_and_model_backfill() {
    let (_dir, kernel) = open_test_kernel("unknown");
    let scope = ensure_scope(&kernel, "repo:obs-slice");
    let ctx = ctx_for("repo:obs-slice", "sess_sl", "claude-code");

    // 1. Missing trace returns TraceNotFound (CLI exit code 4, HTTP 404).
    let missing_id = TraceId::parse("tr_00000000000000000000000000").unwrap();
    let err = kernel.get_trace(&missing_id).unwrap_err();
    assert!(matches!(err, KernelError::TraceNotFound(_)));
    assert_eq!(err.cli_exit_code(), 4);
    assert_eq!(err.http_status(), 404);

    // 2. Empty replay must NOT report passed_non_regression == true.
    let empty_replay = kernel
        .replay_traces(ReplayRequest::new(20, GatePolicy::default()))
        .unwrap();
    assert!(!empty_replay.passed_non_regression);

    // 3. Slice trace stores citation_tokens so symbol-based citation works on slice traces too!
    let ingested = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1_700_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: Some(SessionId::parse("sess_sl").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_sl").unwrap()),
            external_ref: None,
            entities: "src/db/pool_guard.rs".to_owned(),
            title: "Fix retryBackoffGuard overflow".to_owned(),
            body: "Adjusted retryBackoffGuard cap in src/db/pool_guard.rs".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let ev_id = ingested[0].event_id.clone().unwrap();

    let sliced = kernel
        .slice_events(SliceRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            event_id: ev_id,
            window: 2,
        })
        .unwrap();
    assert_eq!(sliced.events.len(), 1);

    // Backfill model_id from "unknown" -> "claude-opus-5-5"; second backfill does NOT overwrite.
    assert!(
        kernel
            .update_trace_model_if_unknown(&sliced.trace_id, "claude-opus-5-5")
            .unwrap()
    );
    assert!(
        !kernel
            .update_trace_model_if_unknown(&sliced.trace_id, "other-model")
            .unwrap()
    );
    let tr = kernel.get_trace(&sliced.trace_id).unwrap();
    assert_eq!(tr.model_id, "claude-opus-5-5");

    // Symbol citation (without explicit event ID) marks the slice trace cited!
    let outcome = kernel
        .record_turn_outcome(
            &sliced.trace_id,
            "I checked retryBackoffGuard and verified the cap.",
        )
        .unwrap();
    assert!(outcome.cited);
    assert_eq!(outcome.cited_ids.len(), 1);
}

#[test]
fn os_clock_provides_sub_millisecond_microsecond_resolution() {
    let clk = OsClock::new();
    let u1 = clk.monotonic_us();
    let u2 = clk.monotonic_us();
    assert!(u2 >= u1);
}

#[test]
fn session_turns_lifecycle_cursor_dedup_atomic_finalize_and_prune() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let config = KernelConfig::for_db(db_path);
    let kernel = Kernel::open(
        config,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();

    let scope = ensure_scope(&kernel, "repo:turns");
    let sid = SessionId::parse("sess_turn_main").unwrap();
    let ctx = ctx_for("repo:turns", "sess_turn_main", "claude-code");

    // Seed an item + an event with distinct citation tokens.
    let saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "Use verifySessionTokenGuard in auth flow".to_owned(),
            body: "Always verify token expiry before refresh".to_owned(),
            tags: "verifySessionTokenGuard".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();

    let ev_rec = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: Some(SessionId::parse("sess_other").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_other").unwrap()),
            external_ref: None,
            entities: "sliceAnchorSymbol".to_owned(),
            title: "Audit sliceAnchorSymbol".to_owned(),
            body: "Detailed event for sliceAnchorSymbol".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let ev_id = ev_rec[0].event_id.clone().unwrap();

    // 1. run_gate auto-starts an unfinalized session_turns row with the Gate trace.
    let gate = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "refactor verifySessionTokenGuard".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(gate.gate_fired);

    // 2. set_turn_cursor validates JSON object & 4096-byte cap, and stores cursor on active turn.
    assert!(matches!(
        kernel.set_turn_cursor(&sid, json!(["not", "an", "object"])),
        Err(KernelError::InvalidInput(_))
    ));
    assert!(matches!(
        kernel.set_turn_cursor(&sid, json!({"blob": "x".repeat(4200)})),
        Err(KernelError::PayloadTooLarge(_))
    ));
    let cursor = json!({"transcript_path": "/tmp/transcript.jsonl", "offset": 128});
    kernel.set_turn_cursor(&sid, cursor.clone()).unwrap();

    // 3. search & slice_events auto-append their trace IDs to the active turn.
    let search_resp = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "verifySessionTokenGuard".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    let slice_resp = kernel
        .slice_events(SliceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            event_id: ev_id.clone(),
            window: 2,
        })
        .unwrap();

    // 4. active_turn returns all 3 trace IDs in order + cursor.
    let active = kernel.active_turn(&sid).unwrap().expect("active turn");
    assert_eq!(active.session_id, sid);
    assert_eq!(active.cursor, Some(cursor.clone()));
    assert_eq!(
        active.trace_ids,
        vec![
            gate.trace_id.clone(),
            search_resp.trace_id.clone(),
            slice_resp.trace_id.clone(),
        ]
    );

    // 5. finalize_turn validates observed_model (rejects empty / control / >128; treats "unknown" as None).
    assert!(matches!(
        kernel.finalize_turn(FinalizeTurnRequest {
            session_id: sid.clone(),
            assistant_text: "hi".to_owned(),
            observed_model: Some("   ".to_owned()),
        }),
        Err(KernelError::InvalidInput(_))
    ));
    assert!(matches!(
        kernel.finalize_turn(FinalizeTurnRequest {
            session_id: sid.clone(),
            assistant_text: "hi".to_owned(),
            observed_model: Some("bad\nmodel".to_owned()),
        }),
        Err(KernelError::InvalidInput(_))
    ));
    assert!(matches!(
        kernel.finalize_turn(FinalizeTurnRequest {
            session_id: sid.clone(),
            assistant_text: "hi".to_owned(),
            observed_model: Some("m".repeat(129)),
        }),
        Err(KernelError::InvalidInput(_))
    ));

    // 6. finalize_turn atomically backfills model_id and evaluates citations across all 3 traces.
    let receipt = kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: sid.clone(),
            assistant_text: format!(
                "Applied verifySessionTokenGuard ({}) and inspected sliceAnchorSymbol.",
                saved.item.id
            ),
            observed_model: Some("claude-opus-5-5".to_owned()),
        })
        .unwrap();
    assert!(receipt.finalized);
    assert_eq!(receipt.turn_id.as_deref(), Some(active.turn_id.as_str()));
    assert_eq!(receipt.cursor, Some(cursor));
    assert_eq!(receipt.model_updated_count, 3);
    assert_eq!(receipt.evaluated_trace_ids.len(), 3);
    assert_eq!(receipt.cited, Some(true));
    assert_eq!(receipt.outcomes.len(), 3);
    for tid in [&gate.trace_id, &search_resp.trace_id, &slice_resp.trace_id] {
        let tr = kernel.get_trace(tid).unwrap();
        assert_eq!(tr.model_id, "claude-opus-5-5");
        assert_eq!(tr.cited, Some(true));
    }

    // 7. Second finalize_turn is idempotent (finalized == false) and active_turn is None.
    assert_eq!(kernel.active_turn(&sid).unwrap(), None);
    let repeat = kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: sid.clone(),
            assistant_text: "duplicate stop".to_owned(),
            observed_model: Some("unknown".to_owned()),
        })
        .unwrap();
    assert!(!repeat.finalized);
    assert!(repeat.evaluated_trace_ids.is_empty());

    // 8. prune_sessions cleans stale session_turns (both matching & orphan) while respecting include_tainted = false.
    let tainted_sid = SessionId::parse("sess_turn_tainted").unwrap();
    kernel
        .mark_session_tainted(
            &tainted_sid,
            &scope,
            &AuthorId::parse("alice:human").unwrap(),
            "fetched external url",
        )
        .unwrap();
    let _tainted_gate = kernel
        .run_gate(GateRequest {
            ctx: ctx_for("repo:turns", "sess_turn_tainted", "claude-code"),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "hello".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(kernel.active_turn(&tainted_sid).unwrap().is_some());

    // Orphan session_turns row (search only -> no session_state row).
    let orphan_sid = SessionId::parse("sess_turn_orphan").unwrap();
    let _orphan_search = kernel
        .search(SearchRequest {
            ctx: ctx_for("repo:turns", "sess_turn_orphan", "claude-code"),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "verifySessionTokenGuard".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert!(kernel.active_turn(&orphan_sid).unwrap().is_some());

    // Advance clock and prune with include_tainted = false:
    //  - clean session + orphan session_turns are pruned
    //  - tainted session_state AND its session_turns row survive!
    let cutoff = EpochMs(kernel.clock().now_ms().0 + 60_000);
    let prune1 = kernel.prune_sessions(cutoff, false, approval()).unwrap();
    assert_eq!(prune1.pruned_sessions, 1);
    assert_eq!(prune1.skipped_tainted, 1);
    assert_eq!(kernel.active_turn(&orphan_sid).unwrap(), None);
    assert!(
        kernel.active_turn(&tainted_sid).unwrap().is_some(),
        "tainted session turn must survive prune when include_tainted=false"
    );

    // Prune with include_tainted = true cleans the tainted session and its session_turns row too.
    let prune2 = kernel.prune_sessions(cutoff, true, approval()).unwrap();
    assert_eq!(prune2.pruned_sessions, 1);
    assert_eq!(prune2.skipped_tainted, 0);
    assert_eq!(kernel.active_turn(&tainted_sid).unwrap(), None);
}

#[test]
fn trace_op_kind_gate_reason_gate_payload_and_feedback_receipt() {
    // 1. TraceOpKind::parse covers all 8 ops (including "query") and rejects invalid strings.
    for name in TraceOpKind::ALL_NAMES {
        let parsed = TraceOpKind::parse(name).unwrap();
        assert_eq!(parsed.as_str(), *name);
        assert_eq!(parsed.to_string(), *name);
    }
    assert_eq!(TraceOpKind::parse(" query ").unwrap(), TraceOpKind::Query);
    assert!(matches!(
        TraceOpKind::parse("bogus_op"),
        Err(KernelError::InvalidInput(_))
    ));

    // 2. GateDecisionReason::label & short_summary cover all 8 variants.
    let reasons = [
        (
            GateDecisionReason::DisabledByPolicy,
            "disabled_by_policy",
            "disabled_by_policy",
        ),
        (
            GateDecisionReason::NoCandidates,
            "no_candidates",
            "no_candidates",
        ),
        (
            GateDecisionReason::BelowThreshold {
                top_score: 0.412,
                threshold: 0.52,
            },
            "below_threshold",
            "below_threshold(0.412<0.52)",
        ),
        (
            GateDecisionReason::MarginTooSmall {
                top_score: 0.65,
                second_unrelated_score: 0.62,
                margin: 0.030,
                margin_threshold: 0.06,
            },
            "margin_too_small",
            "margin_too_small(0.030<0.06)",
        ),
        (
            GateDecisionReason::TokenBudgetExceeded {
                max_card_tokens: 180,
            },
            "token_budget_exceeded",
            "token_budget_exceeded(cap=180)",
        ),
        (
            GateDecisionReason::FiredExactEntity {
                top_score: 0.875,
                threshold: 0.52,
            },
            "fired_exact_entity",
            "fired_exact_entity(0.875)",
        ),
        (
            GateDecisionReason::FiredUncontested {
                top_score: 0.710,
                threshold: 0.52,
            },
            "fired_uncontested",
            "fired_uncontested(0.710)",
        ),
        (
            GateDecisionReason::FiredMarginCleared {
                top_score: 0.810,
                second_unrelated_score: 0.600,
                margin: 0.210,
                margin_threshold: 0.06,
            },
            "fired_margin_cleared",
            "fired_margin_cleared(0.810,+0.210)",
        ),
    ];
    for (reason, expected_label, expected_summary) in reasons {
        assert_eq!(reason.label(), expected_label);
        assert_eq!(reason.short_summary(), expected_summary);
    }

    // 3. TraceRecord::gate_payload and FeedbackReceipt (affects_replay true on gate vs false on search/save).
    let (_dir, kernel) = open_test_kernel("claude-opus-5-5");
    let scope = ensure_scope(&kernel, "repo:typed-traces");
    let ctx = ctx_for("repo:typed-traces", "sess_tt", "cli");

    let _saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "typedTraceToken".to_owned(),
            body: "body".to_owned(),
            tags: "typedTraceToken".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();

    let gate = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "typedTraceToken".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    let search = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "typedTraceToken".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    let save_traces = kernel
        .list_traces_filtered(5, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();

    let gate_tr = kernel.get_trace(&gate.trace_id).unwrap();
    let search_tr = kernel.get_trace(&search.trace_id).unwrap();
    let save_tr = &save_traces[0];
    assert!(gate_tr.gate_payload().is_some());
    assert!(search_tr.gate_payload().is_none());
    assert!(save_tr.gate_payload().is_none());

    let gate_fb = kernel
        .record_feedback(&gate.trace_id, TraceFeedback::Helped)
        .unwrap();
    assert_eq!(gate_fb.trace_id, gate.trace_id);
    assert_eq!(gate_fb.op_kind, "gate");
    assert_eq!(gate_fb.feedback, TraceFeedback::Helped);
    assert!(gate_fb.affects_replay);

    let search_fb = kernel
        .record_feedback(&search.trace_id, TraceFeedback::Hurt)
        .unwrap();
    assert_eq!(search_fb.op_kind, "search");
    assert_eq!(search_fb.feedback, TraceFeedback::Hurt);
    assert!(!search_fb.affects_replay);

    let save_fb = kernel
        .record_feedback(&save_tr.trace_id, TraceFeedback::Helped)
        .unwrap();
    assert_eq!(save_fb.op_kind, "save");
    assert!(!save_fb.affects_replay);

    let missing_id = TraceId::parse("tr_00000000000000000000000000").unwrap();
    assert!(matches!(
        kernel.record_feedback(&missing_id, TraceFeedback::Helped),
        Err(KernelError::TraceNotFound(_))
    ));
}

#[test]
fn os_home_and_atomic_pid_session_file_helpers() {
    assert_eq!(
        resolve_mem_home_from(Some("/custom/mem"), Some("/home/alice")),
        std::path::PathBuf::from("/custom/mem")
    );
    assert_eq!(
        resolve_mem_home_from(Some("  "), Some("/home/alice")),
        std::path::PathBuf::from("/home/alice/.debrief-kernel")
    );
    assert_eq!(
        resolve_mem_home_from(None, None),
        std::path::PathBuf::from(".debrief-kernel")
    );
    assert_eq!(resolve_harness_pid_from(Some(" 4242 ")), Some(4242));

    let dir = TempDir::new().unwrap();
    let sid1 = SessionId::parse("sess_pid_1").unwrap();
    let sid2 = SessionId::parse("sess_pid_2").unwrap();
    write_pid_session_file(dir.path(), 12345, &sid1).unwrap();
    assert_eq!(read_pid_session_file(dir.path(), 12345), Some(sid1));

    // Overwriting atomically replaces with the new session ID.
    write_pid_session_file(dir.path(), 12345, &sid2).unwrap();
    assert_eq!(read_pid_session_file(dir.path(), 12345), Some(sid2));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(dir.path().join("sessions"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(dir.path().join("sessions/12345.session"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
}
