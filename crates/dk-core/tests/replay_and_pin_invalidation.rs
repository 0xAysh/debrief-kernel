#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use dk_core::{
    AuthorId, ChannelName, EnsureScopeRequest, ForgetMode, GateCandidatesPayload,
    GateDecisionReason, GatePolicy, GateRequest, HumanApproval, Kernel, KernelConfig,
    ReplayRequest, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId,
    TombstoneTarget, TraceFeedback, Zone1Request,
};
use dk_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel() -> (TempDir, Kernel<SimClock, SimWorkspaceFs, SimEntropy>) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        KernelConfig::for_db(db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, kernel)
}

fn ctx_for(scope: &str, sid: &str) -> RequestContext {
    RequestContext {
        session_id: Some(SessionId::parse(sid).unwrap()),
        author_id: AuthorId::parse("alice:human").unwrap(),
        channel: ChannelName::parse("cli").unwrap(),
        binding: ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
        workspace_root: None,
    }
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "operator").unwrap()
}

#[test]
fn rt_29_warm_zone1_pull_verified_pin_invalidation_on_forget_and_purge() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:rt29").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:rt29", "sess_rt29");

    let pin_a = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "PIN_ALPHA_INVARIANT".to_owned(),
            body: "Alpha rule stays".to_owned(),
            tags: "alpha".to_owned(),
            pinned: true,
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
    let pin_b = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "PIN_BETA_TO_FORGET".to_owned(),
            body: "Beta rule will be forgotten".to_owned(),
            tags: "beta".to_owned(),
            pinned: true,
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

    // First Gate compiles Zone 1 with both pins.
    let g1 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "hello".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    let z1 = g1.zone1.expect("first turn must compile Zone 1");
    assert!(z1.toc_markdown.contains("PIN_ALPHA_INVARIANT"));
    assert!(z1.toc_markdown.contains("PIN_BETA_TO_FORGET"));

    // Second turn stays warm (recompiled == false, zone1 == None).
    let g2 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "still warm".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(g2.zone1.is_none());

    // Operator forgets pin_b while Zone 1 is warm!
    kernel
        .forget(
            TombstoneTarget::Item(pin_b.item.id),
            ForgetMode::Hide,
            "obsolete pin",
            approval(),
        )
        .unwrap();

    // Next turn MUST detect missing pin via zone1_pinned_ids_json and immediately recompile!
    let g3 = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "turn after forget".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    let z1_recompiled = g3
        .zone1
        .expect("RT-29: forgetting a rendered pin MUST force immediate Zone 1 recompile");
    assert!(z1_recompiled.recompiled);
    assert!(z1_recompiled.critical_invalidation);
    assert!(z1_recompiled.toc_markdown.contains("PIN_ALPHA_INVARIANT"));
    assert!(!z1_recompiled.toc_markdown.contains("PIN_BETA_TO_FORGET"));

    // Also verify quarantine_item triggers immediate warm Zone 1 invalidation for pin_a.
    kernel
        .quarantine_item(&pin_a.item.id, "wrong invariant")
        .unwrap();
    let z1_q = kernel
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1_q.recompiled);
    assert!(z1_q.critical_invalidation);
    assert!(!z1_q.toc_markdown.contains("PIN_ALPHA_INVARIANT"));
}

#[test]
fn rt_30_replay_fails_when_tighter_token_cap_drops_cited_id() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:rt30").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:rt30", "sess_rt30");

    // Save two distinct items matching `authRefreshGuard`.
    let item1 = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "anti_pattern".to_owned(),
            title: "authRefreshGuard lock ordering in src/auth/lock.ts".to_owned(),
            body: "Acquire session mutex before rotating authRefreshGuard tokens to avoid deadlock in worker threads.".to_owned(),
            tags: "authRefreshGuard src/auth/lock.ts".to_owned(),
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

    let item2 = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "authRefreshGuard metrics endpoint in src/telemetry/metrics.ts".to_owned(),
            body: "Prometheus counter refresh_guard_retries_total exports retry counts per tenant cluster.".to_owned(),
            tags: "authRefreshGuard src/telemetry/metrics.ts".to_owned(),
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
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "Update authRefreshGuard handling".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(gate.gate_fired);
    assert_eq!(
        gate.emitted_ids.len(),
        2,
        "expected both items emitted in baseline card: {:?}",
        gate.emitted_ids
    );
    assert_eq!(gate.emitted_ids[0], item1.item.id.as_str());
    assert_eq!(gate.emitted_ids[1], item2.item.id.as_str());

    // Assistant cites ONLY the second item (item2) in its response!
    let outcome = kernel
        .record_turn_outcome(
            &gate.trace_id,
            &format!(
                "I updated the Prometheus counter documented in {} (src/telemetry/metrics.ts).",
                item2.item.id
            ),
        )
        .unwrap();
    assert!(outcome.cited);
    assert_eq!(outcome.cited_ids, vec![item2.item.id.as_str().to_owned()]);

    // Baseline policy replay MUST pass non-regression.
    let base_replay = kernel
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(base_replay.passed_non_regression);
    assert_eq!(base_replay.helped_lost, 0);
    assert_eq!(base_replay.helped_retained, 1);

    // RT-30: Tighter max_card_tokens that STILL fires (keeps item1) but DROPS cited item2 MUST FAIL!
    let tight_policy = GatePolicy {
        max_card_tokens: 85,
        ..GatePolicy::default()
    };
    let tight_replay = kernel
        .replay_traces(ReplayRequest::new(50, tight_policy))
        .unwrap();
    assert_eq!(tight_replay.candidate_fired, 1, "Gate still fired on item1");
    assert!(
        tight_replay.helped_lost >= 1,
        "RT-30: dropping cited item2 must count as helped_lost"
    );
    assert!(
        tight_replay
            .dropped_cited_trace_ids
            .contains(&gate.trace_id)
    );
    assert!(
        !tight_replay.passed_non_regression,
        "RT-30: replay MUST fail non-regression when cited ID is dropped"
    );

    // Verify feedback recording works too.
    kernel
        .record_feedback(&gate.trace_id, TraceFeedback::Helped)
        .unwrap();
    let traced = kernel.get_trace(&gate.trace_id).unwrap();
    assert_eq!(traced.feedback, Some(TraceFeedback::Helped));
    assert_eq!(traced.cited, Some(true));
}

#[test]
fn gate_replay_parity_pin_exclusion_and_scoped_source_ids() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:codex").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:codex", "sess_codex");

    // Seed an event, attach it as source_id to an item, then forget the event (`STO-09`).
    let ev_rec = kernel
        .ingest(vec![dk_core::IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: dk_core::EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: "Secret source event".to_owned(),
            body: "Will be forgotten".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let forgotten_ev = ev_rec[0].event_id.clone().unwrap();

    // Create 15 matching items (> 10 candidates) to prove exact Gate <-> Replay parity (`TRC-03`).
    for i in 0..15 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: if i == 0 { "anti_pattern" } else { "fact" }.to_owned(),
                title: format!("paritySymbolGuard case_{i:02}"),
                body: format!("Distinct behavior details for case_{i:02} in module_{i:02}"),
                tags: "paritySymbolGuard".to_owned(),
                pinned: false,
                supersedes_id: None,
                corrects_id: None,
                source_ids: if i == 0 {
                    vec![forgotten_ev.as_str().to_owned()]
                } else {
                    Vec::new()
                },
                relies_on: Vec::new(),
                root_id: None,
                anchors: Vec::new(),
                meta: json!({}),
                approval: Some(approval()),
            })
            .unwrap();
    }

    // Forget the referenced source event!
    kernel
        .forget(
            TombstoneTarget::Event(forgotten_ev.clone()),
            ForgetMode::Hide,
            "erase source pointer",
            approval(),
        )
        .unwrap();

    // Also add 45 matching PINNED items so SQL-level Pin exclusion is exercised (`GAT-02`).
    for i in 0..45 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "rule".to_owned(),
                title: format!("Pinned paritySymbolGuard invariant {i:02}"),
                body: "Pinned rule already in Zone 1".to_owned(),
                tags: "paritySymbolGuard".to_owned(),
                pinned: true,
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
    }

    let g = kernel
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "inspect paritySymbolGuard".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(
        g.gate_fired,
        "45 matching pins must not crowd out eligible recall"
    );
    let xml = g.zone2_xml.as_deref().unwrap();
    assert!(
        !xml.contains(forgotten_ev.as_str()),
        "tombstoned source_id must not be rendered in Gate XML"
    );

    // Exact same-policy replay over > 10 candidates MUST have 0 drift!
    let replay = kernel
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(replay.passed_non_regression);
    assert_eq!(replay.unevaluable_traces, 0);
    assert_eq!(replay.token_delta_total, 0);
    assert!(replay.newly_fired_ids.is_empty());
    assert!(replay.newly_silenced_ids.is_empty());
}

#[test]
fn live_vs_replay_parity_for_token_budget_exceeded_and_margin_too_small() {
    // 1. MarginTooSmall parity.
    let dir_margin = TempDir::new().unwrap();
    let margin_policy = GatePolicy {
        score_threshold: 0.25,
        margin_threshold: 0.20,
        ..GatePolicy::default()
    };
    let mut cfg_margin = KernelConfig::for_db(dir_margin.path().join("store.db"));
    cfg_margin.gate_policy = margin_policy.clone();
    let kernel_margin = Kernel::open(
        cfg_margin,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope_m = ScopeId::parse("repo:margin").unwrap();
    kernel_margin
        .ensure_scope(EnsureScopeRequest {
            id: scope_m.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx_m = ctx_for("repo:margin", "sess_margin");

    for (title, body, tags) in [
        (
            "Alpha telemetry pipeline overview",
            "Distributed shardbalancer queue metrics collector for region west",
            "alpha",
        ),
        (
            "Beta billing ledger summary",
            "Quarterly shardbalancer invoice settlement verifier for region east",
            "beta",
        ),
    ] {
        kernel_margin
            .save_item(SaveItemRequest {
                ctx: ctx_m.clone(),
                scope: scope_m.clone(),
                kind: "fact".to_owned(),
                title: title.to_owned(),
                body: body.to_owned(),
                tags: tags.to_owned(),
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
    }

    let g_margin = kernel_margin
        .run_gate(GateRequest {
            ctx: ctx_m,
            scope_chain: ScopeChainRequest::single(scope_m),
            prompt: "shardbalancer".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!g_margin.gate_fired);
    assert_eq!(g_margin.injected_tokens.0, 0);

    let tr_margin = kernel_margin.get_trace(&g_margin.trace_id).unwrap();
    let payload_margin: GateCandidatesPayload =
        serde_json::from_value(tr_margin.candidates_json.unwrap()).unwrap();
    assert!(matches!(
        payload_margin.decision_reason,
        Some(GateDecisionReason::MarginTooSmall { .. })
    ));
    assert_eq!(payload_margin.trigger_candidate_id, None);

    let replay_margin = kernel_margin
        .replay_traces(ReplayRequest::new(50, margin_policy))
        .unwrap();
    assert_eq!(replay_margin.unevaluable_traces, 0);
    assert_eq!(replay_margin.token_delta_total, 0);
    assert!(replay_margin.newly_fired_ids.is_empty());
    assert!(replay_margin.newly_silenced_ids.is_empty());
    assert!(replay_margin.passed_non_regression);

    // 2. TokenBudgetExceeded parity.
    let dir_budget = TempDir::new().unwrap();
    let tight_cap_policy = GatePolicy {
        max_card_tokens: 10,
        ..GatePolicy::default()
    };
    let mut cfg_budget = KernelConfig::for_db(dir_budget.path().join("store.db"));
    cfg_budget.gate_policy = tight_cap_policy.clone();
    let kernel_budget = Kernel::open(
        cfg_budget,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope_b = ScopeId::parse("repo:budget").unwrap();
    kernel_budget
        .ensure_scope(EnsureScopeRequest {
            id: scope_b.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx_b = ctx_for("repo:budget", "sess_budget");
    let saved_b = kernel_budget
        .save_item(SaveItemRequest {
            ctx: ctx_b.clone(),
            scope: scope_b.clone(),
            kind: "anti_pattern".to_owned(),
            title: "Never bypass budgetOverflowGuard in worker loop".to_owned(),
            body: "Bypassing budgetOverflowGuard causes unbounded memory allocation in background tasks."
                .to_owned(),
            tags: "budgetOverflowGuard".to_owned(),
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

    let g_budget = kernel_budget
        .run_gate(GateRequest {
            ctx: ctx_b,
            scope_chain: ScopeChainRequest::single(scope_b),
            prompt: "inspect budgetOverflowGuard".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!g_budget.gate_fired);
    assert_eq!(g_budget.injected_tokens.0, 0);

    let tr_budget = kernel_budget.get_trace(&g_budget.trace_id).unwrap();
    let payload_budget: GateCandidatesPayload =
        serde_json::from_value(tr_budget.candidates_json.unwrap()).unwrap();
    assert_eq!(
        payload_budget.decision_reason,
        Some(GateDecisionReason::TokenBudgetExceeded {
            max_card_tokens: 10
        })
    );
    assert_eq!(
        payload_budget.trigger_candidate_id.as_deref(),
        Some(saved_b.item.id.as_str())
    );

    let replay_budget = kernel_budget
        .replay_traces(ReplayRequest::new(50, tight_cap_policy))
        .unwrap();
    assert_eq!(replay_budget.unevaluable_traces, 0);
    assert_eq!(replay_budget.token_delta_total, 0);
    assert!(replay_budget.newly_fired_ids.is_empty());
    assert!(replay_budget.newly_silenced_ids.is_empty());
    assert!(replay_budget.passed_non_regression);
}

#[test]
fn legacy_pre_byte_cost_stored_trace_replays_cleanly() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        KernelConfig::for_db(db_path.clone()),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope = ScopeId::parse("repo:legacy").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:legacy", "sess_legacy");

    kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "Use legacyReplaySymbol with exponential backoff".to_owned(),
            body: "Retries on legacyReplaySymbol must cap at 3 attempts.".to_owned(),
            tags: "legacyReplaySymbol".to_owned(),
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
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "update legacyReplaySymbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(gate.gate_fired);

    // Strip `card_overhead_bytes` and per-candidate `byte_cost` directly in SQLite to simulate a legacy trace.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let raw_json: String = conn
        .query_row(
            "SELECT candidates_json FROM traces WHERE trace_id = ?1",
            rusqlite::params![gate.trace_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let mut val: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    let obj = val.as_object_mut().unwrap();
    obj.remove("card_overhead_bytes");
    for cand in obj.get_mut("candidates").unwrap().as_array_mut().unwrap() {
        cand.as_object_mut().unwrap().remove("byte_cost");
    }
    let legacy_json = serde_json::to_string(&val).unwrap();
    conn.execute(
        "UPDATE traces SET candidates_json = ?1 WHERE trace_id = ?2",
        rusqlite::params![legacy_json, gate.trace_id.as_str()],
    )
    .unwrap();
    drop(conn);

    let replay = kernel
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert_eq!(replay.unevaluable_traces, 0);
    assert_eq!(replay.total_traces, 1);
    assert_eq!(replay.baseline_fired, 1);
    assert_eq!(replay.candidate_fired, 1);
    assert!(replay.newly_fired_ids.is_empty());
    assert!(replay.newly_silenced_ids.is_empty());
}
