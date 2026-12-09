#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use dk_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, GateRequest, HumanApproval, IngestRequest,
    Kernel, KernelConfig, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    SearchRequest, SessionId, SliceRequest, Zone1Request,
};
use dk_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use proptest::prelude::*;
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

fn ctx_for(scope: &str, extra: &[&str], sid: Option<&str>) -> RequestContext {
    RequestContext {
        session_id: sid.map(|s| SessionId::parse(s).unwrap()),
        author_id: AuthorId::parse("alice:human").unwrap(),
        channel: ChannelName::parse("cli").unwrap(),
        binding: ScopeChainRequest {
            primary: ScopeId::parse(scope).unwrap(),
            extra_roots: extra.iter().map(|s| ScopeId::parse(*s).unwrap()).collect(),
        },
        workspace_root: None,
    }
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "test").unwrap()
}

#[test]
fn p4_scoring_monotonicity_cold_start_and_self_echo_exclusion() {
    let (_dir, kernel) = open_test_kernel();
    let org = ScopeId::parse("org:acme").unwrap();
    let repo = ScopeId::parse("repo:pay").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: org.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: repo.clone(),
            parent_id: Some(org.clone()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    // Cold-start workspace with only 2 items: exact code symbol in narrower scope ranks strictly first (P4, US-07).
    let ctx_repo = ctx_for("repo:pay", &[], Some("sess_p4"));
    let broad = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_for("org:acme", &[], Some("sess_p4")),
            scope: org,
            kind: "fact".to_owned(),
            title: "Generic auth notes".to_owned(),
            body: "Authentication middleware overview".to_owned(),
            tags: "auth".to_owned(),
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

    let narrow_exact = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_repo.clone(),
            scope: repo.clone(),
            kind: "anti_pattern".to_owned(),
            title: "Never retry verifySession in src/auth/session.ts".to_owned(),
            body: "Causes PgBouncer pool exhaustion under load".to_owned(),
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

    let resp = kernel
        .search(SearchRequest {
            ctx: ctx_repo.clone(),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            query: "fix verifySession in src/auth/session.ts".to_owned(),
            kind: None,
            limit: 8,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert!(!resp.hits.is_empty());
    assert_eq!(resp.hits[0].id, narrow_exact.item.id.as_str());
    assert!(resp.hits[0].has_exact_entity_hit);
    if let Some(broad_hit) = resp.hits.iter().find(|h| h.id == broad.item.id.as_str()) {
        assert!(resp.hits[0].score > broad_hit.score);
    }

    // Gate fires on exact symbol match.
    let gate_hit = kernel
        .run_gate(GateRequest {
            ctx: ctx_repo.clone(),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "Please refactor verifySession in src/auth/session.ts".to_owned(),
            open_files: vec!["src/auth/session.ts".to_owned()],
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(gate_hit.gate_fired);
    assert!(
        gate_hit
            .zone2_xml
            .as_deref()
            .unwrap()
            .contains("<mem-recall op=\"gate\"")
    );
    assert!(
        gate_hit
            .emitted_ids
            .contains(&narrow_exact.item.id.as_str().to_owned())
    );
    assert!(gate_hit.injected_tokens.0 <= 250);

    // Unrelated turn stays silent (INV-02).
    let gate_silent = kernel
        .run_gate(GateRequest {
            ctx: ctx_repo.clone(),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "what is the weather in tokyo tomorrow".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!gate_silent.gate_fired);
    assert!(gate_silent.zone2_xml.is_none());
    assert_eq!(gate_silent.injected_tokens.0, 0);

    // Same-session Event exclusion (GAT-02): ingest a high-scoring `file_change` (score > 0.52!)
    // in sess_p4; run_gate in sess_p4 MUST NOT self-echo that event, while sess_other DOES fire on it!
    let ev_rec = kernel
        .ingest(vec![IngestRequest {
            scope: repo.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:claude").unwrap(),
            session_id: Some(SessionId::parse("sess_p4").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_p4").unwrap()),
            external_ref: None,
            entities: "uniqueSelfEchoSymbol".to_owned(),
            title: "File change touching uniqueSelfEchoSymbol".to_owned(),
            body: "Modified uniqueSelfEchoSymbol handler".to_owned(),
            raw: String::new(),
            kind: "file_change".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let self_ev_id = ev_rec[0].event_id.clone().unwrap();

    let self_gate = kernel
        .run_gate(GateRequest {
            ctx: ctx_repo,
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "continue working on uniqueSelfEchoSymbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(
        !self_gate
            .emitted_ids
            .contains(&self_ev_id.as_str().to_owned())
    );

    // A DIFFERENT session DOES fire Gate on the exact same high-scoring event!
    let other_gate = kernel
        .run_gate(GateRequest {
            ctx: ctx_for("repo:pay", &[], Some("sess_other")),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "continue working on uniqueSelfEchoSymbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(other_gate.gate_fired);
    assert!(
        other_gate
            .emitted_ids
            .contains(&self_ev_id.as_str().to_owned())
    );

    // A DIFFERENT session DOES see it via slice/search.
    let slice_resp = kernel
        .slice_events(SliceRequest {
            ctx: ctx_for("repo:pay", &[], Some("sess_other")),
            scope_chain: ScopeChainRequest::single(repo),
            event_id: self_ev_id.clone(),
            window: 2,
        })
        .unwrap();
    assert_eq!(slice_resp.center_event_id, self_ev_id);
    assert_eq!(slice_resp.events.len(), 1);
}

#[test]
fn p5_zone1_800_token_cap_overflow_warning_and_p6_compile_determinism() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:z1").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:z1", &[], Some("sess_z1"));

    // Save 45 large pinned items so total pin text vastly exceeds 800 tokens (P5).
    for i in 0..45 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "rule".to_owned(),
                title: format!("Pinned invariant number {i:02} for auth and storage safety"),
                body: format!(
                    "Detailed invariant rule #{i:02}: always enforce strict scope narrowing, zero raw SQL outside core, and deterministic timestamps across every worktree."
                ),
                tags: "security invariants".to_owned(),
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

    let z1 = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1.recompiled);
    assert!(
        z1.token_count.0 <= 800,
        "Zone 1 exceeded 800 tokens: {}",
        z1.token_count.0
    );
    let warn = z1
        .overflow_warning
        .as_ref()
        .expect("expected overflow warning");
    assert!(!warn.omitted_pinned_ids.is_empty());
    assert!(!warn.suggested_unpin_ids.is_empty());

    // Warm second call returns recompiled == false with identical zone1_hash.
    let z1_warm = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!z1_warm.recompiled);
    assert_eq!(z1_warm.zone1_hash, z1.zone1_hash);

    // P6: Ingest 3 events (stays inside bucket "1+"), force recompile -> byte-identical TOC!
    let mut batch = Vec::new();
    for i in 0..3 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("Event {i}"),
            body: format!("Routine event body {i}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    kernel.ingest(batch).unwrap();

    let z1_a = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            force_cold_refresh: true,
        })
        .unwrap();
    // Ingest 2 more events (3 -> 5, STILL inside bucket "1+"), force recompile -> byte-identical!
    kernel
        .ingest(vec![
            IngestRequest {
                scope: scope.clone(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: EpochMs(1_765_000_000_100),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: "Event 4".to_owned(),
                body: "Routine event body 4".to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            },
            IngestRequest {
                scope: scope.clone(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: EpochMs(1_765_000_000_101),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: "Event 5".to_owned(),
                body: "Routine event body 5".to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            },
        ])
        .unwrap();

    let z1_b = kernel
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            force_cold_refresh: true,
        })
        .unwrap();
    assert_eq!(z1_a.toc_markdown, z1_b.toc_markdown);
    assert_eq!(z1_a.zone1_hash, z1_b.zone1_hash);
}

#[test]
fn rt_26_scope_chain_change_forces_zone1_recompile_and_drops_private_pins() {
    let (_dir, kernel) = open_test_kernel();
    for s in ["org:acme", "repo:pay", "session:pair", "user:alice"] {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(s).unwrap(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }

    // Alice has a private pinned rule in user:alice.
    let alice_ctx = ctx_for(
        "session:pair",
        &["repo:pay", "user:alice"],
        Some("sess_rt26"),
    );
    kernel
        .save_item(SaveItemRequest {
            ctx: alice_ctx.clone(),
            scope: ScopeId::parse("user:alice").unwrap(),
            kind: "rule".to_owned(),
            title: "ALICE_PRIVATE_SECRET_PIN".to_owned(),
            body: "Only for Alice".to_owned(),
            tags: "private".to_owned(),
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

    // Warm Zone 1 initially compiled with user:alice in extra_roots.
    let z1_alice = kernel
        .compile_zone1(Zone1Request {
            ctx: alice_ctx.clone(),
            scope_chain: alice_ctx.binding.clone(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1_alice.recompiled);
    assert!(z1_alice.toc_markdown.contains("ALICE_PRIVATE_SECRET_PIN"));

    // Same session rebound to pair compartment [session:pair, repo:pay, org:acme] while Zone 1 is warm!
    let pair_ctx = ctx_for("session:pair", &["repo:pay", "org:acme"], Some("sess_rt26"));
    let z1_pair = kernel
        .compile_zone1(Zone1Request {
            ctx: pair_ctx.clone(),
            scope_chain: pair_ctx.binding.clone(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(
        z1_pair.recompiled,
        "RT-26: scope_chain_hash change MUST recompile warm Zone 1"
    );
    assert!(!z1_pair.toc_markdown.contains("ALICE_PRIVATE_SECRET_PIN"));
    assert_ne!(z1_pair.zone1_hash, z1_alice.zone1_hash);

    // Also prove scope_chain_hash triggers recompile even when the rendered Pin set is IDENTICAL (empty -> empty)!
    let pair_ctx_narrower = ctx_for("session:pair", &["repo:pay"], Some("sess_rt26"));
    let z1_narrow = kernel
        .compile_zone1(Zone1Request {
            ctx: pair_ctx_narrower.clone(),
            scope_chain: pair_ctx_narrower.binding.clone(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(
        z1_narrow.recompiled,
        "RT-26: chain change with unchanged Pin set MUST still recompile via scope_chain_hash"
    );
}

#[test]
fn p5_long_32_scope_chain_still_respects_800_token_zone1_cap() {
    let (_dir, kernel) = open_test_kernel();
    let mut extras = Vec::new();
    let primary = ScopeId::parse(format!("repo:{}", "p".repeat(110))).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: primary.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    for i in 0..31 {
        let s = ScopeId::parse(format!("s{i:02}:{}", "x".repeat(110))).unwrap();
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: s.clone(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        extras.push(s);
    }
    let chain = ScopeChainRequest {
        primary,
        extra_roots: extras,
    };
    let ctx = RequestContext {
        session_id: Some(SessionId::parse("sess_long32").unwrap()),
        author_id: AuthorId::parse("alice:human").unwrap(),
        channel: ChannelName::parse("cli").unwrap(),
        binding: chain.clone(),
        workspace_root: None,
    };
    let z1 = kernel
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: chain,
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1.recompiled);
    assert!(z1.token_count.0 <= 800);
}

#[test]
fn p7_large_rows_readable_via_search_slice_and_gate() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:p7").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let body_256k = format!("largeRowSearchAnchor {}", "x".repeat(256 * 1024 - 24));
    let raw_1m = "z".repeat(1024 * 1024);
    let rec = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: "largeRowSearchAnchor".to_owned(),
            title: "Large row event".to_owned(),
            body: body_256k.clone(),
            raw: raw_1m,
            kind: "file_change".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let ev_id = rec[0].event_id.clone().unwrap();
    let ctx = ctx_for("repo:p7", &[], Some("sess_p7"));

    let search = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "largeRowSearchAnchor".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: false,
        })
        .unwrap();
    assert_eq!(search.hits.len(), 1);
    assert_eq!(search.hits[0].body.len(), body_256k.len());

    let slice = kernel
        .slice_events(SliceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            event_id: ev_id,
            window: 2,
        })
        .unwrap();
    assert_eq!(slice.events[0].body.len(), body_256k.len());
    assert!(slice.events[0].raw.len() <= 65_536);

    let gate = kernel
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "inspect largeRowSearchAnchor".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(gate.gate_fired);
    assert!(gate.injected_tokens.0 <= 250);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn p3_fts5_query_crash_freedom(query in ".*") {
        let (_dir, kernel) = open_test_kernel();
        let scope = ScopeId::parse("repo:fts").unwrap();
        kernel.ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        }).unwrap();
        // Seed non-empty FTS5 indexes so every generated query hits real index segments.
        kernel.ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(100),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: "verifySession src/auth/session.ts".to_owned(),
            title: "Seeded auth event".to_owned(),
            body: "Contains NEAR NOT AND quotes \"test\" and symbols".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }]).unwrap();
        let ctx = ctx_for("repo:fts", &[], None);
        let res = kernel.search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            query,
            kind: None,
            limit: 8,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        });
        prop_assert!(res.is_ok(), "search must never fail with FTS5 syntax error: {:?}", res.err());
    }
}

#[test]
fn events_cold_start_fallback_discovers_sixth_token_and_caps_at_ten() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:ev_fallback").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:ev_fallback", &[], Some("sess_ev_fb"));

    // 1. Seed one event whose title contains the 6th code token (`m6_ff`) ONLY as a substring
    // (`prem6_ffsuf`), so FTS5 returns 0 hits and discovery requires iterating >= 6 code tokens (take(8)).
    let sixth_rec = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: "prem6_ffsuf".to_owned(),
            body: "unique sixth token fallback body".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let sixth_id = sixth_rec[0].event_id.clone().unwrap();

    let sixth_resp = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "m1_aa m2_bb m3_cc m4_dd m5_ee m6_ff".to_owned(),
            kind: None,
            limit: 20,
            include_events: true,
            include_items: false,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(sixth_resp.hits.len(), 1);
    assert_eq!(sixth_resp.hits[0].id, sixth_id.as_str());

    // 2. Seed 14 fallback-only events across two code tokens (7 matching `c1_aa`, 7 matching `c2_bb`).
    // Total fallback events MUST be capped at <= 10 across outer + inner loops.
    let mut batch = Vec::new();
    for i in 0..7 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_001_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("prec1_aasuf{i:02}"),
            body: format!("distinct fallback event alpha_{i:02}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_002_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("prec2_bbsuf{i:02}"),
            body: format!("distinct fallback event beta_{i:02}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    kernel.ingest(batch).unwrap();

    let cap_resp = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            query: "c1_aa c2_bb".to_owned(),
            kind: None,
            limit: 20,
            include_events: true,
            include_items: false,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(
        cap_resp.hits.len(),
        10,
        "events cold-start fallback must be capped at 10 total candidates"
    );
}

#[test]
fn src_01_high_df_vocab_drop_via_prepare_trusted_filters_ubiquitous_terms() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:df-drop").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:df-drop", &[], Some("sess_df"));
    let approval =
        HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "df-test")
            .unwrap();

    // Seed 10 items (>= MIN_ROWS_FOR_DF_DROP = 8):
    //   - ALL 10 contain the ubiquitous term `ubiquitousterm` (DF = 10/10 = 100% > 50%).
    //   - ONLY 1 item contains the rare term `raresignal`.
    for i in 0..9 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "fact".to_owned(),
                title: format!("ubiquitousterm filler item {i}"),
                body: format!("ordinary ubiquitousterm details number {i}"),
                tags: "ubiquitousterm".to_owned(),
                pinned: false,
                supersedes_id: None,
                corrects_id: None,
                source_ids: Vec::new(),
                relies_on: Vec::new(),
                root_id: None,
                anchors: Vec::new(),
                meta: json!({}),
                approval: Some(approval.clone()),
            })
            .unwrap();
    }
    let rare_item = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "ubiquitousterm raresignal target".to_owned(),
            body: "contains raresignal marker".to_owned(),
            tags: "ubiquitousterm raresignal".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval),
        })
        .unwrap();

    // Querying both `ubiquitousterm` (>50% DF, dropped via temp.it_vocab) and `raresignal`
    // must drop `ubiquitousterm` so ONLY the 1 `raresignal` item is returned!
    let item_resp = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "ubiquitousterm raresignal".to_owned(),
            kind: None,
            limit: 10,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(item_resp.hits.len(), 1);
    assert_eq!(item_resp.hits[0].id, rare_item.item.id.as_str());

    // Also exercise temp.ev_vocab DF drop on >= 8 events (including Porter-stem suffix stripping `ubiquitousings`).
    let mut batch = Vec::new();
    for i in 0..9 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("commonlog filler event {i}"),
            body: format!("commonlog payload {i}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    batch.push(IngestRequest {
        scope: scope.clone(),
        parent_scope: None,
        auto_create_scope: false,
        channel: ChannelName::parse("cli").unwrap(),
        event_time: EpochMs(1_765_000_000_100),
        author: AuthorId::parse("alice:human").unwrap(),
        session_id: None,
        bound_session_id: None,
        external_ref: None,
        entities: String::new(),
        title: "commonlog needlemarker".to_owned(),
        body: "commonlog needlemarker payload".to_owned(),
        raw: String::new(),
        kind: "turn".to_owned(),
        root_id: None,
        meta: json!({}),
    });
    let receipts = kernel.ingest(batch).unwrap();
    let needle_ev_id = receipts[9].event_id.clone().unwrap();

    let ev_resp = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            query: "commonlogs needlemarker".to_owned(),
            kind: None,
            limit: 10,
            include_events: true,
            include_items: false,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(ev_resp.hits.len(), 1);
    assert_eq!(ev_resp.hits[0].id, needle_ev_id.as_str());
}
