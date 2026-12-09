#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use dk_cli::{
    BufferedCliIo, Cli, CliOverrides, LaunchConfig, ScriptedTtyApproval, TtyApproval,
    generate_challenge, run_cli_with_kernel,
};
use dk_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, HumanApproval, Kernel, KernelConfig,
    KernelError, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest,
    SessionId, TraceFeedback, TraceId, TraceOpKind, TrustTier, WorkspaceRoot,
};
use dk_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_sim_kernel_with_seed(seed: u64) -> (TempDir, LaunchConfig, SimKernel) {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        KernelConfig::for_db(&db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap();
    let launch = LaunchConfig::for_test(mem_home, db_path);
    (dir, launch, kernel)
}

fn open_sim_kernel_at(db_path: &Path, clock: SimClock, seed: u64) -> SimKernel {
    Kernel::open(
        KernelConfig::for_db(db_path),
        clock,
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap()
}

fn run_cli(
    kernel: &SimKernel,
    launch: &LaunchConfig,
    args: &[&str],
    stdin: &str,
    tty: &mut dyn TtyApproval,
) -> (u8, BufferedCliIo) {
    let cli = Cli::try_parse_from(args).unwrap();
    let mut io = BufferedCliIo::with_stdin(stdin);
    let code = run_cli_with_kernel(kernel, cli, launch, &mut io.as_io(), tty);
    (code, io)
}

fn parse_stdout_json(io: &BufferedCliIo) -> Value {
    serde_json::from_str(io.stdout_str().trim()).expect("valid JSON on stdout")
}

fn read_ctx(scope: &ScopeId) -> RequestContext {
    RequestContext {
        session_id: None,
        author_id: AuthorId::parse("local:human").unwrap(),
        channel: ChannelName::parse("cli").unwrap(),
        binding: ScopeChainRequest::single(scope.clone()),
        workspace_root: None,
    }
}

fn ensure_scope(kernel: &SimKernel, scope_str: &str) -> ScopeId {
    let scope = ScopeId::parse(scope_str).unwrap();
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn ingest_tty_downgrades_trusted_channels_default_and_per_line() {
    let (_dir, launch, kernel) = open_sim_kernel_with_seed(101);

    // 1. Unattended TTY downgrades default channel ("cli") AND explicit trusted channels
    // ("cli", "claude-code") to "cli-unattended" (TrustTier::Provisional).
    let unattended_jsonl = [
        r#"{"title":"Default channel note","body":"Alpha unattended default"}"#,
        r#"{"channel":"cli","title":"Explicit cli note","body":"Beta unattended cli"}"#,
        r#"{"channel":"claude-code","title":"Explicit claude-code note","body":"Gamma unattended claude"}"#,
    ]
    .join("\n");

    let mut unattended_tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "ingest", "--scope", "repo:unattended"],
        &unattended_jsonl,
        &mut unattended_tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let summary = parse_stdout_json(&io);
    assert_eq!(summary["ingested"], 3);
    assert_eq!(summary["errors"], json!([]));

    let unattended_scope = ScopeId::parse("repo:unattended").unwrap();
    let diff_unattended = kernel
        .diff(
            &read_ctx(&unattended_scope),
            &ScopeChainRequest::single(unattended_scope.clone()),
            EpochMs(0),
        )
        .unwrap();
    assert_eq!(diff_unattended.events.len(), 3);
    for ev in &diff_unattended.events {
        assert_eq!(ev.channel.as_str(), "cli-unattended");
        assert_eq!(ev.trust_tier, TrustTier::Provisional);
    }

    // 2. Interactive controlling TTY preserves "cli" (TrustTier::Trusted).
    let interactive_jsonl = [
        r#"{"title":"Interactive default","body":"Delta interactive default"}"#,
        r#"{"channel":"cli","title":"Interactive explicit","body":"Epsilon interactive cli"}"#,
    ]
    .join("\n");

    let mut interactive_tty = ScriptedTtyApproval::interactive("");
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "ingest", "--scope", "repo:interactive"],
        &interactive_jsonl,
        &mut interactive_tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let summary = parse_stdout_json(&io);
    assert_eq!(summary["ingested"], 2);
    assert_eq!(summary["errors"], json!([]));

    let interactive_scope = ScopeId::parse("repo:interactive").unwrap();
    let diff_interactive = kernel
        .diff(
            &read_ctx(&interactive_scope),
            &ScopeChainRequest::single(interactive_scope.clone()),
            EpochMs(0),
        )
        .unwrap();
    assert_eq!(diff_interactive.events.len(), 2);
    for ev in &diff_interactive.events {
        assert_eq!(ev.channel.as_str(), "cli");
        assert_eq!(ev.trust_tier, TrustTier::Trusted);
    }
}

#[test]
fn ingest_batch_64_per_line_fallback_and_strict_mode() {
    let (_dir, launch, kernel) = open_sim_kernel_with_seed(202);

    // Construct a 66-line JSONL stream:
    // - Lines 1..=63: valid events
    // - Line 64: empty-content event inside batch 1 (size 64), triggering per-line fallback
    // - Line 65: malformed JSON
    // - Line 66: valid event in batch 2
    let mut lines: Vec<String> = (1..=63)
        .map(|i| format!(r#"{{"title":"Batch1 item {i}","body":"Payload content {i}"}}"#))
        .collect();
    lines.push(r#"{"title": "", "body": ""}"#.to_owned());
    lines.push("{malformed json line".to_owned());
    lines.push(r#"{"title":"Batch2 item 66","body":"Payload content 66"}"#.to_owned());
    assert_eq!(lines.len(), 66);
    let payload = lines.join("\n");

    let mut tty = ScriptedTtyApproval::interactive("");
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "ingest", "--scope", "repo:batch64"],
        &payload,
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let summary = parse_stdout_json(&io);
    assert_eq!(summary["ingested"], 64);
    let errors = summary["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2, "errors={errors:?}");
    assert_eq!(errors[0]["line"], 64);
    assert_eq!(errors[0]["code"], "ERR_INVALID_INPUT");
    assert_eq!(errors[1]["line"], 65);
    assert_eq!(errors[1]["code"], "ERR_INVALID_INPUT");

    // --strict fails with exit 2 (ERR_INVALID_INPUT) on empty-content line.
    let (strict_empty_code, strict_empty_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "ingest",
            "--scope",
            "repo:strict1",
            "--strict",
        ],
        "{\"title\":\"ok\",\"body\":\"valid\"}\n{\"title\":\"\",\"body\":\"\"}\n",
        &mut tty,
    );
    assert_eq!(strict_empty_code, 2);
    let err_empty = parse_stdout_json(&strict_empty_io);
    assert_eq!(err_empty["code"], "ERR_INVALID_INPUT");

    // --strict fails with exit 2 (ERR_INVALID_INPUT) on malformed JSON line.
    let (strict_bad_code, strict_bad_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "ingest",
            "--scope",
            "repo:strict2",
            "--strict",
        ],
        "{not valid json\n",
        &mut tty,
    );
    assert_eq!(strict_bad_code, 2);
    let err_bad = parse_stdout_json(&strict_bad_io);
    assert_eq!(err_bad["code"], "ERR_INVALID_INPUT");
}

#[test]
fn save_tty_challenge_pass_mismatch_unattended_and_pin_without_tty() {
    let (dir, launch, kernel) = open_sim_kernel_with_seed(303);
    let scope = ScopeId::parse("repo:save").unwrap();

    // 1. --pin with Unattended -> exit 3 (ERR_PRIVILEGE_VIOLATION), item not saved.
    let mut unattended = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "save",
            "--scope",
            "repo:save",
            "--kind",
            "decision",
            "--title",
            "Pinned unattended must fail",
            "--body",
            "Must not persist without TTY",
            "--pin",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 3);
    let err = parse_stdout_json(&io);
    assert_eq!(err["code"], "ERR_PRIVILEGE_VIOLATION");

    // Rejected privileged save must not even create the target Scope.
    let diff_after_unattended = kernel.diff(
        &read_ctx(&scope),
        &ScopeChainRequest::single(scope.clone()),
        EpochMs(0),
    );
    assert!(matches!(
        diff_after_unattended,
        Err(KernelError::ScopeNotFound(_))
    ));

    // 2. --pin with Interactive wrong challenge -> exit 3, prompt_log contains
    // [HUMAN APPROVAL REQUIRED], stdout JSON contains zero challenge words.
    const MISMATCH_SEED: u64 = 0x5151_5151_0001;
    let expected_mismatch_challenge = generate_challenge(&SimEntropy::new(MISMATCH_SEED));
    let mismatch_kernel = open_sim_kernel_at(
        &dir.path().join("store.db"),
        SimClock::default(),
        MISMATCH_SEED,
    );
    let mut wrong_tty = ScriptedTtyApproval::interactive("wrong four words here");
    let (code, io) = run_cli(
        &mismatch_kernel,
        &launch,
        &[
            "mem",
            "--json",
            "save",
            "--scope",
            "repo:save",
            "--kind",
            "decision",
            "--title",
            "Pinned wrong challenge",
            "--body",
            "Should fail challenge check",
            "--pin",
        ],
        "",
        &mut wrong_tty,
    );
    assert_eq!(code, 3);
    let err = parse_stdout_json(&io);
    assert_eq!(err["code"], "ERR_PRIVILEGE_VIOLATION");
    assert!(
        wrong_tty
            .prompt_log_str()
            .contains("[HUMAN APPROVAL REQUIRED]"),
        "prompt_log={}",
        wrong_tty.prompt_log_str()
    );
    for word in expected_mismatch_challenge.split_whitespace() {
        assert!(
            !io.stdout_str().contains(word),
            "stdout leaked challenge word '{word}': {}",
            io.stdout_str()
        );
    }
    let diff_after_mismatch = mismatch_kernel.diff(
        &read_ctx(&scope),
        &ScopeChainRequest::single(scope.clone()),
        EpochMs(0),
    );
    assert!(matches!(
        diff_after_mismatch,
        Err(KernelError::ScopeNotFound(_))
    ));

    // 3. --pin with Interactive exact challenge -> exit 0, active + pinned + trusted,
    // stdout contains zero challenge words.
    const PASS_SEED: u64 = 0x7777_8888_9999;
    let expected_challenge = generate_challenge(&SimEntropy::new(PASS_SEED));
    let pass_kernel =
        open_sim_kernel_at(&dir.path().join("store.db"), SimClock::default(), PASS_SEED);
    let mut pass_tty = ScriptedTtyApproval::interactive(expected_challenge.clone());
    let (code, io) = run_cli(
        &pass_kernel,
        &launch,
        &[
            "mem",
            "--json",
            "save",
            "--scope",
            "repo:save",
            "--kind",
            "decision",
            "--title",
            "Always run migrations inside a single transaction",
            "--body",
            "Prevents split-brain schema upgrades on retries",
            "--pin",
        ],
        "",
        &mut pass_tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let receipt = parse_stdout_json(&io);
    assert_eq!(receipt["item"]["status"], "active");
    assert_eq!(receipt["item"]["pinned"], true);
    assert_eq!(receipt["item"]["trust_tier"], "trusted");
    assert!(
        pass_tty
            .prompt_log_str()
            .contains("[HUMAN APPROVAL REQUIRED]")
    );
    for word in expected_challenge.split_whitespace() {
        assert!(
            !io.stdout_str().contains(word),
            "stdout leaked challenge word '{word}': {}",
            io.stdout_str()
        );
    }

    // 4. Unpinned save with Unattended (bound session) -> exit 0, trust_tier == "provisional", status == "active".
    let (code, io) = run_cli(
        &pass_kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_unattended_save",
            "save",
            "--scope",
            "repo:save",
            "--kind",
            "fact",
            "--title",
            "Unattended unpinned fact",
            "--body",
            "Saved without controlling TTY",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let receipt = parse_stdout_json(&io);
    assert_eq!(receipt["item"]["trust_tier"], "provisional");
    assert_eq!(receipt["item"]["pinned"], false);
    assert_eq!(receipt["item"]["status"], "active");
}

#[test]
fn forget_dry_run_exit_2_yes_tty_challenge_and_purge() {
    let (dir, launch, kernel) = open_sim_kernel_with_seed(404);
    let db_path = dir.path().join("store.db");
    let scope = ensure_scope(&kernel, "repo:forget");

    let approval = HumanApproval::from_explicit_human(
        AuthorId::parse("local:human").unwrap(),
        "seed for forget test",
    )
    .unwrap();

    let item_hide = kernel
        .save_item(SaveItemRequest {
            ctx: read_ctx(&scope),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "Hide target uniqueTokenHideAlpha".to_owned(),
            body: "Body for hide test uniqueTokenHideAlpha".to_owned(),
            tags: "uniqueTokenHideAlpha".to_owned(),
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

    let canary = "CANARY_PHYSICAL_SCRUB_918273645";
    let item_purge = kernel
        .save_item(SaveItemRequest {
            ctx: read_ctx(&scope),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: format!("Purge target {canary}"),
            body: format!("Sensitive payload {canary} must be physically scrubbed"),
            tags: canary.to_owned(),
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

    // 1. Without --yes: exit 2, JSON dry_run: true, item still visible.
    let mut unattended = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            item_hide.item.id.as_str(),
            "--reason",
            "obsolete fact",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 2);
    let preview = parse_stdout_json(&io);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["target_id"], item_hide.item.id.as_str());

    let visible = kernel
        .search(SearchRequest {
            ctx: read_ctx(&scope),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "uniqueTokenHideAlpha".to_owned(),
            kind: None,
            limit: 5,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(visible.hits.len(), 1);

    // 2. With --yes + Unattended -> exit 3 (ERR_PRIVILEGE_VIOLATION).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            item_hide.item.id.as_str(),
            "--reason",
            "obsolete fact",
            "--yes",
        ],
        "",
        &mut unattended,
    );
    assert_eq!(code, 3);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_PRIVILEGE_VIOLATION");

    // 3. With --yes + matching Interactive challenge (Hide) -> exit 0, item hidden.
    const HIDE_SEED: u64 = 0x4444_1111;
    let hide_challenge = generate_challenge(&SimEntropy::new(HIDE_SEED));
    let hide_kernel = open_sim_kernel_at(&db_path, SimClock::default(), HIDE_SEED);
    let mut hide_tty = ScriptedTtyApproval::interactive(hide_challenge);
    let (code, io) = run_cli(
        &hide_kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            item_hide.item.id.as_str(),
            "--reason",
            "hide confirmed",
            "--yes",
        ],
        "",
        &mut hide_tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let hide_rec = parse_stdout_json(&io);
    assert_eq!(hide_rec["target_id"], item_hide.item.id.as_str());
    assert_eq!(hide_rec["mode"], "hide");

    let after_hide = hide_kernel
        .search(SearchRequest {
            ctx: read_ctx(&scope),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "uniqueTokenHideAlpha".to_owned(),
            kind: None,
            limit: 5,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert!(after_hide.hits.is_empty());
    drop(hide_kernel);
    drop(kernel);

    // 4. With --yes --purge + matching Interactive challenge -> exit 0, zero canary bytes
    // in raw store.db and store.db-wal.
    const PURGE_SEED: u64 = 0x5555_2222;
    let purge_challenge = generate_challenge(&SimEntropy::new(PURGE_SEED));
    let purge_kernel = open_sim_kernel_at(&db_path, SimClock::default(), PURGE_SEED);
    let mut purge_tty = ScriptedTtyApproval::interactive(purge_challenge);
    let (code, io) = run_cli(
        &purge_kernel,
        &launch,
        &[
            "mem",
            "--json",
            "forget",
            item_purge.item.id.as_str(),
            "--reason",
            "physical erasure",
            "--yes",
            "--purge",
        ],
        "",
        &mut purge_tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let purge_rec = parse_stdout_json(&io);
    assert_eq!(purge_rec["target_id"], item_purge.item.id.as_str());
    assert_eq!(purge_rec["mode"], "purge");
    drop(purge_kernel);

    let db_bytes = fs::read(&db_path).unwrap();
    assert!(
        !contains_subslice(&db_bytes, canary.as_bytes()),
        "canary bytes still present in store.db after --purge"
    );
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    if wal_path.exists() {
        let wal_bytes = fs::read(&wal_path).unwrap();
        assert!(
            !contains_subslice(&wal_bytes, canary.as_bytes()),
            "canary bytes still present in store.db-wal after --purge"
        );
    }
}

#[test]
fn trace_list_explain_stats_invalid_op_and_conflicting_flags() {
    let (_dir, launch, kernel) = open_sim_kernel_with_seed(505);
    let mut tty = ScriptedTtyApproval::interactive("");

    // Seed an item, run gate, and run search to generate save, gate, and query traces.
    let (save_code, save_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "save",
            "--scope",
            "repo:trace",
            "--kind",
            "anti_pattern",
            "--title",
            "Never retry verifyToken in src/auth/token.rs",
            "--body",
            "Causes upstream rate-limit cascade on verifyToken",
            "--tags",
            "verifyToken src/auth/token.rs",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_code, 0, "stderr={}", save_io.stderr_str());

    let (gate_code, gate_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "gate",
            "--scope",
            "repo:trace",
            "--files",
            "src/auth/token.rs",
        ],
        "Should I retry verifyToken in src/auth/token.rs when it times out?",
        &mut tty,
    );
    assert_eq!(gate_code, 0, "stderr={}", gate_io.stderr_str());
    let gate_json = parse_stdout_json(&gate_io);
    let gate_tid = gate_json["trace_id"].as_str().unwrap().to_owned();

    let (search_code, search_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "search",
            "verifyToken",
            "--scope",
            "repo:trace",
        ],
        "",
        &mut tty,
    );
    assert_eq!(search_code, 0, "stderr={}", search_io.stderr_str());

    // List all traces
    let (code, io) = run_cli(&kernel, &launch, &["mem", "--json", "trace"], "", &mut tty);
    assert_eq!(code, 0);
    let all_traces = parse_stdout_json(&io);
    let all_arr = all_traces.as_array().unwrap();
    assert!(
        all_arr.len() >= 3,
        "expected save+gate+query traces: {all_arr:?}"
    );

    // Filter --op gate
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--op", "gate"],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    let gate_traces = parse_stdout_json(&io);
    let gate_arr = gate_traces.as_array().unwrap();
    assert_eq!(gate_arr.len(), 1);
    assert_eq!(gate_arr[0]["op_kind"], "gate");
    assert_eq!(gate_arr[0]["trace_id"], gate_tid);

    // Filter --op search (search traces) and --op query (valid empty TraceOpKind)
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--op", "search"],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    let search_traces = parse_stdout_json(&io);
    let search_arr = search_traces.as_array().unwrap();
    assert_eq!(search_arr.len(), 1);
    assert_eq!(search_arr[0]["op_kind"], "search");

    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--op", "query"],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    let query_traces = parse_stdout_json(&io);
    assert!(query_traces.as_array().unwrap().is_empty());

    // --explain <tid> (JSON)
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--explain", &gate_tid],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    let explained = parse_stdout_json(&io);
    assert_eq!(explained["trace_id"], gate_tid);
    assert_eq!(explained["op_kind"], "gate");

    // --explain <tid> (text)
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "trace", "--explain", &gate_tid],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    assert!(io.stdout_str().contains("Trace:"));
    assert!(io.stdout_str().contains(&gate_tid));
    assert!(io.stdout_str().contains("Top candidates"));

    // --stats (JSON)
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--stats"],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    let stats_json = parse_stdout_json(&io);
    assert!(stats_json["total_traces"].as_u64().unwrap() >= 3);
    assert_eq!(stats_json["gate_total"], 1);

    // --stats (text)
    let (code, io) = run_cli(&kernel, &launch, &["mem", "trace", "--stats"], "", &mut tty);
    assert_eq!(code, 0);
    assert!(
        io.stdout_str()
            .contains("Debrief Kernel Observability Stats")
    );
    assert!(io.stdout_str().contains("Gate:"));

    // Invalid --op bogus -> exit 2
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--op", "bogus"],
        "",
        &mut tty,
    );
    assert_eq!(code, 2);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // Conflicting --explain <tid> --stats -> exit 2
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "trace", "--explain", &gate_tid, "--stats"],
        "",
        &mut tty,
    );
    assert_eq!(code, 2);
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");
}

#[test]
fn feedback_on_gate_vs_non_gate_trace() {
    let (_dir, launch, kernel) = open_sim_kernel_with_seed(606);
    let mut tty = ScriptedTtyApproval::interactive("");

    let (save_code, _) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "save",
            "--scope",
            "repo:fb",
            "--kind",
            "decision",
            "--title",
            "Use tokenBucketLimiter for burst protection",
            "--body",
            "Configure tokenBucketLimiter at 500 rps",
            "--tags",
            "tokenBucketLimiter",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_code, 0);

    // Produce a gate trace
    let (gate_code, gate_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "gate", "--scope", "repo:fb"],
        "How should we configure tokenBucketLimiter?",
        &mut tty,
    );
    assert_eq!(gate_code, 0);
    let gate_tid = parse_stdout_json(&gate_io)["trace_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Produce a search trace
    let (search_code, _) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "search",
            "tokenBucketLimiter",
            "--scope",
            "repo:fb",
        ],
        "",
        &mut tty,
    );
    assert_eq!(search_code, 0);
    let search_traces = kernel
        .list_traces_filtered(10, None, Some(TraceOpKind::Search))
        .unwrap();
    assert_eq!(search_traces.len(), 1);
    let search_tid = search_traces[0].trace_id.as_str().to_owned();

    // 1. Feedback on Gate trace -> affects_replay == true, stored feedback Helped.
    let (fb_gate_code, fb_gate_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "feedback", &gate_tid, "helped"],
        "",
        &mut tty,
    );
    assert_eq!(fb_gate_code, 0, "stderr={}", fb_gate_io.stderr_str());
    let fb_gate_json = parse_stdout_json(&fb_gate_io);
    assert_eq!(fb_gate_json["affects_replay"], true);
    assert_eq!(fb_gate_json["feedback"], "helped");
    assert_eq!(
        kernel
            .get_trace(&TraceId::parse(&gate_tid).unwrap())
            .unwrap()
            .feedback,
        Some(TraceFeedback::Helped)
    );

    // 2. Feedback on Search (non-gate) trace -> affects_replay == false (JSON), stored Hurt.
    let (fb_search_code, fb_search_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "feedback", &search_tid, "hurt"],
        "",
        &mut tty,
    );
    assert_eq!(fb_search_code, 0, "stderr={}", fb_search_io.stderr_str());
    let fb_search_json = parse_stdout_json(&fb_search_io);
    assert_eq!(fb_search_json["affects_replay"], false);
    assert_eq!(fb_search_json["feedback"], "hurt");
    assert_eq!(
        kernel
            .get_trace(&TraceId::parse(&search_tid).unwrap())
            .unwrap()
            .feedback,
        Some(TraceFeedback::Hurt)
    );

    // 3. Human output on non-gate trace includes replay note.
    let (fb_text_code, fb_text_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "feedback", &search_tid, "hurt"],
        "",
        &mut tty,
    );
    assert_eq!(fb_text_code, 0);
    assert!(
        fb_text_io.stdout_str().contains("mem replay")
            && fb_text_io.stdout_str().contains("'gate'"),
        "expected non-gate replay note, got: {}",
        fb_text_io.stdout_str()
    );
}

#[test]
fn diff_utf8_safe_parse_since_arg() {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = dir.path().join("store.db");
    let t0 = 1_765_000_000_000_i64;
    let kernel = open_sim_kernel_at(&db_path, SimClock::new(t0), 707);
    let launch = LaunchConfig::for_test(mem_home, db_path);
    let mut tty = ScriptedTtyApproval::interactive("");

    let (c1, io1) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_diff",
            "save",
            "--scope",
            "repo:diff",
            "--kind",
            "fact",
            "--title",
            "Older item before advance",
            "--body",
            "Created at t0",
        ],
        "",
        &mut tty,
    );
    assert_eq!(c1, 0);
    let _item1_id = parse_stdout_json(&io1)["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Advance SimClock by 20 minutes.
    kernel.clock().advance_ms(20 * 60_000);
    let t1 = t0 + 20 * 60_000;

    let (c2, io2) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_diff",
            "save",
            "--scope",
            "repo:diff",
            "--kind",
            "fact",
            "--title",
            "Newer item after advance",
            "--body",
            "Created at t1",
        ],
        "",
        &mut tty,
    );
    assert_eq!(c2, 0);
    let item2_id = parse_stdout_json(&io2)["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // --since 10m should include only item2.
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "diff",
            "--scope",
            "repo:diff",
            "--since",
            "10m",
        ],
        "",
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let diff_10m = parse_stdout_json(&io);
    assert_eq!(diff_10m["since_ms"], t1 - 10 * 60_000);
    let items_10m = diff_10m["items"].as_array().unwrap();
    assert_eq!(items_10m.len(), 1);
    assert_eq!(items_10m[0]["id"], item2_id);

    // --since <t0> should include both items.
    let t0_str = t0.to_string();
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "diff",
            "--scope",
            "repo:diff",
            "--since",
            &t0_str,
        ],
        "",
        &mut tty,
    );
    assert_eq!(code, 0);
    let diff_all = parse_stdout_json(&io);
    assert_eq!(diff_all["since_ms"], t0);
    assert_eq!(diff_all["items"].as_array().unwrap().len(), 2);

    // Multi-byte UTF-8 and invalid durations must fail cleanly with exit 2 without panicking.
    for bad in ["5µ", "10秒", "-5m", ""] {
        let since_flag = format!("--since={bad}");
        let (code, io) = run_cli(
            &kernel,
            &launch,
            &["mem", "--json", "diff", "--scope", "repo:diff", &since_flag],
            "",
            &mut tty,
        );
        assert_eq!(code, 2, "expected exit 2 for --since={bad:?}");
        assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");
    }
}

#[test]
fn launch_config_unified_env_precedence_and_mcp_requirements() {
    let mut env_map = BTreeMap::new();
    env_map.insert("HOME", "/Users/tester");
    env_map.insert("MEM_HOME", "/tmp/custom_mem_home");
    env_map.insert("MEM_DB_PATH", "/tmp/env_override.db");
    env_map.insert("MEM_AUTHOR", "env:author");
    env_map.insert("MEM_SESSION_ID", "env_sess_1");
    env_map.insert("MEM_SCOPE", "repo:primary");
    env_map.insert("MEM_EXTRA_ROOTS", "org:eng, user:alice");
    env_map.insert("MEM_PARENT_SCOPE", "org:parent");
    env_map.insert("MEM_WORKSPACE_ROOT", "/workspace/from_env");
    env_map.insert("MEM_MODEL_ID", "claude-sonnet-4");
    env_map.insert("MEM_HARNESS_PID", "4242");
    env_map.insert("MEM_DEBUG", "1");

    let lookup = |k: &str| env_map.get(k).map(|s| (*s).to_owned());

    // 1. CLI flags beat env vars.
    let cli_overrides = CliOverrides {
        db: Some(PathBuf::from("/tmp/flag_override.db")),
        author: Some("flag:author".to_owned()),
        session: Some("flag_sess_9".to_owned()),
        workspace_root: Some("/workspace/from_flag".to_owned()),
    };
    let cfg_flag = LaunchConfig::from_lookup(
        &cli_overrides,
        Some(Path::new("/workspace/from_cwd")),
        Some(1111),
        lookup,
    )
    .unwrap();
    assert_eq!(cfg_flag.mem_home, PathBuf::from("/tmp/custom_mem_home"));
    assert_eq!(cfg_flag.db_path, PathBuf::from("/tmp/flag_override.db"));
    assert_eq!(
        cfg_flag.explicit_author.as_ref().map(AuthorId::as_str),
        Some("flag:author")
    );
    assert_eq!(
        cfg_flag.session_id.as_ref().map(SessionId::as_str),
        Some("flag_sess_9")
    );
    assert_eq!(
        cfg_flag.workspace_root.as_ref().map(WorkspaceRoot::as_str),
        Some("/workspace/from_flag")
    );
    assert_eq!(
        cfg_flag.env_scope.as_ref().map(ScopeId::as_str),
        Some("repo:primary")
    );
    assert_eq!(
        cfg_flag
            .env_extra_roots
            .iter()
            .map(ScopeId::as_str)
            .collect::<Vec<_>>(),
        vec!["org:eng", "user:alice"]
    );
    assert_eq!(
        cfg_flag.parent_scope.as_ref().map(ScopeId::as_str),
        Some("org:parent")
    );
    assert_eq!(cfg_flag.harness_pid, Some(4242));
    assert!(cfg_flag.debug);

    // Model override beats MEM_MODEL_ID in kernel_config.
    assert_eq!(
        cfg_flag.kernel_config(None).default_model_id,
        "claude-sonnet-4"
    );
    assert_eq!(
        cfg_flag
            .kernel_config(Some("claude-opus-5-5"))
            .default_model_id,
        "claude-opus-5-5"
    );

    // 2. Env beats defaults when flags are omitted.
    let cfg_env = LaunchConfig::from_lookup(
        &CliOverrides::default(),
        Some(Path::new("/workspace/from_cwd")),
        Some(1111),
        lookup,
    )
    .unwrap();
    assert_eq!(cfg_env.db_path, PathBuf::from("/tmp/env_override.db"));
    assert_eq!(
        cfg_env.explicit_author.as_ref().map(AuthorId::as_str),
        Some("env:author")
    );
    assert_eq!(
        cfg_env.workspace_root.as_ref().map(WorkspaceRoot::as_str),
        Some("/workspace/from_env")
    );

    // 3. Default $MEM_HOME/store.db and cwd fallback when DB/workspace env vars are unset.
    let mut minimal_env = BTreeMap::new();
    minimal_env.insert("MEM_HOME", "/tmp/default_mem_home");
    let cfg_default = LaunchConfig::from_lookup(
        &CliOverrides::default(),
        Some(Path::new("/workspace/from_cwd")),
        Some(7777),
        |k| minimal_env.get(k).map(|s| (*s).to_owned()),
    )
    .unwrap();
    assert_eq!(
        cfg_default.db_path,
        PathBuf::from("/tmp/default_mem_home/store.db")
    );
    assert_eq!(
        cfg_default
            .workspace_root
            .as_ref()
            .map(WorkspaceRoot::as_str),
        Some("/workspace/from_cwd")
    );
    assert_eq!(cfg_default.harness_pid, Some(7777));
    assert!(!cfg_default.debug);

    // 4. build_mcp_context() fails with ERR_INVALID_INPUT if MEM_AUTHOR or MEM_SCOPE is missing.
    let mut missing_author_cfg = cfg_env.clone();
    missing_author_cfg.explicit_author = None;
    let err_author = missing_author_cfg.build_mcp_context().unwrap_err();
    assert!(matches!(err_author, KernelError::InvalidInput(_)));
    assert_eq!(err_author.wire_code(), "ERR_INVALID_INPUT");

    let mut missing_scope_cfg = cfg_env.clone();
    missing_scope_cfg.env_scope = None;
    let err_scope = missing_scope_cfg.build_mcp_context().unwrap_err();
    assert!(matches!(err_scope, KernelError::InvalidInput(_)));
    assert_eq!(err_scope.wire_code(), "ERR_INVALID_INPUT");

    // When both are set, build_mcp_context succeeds with channel forced to mcp-tool.
    let mcp_ctx = cfg_env.build_mcp_context().unwrap();
    assert_eq!(mcp_ctx.channel.as_str(), "mcp-tool");
    assert_eq!(mcp_ctx.author_id.as_str(), "env:author");
    assert_eq!(mcp_ctx.binding.primary.as_str(), "repo:primary");
    assert_eq!(mcp_ctx.binding.extra_roots.len(), 2);
}

#[test]
fn mcp_command_serves_stdio_through_generic_kernel() {
    let (_dir, mut launch, kernel) = open_sim_kernel_with_seed(808);
    launch.explicit_author = Some(AuthorId::parse("alice:agent").unwrap());
    launch.env_scope = Some(ScopeId::parse("repo:mcp_cli").unwrap());
    launch.session_id = Some(SessionId::parse("sess_mcp_cli").unwrap());

    let frames = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    ]
    .join("\n")
        + "\n";

    let mut tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(&kernel, &launch, &["mem", "mcp"], &frames, &mut tty);
    assert_eq!(code, 0);
    assert!(
        io.stderr_str().is_empty(),
        "expected empty stderr for MCP stdio, got: {}",
        io.stderr_str()
    );

    let out_lines: Vec<&str> = io.stdout_str().lines().collect();
    assert_eq!(out_lines.len(), 2, "stdout={}", io.stdout_str());

    let init_resp: Value = serde_json::from_str(out_lines[0]).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "debrief-kernel-mcp"
    );

    let list_resp: Value = serde_json::from_str(out_lines[1]).unwrap();
    assert_eq!(list_resp["id"], 2);
    let tool_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["memory_search", "memory_slice", "memory_save"]
    );
}
