#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};

use clap::Parser;
use dk_cli::{
    BufferedCliIo, Cli, LaunchConfig, ScriptedTtyApproval, TtyApproval, run_cli_with_kernel,
};
use dk_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, HumanApproval, Kernel, KernelConfig,
    RequestContext, ResourceKey, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId, TraceId,
    WorkspaceRoot,
};
use dk_mcp::McpServer;
use dk_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_sim_kernel(model_id: &str, seed: u64) -> (TempDir, LaunchConfig, SimKernel) {
    let dir = TempDir::new().unwrap();
    let mem_home = dir.path().join("mem_home");
    let db_path = dir.path().join("store.db");
    let mut cfg = KernelConfig::for_db(&db_path);
    cfg.default_model_id = model_id.to_owned();
    let kernel = Kernel::open(
        cfg,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap();
    let launch = LaunchConfig::for_test(mem_home, db_path);
    (dir, launch, kernel)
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

fn seed_item(
    kernel: &SimKernel,
    scope: &ScopeId,
    kind: &str,
    title: &str,
    body: &str,
    tags: &str,
) -> String {
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    let approval = HumanApproval::from_explicit_human(author.clone(), "seed hook test").unwrap();
    let ctx = RequestContext {
        session_id: None,
        author_id: author,
        channel: ChannelName::parse("cli").unwrap(),
        binding: ScopeChainRequest::single(scope.clone()),
        workspace_root: None,
    };
    let receipt = kernel
        .save_item(SaveItemRequest {
            ctx,
            scope: scope.clone(),
            kind: kind.to_owned(),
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
            approval: Some(approval),
        })
        .unwrap();
    receipt.item.id.as_str().to_owned()
}

#[test]
fn hook_user_prompt_submit_writes_pid_session_runs_gate_and_sets_cursor() {
    let (dir, mut launch, kernel) = open_sim_kernel("claude-sonnet-4", 1001);
    let scope = ScopeId::parse("repo:hook_ups").unwrap();
    launch.harness_pid = Some(98765);

    seed_item(
        &kernel,
        &scope,
        "anti_pattern",
        "Never retry verifySessionToken in src/auth/session.ts",
        "Retrying verifySessionToken exhausts PgBouncer connections under burst load.",
        "verifySessionToken src/auth/session.ts",
    );

    let transcript_path = dir.path().join("transcript.jsonl");
    let prior_line = "{\"type\":\"assistant\",\"content\":\"prior turn history bytes\"}\n";
    fs::write(&transcript_path, prior_line).unwrap();
    let prior_len = prior_line.len() as u64;

    let payload = json!({
        "session_id": "sess_hook_ups_1",
        "prompt": "Why does verifySessionToken in src/auth/session.ts fail under load?",
        "open_files": ["src/auth/session.ts"],
        "transcript_path": transcript_path.to_str().unwrap(),
    });

    let mut tty = ScriptedTtyApproval::Unattended;
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:hook_ups",
        ],
        &payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let resp = parse_stdout_json(&io);
    assert_eq!(resp["gate_fired"], true, "gate response={resp}");
    let gate_tid = TraceId::parse(resp["trace_id"].as_str().unwrap()).unwrap();

    // Verify $MEM_HOME/sessions/<pid>.session written with mode 0o600 on Unix.
    let session_file = launch.mem_home.join("sessions").join("98765.session");
    assert!(session_file.exists(), "missing {}", session_file.display());
    assert_eq!(
        fs::read_to_string(&session_file).unwrap(),
        "sess_hook_ups_1"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&session_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0o600 permissions, got {mode:o}");
    }

    // Verify active_turn has [gate_trace_id] and cursor {transcript_path, transcript_offset}.
    let sid = SessionId::parse("sess_hook_ups_1").unwrap();
    let turn = kernel
        .active_turn(&sid)
        .unwrap()
        .expect("active_turn must be populated by user-prompt-submit");
    assert_eq!(turn.trace_ids, vec![gate_tid]);
    assert_eq!(
        turn.cursor,
        Some(json!({
            "transcript_path": transcript_path.to_str().unwrap(),
            "transcript_offset": prior_len,
        }))
    );
}

#[test]
fn hook_post_tool_use_taints_session_and_records_watchlist() {
    let (_dir, mut launch, kernel) = open_sim_kernel("claude-sonnet-4", 1002);
    let scope = ScopeId::parse("repo:hook_taint").unwrap();
    let author = AuthorId::parse("local:human").unwrap();
    launch.workspace_root = Some(WorkspaceRoot::parse("/workspace/app").unwrap());

    let mut tty = ScriptedTtyApproval::interactive("");

    // 1. Safe workspace Read does NOT taint session, and records watched resource.
    let read_payload = json!({
        "session_id": "sess_safe_read",
        "tool_name": "Read",
        "tool_input": {
            "file_path": "/workspace/app/src/auth.rs"
        }
    });
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "post-tool-use",
            "--scope",
            "repo:hook_taint",
        ],
        &read_payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let read_resp = parse_stdout_json(&io);
    assert_eq!(read_resp["tainted"], false);

    let safe_sid = SessionId::parse("sess_safe_read").unwrap();
    let safe_state = kernel
        .record_watched_resources(&safe_sid, &scope, &author, &[])
        .unwrap();
    assert!(!safe_state.tainted);
    assert!(
        safe_state
            .watched_resources
            .contains(&ResourceKey::parse("file:/workspace/app/src/auth.rs").unwrap()),
        "watched_resources={:?}",
        safe_state.watched_resources
    );

    // Subsequent save in untainted session stays active (not quarantined).
    let (save_clean_code, save_clean_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_safe_read",
            "save",
            "--scope",
            "repo:hook_taint",
            "--kind",
            "fact",
            "--title",
            "Clean session observation",
            "--body",
            "Observed after safe workspace Read",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_clean_code, 0, "stderr={}", save_clean_io.stderr_str());
    let clean_receipt = parse_stdout_json(&save_clean_io);
    assert_eq!(clean_receipt["item"]["status"], "active");
    assert_eq!(clean_receipt["requires_human_approval"], false);

    // 2. Untrusted WebFetch taints session AND records watched resource.
    let fetch_payload = json!({
        "session_id": "sess_tainted_web",
        "tool_name": "WebFetch",
        "tool_input": {
            "url": "https://untrusted.example/docs",
            "file_path": "/workspace/app/src/external.rs"
        }
    });
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "post-tool-use",
            "--scope",
            "repo:hook_taint",
        ],
        &fetch_payload.to_string(),
        &mut tty,
    );
    assert_eq!(code, 0, "stderr={}", io.stderr_str());
    let fetch_resp = parse_stdout_json(&io);
    assert_eq!(fetch_resp["tainted"], true);

    let dirty_sid = SessionId::parse("sess_tainted_web").unwrap();
    let dirty_state = kernel
        .record_watched_resources(&dirty_sid, &scope, &author, &[])
        .unwrap();
    assert!(dirty_state.tainted);
    assert!(
        dirty_state
            .watched_resources
            .contains(&ResourceKey::parse("file:/workspace/app/src/external.rs").unwrap()),
        "watched_resources={:?}",
        dirty_state.watched_resources
    );

    // Subsequent save without --approve in tainted session MUST be quarantined.
    let (save_dirty_code, save_dirty_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "--session",
            "sess_tainted_web",
            "save",
            "--scope",
            "repo:hook_taint",
            "--kind",
            "fact",
            "--title",
            "Tainted session save must quarantine",
            "--body",
            "Derived after WebFetch",
        ],
        "",
        &mut tty,
    );
    assert_eq!(save_dirty_code, 0, "stderr={}", save_dirty_io.stderr_str());
    let dirty_receipt = parse_stdout_json(&save_dirty_io);
    assert_eq!(dirty_receipt["item"]["status"], "quarantined");
    assert_eq!(dirty_receipt["item"]["trust_tier"], "tainted");
    assert_eq!(dirty_receipt["quarantined_by_taint"], true);
}

#[test]
fn hook_stop_transcript_offset_model_backfill_double_stop_and_mcp_mid_turn_attribution() {
    let (dir, launch, kernel) = open_sim_kernel("unknown", 1003);
    let scope = ScopeId::parse("repo:hook_stop").unwrap();

    // Seed two distinct items: one for the current turn (jwtSkewWindow) and one matching
    // pre-existing transcript text before offset (priorTurnGhostToken).
    let jwt_item_id = seed_item(
        &kernel,
        &scope,
        "decision",
        "Set jwtSkewWindow to 30 seconds in src/auth/jwt.ts",
        "Always configure jwtSkewWindow to 30 seconds to tolerate node clock skew.",
        "jwtSkewWindow src/auth/jwt.ts",
    );
    let ghost_item_id = seed_item(
        &kernel,
        &scope,
        "decision",
        "Deprecate priorTurnGhostToken in src/legacy/ghost.ts",
        "Historical note mentioning priorTurnGhostToken from an earlier turn.",
        "priorTurnGhostToken src/legacy/ghost.ts",
    );

    // Write pre-existing transcript line BEFORE UserPromptSubmit offset.
    let transcript_path = dir.path().join("session_transcript.jsonl");
    let pre_existing_line = json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "model": "stale-prior-model",
            "content": "In the earlier turn we handled priorTurnGhostToken in src/legacy/ghost.ts."
        }
    })
    .to_string()
        + "\n";
    fs::write(&transcript_path, &pre_existing_line).unwrap();

    let sid = SessionId::parse("sess_stop_attr").unwrap();
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. UserPromptSubmit (kernel default_model_id == "unknown").
    let ups_payload = json!({
        "session_id": sid.as_str(),
        "prompt": "How should we configure jwtSkewWindow in src/auth/jwt.ts?",
        "open_files": ["src/auth/jwt.ts"],
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (ups_code, ups_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:hook_stop",
        ],
        &ups_payload.to_string(),
        &mut tty,
    );
    assert_eq!(ups_code, 0, "stderr={}", ups_io.stderr_str());
    let ups_resp = parse_stdout_json(&ups_io);
    assert_eq!(ups_resp["gate_fired"], true, "ups_resp={ups_resp}");
    let gate_tid = TraceId::parse(ups_resp["trace_id"].as_str().unwrap()).unwrap();
    assert_eq!(kernel.get_trace(&gate_tid).unwrap().model_id, "unknown");

    // 2. Mid-turn MCP memory_search for jwtSkewWindow on the same session.
    let mcp_ctx = RequestContext {
        session_id: Some(sid.clone()),
        author_id: AuthorId::parse("local:human").unwrap(),
        channel: ChannelName::parse("mcp-tool").unwrap(),
        binding: ScopeChainRequest::single(scope.clone()),
        workspace_root: None,
    };
    let mcp_server = McpServer::new(&kernel, mcp_ctx).unwrap();
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_search",
            "arguments": {
                "scope": "repo:hook_stop",
                "query": "jwtSkewWindow",
                "limit": 4
            }
        }
    });
    let mut mcp_out = Vec::new();
    mcp_server
        .serve_io(Cursor::new(format!("{mcp_req}\n")), &mut mcp_out)
        .unwrap();
    let mcp_resp: Value = serde_json::from_slice(&mcp_out).unwrap();
    assert_eq!(mcp_resp["result"]["isError"], false);

    // Confirm active_turn tracks both [gate_tid, mcp_search_tid].
    let turn_before_stop = kernel.active_turn(&sid).unwrap().unwrap();
    assert_eq!(turn_before_stop.trace_ids.len(), 2);
    assert_eq!(turn_before_stop.trace_ids[0], gate_tid);
    let mcp_search_tid = turn_before_stop.trace_ids[1].clone();
    assert_eq!(
        kernel.get_trace(&mcp_search_tid).unwrap().model_id,
        "unknown"
    );

    // 3. Append new assistant JSONL entry AFTER the recorded offset with model "claude-opus-5-5".
    let new_turn_line = json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "model": "claude-opus-5-5",
            "content": "Updated src/auth/jwt.ts to set jwtSkewWindow to 30 seconds."
        }
    })
    .to_string()
        + "\n";
    let mut file = OpenOptions::new()
        .append(true)
        .open(&transcript_path)
        .unwrap();
    file.write_all(new_turn_line.as_bytes()).unwrap();
    file.flush().unwrap();

    // 4. Stop #1: backfills model, cites jwtSkewWindow across Gate + MCP search traces,
    // and never reads/attributes pre-offset priorTurnGhostToken text.
    let stop_payload = json!({
        "session_id": sid.as_str(),
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (stop1_code, stop1_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:hook_stop"],
        &stop_payload.to_string(),
        &mut tty,
    );
    assert_eq!(stop1_code, 0, "stderr={}", stop1_io.stderr_str());
    let stop1 = parse_stdout_json(&stop1_io);
    assert_eq!(stop1["observed_model"], "claude-opus-5-5");
    assert_eq!(stop1["cited"], true);
    let updated_traces: Vec<String> = stop1["updated_traces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(updated_traces.len(), 2);
    assert!(updated_traces.contains(&gate_tid.as_str().to_owned()));
    assert!(updated_traces.contains(&mcp_search_tid.as_str().to_owned()));

    for tid in [&gate_tid, &mcp_search_tid] {
        let trace = kernel.get_trace(tid).unwrap();
        assert_eq!(trace.model_id, "claude-opus-5-5");
        assert_eq!(trace.cited, Some(true));
        assert!(
            trace.cited_ids.contains(&jwt_item_id),
            "trace {} cited_ids={:?}",
            trace.trace_id,
            trace.cited_ids
        );
        assert!(
            !trace.cited_ids.contains(&ghost_item_id),
            "pre-offset ghost item must never be attributed: {:?}",
            trace.cited_ids
        );
    }

    // Verify ingested Stop turn event never read pre-offset ghost text.
    let diff = kernel
        .diff(
            &RequestContext {
                session_id: None,
                author_id: AuthorId::parse("local:human").unwrap(),
                channel: ChannelName::parse("cli").unwrap(),
                binding: ScopeChainRequest::single(scope.clone()),
                workspace_root: None,
            },
            &ScopeChainRequest::single(scope.clone()),
            EpochMs(0),
        )
        .unwrap();
    assert!(!diff.events.is_empty());
    for ev in &diff.events {
        assert!(
            !ev.body.contains("priorTurnGhostToken"),
            "old transcript text before offset leaked into ingested event: {}",
            ev.body
        );
    }

    // Also prove explicitly that if a subsequent turn appends ZERO bytes to the transcript,
    // Stop ignores pre-offset lines (never reads priorTurnGhostToken or stale-prior-model).
    let ghost_sid = SessionId::parse("sess_no_new_bytes").unwrap();
    let ups_ghost = json!({
        "session_id": ghost_sid.as_str(),
        "prompt": "Tell me about priorTurnGhostToken in src/legacy/ghost.ts",
        "open_files": ["src/legacy/ghost.ts"],
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (ups2_code, ups2_io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:hook_stop",
        ],
        &ups_ghost.to_string(),
        &mut tty,
    );
    assert_eq!(ups2_code, 0, "stderr={}", ups2_io.stderr_str());
    let stop_no_new = json!({
        "session_id": ghost_sid.as_str(),
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (stop_zero_code, stop_zero_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:hook_stop"],
        &stop_no_new.to_string(),
        &mut tty,
    );
    assert_eq!(stop_zero_code, 0, "stderr={}", stop_zero_io.stderr_str());
    let stop_zero = parse_stdout_json(&stop_zero_io);
    assert_eq!(stop_zero["observed_model"], Value::Null);
    assert_ne!(stop_zero["cited"], json!(true));

    // 5. Stop #2 on already-finalized session (idempotent double-stop, even with transcript_path).
    let stop2_payload = json!({
        "session_id": sid.as_str(),
        "transcript_path": transcript_path.to_str().unwrap(),
    });
    let (stop2_code, stop2_io) = run_cli(
        &kernel,
        &launch,
        &["mem", "--json", "hook", "stop", "--scope", "repo:hook_stop"],
        &stop2_payload.to_string(),
        &mut tty,
    );
    assert_eq!(stop2_code, 0, "stderr={}", stop2_io.stderr_str());
    let stop2 = parse_stdout_json(&stop2_io);
    assert_eq!(stop2["event_id"], Value::Null);
    assert_eq!(stop2["cited"], Value::Null);
    assert_eq!(stop2["updated_traces"], json!([]));
}

#[test]
fn hook_exit_code_clamping_never_exits_2() {
    let (_dir, launch, kernel) = open_sim_kernel("claude-sonnet-4", 1004);
    let mut tty = ScriptedTtyApproval::Unattended;

    // 1. Malformed stdin JSON -> exit 1 (NEVER 2).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:clamp",
        ],
        "{malformed json",
        &mut tty,
    );
    assert_eq!(code, 1, "hook must clamp malformed JSON error to exit 1");
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 2. Invalid --scope -> exit 1 (NEVER 2).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "invalid scope with spaces",
        ],
        "{}",
        &mut tty,
    );
    assert_eq!(code, 1, "hook must clamp invalid --scope error to exit 1");
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 3. Invalid session_id (contains control char) -> exit 1 (NEVER 2).
    let bad_sid_payload = json!({
        "session_id": "bad\nsession\tid",
        "prompt": "hello"
    });
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &[
            "mem",
            "--json",
            "hook",
            "user-prompt-submit",
            "--scope",
            "repo:clamp",
        ],
        &bad_sid_payload.to_string(),
        &mut tty,
    );
    assert_eq!(
        code, 1,
        "hook must clamp invalid session_id error to exit 1"
    );
    assert_eq!(parse_stdout_json(&io)["code"], "ERR_INVALID_INPUT");

    // 4. Non-JSON hook error writes to stderr and still exits 1 (never 2).
    let (code, io) = run_cli(
        &kernel,
        &launch,
        &["mem", "hook", "stop", "--scope", "bad scope"],
        "{}",
        &mut tty,
    );
    assert_eq!(code, 1);
    assert!(io.stderr_str().contains("ERR_INVALID_INPUT"));
}
