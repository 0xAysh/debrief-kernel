# 09 — Vertical-Slice Execution Plan (`VS-01`..`VS-05` + Post-v1 `VS-06`)

This file replaces the old horizontal layer-by-layer build with **5 end-to-end vertical slices (`VS-01`..`VS-05`)** plus **1 deferred Post-v1 slice (`VS-06`)**. Every slice ships a working, runnable, test-gated vertical capability so the core product bet—does the `<50 ms` proactive `Gate` help more than it hurts, and does `Zone 1` stay cache-stable in real daily use—is dogfooded and calibrated early instead of last.

---

## Rules That Apply to Every Slice

- **Reading**: Every slice reads [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), and [01](01-CONTRACTS.md), plus its own **Required Reading** list.
- **Decisions locked**: `OPEN-01`..`OPEN-04` and `OPEN-06` are accepted and recorded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), and `00`–`08`. Only `OPEN-05` remains conditional on empirical benchmarking of `Fixture 6` against embedded SQLite WAL in `VS-04`.
- **Self-contained checks**: Every slice's Verification Commands and Completion Criteria test ONLY code and suites owned by that slice or earlier slices.
- **Frozen contracts**: `crates/dk-core/src/types.rs`, `error.rs`, and `schema.sql` are frozen in `VS-01` (`CON-02`, `CON-06a`). Later slices that need a schema or contract change update [01-CONTRACTS.md](01-CONTRACTS.md) first.
- **No dead code**: `VS-01` declares only the modules implemented in `VS-01`; later slices add their own modules cleanly so `dead_code = "deny"` (`ENG-02`) stays green without unused stubs.

---

## Vertical-Slice Execution Order

```text
VS-01 (Dogfoodable Walking Skeleton: Ingest, FTS5, Gate, Zone 1, Replay, CLI, Hook & Core MCP [3 tools])
  │   ──► Dogfood for 1–2 weeks across any MCP-capable harness to collect real `traces` & L1 `Items`
  ▼
VS-02 (Per-Worktree Anchors, Cross-Model Resume, MCP Resume/Verify [5 tools] & Connectors)
  ▼
VS-03 (Trust Policy, Monotonic Session Taint, Low-Friction Governance & Approvals)
  ▼
VS-04 (Claims, MCP Claim [6/6 v1 tools], Collision Watchlist, Embedded WAL Benchmark & Optional memd)
  ▼
VS-05 (Full ReferenceOracle, Seeded DST, Fuzz, Mutation & Real-Trace Calibration)
  │
  ▼ (Post-v1 — Deferred)
VS-06 (Raw LLM SQL `memory_query` Authorizer Sandbox & OS-Level Human Confirmation)
```

---

## `VS-01` — Dogfoodable Walking Skeleton (End-to-End MVP + Core MCP)

- **Depends on**: None (starts immediately)
- **Goal**: Ship a real, usable `mem` binary + `mem mcp` stdio server (3 core tools) + `claude-code-hook.sh` so **any MCP-capable agent** can connect, actively save/search/slice memories, and collect real `traces` during 1–2 weeks of dogfooding.
- **Required Reading**:
  - [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) (`STO-01`..`STO-09`, `SBX-01`, `SBX-05`)
  - [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) (`ING-01`..`ING-06`, `TNT-03`..`TNT-05` Case B)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-01`..`SRC-04`, `GAT-01`..`GAT-03`, `ZON-01`, `ZON-02`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`TRC-01`..`TRC-04`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`MCP-01`..`MCP-05`, `CLI-03`..`CLI-05`, `CNN-01`)
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-01`, `ENG-02`, `ENG-04`, `ENG-05`)
- **Requirements Covered**: `CON-01`..`CON-06a`, `CON-07`, `CON-08` (3 core tools: `memory_search`, `memory_slice`, `memory_save`), `CON-10`..`CON-13`, `STO-01`..`STO-06`, `STO-08`, `STO-09` (`Hide` + `--purge`), `SBX-01` (v1 read views), `SBX-05`, `ING-01`..`ING-06`, `SRC-01`..`SRC-04`, `GAT-01`..`GAT-03`, `ZON-01`, `ZON-02` (pull-verified `zone1_pinned_ids_json`), `TRC-01`..`TRC-04` (incl. `cited_ids_json`), `MCP-01`..`MCP-05` (`OPEN-06`), `CLI-03`..`CLI-05`, `CNN-01`, `ENG-01`, `ENG-02`, `ENG-04`, `ENG-05`, `P1`..`P7`, `RT-25`, `RT-26`, `RT-29`, `RT-30`
- **Owned Paths**:
  - `Cargo.toml`, `clippy.toml`, `Makefile`, `.cargo/config.toml`, `vendor/`, `ast-grep/rules/*.yml`
  - `crates/dk-core/{Cargo.toml,src/lib.rs,src/brand.rs,src/types.rs,src/error.rs,src/seams.rs,src/os_adapters.rs,src/schema.sql,src/invariants.rs,src/sandbox.rs,src/kernel.rs,src/scopes.rs,src/tombstones.rs,src/doctor.rs,src/sanitize.rs,src/tokenizer.rs,src/ingest.rs,src/items.rs,src/search.rs,src/slice.rs,src/zones.rs,src/gate.rs,src/traces.rs,src/replay.rs,src/diff.rs}`
  - `crates/dk-mcp/{Cargo.toml,src/lib.rs,src/server.rs,src/tools.rs,tests/mcp_surface.rs}`
  - `crates/dk-cli/{Cargo.toml,src/main.rs,src/commands.rs,src/hooks.rs,src/mcp.rs}`
  - `crates/dk-testkit/{Cargo.toml,src/lib.rs,src/sim_clock.rs,src/sim_fs.rs,src/sim_entropy.rs,src/oracle.rs}` (base `ReferenceOracle` for scopes, events, items, tombstones)
  - `crates/dk-core/tests/{storage_and_tombstones.rs,ingest_and_tokenizer.rs,search_gate_zones.rs,replay_and_pin_invalidation.rs}`
  - `examples/hooks/claude-code-hook.sh`
- **Verification Commands**:
  - `make check-fast` (`cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked --offline -- -D warnings && cargo test --workspace --lib --tests --locked --offline -- --skip slow_`)
  - `cargo test -p dk-mcp --locked --offline`
  - `cargo tree -p dk-core` (assert zero `tokio`/`reqwest`/`hyper`/`axum`/outer-crate deps)
  - Smoke test `mem` binary end-to-end with `examples/hooks/claude-code-hook.sh` and `mem mcp` JSON-RPC stdio
- **Exhaustive Completion Criteria**:
  - Workspace compiles cleanly with `unsafe_code = "forbid"`, `dead_code = "deny"`, `clippy::unwrap_used/expect_used/panic = "deny"` in non-test library code, and `clippy.toml` seam bans outside `os_adapters.rs`.
  - Both `Os*` (`OsClock`, `OsWorkspaceFs`, `OsEntropy`) and `Sim*` (`SimClock`, `SimWorkspaceFs`, `SimEntropy`) adapters exist from `VS-01`, so every core test runs deterministically with zero forward dependencies.
  - `Kernel::open` applies connection PRAGMAs (`journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`) outside any transaction, verifies read-back (`STO-01`), and runs `store.sql` (`CON-02`) inside one `BEGIN IMMEDIATE` transaction (`user_version = 1`).
  - `SandboxedReadHandle` enforces `SQLITE_OPEN_READONLY`, `SQLITE_LIMIT_LENGTH = 1 MiB`, per-request `_ctx_scopes`, `scoped_events`/`scoped_items` views (with `OPEN-04` tombstoned-active-successor shadowing), `PRAGMA query_only = ON`, and single-use lifecycle (`SBX-05`).
  - `IngestPipeline` enforces `ING-01`..`ING-06`: echo stripping, narrow secret redaction (`P2` + `P2b`), `<= 65,536`-byte `raw` truncation, golden-vector code tokenizer (`>= 30` vectors), `external_ref` dedup + `content_mismatch` + tombstone immunity, monotonic `lamport_ts`.
  - `save_item` supports clean writes, `supersedes_id` cycle guard, `<2 ms` `similar_active`, and Case B blast-radius gating (unapproved `pinned = 1` or `rule`/`principle` on `protected = 1` scopes enters `Quarantine` with `requires_human_approval = true` so MCP can never self-pin); `forget` supports both `ForgetMode::Hide` and `ForgetMode::Purge` (`ADR-0007`: payload scrub, FTS5 delete + optimize, `secure_delete`, `wal_checkpoint(TRUNCATE)`, `purged` audit Event).
  - 4-slot weighted FTS5 `search` (`P3`, `P4`, `P7`), `slice_events`, `<50 ms` `run_gate` (same-session Event exclusion, `Origin Root` dedup, lexical MMR), and `compile_zone1` (`<= 800` tok cap `P5`, byte-determinism `P6`, `scope_chain_hash` passing `RT-26`, pull-verified `zone1_pinned_ids_json` invalidation passing `RT-29`).
  - `traces` records `emitted_ids_json` and `candidates_json` + pairwise Jaccard matrix; `Kernel::record_turn_outcome(trace_id, assistant_text)` records `cited` + `cited_ids_json` inside `dk-core`; `replay_traces` checks all 4 `TRC-03` conditions including cited-ID retention (`RT-30`).
  - `mem mcp` (`dk-mcp`) exposes the 3 core tools (`memory_search`, `memory_slice`, `memory_save`) over JSON-RPC 2.0 stdio with `serde(deny_unknown_fields)`, binds `RequestContext` from launch env (`MEM_SESSION_ID` + `$MEM_HOME/sessions/<parent_pid>.session` fallback per `OPEN-06`, `MEM_AUTHOR`, `MEM_SCOPE`/`MEM_EXTRA_ROOTS`, `MEM_WORKSPACE_ROOT`), rejects chain widening (`RT-25`) and unknown/identity fields, never constructs `HumanApproval` (`MCP-02`), keeps `stdout` pure JSON-RPC, and returns structured `CON-12` error payloads.
  - `mem` CLI ships `ingest`, `gate`, `hook`, `search`, `slice`, `save`, `forget [--purge]`, `trace`, `diff`, `replay`, `doctor`, and `mcp` with `--json` and canonical exit codes; `claude-code-hook.sh` runs cleanly against the compiled binary.
  - Measured warm `check-fast` time is recorded in `ENG-05`.

---

## `VS-02` — Per-Worktree Anchors, Cross-Model Resume, MCP `resume`/`verify` & Connectors

- **Depends on**: `VS-01`
- **Goal**: Upgrade the walking skeleton with live per-worktree ground-truth verification, `<25 ms` cross-model `Resume Packet`s, `memory_resume`/`memory_verify` on `mem mcp` (5 tools), and external note/JSONL connectors.
- **Required Reading**:
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`RES-01`..`RES-04`, `ANC-01`..`ANC-04`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`MCP-01`, `CNN-02`, `CNN-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`Fixtures 1, 2, 3, 5`, `RT-19`)
- **Requirements Covered**: `RES-01`..`RES-04`, `ANC-01`..`ANC-04` (`OPEN-03`), `CON-08` (`memory_resume`, `memory_verify`), `CNN-02`, `CNN-03`, `Fixtures 1, 2, 3, 5`, `RT-19`
- **Owned Paths**:
  - `crates/dk-core/src/{anchors.rs,resume.rs}` (plus wiring `anchor_mult` into `search.rs`/`gate.rs`/`zones.rs`)
  - `crates/dk-mcp/src/tools.rs` (registers `memory_resume` and `memory_verify` — 5 tools total)
  - `crates/dk-cli/src/commands.rs` (adds `mem resume` and `mem verify`)
  - `crates/dk-core/tests/anchors_and_resume.rs`
  - `examples/connectors/{jsonl-import.sh,markdown-watcher.py}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p dk-mcp --locked --offline`
  - Smoke tests for `jsonl-import.sh` and `markdown-watcher.py`
- **Exhaustive Completion Criteria**:
  - Per-worktree `anchors` + `anchor_cache` (`OPEN-03`): `0` FS calls on unanchored items, `.env`/key/traversal/`>1 MiB` guardrails (`RT-19`), `file_exists`, `code_span` (racy-safe `mtime+size` fast path + O(lines) rolling-hash shift relocation), `markdown_section`, and zero mutations to `items.status` across concurrent Git worktrees.
  - `memory_resume(scope)` produces a `<= 650`-token `<mem-recall op="resume">` packet in `<25 ms` (snapshot supplied).
  - `mem mcp` exposes 5 tools (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`) and passes end-to-end MCP tests for `memory_resume` and `memory_verify`.
  - Golden Fixtures 1 (`Maya`), 2 (`Auth Refactor`), 3 (`Resume`), and 5 (`20-Turn KV Stability`) plus `RT-19` pass with locked `insta` snapshots.

---

## `VS-03` — Trust Policy, Monotonic Session Taint & Low-Friction Governance

- **Depends on**: `VS-02`
- **Goal**: Close OWASP ASI06 / MINJA poisoning paths while keeping everyday clean coding approval-free via blast-radius gating and a non-blocking `mem inbox`.
- **Required Reading**:
  - [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) (`TNT-01`..`TNT-08`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`CLI-02`)
  - [docs/adr/0008-transport-bound-identity-and-approval.md](../docs/adr/0008-transport-bound-identity-and-approval.md)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`)
- **Requirements Covered**: `TNT-01`..`TNT-08`, `STO-07` (ephemeral GC preserving `session_state` + `prune_sessions`), `CLI-02` (TTY challenge + batch approve + TTY-gated `cli` ingest), `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`
- **Owned Paths**:
  - `crates/dk-core/src/taint.rs` (plus governance extensions in `items.rs`, `ingest.rs`, `scopes.rs`)
  - `crates/dk-cli/src/approval.rs` (TTY 4-word challenge, `mem inbox`, batch `mem approve`, `mem quarantine`, `mem session prune`)
  - `crates/dk-core/tests/taint_and_governance.rs`
  - `crates/dk-cli/tests/approval_redteam.rs`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p dk-core --test taint_and_governance --locked --offline`
  - `cargo test -p dk-cli --test approval_redteam --locked --offline`
- **Exhaustive Completion Criteria**:
  - `ChannelTrustPolicy` (`TNT-01`), TTY-gated `cli` vs `cli-unattended` ingest (`ADR-0008`), and default-taint allowlist `ToolTaintPolicy` (`TNT-08`) live in tested Rust.
  - `session_state.tainted` persists across fresh `Kernel::open` restarts, taints both `Events` (`ING-06`) and `Items` (`TNT-05` Case A), is NEVER deleted by `gc_ephemeral_scopes` (`RT-27`), and clears/prunes ONLY via explicit `HumanApproval`.
  - Low-friction Case B governance (`TNT-05`): unpinned saves (including `rule`/`principle`) on regular scopes (`protected = 0`) succeed automatically without approval; `pinned = 1` or `rule`/`principle` on `protected = 1` scopes without `HumanApproval` enter `Quarantine` (`requires_human_approval = true`) without blocking the turn (`RT-18`).
  - `corrects_id` returns visibility-filtered `dependent_item_ids` excluding private sibling scopes (`RT-28`); `quarantine_item` retires same-`root_id` copies, transitively quarantines `relies_on` dependents, flags (not quarantines) evidence siblings sharing `source_ids`, and preserves `Supersession` chains.
  - `mem inbox [--include-tainted]`, batch `mem approve` (one `/dev/tty` challenge per batch), `mem quarantine`, and `mem session prune` pass `RT-21`; all of `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28` pass.

---

## `VS-04` — Parallel Collision Watchlist, MCP `claim` (6/6 Tools) & Concurrency Proof (`OPEN-05`)

- **Depends on**: `VS-03`
- **Goal**: Enable safe multi-agent parallel coding (`claims` + `memory_claim` completing all 6 v1 MCP tools + 4-layer collision `Watchlist` + ping-pong escalation), and empirically resolve `OPEN-05` before building any daemon or write batcher.
- **Required Reading**:
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`WCH-01`..`WCH-03`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CLM-01`..`CLM-03`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`DAE-01`, `DAE-02`, `CLI-01`, `MCP-01`, `MCP-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`Fixture 4`, `Fixture 6`, `RT-22`)
- **Requirements Covered**: `CLM-01`..`CLM-03`, `CON-08` (`memory_claim` — 6/6 v1 tools), `WCH-01`..`WCH-03`, `Fixture 4`, `Fixture 6` (embedded WAL first), conditional `DAE-01`/`DAE-02`/`RT-22`
- **Owned Paths**:
  - `crates/dk-core/src/{claims.rs,watchlist.rs}` (plus `event_resources` ingest + Gate Phase 1 wiring)
  - `crates/dk-mcp/src/tools.rs` (registers `memory_claim` — all 6 v1 tools live)
  - `crates/dk-cli/src/commands.rs` (adds `mem claim`)
  - `crates/dk-core/tests/claims_and_watchlist.rs`
  - `crates/dk-daemon/**` (only if `Fixture 6` embedded WAL benchmark or HTTP connectors require `memd`; `crates/dk-core/src/batch.rs` ONLY if `OPEN-05` chooses a write batcher)
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p dk-core --test claims_and_watchlist --locked --offline`
  - `cargo test --workspace -- --ignored slow_50_writers_wal`
- **Exhaustive Completion Criteria**:
  - `claims` enforces TTL (`30..=3600 s`), stores leases in the nearest non-ephemeral ancestor scope, renews the caller's own lease, and returns `expected_hash` mismatches as `ClaimResponse.hash_conflict` (mapped to exit `5` / HTTP `409`).
  - `event_resources` indexes `meta.resources[]` at ingest; reverse `Watchlist` filters in SQL before `LIMIT 20` via `json_each`; ping-pong circuit breaker triggers `[CONFLICT ESCALATION]` on `>= 2` authors and `>= 3` alternations (`A→B→A→B`) within `conflict_window_sec` using `ingested_at` (`Fixture 4` passes).
  - **Empirical `OPEN-05` decision**: `Fixture 6` (50 concurrent writers × 20 writes + interleaved reads) runs against direct embedded SQLite WAL and records latency + `SQLITE_BUSY` count.
    - If embedded WAL hits `0` `SQLITE_BUSY` with acceptable p99: drop the 25 ms batcher and `Kernel::apply_writes` permanently. Build `memd` (UDS forwarding `ctx` + loopback HTTP with `connectors.toml` per-connector tokens, `RT-22`) only if HTTP connectors are needed, routing writes directly through `Kernel`.
    - Only if embedded WAL fails `Fixture 6` (or `FULL` durability is chosen): add `DAE-02` batcher + `Kernel::apply_writes` with per-op `SAVEPOINT` and zero idle writes.

---

## `VS-05` — Verification Fortress, Real-Trace Calibration & Release Readiness

- **Depends on**: `VS-04` (plus real `traces` collected from dogfooding `VS-01`..`VS-04`)
- **Goal**: Lock in long-term correctness and calibrate `GatePolicy` / `SRC-03` weights from real traces before calling v1 done.
- **Required Reading**:
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-03`..`ENG-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`VER-01`..`VER-06`, `EVL-01`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-03` priors note)
- **Requirements Covered**: `VER-01`..`VER-06`, `EVL-01`, `ENG-03`..`ENG-05`
- **Owned Paths**:
  - `crates/dk-testkit/src/{oracle.rs,dst.rs,proptests.rs,redteam.rs,eval_adapter.rs}`
  - `crates/dk-testkit/tests/**`
  - `fuzz/fuzz_targets/fuzz_ingest_jsonl.rs`
  - `.github/workflows/ci.yml`
  - `docs/adr/0009-gate-policy-calibration.md`
- **Verification Commands**:
  - `make check-deep`
  - `make check-release`
- **Exhaustive Completion Criteria**:
  - Full `ReferenceOracle` differential proptest passes `>= 256` random sequences × `40..120` ops with 100% set-equality against SQLite (including `OPEN-04` shadowing, `STO-07` GC taint preservation, and `prune_sessions`).
  - Seeded single-threaded DST passes `>= 20` seeds (`20..50` virtual agents) with exact seed reproducibility and all 7 `VER-03` invariants green.
  - All active v1 red-team tests (`RT-15`..`RT-19`, `RT-21`..`RT-30`) and `fuzz_ingest_jsonl` run cleanly.
  - `cargo mutants` clears `>= 85%` on `dk-core/src/{taint,gate,anchors,claims}.rs` with `0` surviving security mutants.
  - All 6 golden fixtures + 4-arm eval adapter (`no_memory`, `raw_l2_fts5`, `always_on_rag`, `debrief_kernel_core`) pass, and `GatePolicy`/`SRC-03` defaults are calibrated via `mem replay` over real dogfooded traces + fixtures and recorded in `docs/adr/0009-gate-policy-calibration.md`.
  - Measured warm `check-deep` and `check-release` timings are recorded in `ENG-05`, and hermetic CI (`--locked --offline`, vendored deps) passes green.

---

## `VS-06` *(Post-v1 — Deferred)* — Sandboxed Raw LLM SQL (`memory_query`) & OS Confirmation

- **Status**: Explicitly deferred to Post-v1 ([ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)). Do NOT build during v1.
- **Scope when scheduled**:
  - Enable `Kernel::query_sql`, MCP `memory_query`, `mem query`, and `POST /v1/query` over the existing `_dk_ev_<nonce>`/`_dk_it_<nonce>` double-layer views.
  - Activate the full C-level `sqlite3_set_authorizer` truth table (`SBX-02`), `ALLOWED_SQL_FUNCS` (`SBX-03`), `is_explain() == 0`, `readonly() == true`, single-statement check, 500 ms `progress_handler`, 50-row / 16,384-byte caps (`SBX-04`), nonce error scrubbing, `RT-01`..`RT-14`, `RT-20`, `fuzz_memory_query`, and `sandbox.rs` mutation testing.
  - Upgrade `HumanApproval` (`CLI-02`) from `/dev/tty` challenge to OS-level confirmation (macOS `LocalAuthentication` / Touch ID or native user dialog outside same-UID pty reach).
