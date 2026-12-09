# 07 — Engineering Standards (6 Active Pillars)

This spec codifies the non-negotiable engineering walls enforced across `debrief-kernel`. Formal proof assistants (TLA+/Lean/Z3) are explicitly deferred; all six remaining pillars apply from Vertical Slice 1 (`VS-01`).

---

## Pillar 1 — Codebase Shape (`ENG-01`)

*Make the right thing the easy thing.*

- **Workspace Crate Graph (Physical Seam Enforcement)**:
  ```text
  debrief-kernel/
  ├── Cargo.toml                 # Workspace root + shared lints table
  ├── clippy.toml                # Disallowed methods in dk-core
  ├── ast-grep/                  # Structural codemod & invariant rules
  └── crates/
      ├── dk-core/               # Deep Kernel module ONLY (SQLite WAL + core + Day-1 sidecars)
      ├── dk-daemon/             # depends on: dk-core (memd binary)
      ├── dk-mcp/                # depends on: dk-core (MCP stdio adapter)
      ├── dk-cli/                # depends on: dk-core, dk-daemon, dk-mcp (mem binary)
      └── dk-testkit/            # dev/test harness: ReferenceOracle, SimClock, SimFs, DST, evals
  ```
- **Forbidden Reverse Dependencies**:
  - `dk-core` MUST NOT depend on `dk-daemon`, `dk-mcp`, `dk-cli`, any HTTP/web/async-runtime crate (`tokio`, `hyper`, `axum`, `reqwest`), or any external channel SDK. `dk-core` is synchronous, pure Rust + bundled `rusqlite`.
  - Only `dk-core` imports `rusqlite` directly. Outer crates (`dk-daemon`, `dk-mcp`, `dk-cli`) MUST interact with storage exclusively through `dk_core::Kernel` (zero raw SQL outside `dk-core`).
- **Make Illegal States Unrepresentable**:
  - Domain IDs and scalars use validated newtypes (`CON-04`); raw `String`s never cross internal invariants unvalidated.
  - `SandboxedReadHandle` and `ValidatedEnvelope` are `pub(crate)` with private fields—only constructible via their security-enforcing constructors.
  - `HumanApproval` has a private `_sealed: ()` field and is unconstructible from MCP tool payloads (`MCP-02`).
- **AST Codemods & Zero Dead Code**:
  - Repo-wide structural refactors MUST use `ast-grep` rules stored in `ast-grep/rules/` rather than blind find-and-replace.
  - Zero compatibility shims, zero commented-out code, zero `#[allow(dead_code)]` on unused functions or legacy APIs.

---

## Pillar 2 — Static Analysis (`ENG-02`)

*Catch bugs and seam violations before any test runs.*

- **Workspace Rustc & Clippy Lints** (`Cargo.toml` `[workspace.lints]`):
  - `unsafe_code = "forbid"` across the entire workspace, with no exceptions. `rusqlite` 0.43 exposes every sandbox primitive as a safe method: `Statement::is_explain`, `Statement::readonly`, `Connection::set_db_config` (`DEFENSIVE`, `TRUSTED_SCHEMA`, `ENABLE_TRIGGER`, `ENABLE_FTS3_TOKENIZER`), `set_limit` (feature `limits`), and `authorizer` / `progress_handler` (feature `hooks`). Verified on docs.rs.
  - `dead_code = "deny"`, `unused_imports = "deny"`, `unused_must_use = "deny"`, `unreachable_pub = "warn"`.
  - `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"` in non-test library code (`#[cfg(not(test))]`).
- **Seam Enforcement via `clippy.toml` (`disallowed-methods` & `disallowed-types`)**:
  - Inside `dk-core` (outside the `OsClock`, `OsWorkspaceFs`, and `OsEntropy` adapter module, which carries `#[allow(clippy::disallowed_methods)]` at module level), `clippy.toml` MUST forbid:
    - `std::time::SystemTime::now`
    - `std::time::Instant::now`
    - `std::fs::read`, `std::fs::read_to_string`, `std::fs::metadata`, `std::fs::File::open`, `std::fs::OpenOptions::open`
    - `std::process::Command::new`
    - `std::net::TcpStream::connect`, `std::net::UdpSocket::bind`
    - `std::env::var`, `std::env::var_os` (configuration arrives in `KernelConfig`)
    - `std::thread::sleep`
    - Hidden clocks and RNGs in dependencies: `ulid::Ulid::new`, `ulid::Generator::generate` (both read the system clock), `uuid::Uuid::new_v4`, `rand::thread_rng`, `rand::rng`, `getrandom::getrandom`, `getrandom::fill`. Build ULIDs from `Clock::now_ms()` plus `Entropy::fill()`.
  - All core timestamps, timeouts, randomness, and workspace file reads MUST flow through the injected `Clock`, `Entropy`, and `WorkspaceFs` adapters so DST is deterministic. `clippy` catches only *direct* calls, so `cargo tree -p dk-core` (below) must also reject crates that read the clock or OS RNG internally unless they are behind one of these seams.
- **Formatting & Dependency Hygiene**:
  - `cargo fmt --all -- --check` MUST pass with zero diffs.
  - `cargo clippy --workspace --all-targets -- -D warnings` MUST pass with zero warnings.
  - CI runs an explicit workspace import-graph check (`cargo tree -p dk-core`) asserting zero forbidden crates (`tokio`, `reqwest`, `hyper`, `axum`, `dk-daemon`, `dk-mcp`, `dk-cli`).

---

## Pillar 3 — Interface-First Testing Pyramid (`ENG-03`)

*Replace, don't layer. The `Kernel` interface is the test surface.*

1. **Integration & E2E Tests (Primary Layer)**:
   - Test through `Kernel<C, F, E>` against real SQLite WAL files (in tempdir) and through real `memd` UDS sockets / `mem mcp` stdio pipes / `mem` CLI subprocesses.
   - Do NOT write brittle unit tests mocking private helpers inside `dk-core`. If an internal module is refactored without changing `Kernel` behavior, zero tests should break.
2. **Differential / Model-Based Testing (`ReferenceOracle`)**:
   - `dk-testkit` maintains a pure in-memory `ReferenceOracle` implementing exact `scopes`, `events`, `items`, `tombstones`, `claims`, `session_state`, and `scoped_items` precedence rules. It must stay obviously simpler than the SQL it checks: plain loops over `BTreeMap`s, no indexes, no caching. An oracle as clever as the system under test is a second bug source, not a check.
   - `proptest` generates random sequences of operations and asserts SQLite matches `ReferenceOracle` identically at every step (`VER-01`).
3. **Property-Based Testing & Fuzzing**:
   - `proptest` properties on SQLite `Sandbox` (arbitrary SQL / adversarial grammars), `IngestPipeline` (idempotency, redaction, echo-strip, tokenizer), scoring monotonicity, and Zone-1 token budgets (`VER-02`).
   - `cargo-fuzz` targets for `memory_query` SQL inputs and `IngestEnvelope` JSONL parser.
4. **Snapshot / Golden Tests (`insta`)**:
   - Byte-exact golden snapshots for Zone 1 `L0 TOC`, Zone 2 `<mem-recall>` cards, `memory_resume` packets, `peer_change_alert`, `[CONFLICT ESCALATION]`, and `mem replay` diff reports (`VER-05`).
5. **Mutation Testing (`cargo-mutants`)**:
   - Mandatory CI/release gate on security and correctness hotspots: `sandbox`, `taint`, `gate`, `anchors`, and `claims` (`>= 85%` mutation score, `0` surviving mutants on security predicates).

---

## Pillar 4 — Runtime Verification, DST & Record/Replay (`ENG-04`)

*Catch what actually happens at runtime and reproduce every race deterministically.*

- **Always-On Security & Budget Invariants**:
  - Define a `verify_invariant!(cond, "...")` macro in `dk-core` that is never compiled out in `--release` and **fails closed without panicking**: on violation it logs the invariant name and returns `Err(KernelError::InvariantViolation)` (`ERR_INTERNAL_INVARIANT`), so the offending output is never emitted. Under `cfg(test)` and in DST it additionally panics, so violations fail tests loudly. A release-mode `assert!` would crash `memd` for every connected agent and kill the MCP stdio transport (contradicting `MCP-04`). A panic inside a `rusqlite` authorizer or progress-handler callback is also unwinding across an FFI boundary. Invariants checked:
    1. `Zone 1` `L0 TOC` `token_count <= 800`.
    2. Zero `tainted`, `quarantined`, `retired`, or `tombstoned` IDs emitted by `search`, `run_gate`, `resume`, `compile_zone1`, or `slice_events`.
    3. `memory_query` output satisfies `rows.len() <= 50 && byte_count <= 16_384` and error messages contain zero `<nonce>` bytes.
    4. `lamport_ts` strictly increases on every persisted `Event`.
    5. `session_state.tainted` never transitions `1 -> 0` outside `clear_session_taint(HumanApproval)`.
- **Deterministic Simulation Testing (DST)**:
  - Driven by `SIM_SEED` (u64) using `SimClock` + `SimWorkspaceFs` + `SimEntropy` (seeded PRNG).
  - Simulates 20–50 virtual agents across worktrees, shared `run:` scopes, and ephemeral subagents with interleaved ingests, CoW overrides, `session_taint` events, file edits/deletes/line-shifts, claim expirations, and simulated mid-batch `memd` / hook crashes (`VER-03`).
  - "Concurrent" means *interleaved by a seeded single-threaded scheduler*, never OS threads. Real threads over a real WAL file are not reproducible from a seed. Real-thread contention is the job of the non-deterministic `Fixture 6` stress test, which DST does not replace.
  - Any failure prints `SIM_SEED=<n>` so reproducing the exact failing trace is a 1-command replay.
- **Record/Replay & Feature Flags**:
  - Every turn's `traces` row powers `mem replay` offline evaluation (`TRC-03`).
  - Experimental knobs (e.g., future sidecar hooks or non-default `GatePolicy` presets) sit behind explicit typed fields in `KernelFeatures` (all off by default on Day 1).

---

## Pillar 5 — Agent-Ergonomic Hermetic CI Feedback Loop (`ENG-05`)

*Zero network access, deterministic builds, tiered speed so agents iterate in seconds.*

- **Hermetic Network Ban**: Test runner sets/asserts zero outbound network sockets; `dk-core` has zero network dependencies. Dependencies are vendored (`cargo vendor` + `.cargo/config.toml` source replacement) and every cargo invocation in CI runs with `--locked --offline`; otherwise the first `cargo build` needs crates.io and the build is not hermetic.
- **Tiered Verification Commands** (wired via a root `Makefile`; `VS-01` sets up `make` and measures `check-fast`; `VS-05` measures `check-deep` and `check-release` once all suites exist):

| Tier | Target Time (warm incremental build) | Exact Commands | When Run |
| :--- | :--- | :--- | :--- |
| **Fast (`check-fast`)** | `< 30 s` | `cargo fmt --all -- --check` && `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` && `cargo test --workspace --lib --tests --locked --offline -- --skip slow_` | Every agent edit |
| **Deep (`check-deep`)** | `< 3 min` | `check-fast` && `proptest` (256 cases) && `ReferenceOracle` differential && DST (20 seeds) && red-team MINJA/taint/isolation suite && 50-writer WAL stress | Before finishing `VS-04`/`VS-05` |
| **Release (`check-release`)** | `< 15 min` | `check-deep` && `cargo mutants -p dk-core --file crates/dk-core/src/taint.rs --file crates/dk-core/src/gate.rs --file crates/dk-core/src/anchors.rs --file crates/dk-core/src/claims.rs` (plus `sandbox.rs` once Post-v1 `VS-06` lands) && local deterministic eval suite (Maya, Auth, Resume, Collision, KV stability) && `cargo tree -p dk-core` boundary check | Pre-merge / release gate |

The earlier targets (`< 5 s` fast, `< 60 s` deep) were not achievable for a Rust workspace that compiles bundled SQLite and runs clippy across five crates. A budget agents always miss teaches them to skip the tier. Cold builds are excluded from every target; `VS-01` measured warm `check-fast` at **`1.13 s` wall clock** (`rustc 1.95.0`, Apple Silicon macOS, 4 crates + 25 tests, `--locked --offline`), and `VS-05` will record warm `check-deep` timing once the deep suites exist.

---

## Pillar 6 — Minimal Agent Judgment (`ENG-06`)

- Keep [AGENTS.md](../AGENTS.md) short and pointer-driven.
- Never duplicate a rule in prose once a compiler type, `clippy.toml` entry, `ast-grep` rule, or CI test enforces it automatically.
