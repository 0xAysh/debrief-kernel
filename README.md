# Debrief Kernel (`debrief-kernel`)

A minimal, embedded, local-first memory kernel for AI coding and personal agents—built on SQLite WAL, FTS5, locked read-only scoped SQL views, KV-cache-safe prompt compilation, and deterministic offline replay.

## Architecture Overview

Debrief Kernel implements the **L0 / L1 / L2 Minimal Core Memory Kernel**:

- **Lossless L2 (`events` + 4-slot FTS5)**: `$0` write-time LLM cost, append-only causal log (`lamport_ts`, `root_id`, `external_ref`), deterministic code-identifier tokenization, secret redaction, and `<mem-recall>` echo stripping.
- **Versioned L0 / L1 (`items` + FTS5)**: Copy-on-write hierarchical `scopes` (with opt-in `protected` scopes), `supersedes_id` vs `corrects_id` semantics, `Tombstone` hide + human-approved `--purge` physical erasure ([ADR-0007](docs/adr/0007-erasure-hide-vs-purge.md)), and blast-radius `Human Approval`.
- **Scoped Read Isolation & Taint Wall**: Per-request `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` scoped `TEMP VIEW`s (`scoped_events`, `scoped_items`) paired with monotonic `Session Taint` and transport-bound identity ([ADR-0008](docs/adr/0008-transport-bound-identity-and-approval.md)). Raw LLM SQL (`memory_query` + C-level `sqlite3_set_authorizer`) is deferred to Post-v1 ([ADR-0004](docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)).
- **Two-Zone KV-Safe Compiler + `<50 ms` Proactive Gate**: Epoch-frozen Zone 1 (`L0 TOC ≤ 800 tokens`, pull-verified Pin invalidation) for high KV-cache reuse, silent ~80% of turns, dynamic Zone 2 pointer cards, and `memory_resume(scope)` cross-model handoffs (scheduled for `VS-02`).
- **Observability & Non-Regression Replay**: Structured `GateDecisionReason` telemetry, sub-millisecond latency tracking, transactional per-session turn attribution (`session_turns`) across hooks and MCP reads, explicit `helped`/`hurt` feedback, and offline `mem replay` non-regression gating.
- **Neutral Wire Surfaces**: Embedded Rust core (`dk-core` — zero async/network deps), JSON-RPC 2.0 MCP stdio server (`dk-mcp` / `mem mcp`), `mem` CLI (`dk-cli`), and harness hooks (`examples/hooks/claude-code-hook.sh`).

## Workspace Layout

| Path | Description |
| --- | --- |
| [crates/dk-core](crates/dk-core) | Deep embedded memory kernel (`Kernel<C, F, E>`), SQLite WAL storage, FTS5 search, Gate, Zone 1, traces, and replay |
| [crates/dk-mcp](crates/dk-mcp) | JSON-RPC 2.0 stdio MCP adapter (transport-bound `RequestContext`, strict schema validation) |
| [crates/dk-cli](crates/dk-cli) | `mem` CLI binary (`ingest`, `gate`, `hook`, `search`, `slice`, `save`, `forget`, `trace`, `feedback`, `diff`, `replay`, `doctor`, `mcp`) |
| [crates/dk-testkit](crates/dk-testkit) | Deterministic simulation adapters (`SimClock`, `SimWorkspaceFs`, `SimEntropy`) and `ReferenceOracle` |
| [examples/hooks/claude-code-hook.sh](examples/hooks/claude-code-hook.sh) | Reference Claude Code hook integration (`UserPromptSubmit`, `PostToolUse`, `Stop`) |
| [CONTEXT.md](CONTEXT.md) | Canonical domain glossary |
| [AGENTS.md](AGENTS.md) | Agent guide and architectural invariants |
| [docs/adr/](docs/adr/) | Architectural Decision Records |
| [specs/](specs/README.md) | Complete specification kit and vertical-slice roadmap |

## Quickstart

### Build & Verify

```bash
# Run formatting, clippy (-D warnings), and fast test suite
make check-fast

# Verify dk-core has zero forbidden network/async/surface dependencies
make check-boundary

# Optional: vendor dependencies locally for strictly offline builds
make vendor

# Build the `mem` CLI binary
cargo build --release --bin mem --locked
```

### Basic CLI & Observability Usage

```bash
# Save an L1 item and run a pre-turn Gate check
mem --session sess_demo save --scope repo:app --kind anti_pattern \
  --title "Never retry verifySession in src/auth/session.ts" \
  --body "Causes PgBouncer pool exhaustion" \
  --tags "verifySession src/auth/session.ts"

echo "refactor verifySession" | mem --session sess_demo gate --scope repo:app

# Inspect traces, Gate explanations, and dogfooding telemetry
mem trace --stats
mem trace --explain <trace_id>
mem feedback <trace_id> helped
mem replay --last 50
mem doctor
```

### MCP Stdio Server (`VS-01`: 3 Core Tools)

```bash
MEM_AUTHOR="alice:agent" MEM_SCOPE="repo:app" mem mcp
```

`VS-01` advertises `memory_search`, `memory_slice`, and `memory_save` (with `MEM_DEBUG=1` emitting safe structured JSON diagnostics strictly to `stderr`).

## Roadmap Status

Execution follows vertical slices in [specs/09-WORK-PACKETS.md](specs/09-WORK-PACKETS.md):

- **`VS-01` (Implemented & Verified):** Embedded kernel, scoped read views, ingest pipeline, curated items & purge erasure, 4-slot FTS5 search, `<50 ms` Gate, Zone 1 compiler, traces & replay, observability CLI, 3-tool `mem mcp`, and Claude Code hook.
- **`VS-02` (Next):** Live `Anchor` freshness verifiers (`anchor_cache`), `memory_verify`, and `memory_resume` (5/6 MCP tools).
- **`VS-03`:** Operator inbox & batch approval CLI (`mem inbox`, `mem approve`, `mem session prune`).
- **`VS-04`:** Advisory `claims` leases, collision watchlist, 6/6 MCP tools, and empirical embedded-WAL benchmark (`OPEN-05`).
- **`VS-05`:** Full differential oracle, deterministic simulation testing (DST), golden eval fixtures, and fuzz/mutation suites.
