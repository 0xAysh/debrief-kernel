# Debrief Kernel Specification Kit

This directory is the normative, test-gated specification for autonomous implementation of **Debrief Kernel** (`debrief-kernel`). Every requirement uses RFC 2119 keywords (`MUST`, `MUST NOT`, `SHOULD`, `MAY`) and carries a stable Requirement ID traceable from design to verification to work packet.

## Normative Precedence

1. [CONTEXT.md](../CONTEXT.md) — Canonical domain vocabulary.
2. [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) — Non-negotiable invariants and Day-1 scope limits.
3. [01-CONTRACTS.md](01-CONTRACTS.md) — **Single source of truth** for `store.sql`, Rust `Kernel` types/interface, wire schemas, error codes, and every numeric limit (`CON-13`).
4. Behavioral specs (`02`–`06`) — Algorithms, state machines, and edge cases referencing `01-CONTRACTS.md` without duplicating schemas.
5. Quality & execution specs (`07`–`09`) — Engineering standards, conformance oracle, evals, and autonomous work-packet DAG.

## Decisions & Scope

- Decisions `OPEN-01`..`OPEN-04` and `OPEN-06` are accepted and encoded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), and specs `00`–`09`.
- `OPEN-05` (`memd` batcher vs. direct embedded WAL) is resolved empirically by `Fixture 6` in `VS-04`.
- Raw LLM SQL (`memory_query`, C authorizer sandbox, `RT-01`..`RT-14`/`RT-20`) is deferred to Post-v1 (`VS-06`, [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)).

## Specification Index

| File | Scope | Requirement Prefixes | Load When |
| :--- | :--- | :--- | :--- |
| [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) | Problem, solution, user stories, 5 Pre-Flight Invariants, v1 boundaries | `INV-*`, `US-*` | Every task |
| [01-CONTRACTS.md](01-CONTRACTS.md) | Frozen `store.sql`, trimmed Rust `Kernel` interface, newtypes, `RequestContext`, JSON/MCP/HTTP/CLI schemas, errors, limits | `CON-*` | Every task |
| [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) | SQLite WAL, CoW `scopes`, multi-root `_ctx_scopes`, scoped `TEMP VIEW`s, tombstones + `--purge`, Post-v1 authorizer sandbox | `STO-*`, `SBX-*` | Storage, scopes, or read views |
| [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) | Single-entry Ingest Pipeline, channel/token trust policy, tool taint policy, redaction, echo-strip, code tokenizer, `session_taint`, low-friction governance & quarantine | `ING-*`, `TNT-*` | Ingest, saving items, taint, or governance |
| [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) | 4-slot FTS5 scoring math, cold-start boost, lexical MMR, `<50 ms` Gate, Zone 1/2 compiler (pull-verified Pin invalidation), collision watchlist | `SRC-*`, `GAT-*`, `ZON-*`, `WCH-*` | Search, Gate, Zone 1/2, or watchlists |
| [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) | `memory_resume`, opt-in per-worktree `anchors` + `anchor_cache`, `claims` leases + OCC, traces (`cited_ids`) & `mem replay`, future extension seams | `RES-*`, `ANC-*`, `CLM-*`, `TRC-*` | Resume, anchors, claims, traces, or replay |
| [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) | Conditional `memd` UDS/token-HTTP daemon, 6-tool v1 MCP stdio with transport-bound identity, `mem` CLI + hooks + inbox, 30-line connectors | `DAE-*`, `MCP-*`, `CLI-*`, `CNN-*` | Daemon, MCP, CLI, or connectors |
| [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) | 6 active engineering pillars: crate seams, lint/clippy walls, testing tiers, runtime asserts, DST, AST codemods, CI | `ENG-*` | Workspace setup, tooling, or CI |
| [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) | `ReferenceOracle`, property/fuzz/DST/mutation suites, red-team matrix (`RT-15`..`RT-30` v1; `RT-01`..`RT-14`/`RT-20` Post-v1), golden fixtures, benchmark adapter | `VER-*`, `EVL-*` | Writing tests, oracle, DST, or evals |
| [09-WORK-PACKETS.md](09-WORK-PACKETS.md) | Vertical-slice execution plan (`VS-01`..`VS-05` + Post-v1 `VS-06`), exact commands, completion criteria | `VS-*` | Executing implementation |

## How Autonomous Agents Use This Kit

1. Pick the next unblocked vertical slice in [09-WORK-PACKETS.md](09-WORK-PACKETS.md).
2. Load [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), [01](01-CONTRACTS.md), and the files in that slice's **Required Reading** block.
3. Implement strictly within the slice's **Owned Paths**, obeying [01-CONTRACTS.md](01-CONTRACTS.md) and [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md).
4. Run every command in the slice's **Verification Commands**; treat any red check, compiler warning, clippy lint, or skipped invariant test as incomplete.
5. Check off every item in the slice's **Exhaustive Completion Criteria** before handing off.
