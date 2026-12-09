# Agent Guide — Debrief Kernel

Follow `CONTEXT.md` vocabulary strictly and keep the Kernel deep, boring, and non-regressing. Everything checkable by Rust types, `clippy`, import boundaries, or tests is enforced in CI—only architectural judgment and spec pointers live here.

## Core Design Discipline

- **Vocabulary**: Use [CONTEXT.md](CONTEXT.md) for domain terms (`Scope`, `Scope Binding`, `Event`, `Item`, `Pin`, `Checkpoint`, `Anchor`, `Freshness`, `Claim`, `Author`, `Session`, `Channel`, `Trust Tier`, `Session Taint`, `Quarantine`, `Human Approval`, `Ingest Pipeline`, `Gate`, `Recall Card`, `Zone 1`, `Zone 2`, `Resume Packet`, `Supersession`, `Correction`, `Tombstone`, `Trace`). "Gate" means only the pre-turn recall decision. Use deep-module terms (**module**, **interface**, **implementation**, **depth**, **seam**, **adapter**, **leverage**, **locality**) instead of "component", "service", "API", or "boundary".
- **Deep Kernel seam**: Keep `dk-core` as one deep module behind `Kernel<C, F, E>`. A port exists only where two real adapters exist (Production + Sim): `Clock`, `WorkspaceFs`, `Entropy`. SQLite is the implementation, used directly.
- **Unrepresentable illegal states**: Enforce security and invariants at construction time (`SandboxedReadHandle`, `ValidatedEnvelope`, `HumanApproval`, `RequestContext`, `TombstoneTarget`, `ForgetMode`, `WorkspaceRoot`, newtype IDs) rather than convention. Edge adapters bind identity (session, author, scope binding, workspace root) from launch configuration, never from LLM tool arguments.
- **Replace, don't layer**: Test directly through the `Kernel` interface and real SQLite WAL / transport adapters. Delete shallow mocks and dead code immediately; never leave compatibility shims.
- **Non-regression is law**: Gate threshold, margin, MMR, and card-budget changes must pass offline `mem replay` (all four `TRC-03` conditions, including retention of cited IDs). Changes to scoring components, tokenizer, retrieval, anchors, or Zone compilation must also pass the golden fixtures (`VER-05`), because replay cannot evaluate them.
- **Escalate `OPEN-xx`**: if a requirement still carries an `OPEN-xx` gate (currently only `OPEN-05`, which is resolved empirically by `Fixture 6` in `VS-04`), follow the recorded measurement procedure or stop and ask; prior decisions are recorded in [docs/adr/0007-erasure-hide-vs-purge.md](docs/adr/0007-erasure-hide-vs-purge.md) and [docs/adr/0008-transport-bound-identity-and-approval.md](docs/adr/0008-transport-bound-identity-and-approval.md).

## Spec Context Pointers

Every task reads [CONTEXT.md](CONTEXT.md), [specs/00-INVARIANTS-AND-NON-GOALS.md](specs/00-INVARIANTS-AND-NON-GOALS.md), and [specs/01-CONTRACTS.md](specs/01-CONTRACTS.md). A work packet's **Required Reading** list adds the rest; otherwise load by topic:

- **Database schema, CoW scopes, TEMP VIEWs, SQLite authorizer, or handle lifecycle**: [specs/02-STORAGE-AND-SANDBOX.md](specs/02-STORAGE-AND-SANDBOX.md) and [docs/adr/0004-double-view-sqlite-authorizer-sandbox.md](docs/adr/0004-double-view-sqlite-authorizer-sandbox.md).
- **Ingest pipeline, redaction, echo-strip, tokenizer, trust/tool-taint policy, or quarantine**: [specs/03-INGEST-AND-TAINT.md](specs/03-INGEST-AND-TAINT.md).
- **FTS5 ranking, lexical MMR, `<50 ms` Gate, Zone 1/2 compiler, or collision watchlist**: [specs/04-SEARCH-GATE-AND-ZONES.md](specs/04-SEARCH-GATE-AND-ZONES.md) and [docs/adr/0005-two-zone-kv-split-and-session-state.md](docs/adr/0005-two-zone-kv-split-and-session-state.md).
- **`memory_resume`, `anchors` freshness verifier, `claims` leases, traces/replay, or extension seams**: [specs/05-RESUME-AND-SIDECARS.md](specs/05-RESUME-AND-SIDECARS.md).
- **`memd` daemon, write path, MCP stdio server, CLI hooks, or connectors**: [specs/06-SURFACES-AND-DAEMON.md](specs/06-SURFACES-AND-DAEMON.md) and [docs/adr/0008-transport-bound-identity-and-approval.md](docs/adr/0008-transport-bound-identity-and-approval.md).
- **Lint rules, crate graph, runtime invariants, DST, AST codemods, or CI tiers**: [specs/07-ENGINEERING-STANDARDS.md](specs/07-ENGINEERING-STANDARDS.md).
- **ReferenceOracle, fuzz/proptest/mutation tests, red-team suite, golden fixtures, or evals**: [specs/08-VERIFICATION-AND-EVALS.md](specs/08-VERIFICATION-AND-EVALS.md).
- **Picking and verifying an autonomous work packet**: [specs/09-WORK-PACKETS.md](specs/09-WORK-PACKETS.md).
- **Re-litigating a core trade-off**: check [docs/adr/](docs/adr/) first before proposing an alternative.
