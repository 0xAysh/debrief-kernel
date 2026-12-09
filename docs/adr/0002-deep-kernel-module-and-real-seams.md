---
status: accepted (amended 2026-12-08)
---

# One Deep Kernel Module with Only Three Internal Seams

We expose all core memory behavior behind a single deep module (`dk_core::Kernel<C: Clock, F: WorkspaceFs, E: Entropy>`) instead of splitting core into shallow per-feature modules or hiding SQLite behind a generic storage trait. Following "one adapter is a hypothetical seam, two is a real one," SQLite WAL + FTS5 *is* the core implementation and has no second database backend. Only `Clock`, `WorkspaceFs`, and `Entropy` vary across Production and Deterministic Simulation Testing (DST) adapters, while optional `memd`, MCP stdio, and CLI live as thin outer transport adapters outside `dk-core`.

## Considered Options

- **Single command-bus method (`execute(Op) -> Response`)**: rejected because it discards static return types and obscures read-only vs mutating guarantees at call sites.
- **Seven sibling modules (`IngestService`, `SandboxService`, etc.)**: rejected because cross-cutting invariants (taint on save, anchor check in gate, trace recording, Zone 1 invalidation) fragment across seams and encourage shallow internal mocking.

## Amendments

- **2026-12-07 — `Entropy` is the third seam.** Sandbox nonces and ULID random bits need OS randomness in production and a seeded PRNG under DST. That is two real adapters, so by this ADR's own rule it is a real seam. Without it the DST invariant "same `SIM_SEED` → byte-identical DB" cannot hold, and `dk-testkit` (a separate crate) has no way to inject a seed.
- **2026-12-08 — Trimmed surface & deferred write batcher (`OPEN-05`).** `resolve_scope_chain` is private (callers pass `ScopeChainRequest` uniformly), `ingest` is batch-only, and `record_turn_outcome` moves citation detection inside `dk-core`. `apply_writes(Vec<WriteOp>)` is removed from v1 contracts until `VS-04`'s 50-writer embedded WAL benchmark proves whether a write batcher is actually needed. `WorkspaceFs` methods accept `workspace_root` per request (`OPEN-03`) so one `Kernel` serves multiple worktrees.
