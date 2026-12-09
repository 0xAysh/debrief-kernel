---
status: accepted (amended 2026-12-08)
---

# Two-Zone KV Split and Durable `session_state` Sidecar

We split prompt output into an epoch-frozen Zone 1 (`L0 TOC ≤ 800 tokens`, refreshed only on cold-cache boundaries or critical pinned invalidation) and a tail-appended Zone 2 (`<50 ms` Gate cards, `memory_resume`, and collision alerts), and we persist per-session runtime state (`tainted`, `watched_resources`, `last_watch_lamport_ts`, `zone1_hash`, `zone1_pinned_ids_json`, `scope_chain_hash`, `last_turn_at`) in a dedicated `session_state` table rather than process memory. Coding harnesses invoke hooks (`UserPromptSubmit`, `PostToolUse`, `Stop`) as short-lived processes; keeping `session_taint` or watch cursors in RAM alone would silently clear OWASP ASI06 taint barriers and drop peer breakage alerts between turns.

## Consequences

- `session_state` is strictly internal to the Kernel and denied to `memory_query` (Post-v1) by the SQLite authorizer.
- `session_taint` is monotonic in both SQLite and Rust: once set to `1`, automated garbage collection (`gc_ephemeral_scopes`) NEVER deletes `session_state` rows. Only explicit `HumanApproval` (`clear_session_taint` or `prune_sessions(..., include_tainted = true)`) or a brand-new clean session can produce untainted saves.

## Amendments

### 2026-12-07
- **Coldness is measured from the last turn, not the last compile.** Provider prompt caches refresh their TTL on every hit, so a busy session's cache never goes cold. Measuring from `zone1_compiled_at` recompiled it every 5 minutes anyway.
- **Zone 1 bytes must be a pure function of slow-changing inputs.** Memory Map counts are bucketed; any scope-chain change (not only the primary scope) forces a recompile, or a re-bound session keeps another compartment's pinned items.
- **The kernel owns the bytes; the harness owns the position.** A per-turn hook adds context next to the turn, not to the cached prefix. Each harness connector must name its prefix injection point. KV-cache hit rate is a harness-level metric that kernel tests cannot verify.

### 2026-12-08
- **Pull-verified `Zone 1` Pin invalidation.** `session_state.zone1_pinned_ids_json` records the `ItemId`s rendered into the warm `Zone 1`. On every warm-cache check, `compile_zone1`/`run_gate` verifies that every rendered `Pin` is still visible with `pinned = 1` in `scoped_items` (and not `Missing`-anchored for the caller's workspace). If any rendered `Pin` vanished (via `forget`, `corrects_id`, `quarantine_item`, unpinning, or `Missing` anchor), `Zone 1` recompiles immediately—even across multi-root `extra_roots`—without relying on push-invalidation from every write path. Adding new `Pin`s still waits for a cold-cache boundary.
