---
status: accepted — deferred to Post-v1 (amended 2026-12-08)
---

# Double-Layer Nonce TEMP VIEWs for the SQLite Authorizer Sandbox

We enforce caller-supplied SQL (`memory_query`) isolation using per-connection `SQLITE_OPEN_READONLY` handles, `PRAGMA query_only = ON`, and two nested `TEMP VIEW` layers: public `scoped_events`/`scoped_items` select from private views `_dk_ev_<128bit_nonce>`/`_dk_it_<128bit_nonce>`, which wrap `events`/`items`, `tombstones`, and `_ctx_scopes`. Live testing against SQLite 3.53.4/3.54 proved that a single view layer is vulnerable to CTE masquerading (`WITH scoped_events AS (SELECT * FROM events) SELECT * FROM scoped_events`) because SQLite passes the CTE name in the authorizer's `source` parameter; requiring `source == _dk_ev_<nonce>` to read `main.events` (while blocking `sqlite_temp_master`, `EXPLAIN`, `PRAGMA`, and `SQLITE_RECURSIVE`) defeats CTE masquerading completely while still permitting legitimate user CTEs over `scoped_events` and `scoped_items`.

## Amendment (2026-12-08)

- **Raw LLM SQL (`memory_query`) is deferred to Post-v1 (`VS-06`).** In v1, all agent reads go through structured Kernel methods (`search`, `slice_events`, `run_gate`, `compile_zone1`, `resume`, `verify_items`), which run compile-time-constant `TrustedSql(&'static str)` queries over per-request read-only `scoped_events` / `scoped_items` `TEMP VIEW`s (`SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON`).
- When `memory_query` ships in Post-v1, the double-layer nonce view, C-level `sqlite3_set_authorizer` truth table (`SBX-02`), function allowlist (`SBX-03`), `progress_handler`, and `RT-01`..`RT-14`/`RT-20` activate on top of the exact same views without changing core schema or read semantics.

## Consequences

- V1 preserves the scoped-view architecture while deferring the C-authorizer attack surface and 15 SQLi red-team tests until the core Gate and retrieval loop are validated in real use.
- Direct FTS5 reads (`events_fts`, `items_fts`) remain strictly internal to trusted `memory_search` joined against `scoped_events`/`scoped_items`.
