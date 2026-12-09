# 02 — Storage, CoW Scopes, and Locked SQLite Sandbox

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02`, `CON-03`, `CON-04`, `CON-12`). This spec defines the exact storage behavior, `Scope` resolution, `Tombstone` semantics, and the locked `Sandbox` (see [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)).

---

## 1. SQLite WAL Configuration & Durability (`STO-*`)

- **`STO-01` (Initialization & Schema Version)**:
  - `Kernel::open` MUST, in this order:
    1. Create parent directories if missing (`$MEM_HOME` with mode `0700`).
    2. Open the writer connection with `SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_CREATE`.
    3. Outside any transaction, apply `PRAGMA journal_mode = WAL; PRAGMA synchronous = <level>; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;` (`<level>` is `NORMAL` unless **OPEN-05** chooses `FULL`), then read back `PRAGMA journal_mode` (must be `wal`) and `PRAGMA foreign_keys` (must be `1`), failing with `KernelError::Storage` otherwise. Inside a transaction SQLite silently ignores both PRAGMAs, so the read-back is the only proof they took effect.
    4. Check `PRAGMA user_version`. If `< 0` or `> 2`, fail with `KernelError::Storage`. If `< 2`, open one `BEGIN IMMEDIATE` transaction, re-read `PRAGMA user_version`, and apply:
       - `0`: run `store.sql` (`CON-02`, DDL only) and `PRAGMA user_version = 2`.
       - `1`: run the `v1 -> v2` migration (creating Sidecar 5 `session_turns` and `idx_session_turns_updated`) and `PRAGMA user_version = 2`.
       - `2`: already migrated by a concurrent opener; commit as a no-op.
  - `synchronous`, `foreign_keys`, and `busy_timeout` are per-connection: every connection the kernel opens (writer and every reader) applies them; `journal_mode = WAL` is persistent in the file.
  - Durability: with `synchronous = NORMAL` in WAL mode, a committed transaction survives a process crash but MAY roll back after power loss or an OS crash. Any surface that promises "durable after ACK" (`DAE-02`) inherits exactly this guarantee until **OPEN-05** decides otherwise.
  - If `PRAGMA user_version < 0` or `PRAGMA user_version > 2`, `Kernel::open` MUST fail with `KernelError::Storage` describing the unsupported schema version (never silently downgrade or mutate).
- **`STO-02` (Reader / Writer Isolation)**:
  - Every read operation MUST use a `SQLITE_OPEN_READONLY` connection (with `PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`) separate from the writer connection, wrapped in a per-request `SandboxedReadHandle` (`SBX-05`).
  - Under SQLite WAL, concurrent read handles MUST proceed without blocking the writer and without seeing uncommitted writes.
- **`STO-03` (Monotonic `lamport_ts`)**:
  - Every `events` insertion MUST assign `lamport_ts = max(events.lamport_ts) + 1` (or `1` on an empty store) inside the `BEGIN IMMEDIATE` write transaction so causal order is strictly increasing across single and batched writes (never `0`). The `UNIQUE` index `idx_events_lamport` makes a violation a constraint error rather than silent corruption.
  - There is no caller-supplied incoming `lamport_ts` on Day 1 (no wire field carries one; remote merge is a non-goal). On a single store this counter is a sequence number, not a Lamport clock across replicas: cross-replica merge additionally needs a `replica_id` tie-breaker (future sidecar, see [05](05-RESUME-AND-SIDECARS.md) §5).
- **`STO-04` (FTS5 Sync & Integrity)**:
  - `events_fts` (insert-only trigger `trg_events_ai`) and `items_fts` (`ai`/`ad`/`au` triggers) MUST remain synchronized with their external-content tables.
  - `events` rows MUST NEVER be `UPDATE`d or `DELETE`d in place except by human-approved `ForgetMode::Purge` (`STO-09`, [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)); default erasure uses `tombstones`.
  - `Kernel::doctor()` MUST execute `PRAGMA quick_check`, `PRAGMA foreign_key_check`, `INSERT INTO events_fts(events_fts) VALUES('integrity-check')`, and `INSERT INTO items_fts(items_fts) VALUES('integrity-check')`.

---

## 2. CoW Hierarchical Scopes & Multi-Root `_ctx_scopes` (`STO-05`..`STO-09`)

### Scope Hierarchy Rules

- **`STO-05` (Scope Creation & Cycle Guard)**:
  - `ensure_scope(EnsureScopeRequest { id, parent_id, ephemeral, protected })` creates a scope idempotently if it does not exist.
  - If `id` already exists with a *different* `parent_id`, `ensure_scope` MUST return `ERR_INVALID_INPUT` (scopes are immutable in lineage once created).
  - Before inserting a scope with `parent_id = Some(p)`, the kernel MUST verify `p` exists (`ERR_NOT_FOUND` if missing), `p != id`, and walking ancestors from `p` does not exceed `MAX_SCOPE_DEPTH = 16` or revisit `id` (`ERR_CYCLE_DETECTED`).
- **`STO-06` (Scope Chain Resolution — Single & Multi-Root)**:
  - Internal (`pub(crate)`) resolution given `ScopeChainRequest { primary: ScopeId, extra_roots: Vec<ScopeId> }`:
    1. Walk `primary` up via `parent_id` until `NULL`, assigning `depth = 0, 1, 2, ...` (`0` = `primary`).
    2. For each `root` in `extra_roots` (in caller order), walk up via `parent_id`, assigning strictly increasing depths after the previous chain, skipping any `scope_id` already present (preserving its *smallest* depth).
    3. Total bound scopes MUST NOT exceed `32` (`ERR_INVALID_INPUT`).
  - Every public read method accepts `ScopeChainRequest` and validates narrowing against `RequestContext.binding` internally (`CON-06`, `CON-08`).
  - *Multiplayer privacy guarantee*: A pair-programming session binding `primary = "session:pair"`, `extra_roots = ["repo:payments", "org:acme"]` omits both `"user:alice"` and `"user:maya"` completely—zero private rows can enter `_ctx_scopes`.
- **`STO-07` (Ephemeral Scope GC & Human-Approved Session Pruning)**:
  - `gc_ephemeral_scopes(older_than_ms)` selects `scopes` where `ephemeral = 1 AND created_at < older_than_ms` AND no child scope references it AND no `pinned = 1` item lives in it.
  - For each eligible ephemeral scope:
    1. Insert `Tombstone` rows (reason `"ephemeral_scope_gc"`) for all non-tombstoned `events` and `items` in that scope (preserving causal audit without resurrecting data).
    2. Delete `claims` bound to that scope and `anchors` (cascading to `anchor_cache`) of its items.
    3. **NEVER delete `session_state` rows in automated GC.** Deleting a `session_state` row based on scope age would silently clear `Session Taint` (`tainted = 1 -> Absent -> Clean`) without `HumanApproval` (`TNT-02`, `INV-04`) and wipe active watchlists.
    4. Never delete the `scopes` row if FK-referenced by retained `events`/`items`/`session_state`; mark tombstoned active items `status = 'retired'` (leaving `quarantined` items `status = 'quarantined'`).
  - **Human-approved session cleanup**: `prune_sessions(older_than_ms, include_tainted, approval: HumanApproval)` (`mem session prune`) deletes `session_state` rows with `updated_at < older_than_ms` (and matching or stale orphan `session_turns` rows) ONLY under explicit `HumanApproval`. When `include_tainted == false` (default), rows with `tainted == 1` (and their `session_turns`) are skipped and counted in `PruneReport.skipped_tainted`.
  - Default GC hides without reclaiming disk space; physical reclamation uses the purge path of `STO-09` ([ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)).

### `scoped_items` Visibility & Precedence Rules (`STO-08`)

An `Item` `i` is visible in `scoped_items` at `scope_depth = s.depth` IF AND ONLY IF ALL of the following hold:
1. `i.scope_id` is in `_ctx_scopes` at depth `s.depth`.
2. `i.id` is NOT present in `tombstones`.
3. `i.trust_tier != 'tainted'`.
4. `i.status = 'active'` (`quarantined` and `retired` are ALWAYS hidden; `Freshness` is a per-worktree read-time observation, not an `items.status` value, per `OPEN-03`).
5. There does NOT exist an `Item` `c` such that:
   - `c.scope_id` is in `_ctx_scopes` at depth `s2.depth`,
   - `c.id != i.id` and `c.trust_tier != 'tainted'`,
   - **`c.status = 'active' OR (c.status = 'retired' AND c.id IN tombstones)`** (per `OPEN-04` decision: an active successor shadows `i`, and forgetting that active successor keeps shadowing `i` so `March` does not resurrect when `Nov` is forgotten in `March ← Nov ← Dec`; by contrast, a `quarantined` successor—even if later forgotten, since `STO-09` preserves `status = 'quarantined'`—or an echo copy `retired` by `quarantine_item` without a tombstone NEVER shadows `i`),
   - **`s2.depth <= s.depth`** (a broader ancestor scope can NEVER shadow a narrower child CoW branch override; same-scope or narrower child scope CAN shadow),
   - **`c.trust_tier = 'trusted' OR i.trust_tier != 'trusted'`** (a `provisional` item can NEVER shadow a `trusted` item),
   - **`c.supersedes_id = i.id OR c.corrects_id = i.id`**.

*Note*: `ReferenceOracle` in [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) implements this exact predicate in pure Rust and asserts 100% set-equality against SQLite's `scoped_items` across random operation sequences.

### Tombstones & Physical Purge (`STO-09`, [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md))

- `forget(target, mode, reason, approval)` MUST verify `HumanApproval` and insert `(target_id, clock.now_ms(), reason)` into `tombstones` (idempotent on existing tombstone).
  - If `target` is an `ItemId`: delete its `anchors` (which cascades to `anchor_cache`), set `pinned = 0`, and if `items.status == 'active'`, update `items.status = 'retired'` (leave `status = 'quarantined'` untouched so never-approved items cannot begin shadowing predecessors under `STO-08`).
- **Default (`ForgetMode::Hide`)**:
  - A tombstoned `Event` or `Item` MUST NEVER appear in `scoped_events`, `scoped_items`, `memory_search`, `memory_slice`, `run_gate`, `compile_zone1`, or `memory_resume`.
  - Because `compile_zone1` / `run_gate` pull-verify `session_state.zone1_pinned_ids_json` on every warm turn (`ZON-02`), forgetting a pinned `Item` removes it from every active warm `Zone 1` immediately on the next turn.
  - Re-ingesting an event with the same `external_ref` whose prior event is tombstoned MUST NOT resurrect the tombstoned record (dedup hit returns `deduplicated: true, tombstoned: true` with no new row inserted).
  - Limits of `Hide` (state plainly to users): payload bytes stay in SQLite pages, `*_fts`, WAL, and backups; restoring a pre-forget backup restores the row without its tombstone; re-ingest under a different or absent `external_ref` is not blocked.
- **Physical Purge (`ForgetMode::Purge`, `mem forget --purge`)**:
  - Performs all `Hide` steps, PLUS:
    1. Overwrites the target row's payload columns (`title`, `body`, `raw`, `entities`, `meta_json`, `tags`) with `''` / `'{}'` while keeping `id`, `scope_id`, `lamport_ts`, and `root_id` intact so causal ordering and lineage survive.
    2. Issues the FTS5 `'delete'` command with the old payload values, then runs `'optimize'` on the affected FTS5 index so old terms are physically removed from index segments.
    3. Executes with `PRAGMA secure_delete = ON` followed by `PRAGMA wal_checkpoint(TRUNCATE)` so freed pages are zeroed and the WAL retains no prior payload bytes.
    4. Appends a payload-free `kind = "purged"` audit `Event`.
  - Pre-existing external backups remain out of reach by construction.

---

## 3. Scoped Read-Only Handle (`SBX-*`, Post-v1 Authorizer Sandbox)

All kernel read helpers (`memory_search`, `memory_slice`, `run_gate`, `resume`, `compile_zone1`, `verify_items`, `list_active_claims`, `diff`) operate on a per-request `SandboxedReadHandle` (private to `dk-core`) running compile-time-constant `TrustedSql(&'static str)` queries over scoped `TEMP VIEW`s. Raw caller-supplied SQL (`memory_query`, C-level `sqlite3_set_authorizer` truth table `SBX-02`, function allowlist `SBX-03`, and `SBX-04` statement caps) is **deferred to Post-v1 (`VS-06`, [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md))**. Every C-API call below has a safe `rusqlite` 0.43 wrapper, so both v1 and Post-v1 need zero `unsafe` (`ENG-02`).

### Connection Setup Sequence (`SBX-01`)

`SandboxedReadHandle::open(db_path, scope_chain, clock)` MUST execute these steps in exact order (aborting on any error):

1. Open SQLite connection with `SQLITE_OPEN_READONLY | SQLITE_OPEN_NO_MUTEX`.
2. Disable dangerous DB configs via C API:
   - `SQLITE_DBCONFIG_DEFENSIVE = 1`
   - Extension loading: build without `rusqlite`'s `load_extension` feature (its `DbConfig` enum has no `ENABLE_LOAD_EXTENSION` variant); `SBX-03` denies `load_extension()` regardless.
   - `SQLITE_DBCONFIG_TRUSTED_SCHEMA = 0`
   - `SQLITE_DBCONFIG_ENABLE_TRIGGER = 0`
   - `SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER = 0`
3. Apply SQLite resource limits via `Connection::set_limit`:
   - `SQLITE_LIMIT_SQL_LENGTH = 16_384` (16 KiB)
   - `SQLITE_LIMIT_LENGTH = 1_048_576` (1 MiB). This limit also applies when *reading* stored values, not only to values computed by functions. At the earlier `65_536`, `SELECT body FROM scoped_events` failed with `string or blob too big` for any event with a body over 64 KiB (the envelope allows 256 KiB), and so did any row whose `raw` sat at the old post-truncation size of 65,565 bytes. That broke `memory_search`, `memory_slice`, `run_gate`, and `resume` on ordinary data (verified on SQLite 3.53.4). The 16 KiB output cap (`SBX-04`) is what bounds response size; this limit only has to exceed the largest storable row.
   - `SQLITE_LIMIT_EXPR_DEPTH = 64`
   - `SQLITE_LIMIT_COMPOUND_SELECT = 10`
   - `SQLITE_LIMIT_VARIABLE_NUMBER = 64`
   - `SQLITE_LIMIT_ATTACHED = 0`
4. Generate a fresh 128-bit lowercase hex `<nonce>` (32 chars) from the `Entropy` seam (`CON-05`: OS CSPRNG in production, seeded PRNG under DST) — never leaked to callers.
5. Materialize `TEMP TABLE _ctx_scopes`, populate `(scope_id, depth)` from `scope_chain`, and create the double-layer views `_dk_ev_<nonce>`, `scoped_events`, `_dk_it_<nonce>`, and `scoped_items` (`CON-03`).
6. Execute `PRAGMA query_only = ON;` (blocks all writes, including writes to `TEMP` tables such as `_ctx_scopes`!).
7. Install the C-level authorizer (`SBX-02`) on every handle that will execute caller-supplied SQL (`memory_query`). Kernel read helpers execute only compile-time-constant SQL — a `TrustedSql(&'static str)` newtype with no public constructor — on handles without the authorizer. (The earlier alternative, a "trusted-FTS authorizer that permits `events_fts` only when joined against `scoped_events`", cannot be built: the authorizer sees one column read at a time, never the join structure.)
8. Before executing any `memory_query`, arm `sqlite3_progress_handler(conn, 1000, callback)` checking `clock.monotonic_ms() >= deadline_ms` where `deadline_ms = start_ms + 500`.

### Exact SQLite Authorizer Truth Table for `memory_query` (`SBX-02`)

Let `V_EV = format!("_dk_ev_{nonce}")` and `V_IT = format!("_dk_it_{nonce}")`. Any `(action, arg1, arg2, db_name, source)` NOT explicitly listed as `ALLOW` MUST return `SQLITE_DENY` (default-deny!):

| SQLite Action | `arg1` (table / object) | `arg2` (column / fn) | `db_name` | `source` (`zTriggerOrView`) | Verdict | Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SQLITE_SELECT` | `None` | `None` | `None` | any | **ALLOW** | Top-level `SELECT`, subqueries, and CTEs |
| `SQLITE_READ` | `"scoped_events"` or `"scoped_items"` | any | `"temp"` | `None` or any non-`_dk_*` CTE | **ALLOW** | Direct reads and legitimate user CTEs (`WITH x AS (SELECT * FROM scoped_items)`) |
| `SQLITE_READ` | `V_EV` | any | `"temp"` | `"scoped_events"` | **ALLOW** | Public view expanding into private nonce view |
| `SQLITE_READ` | `V_IT` | any | `"temp"` | `"scoped_items"` | **ALLOW** | Public view expanding into private nonce view |
| `SQLITE_READ` | `"events"` or `"tombstones"` | any | `"main"` | `V_EV` | **ALLOW** | Private view reading underlying tables (unforgeable by CTE masquerading!) |
| `SQLITE_READ` | `"_ctx_scopes"` | any | `"temp"` | `V_EV` or `V_IT` | **ALLOW** | Private views joining scope table |
| `SQLITE_READ` | `"items"` or `"tombstones"` | any | `"main"` | `V_IT` | **ALLOW** | Private view reading underlying tables |
| `SQLITE_FUNCTION` | `None` | in `ALLOWED_SQL_FUNCS` (case-insensitive) | `None` | any | **ALLOW** | Pure scalar, aggregate, JSON, math, date/time, window functions |
| `SQLITE_READ` | `"json_each"` or `"json_tree"` | any | `"main"` | any | **ALLOW** | Pure table-valued JSON functions over `meta_json` / `source_ids`. Default-deny blocks them (verified), which makes the JSON columns unqueryable |
| `SQLITE_READ` | `"pragma_*"` / `"dbstat"` / `"sqlite_dbpage"` / any other eponymous virtual table | any | any | any | **DENY** | `pragma_database_list` leaks the DB path, `pragma_table_info` the schema (covered by default-deny; listed so `RT-20` tests it) |
| `SQLITE_RECURSIVE` | any | any | any | any | **DENY** | Prevents infinite/exponential recursive CTE CPU DoS |
| `SQLITE_READ` | `"events_fts"` / `"items_fts"` / `"events_fts_*"` / `"items_fts_*"` | any | any | any | **DENY** | Blocks raw FTS5 bypass of `tombstones`/`tainted`/scopes |
| `SQLITE_READ` | `"session_state"` / `"session_turns"` / `"anchors"` / `"claims"` / `"traces"` / `"scopes"` | any | any | any | **DENY** | Keeps `memory_query` strictly limited to scoped views |
| `SQLITE_READ` | `"sqlite_master"` / `"sqlite_schema"` / `"sqlite_temp_master"` / `"sqlite_temp_schema"` | any | any | any | **DENY** | Prevents leaking `<nonce>` or internal schema |
| `SQLITE_PRAGMA` / `SQLITE_ATTACH` / `SQLITE_DETACH` / `SQLITE_INSERT` / `SQLITE_UPDATE` / `SQLITE_DELETE` / `SQLITE_CREATE_*` / `SQLITE_DROP_*` / `SQLITE_ALTER_*` / `SQLITE_REINDEX` / `SQLITE_ANALYZE` / `SQLITE_SAVEPOINT` / `SQLITE_TRANSACTION` | any | any | any | any | **DENY** | Zero mutations, zero schema probes, zero DB attaches |

### Explicit Pure Function Allowlist (`ALLOWED_SQL_FUNCS`) (`SBX-03`)

`SQLITE_FUNCTION` MUST allow ONLY these case-insensitive built-in pure functions (explicitly excluding `load_extension`, `fts5`, `bm25`, `highlight`, `snippet`, `randomblob`, `zeroblob`, `sqlite_version`, `sqlite_source_id`, `sqlite_compileoption_*`, `sqlite_offset`, `likelihood`, `likely`, `unlikely`, `changes`, `total_changes`, `last_insert_rowid`):

- **Scalar & String**: `abs`, `coalesce`, `concat`, `concat_ws`, `format`, `glob`, `hex`, `ifnull`, `iif`, `instr`, `length`, `like`, `lower`, `ltrim`, `nullif`, `octet_length`, `printf`, `quote`, `replace`, `round`, `rtrim`, `sign`, `substr`, `substring`, `trim`, `typeof`, `unicode`, `upper`
- **Numeric & Aggregate**: `avg`, `count`, `group_concat`, `max`, `min`, `string_agg`, `sum`, `total`
- **Date & Time**: `date`, `datetime`, `julianday`, `strftime`, `time`, `timediff`, `unixepoch`
- **JSON**: `json`, `json_array`, `json_array_length`, `json_error_position`, `json_extract`, `json_group_array`, `json_group_object`, `json_object`, `json_quote`, `json_type`, `json_valid`, `->`, `->>`
- **Window**: `cume_dist`, `dense_rank`, `first_value`, `lag`, `last_value`, `lead`, `nth_value`, `ntile`, `percent_rank`, `rank`, `row_number`

### Pre-Execution Statement & Output Guardrails (`SBX-04`)

1. **Single-statement enforcement**: Prepare via raw SQLite prepare (`sqlite3_prepare_v2` / `rusqlite::Connection::prepare`) and check that any unparsed tail contains ONLY whitespace or SQL comments (`--` / `/* */`). Reject multi-statement strings (`SELECT 1; SELECT 2`) with `ERR_SANDBOX_DENIED`.
2. **No `EXPLAIN` & Read-only verification**: After prepare and BEFORE stepping:
   - Check `Statement::is_explain() == 0`; if non-zero, reject with `ERR_SANDBOX_DENIED`. This check is load-bearing: the `SBX-02` authorizer *allows* `EXPLAIN SELECT * FROM scoped_events` (verified), so `RT-10` passes only because of this line.
   - Check `stmt.readonly() == true`; if false, reject with `ERR_SANDBOX_DENIED`.
3. **Nonce Scrubbing**: If any SQLite error message ever occurs during prepare/step, verify `<nonce>` does not appear in the returned `KernelError` string (always-on runtime assertion + scrub fallback `"sandbox query denied"`).
4. **Timeout (`500 ms`)**: If `SQLITE_INTERRUPT` fires from `progress_handler`, return `KernelError::QueryTimeout` (`ERR_QUERY_TIMEOUT`).
5. **Hard Output Caps (`50 rows` / `16,384 bytes`)**:
   - Step at most `50` rows (step a 51st row solely to determine `truncated = true`).
   - Track cumulative UTF-8 JSON-serialized byte length across emitted rows; stop adding rows before exceeding `16,384` bytes and set `truncated = true`.
   - Always-on runtime invariant (`ENG-04`): assert `resp.rows.len() <= 50 && resp.byte_count <= 16_384` before returning.
   - If a single row exceeds `16,384` bytes on its own, truncate individual string columns with `"...[truncated]"` so the single row fits within `16,384` bytes and set `truncated = true`.

### Handle Lifecycle (`SBX-05`)

- A `SandboxedReadHandle` serves exactly one request. After step 6, `PRAGMA query_only = ON` blocks writes to `TEMP` too, so `_ctx_scopes` cannot be rebound to another chain.
- A pool (`DAE-02`) MAY keep warm read-only *connections*, but before reuse the kernel MUST remove the authorizer, set `query_only = OFF`, `DROP` every `TEMP` object, and repeat steps 4–8 with a fresh nonce. Otherwise it drops the connection after use. A handle reused across requests leaks one caller's scope chain into another's.
