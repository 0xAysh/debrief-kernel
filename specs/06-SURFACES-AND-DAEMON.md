# 06 — Outer Transport Surfaces (`memd`, MCP Stdio, CLI, Connectors)

Normative wire schemas and error codes live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-01`, `CON-07`..`CON-12`). All outer transport adapters live strictly outside `dk-core` and translate wire requests directly into `Kernel<C, F, E>` calls with zero duplicated domain logic. **Edge adapters (`dk-mcp`, `mem` CLI)** construct `RequestContext` (`CON-04`) from their own launch configuration and never from LLM tool arguments. When routing to the optional `memd` daemon, UDS carries the edge adapter's forwarded `RequestContext` explicitly, while loopback HTTP binds `channel` and `binding` to per-connector bearer tokens ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).

---

## 1. Optional `memd` Local Daemon (`DAE-*`, `VS-04` Conditional on `OPEN-05`)

Single-agent and typical multi-agent CLI/MCP usage runs with **zero daemon** via direct embedded SQLite WAL (`VS-01`..`VS-03`).

**`OPEN-05` measurement plan (`VS-04`)**: Before implementing `memd` or any write batcher, `VS-04` runs `Fixture 6` (50 concurrent writers × 20 writes) directly against embedded SQLite WAL (`BEGIN IMMEDIATE` + `busy_timeout = 5000` + `synchronous = NORMAL`).
- If embedded WAL hits `0` `SQLITE_BUSY` errors with acceptable p99 latency, **drop the 25 ms write batcher and `Kernel::apply_writes` permanently**. `memd` is then needed only if the operator wants the optional authenticated loopback HTTP surface for external connectors (routing writes directly through `Kernel` methods).
- Build the 25 ms group-commit batcher (`DAE-02` + `Kernel::apply_writes`) **only** if embedded WAL fails `Fixture 6` or if the operator explicitly opts into `synchronous = FULL` power-loss durability where batching amortizes `fsync`.

### Transport Security & Per-Client `RequestContext` (`DAE-01`)

- **`$MEM_HOME`** is created with mode `0700`; `memd` refuses to start if it is group- or world-writable.
- **Unix Domain Socket (primary)**: Default `$MEM_HOME/memd.sock` (or `$MEM_SOCKET`). On startup, if the path exists, `memd` connects to it: a live listener means another `memd` is running (exit `2`); `ECONNREFUSED` means stale, so unlink it; a socket owned by another UID means refuse. Bind inside the `0700` directory and `chmod 0600` after bind (a process-wide `umask` races other threads' file creation in an async runtime). Unlink the socket cleanly on `SIGINT`/`SIGTERM`.
  - **Per-client UDS `RequestContext` contract**: Every UDS request carries an explicit `ctx` envelope (`{ "ctx": RequestContext, "payload": ... }`) constructed by the local edge adapter (`dk-mcp` or `mem`) from its own launch env. `memd` validates narrowing against `ctx.binding` and NEVER accepts `HumanApproval` over UDS (approval commands always run locally in `mem` CLI after `CLI-02`). On a shared local UID, any process that can reach `0600` `memd.sock` can already open `store.db` directly, so UDS trusts local same-UID adapters while edge adapters enforce the LLM tool wall ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
- **Loopback HTTP (optional, `--http 127.0.0.1:7742`)**: MUST bind ONLY to loopback (`127.0.0.1` or `::1`). Attempting to bind a non-loopback address (`0.0.0.0` or external IP) MUST fail immediately at startup with exit code `2` unless explicitly overridden by an unsafe opt-in flag not enabled by default.
- **Loopback is not a security boundary against the browser**, and HTTP callers must not self-assert `channel = "cli"` or widen scopes. Therefore every HTTP request MUST:
  1. carry `Authorization: Bearer <token>`, matched in constant time against per-connector entries in `$MEM_HOME/connectors.toml` (mode `0600`), where each token maps to `(allowed_channels, allowed_scope_bindings)`; any request asserting a channel or scope outside its token's grant fails with `403` (`ERR_PRIVILEGE_VIOLATION`);
  2. carry a `Host` header exactly equal to the bound `ip:port` or `localhost:port` (defeats DNS rebinding);
  3. carry no `Origin` header (no legitimate client of this surface is a browser);
  4. use `Content-Type: application/json` or `application/x-ndjson` (blocks CORS "simple" requests).
  Violations of (1)–(4) return `401`/`403` (`ERR_UNAUTHORIZED`) before any body is parsed.
- **Request Limits**: Max HTTP/UDS request body = `4 MiB` (`413 Payload Too Large`, `ERR_PAYLOAD_TOO_LARGE`); max NDJSON batch lines per request = `500`.

### 25 ms On-Demand Synchronous Group-Commit Write Batcher (`DAE-02`)

```text
[Client 1..50] --POST /v1/ingest--> [Bounded Write Queue (cap=512)]
                                           |
     (idle: 0 timers, 0 writes!)           | first write arrives -> start 25ms flush timer
                                           v
                    [Flush on 25 ms elapsed OR batch_len == 64]
                                           |
                                           v
                        [Single BEGIN IMMEDIATE ... COMMIT]
                                           |
                                           v
                    [Resolve each caller's oneshot ACK channel]
```

- **Zero idle writes**: When the write queue is empty, `memd` MUST run ZERO periodic background timers and write ZERO rows to SQLite.
- **Trigger conditions**: Start a 25 ms flush timer ONLY when an item enters an empty queue; flush immediately when either `25 ms` elapses OR queued write count reaches `64` OR `flush_now` is requested.
- **Synchronous durability**: Every write endpoint (`/v1/ingest`, `/v1/items`, `/v1/claims`, `/v1/session/taint`, `/v1/session/watch`) MUST await its per-request oneshot response channel and return HTTP `200` ONLY AFTER the SQLite WAL `COMMIT` succeeds. "Durable" means exactly what `STO-01`'s `synchronous` level guarantees: under `NORMAL`, process-crash-safe but not power-loss-safe.
- **One transaction, many operations**: the batcher flushes through `Kernel::apply_writes(Vec<WriteOp>)` (`CON-06`). Every other `Kernel` write method opens its own `BEGIN IMMEDIATE`, and `dk-daemon` has no raw SQL (`ENG-01`), so without `apply_writes` a group commit of heterogeneous writes cannot be built.
- **Per-item isolation within a batch**: Validate every request before starting the batch transaction so an invalid request returns `400` / `403` to its caller. Failures that only appear inside the transaction (FK violation, `ERR_NOT_FOUND` lineage target, `ERR_CYCLE_DETECTED`) are isolated by a `SAVEPOINT` per op: roll back to it, fail only that caller, and commit the siblings.
- **Backpressure**: If the bounded queue reaches capacity (`512` pending writes), immediately return `503 Service Unavailable` (`ERR_STORAGE_BUSY`) with `Retry-After: 1` rather than growing memory unboundedly.
- **Concurrent Reads**: Read endpoints (`/v1/gate`, `/v1/resume`, `/v1/search`, `/v1/query`, `/v1/slice`, `/v1/verify`, `/v1/health`) execute concurrently on a small pool (`<= 8`) of `SQLITE_OPEN_READONLY` connections, each wrapped in a fresh per-request `SandboxedReadHandle` (`SBX-05`), without waiting on the write batcher. Their `traces` writes are enqueued asynchronously and are the ONLY writes that may be dropped when the queue is full (never failing a read). Their `session_state` writes (`/v1/gate`: Zone 1 hash, `last_turn_at`, watch cursor) and anchor-status writes are awaited like any other write: dropping them silently breaks Zone 1 stability and re-delivers or loses peer alerts.
- **Graceful Shutdown**: On `SIGINT`/`SIGTERM`, stop accepting new connections, drain and commit all already-queued writes (timeout `2s`), close SQLite WAL with `PRAGMA wal_checkpoint(PASSIVE)`, and exit `0`.

---

## 2. Universal 6-Tool v1 MCP Stdio Adapter (`MCP-*`)

`dk-mcp` (exposed via `mem mcp`) implements JSON-RPC 2.0 over `stdin`/`stdout` (newline-delimited JSON; all diagnostics strictly to `stderr`, NEVER `stdout`).

- **`MCP-01` (Tool Registration)**: `tools/list` MUST advertise only implemented neutral tools from `CON-08` (never unimplemented stubs): `VS-01` ships the 3 core tools (`memory_search`, `memory_slice`, `memory_save`); `VS-02` adds `memory_resume` and `memory_verify` (5 tools); `VS-04` adds `memory_claim` (all 6 v1 tools; `memory_query` is deferred to Post-v1 `VS-06`). Every tool schema MUST declare `additionalProperties: false`, and the server MUST enforce the same schema itself (`serde(deny_unknown_fields)`), because MCP clients are not required to validate arguments: a `trust_tier` key yields `ERR_PRIVILEGE_VIOLATION`, any other unknown key `ERR_INVALID_INPUT` (`CON-07`).
- **`MCP-02` (Compile-Time Privilege Isolation)**: `dk-mcp` MUST NEVER construct `HumanApproval`. Every `memory_save` received over MCP passes `approval: None`, guaranteeing at the Rust type level that an LLM agent cannot self-pin (`pinned = 1`), write unapproved rules to `protected = 1` scopes, or clear `Session Taint`.
- **`MCP-03` (Embedded Default + Optional Daemon Routing)**:
  - By default (`VS-01`..`VS-03`), `dk-mcp` runs directly against embedded `Kernel::open(...)` with `OsClock` + `OsWorkspaceFs` + `OsEntropy`.
  - If an optional `memd` socket (`$MEM_SOCKET` or `$MEM_HOME/memd.sock`) is reachable in `VS-04+`, `dk-mcp` forwards calls over UDS carrying its launch-bound `RequestContext` in the `ctx` envelope (`DAE-01`).
- **`MCP-04` (Structured Errors)**: Every `KernelError` maps to an MCP tool error payload `{ "isError": true, "content": [{ "type": "text", "text": "{\"code\":\"ERR_...\",\"message\":\"...\"}" }] }` using `CON-12` codes—never panicking or killing the stdio transport on bad queries or timeouts (which is why `verify_invariant!` fails closed with an error instead of panicking, `ENG-04`).
- **`MCP-05` (Transport-Bound Identity & `OPEN-06` Session Linkage)**: `dk-mcp` builds one `RequestContext` at startup from its launch environment and uses it for every call:
  - `MEM_SESSION_ID` → `session_id`. When absent, check `$MEM_HOME/sessions/<parent_pid>.session` (PID-map fallback written by `mem hook`, `OPEN-06`, [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)). If still absent → `None` (`TNT-05` `unbound_session_policy` applies).
  - `MEM_AUTHOR` → `author_id` (required; parallel agents MUST get distinct values, `WCH-*`).
  - `MEM_SCOPE` + `MEM_EXTRA_ROOTS` → `binding`. Tool-argument `scope`/`parent_scopes` may only select a sub-chain of it (`CON-08`).
  - `MEM_WORKSPACE_ROOT` (defaulting to current working directory when inside a repo) → `workspace_root` (`OPEN-03`).
  - `channel` is always `mcp-tool`.
  An LLM chooses tool arguments; it does not choose the MCP server's launch environment. That moves identity, taint, and compartments out of reach of a prompt-injected *tool call*. An agent with shell access can still run `mem` directly, which `CLI-02` and [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md) address.

---

## 3. `mem` CLI Adapter (`CLI-*`)

`dk-cli` compiles to the `mem` binary (`CON-11`).

- **`CLI-01` (Embedded Default & Optional Daemon Auto-Detect)**:
  - `mem` executes directly via embedded `Kernel` (`OsClock`, `OsWorkspaceFs`, `OsEntropy`), or proxies non-approval commands over `$MEM_SOCKET` / `$MEM_HOME/memd.sock` if an optional `memd` is running (and `--direct` is not passed), forwarding its `RequestContext` in `ctx`.
  - Commands requiring `HumanApproval` (`mem approve`, `mem forget`, `mem save --pin`/`--approve`, `mem inbox --include-tainted`, `mem session prune`) ALWAYS run the `CLI-02` challenge locally in the CLI process and execute directly via `Kernel` (never over the daemon wire).
- **`CLI-02` (Low-Friction Human Approval Semantics, [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md))**:
  - Everyday commands (`mem search`, `mem resume`, `mem save` unpinned on normal scopes, `mem trace`, `mem diff`, `mem inbox` listing) require **zero** approval challenge.
  - Before constructing `HumanApproval::from_explicit_human(author, reason)` for high-blast-radius commands (`mem approve`, `mem forget`, `mem save --pin`/`--approve`, `mem inbox --include-tainted`, `mem session prune`), the CLI MUST: (1) open the controlling terminal (`/dev/tty`) and refuse with `ERR_PRIVILEGE_VIOLATION` if there is none; (2) print a summary of what will be approved plus a random 4-word challenge **to `/dev/tty`** (not stdout, which the harness captures for the model); (3) read the challenge back from `/dev/tty`.
  - Batch review: `mem approve <id1> <id2> ...` runs **one** `/dev/tty` challenge for the whole batch so reviewing quarantined items in `mem inbox` stays fast and non-blocking.
  - Residual risk (state it in user docs): an agent that can allocate a pseudo-terminal (`script`, `expect`) and read it can still answer the challenge on a shared UID. Defense in depth: ship harness deny rules for `mem approve*`, `mem forget*`, `mem session prune*`, and `mem save*--pin`/`--approve` in `CNN-01`, with OS-level confirmation (macOS `LocalAuthentication` / Touch ID) planned Post-v1.
  - `mem forget <id>` without `--yes` MUST print a dry-run preview of the target record and exit `2` without mutating SQLite.
  - **TTY-gated CLI ingest**: `mem ingest` uses `channel = "cli"` (`trusted`) ONLY when attached to a controlling TTY; non-TTY invocations downgrade to `channel = "cli-unattended"` (`provisional`, [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
- **`CLI-03` (Machine-Readable JSON & Determinism)**:
  - Passing `--json` to any subcommand MUST emit a single valid JSON object to `stdout` (NDJSON for streaming `mem ingest --json`), with zero extra prose on `stdout` and canonical exit codes from `CON-11`.
- **`CLI-04` (`mem ingest` Streaming Behavior)**:
  - Reads JSONL line-by-line from `stdin` (or `--file <path>`), fills default `scope`, `channel`, `author`, `event_time` from CLI flags when omitted per-line, flushes in batches of `64` via `Kernel::ingest`, and emits a summary `{ ingested, deduplicated, content_mismatch, skipped_echo_only, redactions, errors }`. Malformed lines report line number + error without crashing the whole stream unless `--strict` is set.
- **`CLI-05` (Hook Entry Points)**:
  - `mem gate` reads the prompt from stdin, never argv (`CON-11`: 128 KiB per-argument limit on Linux, and argv is visible in `ps`).
  - `mem hook <user-prompt-submit|post-tool-use|stop>` reads the harness's hook JSON from stdin and performs the whole step: gate and Zone output (recording `$MEM_HOME/sessions/<harness_pid>.session` for `OPEN-06` fallback); watch recording plus `ToolTaintPolicy` taint (`TNT-08`); turn ingest with `session_id` and `meta.resources` + `Kernel::record_turn_outcome` for cited-ID tracking (`TRC-02`). Harness-specific JSON shapes live in `dk-cli`, never in `dk-core` (`INV-05`).

---

## 4. Reference ~30-Line External Connectors (`CNN-*`)

`examples/` MUST provide three tiny, standalone, zero-core-dependency reference connectors demonstrating `INV-05`:

1. **`CNN-01` `examples/hooks/claude-code-hook.sh`**: Wires `UserPromptSubmit`, `PostToolUse`, and `Stop` to `mem hook <event>` (`CLI-05`) without modifying tracked repo files. It also documents (a) how the harness hands the same `MEM_SESSION_ID` / `MEM_AUTHOR` / `MEM_WORKSPACE_ROOT` to both hooks and MCP (with PID-map fallback in `$MEM_HOME/sessions/`, [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)), (b) the Zone 1 prefix injection point (`ZON-02`), and (c) the recommended permission deny rules for `mem approve*` / `mem forget*` / `mem session prune*` / `mem save*--pin` / `mem save*--approve` (`CLI-02`). The taint decision itself is made by `TNT-08` in Rust, not by this script.
2. **`CNN-02` `examples/connectors/jsonl-import.sh`**: Idempotent JSONL file/pipe importer using `external_ref` (`<channel>:<file>:<line_sha>`).
3. **`CNN-03` `examples/connectors/markdown-watcher.py`** (Python 3 standard library only, so hermetic CI needs no Node toolchain): Watches a local Obsidian/Markdown directory, splits notes by `##` headings, attaches `markdown_section` anchors, and posts updates to `mem ingest` with `external_ref = <file>#<heading>@<sha256(section)[:12]>`, so an edited section becomes a new Event instead of a silently deduplicated one (`ING-05`).
