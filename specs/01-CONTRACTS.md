# 01 — Frozen Contracts (Single Source of Truth)

This file is the **single source of truth** for the frozen database schema (`store.sql`), Rust `Kernel` interface and unrepresentable-state domain types, wire schemas (JSONL ingest, 6 v1 MCP tools + Post-v1 `memory_query`, optional HTTP/UDS endpoints, `<mem-recall>` / `L0 TOC` formats, CLI commands), and canonical error codes. All behavioral specs (`02`–`06`) reference these definitions without duplicating them.

---

## 1. Brand & Neutral Wire Identifiers (`CON-01`)

- External wire contracts MUST use brand-neutral identifiers so the repository or product can be renamed cleanly without breaking clients:
  - MCP tool prefix: `memory_*`
  - HTTP/UDS prefix: `/v1/*`
  - Recall XML wrapper: `<mem-recall ...>...</mem-recall>` (echo-stripper MUST also recognize legacy aliases `<memkernel-recall>` and `<debrief-recall>`)
  - CLI & daemon binary names: `mem`, `memd`
  - Environment variables: `MEM_HOME`, `MEM_DB_PATH`, `MEM_SOCKET`, `MEM_HTTP_ADDR`, `MEM_WORKSPACE_ROOT`
- All product-branded defaults MUST live in one `BrandConfig` struct in `dk-core`:
  - `DEFAULT_DATA_DIR_NAME = ".debrief-kernel"`
  - `DEFAULT_DB_FILENAME = "store.db"`
  - `DEFAULT_SOCKET_FILENAME = "memd.sock"`

---

## 2. Frozen SQLite Schema (`store.sql`) (`CON-02`)

Executed verbatim on database initialization inside one `BEGIN IMMEDIATE` transaction that also sets `PRAGMA user_version = 2` (`STO-01`, with automatic `v1 -> v2` migration adding Sidecar 5 `session_turns`). `store.sql` contains DDL only: connection PRAGMAs (`journal_mode`, `synchronous`, `foreign_keys`, `busy_timeout`) are per-connection setup applied *before* any transaction (`STO-01`), because SQLite silently ignores `journal_mode` and `foreign_keys` changes inside a transaction (verified on SQLite 3.53.4: `journal_mode` stays `delete`, `foreign_keys` stays `0`). All five core tables plus the Day-1 sidecar tables (`anchors`, `anchor_cache`, `claims`, `session_state`, `event_resources`, `session_turns`) live in `main`. Per-connection read-view objects (`_ctx_scopes`, `_dk_ev_<nonce>`, `_dk_it_<nonce>`, `scoped_events`, `scoped_items`) live in `temp`.

```sql
-- ============================================================================
-- CORE TABLES (5: scopes, events, items, tombstones, traces)
-- ============================================================================

-- 1. CoW Hierarchical Scopes
CREATE TABLE IF NOT EXISTS scopes (
  id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
  parent_id   TEXT REFERENCES scopes(id),
  ephemeral   INTEGER NOT NULL DEFAULT 0 CHECK (ephemeral IN (0, 1)),
  protected   INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scopes_parent ON scopes(parent_id);

-- 2. L2: Lossless Append-Only Event Log ($0 write LLM · 4 Salience Slots)
CREATE TABLE IF NOT EXISTS events (
  id           TEXT PRIMARY KEY,              -- ULID ("ev_<26-char ULID>")
  scope_id     TEXT NOT NULL REFERENCES scopes(id),
  lamport_ts   INTEGER NOT NULL CHECK (lamport_ts >= 1),
  root_id      TEXT NOT NULL CHECK (length(root_id) >= 1),
  author_id    TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  session_id   TEXT CHECK (session_id IS NULL OR length(session_id) BETWEEN 1 AND 128),
  channel      TEXT NOT NULL CHECK (length(channel) BETWEEN 1 AND 64),
  external_ref TEXT,
  trust_tier   TEXT NOT NULL CHECK (trust_tier IN ('trusted', 'provisional', 'tainted')),
  kind         TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 64),
  entities     TEXT NOT NULL DEFAULT '',      -- FTS weight 5.0
  title        TEXT NOT NULL DEFAULT '',      -- FTS weight 3.0
  body         TEXT NOT NULL DEFAULT '',      -- FTS weight 2.0
  raw          TEXT NOT NULL DEFAULT '',      -- FTS weight 0.5
  meta_json    TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
  event_time   INTEGER NOT NULL,              -- Epoch ms when event occurred
  ingested_at  INTEGER NOT NULL               -- Epoch ms when kernel persisted it
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_extref
  ON events(scope_id, external_ref) WHERE external_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_scope_time
  ON events(scope_id, trust_tier, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_events_watch
  ON events(scope_id, kind, lamport_ts DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_lamport
  ON events(lamport_ts DESC);                 -- UNIQUE: the DB itself enforces strictly increasing lamport_ts (ENG-04 #4)
CREATE INDEX IF NOT EXISTS idx_events_session
  ON events(session_id, lamport_ts) WHERE session_id IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
  id UNINDEXED, entities, title, body, raw,
  content='events', content_rowid='rowid', tokenize='porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS trg_events_ai AFTER INSERT ON events BEGIN
  INSERT INTO events_fts(rowid, id, entities, title, body, raw)
  VALUES (new.rowid, new.id, new.entities, new.title, new.body, new.raw);
END;

-- 3. L0 / L1: Versioned Knowledge Items (Open kind, CoW Supersession & Correction)
CREATE TABLE IF NOT EXISTS items (
  id            TEXT PRIMARY KEY,             -- ULID ("it_<26-char ULID>")
  scope_id      TEXT NOT NULL REFERENCES scopes(id),
  kind          TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 64),
  pinned        INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
  status        TEXT NOT NULL CHECK (status IN ('active', 'quarantined', 'retired')),
  trust_tier    TEXT NOT NULL CHECK (trust_tier IN ('trusted', 'provisional', 'tainted')),
  root_id       TEXT NOT NULL CHECK (length(root_id) >= 1),
  title         TEXT NOT NULL CHECK (length(title) >= 1),
  body          TEXT NOT NULL,
  tags          TEXT NOT NULL DEFAULT '',
  supersedes_id TEXT REFERENCES items(id) CHECK (supersedes_id IS NULL OR supersedes_id != id),
  corrects_id   TEXT REFERENCES items(id) CHECK (corrects_id IS NULL OR corrects_id != id),
  source_ids    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(source_ids)),
  meta_json     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_scope      ON items(scope_id, pinned, status, trust_tier);
CREATE INDEX IF NOT EXISTS idx_items_kind_time  ON items(scope_id, kind, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_supersedes ON items(supersedes_id) WHERE supersedes_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_corrects   ON items(corrects_id)   WHERE corrects_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_root       ON items(root_id);

CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
  id UNINDEXED, tags, title, body,
  content='items', content_rowid='rowid', tokenize='porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS trg_items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts(rowid, id, tags, title, body)
  VALUES (new.rowid, new.id, new.tags, new.title, new.body);
END;
CREATE TRIGGER IF NOT EXISTS trg_items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, id, tags, title, body)
  VALUES ('delete', old.rowid, old.id, old.tags, old.title, old.body);
END;
CREATE TRIGGER IF NOT EXISTS trg_items_au AFTER UPDATE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, id, tags, title, body)
  VALUES ('delete', old.rowid, old.id, old.tags, old.title, old.body);
  INSERT INTO items_fts(rowid, id, tags, title, body)
  VALUES (new.rowid, new.id, new.tags, new.title, new.body);
END;

-- 4. Tombstones & Non-Regression Traces (Always On)
CREATE TABLE IF NOT EXISTS tombstones (
  target_id  TEXT PRIMARY KEY,
  deleted_at INTEGER NOT NULL,
  reason     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traces (
  trace_id         TEXT PRIMARY KEY,          -- ULID ("tr_<26-char ULID>")
  scope_id         TEXT NOT NULL,
  channel          TEXT NOT NULL,
  model_id         TEXT NOT NULL,
  op_kind          TEXT NOT NULL,             -- "gate"|"resume"|"search"|"query"|"slice"|"save"|"verify"|"claim"
  latency_ms       REAL NOT NULL,
  zone1_hash       TEXT,
  gate_fired       INTEGER NOT NULL DEFAULT 0 CHECK (gate_fired IN (0, 1)),
  injected_tokens  INTEGER NOT NULL DEFAULT 0 CHECK (injected_tokens >= 0),
  emitted_ids_json TEXT CHECK (emitted_ids_json IS NULL OR json_valid(emitted_ids_json)),
  cited            INTEGER CHECK (cited IS NULL OR cited IN (0, 1)),
  cited_ids_json   TEXT CHECK (cited_ids_json IS NULL OR json_valid(cited_ids_json)),
  candidates_json  TEXT CHECK (candidates_json IS NULL OR json_valid(candidates_json)),
  feedback         TEXT CHECK (feedback IS NULL OR feedback IN ('helped', 'hurt')),
  created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traces_time ON traces(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traces_scope_time ON traces(scope_id, created_at DESC);

-- ============================================================================
-- DAY-1 SIDECARS (Joined by item_id / scope_id / event_id — zero edits to core tables)
-- ============================================================================

-- Sidecar 1: Opt-In Ground-Truth Anchors + Per-Worktree Freshness Cache (OPEN-03)
CREATE TABLE IF NOT EXISTS anchors (
  id          TEXT PRIMARY KEY,               -- ULID ("an_<26-char ULID>")
  item_id     TEXT NOT NULL REFERENCES items(id),
  verifier    TEXT NOT NULL CHECK (length(verifier) BETWEEN 1 AND 64),
  ref_json    TEXT NOT NULL CHECK (json_valid(ref_json)),
  fingerprint TEXT NOT NULL,                  -- SHA-256 hex (64 lowercase hex chars) or "" for file_exists (Rust: Option<Sha256Hex>)
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anchors_item ON anchors(item_id);

CREATE TABLE IF NOT EXISTS anchor_cache (
  anchor_id        TEXT NOT NULL REFERENCES anchors(id) ON DELETE CASCADE,
  workspace_root   TEXT NOT NULL CHECK (length(workspace_root) BETWEEN 1 AND 1024),
  status           TEXT NOT NULL CHECK (status IN ('current', 'drifted', 'missing', 'unknown')),
  cached_mtime_ms  INTEGER,
  cached_size      INTEGER,
  shifted_ref_json TEXT CHECK (shifted_ref_json IS NULL OR json_valid(shifted_ref_json)),
  checked_at       INTEGER NOT NULL,
  PRIMARY KEY (anchor_id, workspace_root)
);

-- Sidecar 2: Short-TTL Advisory Claims
CREATE TABLE IF NOT EXISTS claims (
  scope_id   TEXT NOT NULL REFERENCES scopes(id),
  resource   TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
  author_id  TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  intent     TEXT NOT NULL CHECK (length(intent) BETWEEN 1 AND 256),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (scope_id, resource, author_id)
);
CREATE INDEX IF NOT EXISTS idx_claims_scope_exp ON claims(scope_id, expires_at);

-- Sidecar 3: Durable Per-Session Runtime State (Survives short-lived hook processes; never deleted by GC)
CREATE TABLE IF NOT EXISTS session_state (
  session_id             TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
  scope_id               TEXT NOT NULL REFERENCES scopes(id),
  author_id              TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  tainted                INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
  taint_reason           TEXT,
  tainted_at             INTEGER,
  last_watch_lamport_ts  INTEGER NOT NULL DEFAULT 0 CHECK (last_watch_lamport_ts >= 0),
  watched_resources_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(watched_resources_json)),
  zone1_hash             TEXT,
  zone1_compiled_at      INTEGER,
  zone1_pinned_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(zone1_pinned_ids_json)), -- rendered Pin IDs pull-verified on warm reads (ZON-02)
  scope_chain_hash       TEXT,                  -- SHA-256 of the full resolved chain; any change forces Zone 1 recompile (ZON-02)
  last_turn_at           INTEGER,               -- last run_gate call; KV-cache coldness is measured from here (ZON-02)
  updated_at             INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_scope ON session_state(scope_id, updated_at DESC);

-- Sidecar 4: Resource index for the Watchlist (populated at ingest from meta.resources[]; WCH-01..03)
CREATE TABLE IF NOT EXISTS event_resources (
  resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
  event_id TEXT NOT NULL REFERENCES events(id),
  PRIMARY KEY (resource, event_id)
) WITHOUT ROWID;

-- Sidecar 5: Active Per-Session Turn Trace Ledger (coordinates Gate + mid-turn read traces -> atomic finalize_turn)
CREATE TABLE IF NOT EXISTS session_turns (
  session_id      TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
  turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
  trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
  cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
  finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
  updated_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);
```

### Per-Connection Scoped `TEMP` Views (`CON-03`)

Materialized on every read-only connection before enabling `PRAGMA query_only = ON` (and, in Post-v1 `memory_query`, attaching `sqlite3_set_authorizer`). `<nonce>` is a fresh per-connection 128-bit `Entropy`-sourced lowercase hex string (32 chars).

```sql
CREATE TEMP TABLE _ctx_scopes (
  scope_id TEXT PRIMARY KEY,
  depth    INTEGER NOT NULL CHECK (depth >= 0)
);

CREATE TEMP VIEW _dk_ev_<nonce> AS
SELECT e.*, s.depth AS scope_depth
FROM events e
JOIN _ctx_scopes s ON s.scope_id = e.scope_id
LEFT JOIN tombstones t ON t.target_id = e.id
WHERE t.target_id IS NULL
  AND e.trust_tier != 'tainted';

CREATE TEMP VIEW scoped_events AS
SELECT * FROM _dk_ev_<nonce>;

CREATE TEMP VIEW _dk_it_<nonce> AS
SELECT i.*, s.depth AS scope_depth
FROM items i
JOIN _ctx_scopes s ON s.scope_id = i.scope_id
LEFT JOIN tombstones t ON t.target_id = i.id
WHERE t.target_id IS NULL
  AND i.trust_tier != 'tainted'
  AND i.status = 'active'
  AND NOT EXISTS (
    SELECT 1
    FROM items c
    JOIN _ctx_scopes s2 ON s2.scope_id = c.scope_id
    LEFT JOIN tombstones t2 ON t2.target_id = c.id
    WHERE c.id != i.id
      AND c.trust_tier != 'tainted'
      AND (c.status = 'active' OR (c.status = 'retired' AND t2.target_id IS NOT NULL)) -- forgotten active successors keep shadowing; quarantined/retired copies do not (STO-08, OPEN-04)
      AND s2.depth <= s.depth
      AND (c.trust_tier = 'trusted' OR i.trust_tier != 'trusted')
      AND (c.supersedes_id = i.id OR c.corrects_id = i.id)
  );

CREATE TEMP VIEW scoped_items AS
SELECT * FROM _dk_it_<nonce>;
```

---

## 3. Rust Domain Types & Deep `Kernel` Interface (`CON-04`)

### Refinement / Newtype Wrappers (Make Illegal States Unrepresentable)

Every validated identifier and bounded scalar wraps a private inner value with a fallible constructor (`TryFrom` / `parse`):

```rust
// All IDs reject empty strings, NUL bytes, control chars, and enforce max byte lengths.
pub struct ScopeId(String);        // 1..=128 ASCII [a-zA-Z0-9:._/-]
pub struct EventId(String);        // "ev_" + 26-char Crockford ULID
pub struct ItemId(String);         // "it_" + 26-char Crockford ULID
pub struct TraceId(String);        // "tr_" + 26-char Crockford ULID
pub struct AnchorId(String);       // "an_" + 26-char Crockford ULID
pub struct SessionId(String);      // 1..=128 non-control UTF-8
pub struct AuthorId(String);       // 1..=128 non-control UTF-8
pub struct ChannelName(String);    // 1..=64 lowercase [a-z0-9._-]
pub struct ResourceKey(String);    // 1..=256 "<prefix>:<value>", e.g. "file:src/auth/session.ts"
pub struct LamportTs(u64);         // >= 1 for events; 0 allowed only for empty cursor
pub struct EpochMs(i64);           // Unix timestamp in milliseconds
pub struct TokenCount(u32);        // Deterministic ESTIMATE: ceil(utf8_bytes / 4). Under-counts code and CJK text;
                                   // every "token cap" in this kit caps this estimate, not a model tokenizer.
pub struct Sha256Hex(String);      // Exactly 64 lowercase hex chars
pub struct WorkspaceRoot(String);  // 1..=1024 canonical non-empty path without NUL (OPEN-03)

/// Target of `forget`: an Event or an Item, never an arbitrary string.
pub enum TombstoneTarget { Event(EventId), Item(ItemId) }

/// Erasure mode for `forget` (ADR-0007): Hide (Tombstone only) or Purge (scrub SQLite/FTS5/WAL bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetMode { Hide, Purge }

/// Identity of the caller, bound by edge transport adapters (`dk-mcp`, `mem`) from launch configuration
/// (env / config file / CLI flags of the human operator) — NEVER from LLM tool arguments.
/// Over UDS, edge adapters forward `RequestContext` explicitly to `memd`; over HTTP, `memd` binds
/// `channel` and `binding` from per-connector bearer tokens (`connectors.toml`). See ADR-0008 and MCP-05.
pub struct RequestContext {
    pub session_id: Option<SessionId>,         // None = unbound; TNT-05 applies `unbound_session_policy`
    pub author_id: AuthorId,                   // one acting human or agent instance; parallel agents differ
    pub channel: ChannelName,                  // bound by transport / connector token (ADR-0008)
    pub binding: ScopeChainRequest,            // widest chain this caller may read/write; requests may only narrow it
    pub workspace_root: Option<WorkspaceRoot>, // per-request worktree root for read-time Anchor freshness (OPEN-03)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustTier { Tainted, Provisional, Trusted }

/// Item lifecycle status. Freshness (`drifted`/`missing`) is a per-worktree read-time observation,
/// NOT a global item lifecycle status (OPEN-03).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemStatus { Active, Quarantined, Retired }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorStatus { Current, Drifted, Missing, Unknown }

/// Proof token required for privileged mutations (pinned=1, protected-scope rule/principle,
/// clearing session_taint, approving quarantined items, forget/purge, pruning sessions).
/// Never constructible by MCP tool handlers from unauthenticated LLM args — only by explicit
/// CLI human commands or verified user-confirmation surfaces.
pub struct HumanApproval {
    approver: AuthorId,
    reason: String,
    _sealed: (),
}
impl HumanApproval {
    pub fn from_explicit_human(approver: AuthorId, reason: impl Into<String>) -> Result<Self, KernelError>;
}

/// Private to dk-core! Constructible ONLY through Sandbox::open_read_only() after
/// binding _ctx_scopes, double-layer nonce TEMP VIEWs, PRAGMA query_only=ON, and sqlite3_limit
/// (plus sqlite3_set_authorizer and progress_handler in Post-v1 `memory_query`).
pub(crate) struct SandboxedReadHandle { /* ... */ }

/// Private to dk-core! Constructible ONLY through IngestPipeline::validate(), which applies
/// channel TrustTier policy, secret redaction, echo stripping, and code tokenization.
pub(crate) struct ValidatedEnvelope { /* ... */ }
```

### The Only Three Internal Seams (`CON-05`)

No other trait ports exist inside `dk-core` (see [ADR-0002](../docs/adr/0002-deep-kernel-module-and-real-seams.md)). Each has exactly two real adapters: an OS adapter (`OsClock`, `OsWorkspaceFs`, `OsEntropy`) and a deterministic one in `dk-testkit` (`SimClock`, `SimWorkspaceFs`, `SimEntropy`).

```rust
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> EpochMs;
    /// Monotonic instant in milliseconds for latency & timeout measurement.
    fn monotonic_ms(&self) -> u64;
}

/// Sole source of randomness in dk-core: view nonces (SBX-01) and the random bits of every
/// ULID. Production: OS CSPRNG. DST: seeded PRNG, so a SIM_SEED replays to a byte-identical DB
/// (VER-03 #6). Without this seam the DST determinism invariant is unachievable.
pub trait Entropy: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

pub enum ReadOutcome {
    Bytes(Vec<u8>),
    NotFound,
    SecretWithheld,   // .env, *.pem, *.key, credentials, etc.
    TooLarge { size_bytes: u64 }, // > 1 MiB
}

pub struct FileMeta {
    pub exists: bool,
    pub size_bytes: u64,
    pub mtime_ms: i64,
    pub is_secret_path: bool,
}

pub struct WorkspaceSnapshot {
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub status_lines: Vec<String>,   // e.g. "M src/auth/session.ts (+38/-11)"
    pub last_test_summary: Option<String>,
}

/// Every method takes `root: &WorkspaceRoot` from `RequestContext` so one `Kernel` / `memd`
/// serves many Git worktrees simultaneously with per-worktree Anchor freshness (OPEN-03).
/// `OsWorkspaceFs` MUST NOT spawn `git` (INV-05): it may read `<root>/.git/HEAD` for
/// `branch`/`head_sha`; `status_lines` come from the caller-supplied snapshot (RES-01).
pub trait WorkspaceFs: Send + Sync {
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError>;
    fn read_capped(&self, root: &WorkspaceRoot, rel_path: &str, max_bytes: usize) -> Result<ReadOutcome, KernelError>;
    fn workspace_snapshot(&self, root: &WorkspaceRoot) -> Result<Option<WorkspaceSnapshot>, KernelError>;
}
```

### Deep `Kernel` Interface (`CON-06`)

```rust
pub struct Kernel<C: Clock, F: WorkspaceFs, E: Entropy> { /* private SQLite WAL conn + config + adapters */ }

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    pub fn open(config: KernelConfig, clock: C, fs: F, entropy: E) -> Result<Self, KernelError>;

    // Scopes (`resolve_scope_chain` is private `pub(crate)` — callers always pass `ScopeChainRequest`)
    pub fn ensure_scope(&self, req: EnsureScopeRequest) -> Result<ScopeRecord, KernelError>;
    pub fn gc_ephemeral_scopes(&self, older_than_ms: EpochMs) -> Result<GcReport, KernelError>;

    // Ingest & Session State (single batch-only ingest entry point; automated GC never deletes session_state)
    pub fn ingest(&self, reqs: Vec<IngestRequest>) -> Result<Vec<IngestReceipt>, KernelError>;
    pub fn mark_session_tainted(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, reason: &str) -> Result<SessionState, KernelError>;
    pub fn clear_session_taint(&self, session_id: &SessionId, approval: HumanApproval) -> Result<SessionState, KernelError>;
    pub fn record_watched_resources(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, resources: &[ResourceKey]) -> Result<SessionState, KernelError>;
    pub fn prune_sessions(&self, older_than_ms: EpochMs, include_tainted: bool, approval: HumanApproval) -> Result<PruneReport, KernelError>;

    // Items & Governance
    pub fn save_item(&self, req: SaveItemRequest) -> Result<SaveItemReceipt, KernelError>;
    pub fn list_quarantined(&self, req: InboxRequest) -> Result<Vec<ItemRecord>, KernelError>;
    pub fn approve_item(&self, item_id: &ItemId, pin: bool, approval: HumanApproval) -> Result<ItemRecord, KernelError>;
    pub fn quarantine_item(&self, item_id: &ItemId, reason: &str) -> Result<QuarantineReport, KernelError>;
    pub fn forget(&self, target: TombstoneTarget, mode: ForgetMode, reason: &str, approval: HumanApproval) -> Result<TombstoneRecord, KernelError>;

    // Scoped Reads, Gate, Zones & Resume
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError>;
    pub fn slice_events(&self, req: SliceRequest) -> Result<SliceResponse, KernelError>;
    pub fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError>;
    pub fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError>;
    pub fn resume(&self, req: ResumeRequest) -> Result<ResumeResponse, KernelError>;
    // Post-v1 deferred (VS-06, ADR-0004):
    // pub fn query_sql(&self, req: QuerySqlRequest) -> Result<QuerySqlResponse, KernelError>;

    // Day-1 Sidecars
    pub fn verify_items(&self, req: VerifyRequest) -> Result<VerifyResponse, KernelError>;
    pub fn claim_resource(&self, req: ClaimRequest) -> Result<ClaimResponse, KernelError>;
    pub fn list_active_claims(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Vec<ClaimRecord>, KernelError>;

    // Observability, Turn Lifecycle, Replay & Diagnostics
    pub fn active_turn(&self, session_id: &SessionId) -> Result<Option<SessionTurn>, KernelError>;
    pub fn set_turn_cursor(&self, session_id: &SessionId, cursor: serde_json::Value) -> Result<(), KernelError>;
    pub fn finalize_turn(&self, req: FinalizeTurnRequest) -> Result<FinalizeTurnReceipt, KernelError>;
    pub fn list_traces(&self, limit: usize, scope_id: Option<&ScopeId>) -> Result<Vec<TraceRecord>, KernelError>;
    pub fn list_traces_filtered(&self, limit: usize, scope_id: Option<&ScopeId>, op_kind: Option<TraceOpKind>) -> Result<Vec<TraceRecord>, KernelError>;
    pub fn get_trace(&self, trace_id: &TraceId) -> Result<TraceRecord, KernelError>;
    pub fn trace_stats(&self, last_n: usize, scope_id: Option<&ScopeId>, op_kind: Option<TraceOpKind>) -> Result<TraceStats, KernelError>;
    pub fn record_turn_outcome(&self, trace_id: &TraceId, assistant_text: &str) -> Result<TurnOutcomeReceipt, KernelError>;
    pub fn update_trace_model_if_unknown(&self, trace_id: &TraceId, model_id: &str) -> Result<bool, KernelError>;
    pub fn record_feedback(&self, trace_id: &TraceId, feedback: TraceFeedback) -> Result<FeedbackReceipt, KernelError>;
    pub fn diff(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, since_ms: EpochMs) -> Result<DiffReport, KernelError>;
    pub fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError>;
    pub fn doctor(&self) -> Result<DoctorReport, KernelError>;
    // Conditional on VS-04 embedded WAL benchmark (OPEN-05):
    // pub fn apply_writes(&self, ops: Vec<WriteOp>) -> Result<Vec<Result<WriteReceipt, KernelError>>, KernelError>;
}
```

**Ordering & Concurrency Contract**:
- Every write method runs inside an atomic SQLite WAL transaction (`BEGIN IMMEDIATE`). Every method that appends an `Event` (including audit events) assigns `lamport_ts = max(events.lamport_ts) + 1` inside that transaction (`STO-03`). Writes that append no `Event` (claims, session_state, anchor_cache, item status) do not touch `lamport_ts`; items, claims, and session rows carry no lamport column.
- Every read method (`search`, `slice_events`, `compile_zone1`, `run_gate`, `resume`, `verify_items`, `list_active_claims`, `diff`) reads through a per-request `SandboxedReadHandle` (`SBX-05`) so reads never block writers and writers never block reads.
- Read methods with durable side effects — `compile_zone1` / `run_gate` (`session_state.zone1_*`, `zone1_pinned_ids_json`, `last_turn_at`, `scope_chain_hash`, `last_watch_lamport_ts`) and per-worktree `anchor_cache` updates (`ANC-04`) — apply them through the writer path after the read completes. These writes are mandatory and never dropped under backpressure.
- Every `run_gate`, `resume`, `search`, and `slice_events` call records a `traces` row (best-effort if DB is opened strictly read-only in diagnostic mode; mandatory in normal operation; the only write an optional `memd` may drop under backpressure, `DAE-02`).

### Request / Response Types Frozen by `VS-01` (`CON-06a`)

`VS-01` freezes every v1 core type below in `crates/dk-core/src/types.rs` (with rustdoc), adding slice-specific types cleanly as `VS-02`..`VS-04` land; anything not implied here is a contract change to this file.

| Type(s) | Fields already implied | Source |
| :--- | :--- | :--- |
| `RequestContext`, `ScopeChainRequest`, `WorkspaceRoot`, `ForgetMode` | Defined above / `primary`, `extra_roots` | `CON-04`, `STO-06`, `STO-09` |
| `EnsureScopeRequest` | `id`, `parent_id`, `ephemeral`, `protected` | `STO-05`, `TNT-05` |
| `IngestRequest` / `IngestReceipt` | §4.1 envelope + `RequestContext` / `event_id: Option<EventId>`, `deduplicated`, `tombstoned`, `content_mismatch`, `skipped_echo_only`, `redaction_count`, `trust_tier` | `ING-01`..`ING-06` |
| `SaveItemRequest` / `SaveItemReceipt` | §4.2 `memory_save` input + `relies_on: Vec<ItemId>`, `root_id` (default: own `ItemId`), `approval: Option<HumanApproval>`, `ctx: RequestContext` / §4.2 output (`dependent_item_ids` filtered to caller visibility) | `TNT-03`..`TNT-06` |
| `GateRequest` / `GateResponse` | `ctx`, `prompt`, `open_files`, `active_resources`, `force_cold_refresh` / `zone1: Option<Zone1Packet>` (present only when recompiled), `zone2_xml: Option<String>`, `emitted_ids`, `injected_tokens`, `gate_fired`, `trace_id` | `GAT-02`, `WCH-01`, `ZON-02` |
| `Zone1Request` / `Zone1Packet`, `OverflowWarning` | `ctx`, `force_cold_refresh` / `toc_markdown`, `token_count`, `zone1_hash`, `pinned_ids`, `recompiled`, `critical_invalidation`, `overflow_warning` / `omitted_pinned_ids`, `suggested_unpin_ids` | `ZON-01`, `ZON-02` |
| `SearchRequest` / `SearchResponse`, `SearchHit` | §4.2 `memory_search` / score components listed in `TRC-01` + `anchor_status`, `stale_badge` | `SRC-*` |
| `SliceRequest/Response`, `ResumeRequest/Response`, `VerifyRequest/Response`, `ItemVerificationResult`, `ClaimRequest/Response`, `ClaimRecord`, `HashConflict` | §4.2 tool schemas, minus fields moved to `RequestContext` | `CON-08` |
| `TurnOutcomeReceipt`, `FeedbackReceipt`, `TraceOpKind`, `ReplayRequest` / `ReplayReport` | `trace_id`, `cited`, `cited_ids` / `trace_id`, `op_kind`, `feedback`, `affects_replay` / `last_n`, `candidate_policy` / metrics in `TRC-03` incl. cited-ID retention | `TRC-02`, `TRC-03` |
| `SessionTurn`, `FinalizeTurnRequest`, `FinalizeTurnReceipt` | Active per-session turn trace ledger (`session_turns`) + atomic model backfill & citation finalization | `CON-02`, `TRC-02` |
| `InboxRequest`, `PruneReport` | `scope_id: Option<ScopeId>`, `limit` / `pruned_sessions`, `skipped_tainted` | `TNT-05`, `STO-07` |
| `KernelConfig`, `GatePolicy`, `ChannelTrustPolicy`, `ToolTaintPolicy`, `KernelFeatures` | `GAT-01`, `TNT-01`, `TNT-08`, `ENG-04` | — |
| `ScopeRecord`, `GcReport`, `SessionState`, `ItemRecord`, `EventRecord`, `ItemSummary`, `EventPointer`, `SimilarItemHit`, `AnchorInput`, `QuarantineReport`, `TombstoneRecord`, `TraceRecord`, `TraceFeedback`, `DiffReport`, `DoctorReport` | Defined cleanly in `VS-01` (`crates/dk-core/src/types.rs`) with rustdoc | — |

---

## 4. Wire Contracts (`CON-07`)

### 4.1 Ingest Envelope (`POST /v1/ingest` & `mem ingest` JSONL)

```json
{
  "scope": "space:personal",
  "channel": "telegram",
  "event_time": 1765000000000,
  "author": "alice:human",
  "body": "Maya moved to SF, eats fish.",
  "external_ref": "tg:chat_42:msg_991",
  "entities": "Maya SF dinner",
  "title": "Dinner plans",
  "raw": "",
  "kind": "note",
  "root_id": "tg:chat_42:msg_991",
  "session_id": "sess_01",
  "meta": {}
}
```

| Field | Required | Constraints & Defaults |
| :--- | :--- | :--- |
| `scope` | **Yes** | Valid `ScopeId`; auto-creates root scope if missing only when `auto_create_scope = true` (default `true` for CLI/HTTP ingest, `parent_id = NULL` unless `parent_scope` supplied) |
| `channel` | **Yes** | Valid `ChannelName`; drives deterministic kernel `TrustTier` policy. Over HTTP, `memd` validates `channel` against the caller's connector token (`connectors.toml`); over CLI, `channel = "cli"` requires a controlling TTY (else `cli-unattended`, `provisional`). See [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md) |
| `event_time` | **Yes** | Integer Unix epoch milliseconds (`>= 0`) |
| `author` | **Yes** | Valid `AuthorId` |
| `body` | **Yes** | UTF-8 string (may be empty only if `title` or `raw` is non-empty); max 256 KiB |
| `external_ref` | No | Optional idempotency key; unique within `(scope_id, external_ref)` |
| `entities` | No | Default `""`; kernel appends deterministic code-identifier splits from `entities`, `title`, and `body` |
| `title` | No | Default `""`; max 4 KiB |
| `raw` | No | Default `""`; max 1 MiB accepted; stored value (head + marker + tail) is at most `65,536` bytes *including* the `[...truncated by kernel...]` marker (`ING-03`) |
| `kind` | No | Default `"turn"`; open string (`1..=64` chars) |
| `root_id` | No | Default: `external_ref` if present, else the generated `EventId` |
| `session_id` | No | Persisted in `events.session_id`. When the transport binds a session (`RequestContext`), an envelope value MUST equal it (`ERR_PRIVILEGE_VIOLATION` otherwise). A `tainted` event flips `session_state.tainted = 1`; every event ingested while the session is tainted is itself stored `tainted` (`ING-06`) |
| `meta` | No | Default `{}`; JSON object; secrets redacted before storage. `meta.resources?: string[]` lists `ResourceKey`s the event touched and populates `event_resources` (`WCH-*`) |

**Prohibited caller field**: An envelope containing a `trust_tier` key MUST be rejected with `ERR_PRIVILEGE_VIOLATION` on every surface (HTTP, UDS, CLI, MCP) so buggy connectors fail loudly instead of silently expecting self-certified trust. Any other unknown key is rejected with `ERR_INVALID_INPUT`.

### 4.2 Universal 6-Tool v1 MCP Surface (+ Post-v1 `memory_query`) (`CON-08`)

Every MCP tool runs over JSON-RPC 2.0 stdio and returns structured JSON (plus rendered `<mem-recall>` text for `memory_resume` and optional compact rendering for `memory_search`).

**Identity is not a tool argument.** `session_id`, `author_id`, and `workspace_root` come from the server's `RequestContext`, bound at launch (`MCP-05`). `scope` + `parent_scopes` MUST resolve to a chain contained in the bound chain; a request that would widen it (e.g. `parent_scopes: ["user:maya"]` from a pair session) fails with `ERR_PRIVILEGE_VIOLATION`. Without this, the session-taint wall (`TNT-05`) is bypassed by omitting `session_id`, and the multiplayer privacy guarantee (`US-18`) is bypassed by naming another compartment.

1. **`memory_resume`**
   - Input: `{ "scope": string, "parent_scopes"?: string[], "workspace_snapshot"?: WorkspaceSnapshot }`
   - Output: `{ "packet_xml": string, "token_count": int, "checkpoint": ItemSummary | null, "anti_patterns": ItemSummary[], "active_claims": ClaimRecord[], "workspace": WorkspaceSnapshot | null, "l2_pointers": EventPointer[], "trace_id": string }`
2. **`memory_search`**
   - Input: `{ "query": string, "scope": string, "parent_scopes"?: string[], "kind"?: string, "limit"?: int (1..=25, default 8), "include_events"?: bool (default true), "include_items"?: bool (default true), "verify_anchors"?: bool (default true), "compact"?: bool (default true) }`
   - Output: `{ "hits": SearchHit[], "total_candidates": int, "trace_id": string }`
3. **`memory_slice`**
   - Input: `{ "event_id": string, "scope": string, "parent_scopes"?: string[], "window"?: int (0..=20, default 6) }`
   - Output: `{ "center_event_id": string, "events": EventRecord[], "trace_id": string }`
4. **`memory_save`**
   - Input: `{ "scope": string, "kind": string, "title": string, "body": string, "tags"?: string, "pinned"?: bool (default false), "supersedes_id"?: string, "corrects_id"?: string, "source_ids"?: string[], "relies_on"?: string[], "root_id"?: string, "anchors"?: AnchorInput[], "meta"?: object }`
   - Output: `{ "item": ItemRecord, "similar_active": SimilarItemHit[], "dependent_item_ids": string[], "quarantined_by_taint": bool, "requires_human_approval": bool, "shadowing_blocked": bool }`
   - *Privilege rule*: MCP callers (LLM agents) CANNOT pass `HumanApproval`. If `pinned == true` or (`kind in ["rule","principle"]` on an explicitly `protected = 1` scope), `memory_save` MUST persist the item with `status = 'quarantined'`, `pinned = 0`, `meta_json.pending_approval = true` (recording `requested_pinned: true` if requested) and return `requires_human_approval: true`. Ordinary unpinned saves (including `rule`/`principle`) on non-protected scopes succeed without approval. `dependent_item_ids` is filtered to items visible under the caller's `Scope Binding` (`TNT-06`).
5. **`memory_verify`**
   - Input: `{ "item_ids": string[] (1..=50), "scope": string, "parent_scopes"?: string[] }`
   - Output: `{ "results": ItemVerificationResult[], "elapsed_ms": number }`
6. **`memory_claim`**
   - Input: `{ "scope": string, "resource": string, "intent": string, "ttl_sec"?: int (30..=3600, default 300), "expected_hash"?: string, "check_only"?: bool (default false) }`
   - Output: `{ "granted": bool, "claim": ClaimRecord | null, "active_peer_claims": ClaimRecord[], "hash_conflict": HashConflict | null }`
7. **`memory_query` *(Post-v1 — Deferred to `VS-06`, [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md))***
   - Input: `{ "sql": string, "params"?: (string | number | null)[], "scope": string, "parent_scopes"?: string[] }`
   - Output: `{ "columns": string[], "rows": json[][], "truncated": bool, "row_count": int, "byte_count": int, "elapsed_ms": number, "trace_id": string }`

### 4.3 Optional `memd` HTTP / Unix Domain Socket Endpoints (`CON-09`)

Built in `VS-04` only if the embedded WAL `Fixture 6` benchmark or HTTP connector needs justify a daemon (**OPEN-05**). Served over Unix socket (`$MEM_HOME/memd.sock`, mode `0600`) and optional loopback-only HTTP (`127.0.0.1:<port>`, default `127.0.0.1:7742`, NEVER `0.0.0.0`).

- **Per-client `RequestContext` contract ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md))**:
  - **UDS (`0600`, same UID)**: Edge adapters (`dk-mcp`, `mem`) forward their launch-bound `RequestContext` in an explicit `ctx` envelope field (`{ "ctx": { "session_id", "author_id", "channel", "binding", "workspace_root" }, "payload": ... }`). `memd` enforces narrowing against `ctx.binding` and NEVER accepts `HumanApproval` over the wire (approval commands run locally in `mem` CLI).
  - **Loopback HTTP**: Every HTTP request MUST carry `Authorization: Bearer <token>` matching `$MEM_HOME/connectors.toml` (mode `0600`, which binds each token to `(allowed_channels, allowed_scopes)`), an exact `Host` header naming the bound loopback address, no `Origin` header (`403`), and JSON/NDJSON `Content-Type` (`DAE-01`). `memd` rejects any request whose `channel` or `scope` exceeds its token's grant (`ERR_PRIVILEGE_VIOLATION`).

| Method & Path | Purpose | Sync Durability |
| :--- | :--- | :--- |
| `GET /v1/health` | Liveness, schema version, WAL stats, queue depth | Read-only |
| `POST /v1/ingest` | Ingest 1 JSON object or NDJSON batch (`Content-Type: application/json` or `application/x-ndjson`) | Awaits WAL `COMMIT` ACK |
| `POST /v1/gate` | Execute `<50 ms` pre-turn Gate + Zone 1/2 check | Read + `session_state` write (awaits WAL ACK; never dropped) + trace write |
| `POST /v1/resume` | Execute `memory_resume(scope)` | Read-only + trace write |
| `POST /v1/search` | Execute `memory_search` | Read-only + trace write |
| `POST /v1/slice` | Execute `memory_slice` | Read-only + trace write |
| `POST /v1/items` | Execute `memory_save` | Awaits WAL `COMMIT` ACK |
| `POST /v1/verify` | Execute `memory_verify` | Read-only + `anchor_cache` update |
| `POST /v1/claims` | Execute `memory_claim` | Awaits WAL `COMMIT` ACK |
| `POST /v1/session/taint` | Monotonically mark `session_taint = 1` | Awaits WAL `COMMIT` ACK |
| `POST /v1/session/watch` | Append `watched_resources` for session | Awaits WAL `COMMIT` ACK |
| `POST /v1/query` *(Post-v1)* | Execute sandboxed `memory_query` | Read-only + trace write |

### 4.4 Canonical `<mem-recall>` and `L0 TOC` Wire Formats (`CON-10`)

- **Zone 1 `L0 TOC`** (plain Markdown wrapped in HTML comments; hard cap `<= 800` tokens):
  ```markdown
  <!-- MEM L0 TOC (scope: <scope_chain> · hash: <zone1_hash_12>) -->
  ## Hard Invariants
  - [<kind> · <scope_id> · <item_id>] <title>: <compact_body>

  ## Memory Map
  - <scope_id>: <bucketed_item_count> items, <bucketed_event_count> events (<top_tags_or_entities>)
  <!-- /MEM L0 TOC -->
  ```
  Counts are bucketed to their leading power of ten (`0`, `1+`, `10+`, `100+`, `1k+`, `10k+`, ...). Raw counts change on every ingested turn, so un-bucketed counts would make every recompile byte-different and bust a warm KV cache (`ZON-01`, `P6`).
- **Zone 2 Recall Wrapper** (all dynamic injections use `<mem-recall>` so echo-stripping is 100% deterministic):
  ```xml
  <mem-recall op="gate|resume|peer_change_alert|conflict_escalation" scope="<scope_id>">
  ...body...
  </mem-recall>
  ```

### 4.5 CLI Surface & Exit Codes (`CON-11`)

Binary: `mem` (daemon binary: `memd`). All commands support `--json` for machine output and `--db <path>` / `--socket <path>`.

| Command | Purpose |
| :--- | :--- |
| `mem ingest --scope <id> [--channel <ch>] [--parent <id>]` | Stream JSONL from stdin into the Ingest Pipeline |
| `mem gate --scope <id> [--session <id>] [--files <csv>]` | Run `<50 ms` pre-turn Gate + Zone 1/2 output. Reads the prompt from **stdin**, never argv: Linux caps one argv string at 128 KiB (`MAX_ARG_STRLEN`) and argv is visible to every local user via `ps` |
| `mem hook <user-prompt-submit\|post-tool-use\|stop>` | Read the harness hook JSON from stdin and run the matching kernel step (gate / watch + `ToolTaintPolicy` taint / turn ingest), so connector scripts stay one line and security classification stays in tested Rust (`TNT-08`, `CNN-01`) |
| `mem resume <scope_id> [--session <id>]` | Print Zone-2 `Resume Packet` |
| `mem search <query> --scope <id> [--kind <k>] [--limit <n>]` | Run 4-slot FTS5 + MMR search |
| `mem slice <event_id> --scope <id> [--window <n>]` | Print raw L2 causal slice |
| `mem save --scope <id> --kind <k> --title <t> --body <b> [--tags <t>] [--pin] [--supersedes <id>] [--corrects <id>] [--approve]` | Save curated `Item`; `--pin` / `--approve` supplies `HumanApproval` only after the controlling-TTY challenge of `CLI-02` |
| `mem verify <item_id...> --scope <id>` | Live per-worktree ground-truth `Anchor` check |
| `mem claim <resource> --scope <id> --author <a> --intent <i> [--ttl <sec>] [--expected-hash <h>]` | Acquire/check advisory `Claim` |
| `mem inbox [--scope <id>] [--include-tainted]` | Non-blocking review of quarantined/pending `Items` (`--include-tainted` also inspects tainted `Events` behind the `CLI-02` TTY challenge; `TNT-02`) |
| `mem approve <item_id...> [--pin] [--reason <r>]` / `mem approve --session <id>` | Human approval promoting one or more quarantined items (one TTY challenge per batch) or clearing `Session Taint` |
| `mem quarantine <item_id> --reason <r>` | Quarantine item and cascade to relying dependents |
| `mem forget <target_id> --reason <r> --yes [--purge]` | Hide via `Tombstone` (default) or physically scrub SQLite/FTS5/WAL bytes (`--purge`, [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)) |
| `mem session prune --older-than <duration> [--include-tainted] --reason <r>` | Human-approved deletion of old `session_state` rows (skips `tainted = 1` unless `--include-tainted`; `STO-07`) |
| `mem trace [--last <n>] [--scope <id>]` | Inspect recent `traces` (incl. `emitted_ids` and `cited_ids`) |
| `mem diff --scope <id> --since <duration_or_ms>` | Show `Items`, `Events`, `Tombstones`, and `Anchors` changed since timestamp |
| `mem replay [--last <n>] [--threshold <f>] [--margin <f>] [--mmr-lambda <f>] [--max-card-tokens <n>]` | Offline non-regression replay over logged `traces` (incl. cited-ID retention) |
| `mem doctor` | Verify WAL integrity, FTS5 sync, view self-test, and optional socket health |
| `mem mcp` | Run 6-tool v1 MCP stdio server |
| `mem query <sql> --scope <id> [--include-tainted]` *(Post-v1)* | Deferred to `VS-06`: run sandboxed read-only SQL |

**Canonical Exit Codes**: `0` OK · `2` invalid arguments/input · `3` sandbox or privilege denied · `4` not found · `5` conflict (OCC hash mismatch or active peer claim) · `6` timeout / resource cap exceeded · `10` internal/storage error.

---

## 5. Canonical Error Codes (`CON-12`)

Every `KernelError` maps deterministically to one stable `code` string across Rust, HTTP, MCP, and CLI:

| `KernelError` Variant | Wire Code | HTTP | CLI Exit |
| :--- | :--- | :--- | :--- |
| `InvalidInput` | `ERR_INVALID_INPUT` | `400` | `2` |
| `ScopeNotFound` / `ItemNotFound` / `EventNotFound` | `ERR_NOT_FOUND` | `404` | `4` |
| `ScopeCycle` / `LineageCycle` | `ERR_CYCLE_DETECTED` | `409` | `5` |
| `PrivilegeViolation` | `ERR_PRIVILEGE_VIOLATION` | `403` | `3` |
| `Unauthorized` (missing/invalid `memd` bearer token, bad `Host`, `Origin` present) | `ERR_UNAUTHORIZED` | `401` | `3` |
| `SandboxDenied` | `ERR_SANDBOX_DENIED` | `403` | `3` |
| `QueryTimeout` | `ERR_QUERY_TIMEOUT` | `408` | `6` |
| `BudgetExceeded` | `ERR_BUDGET_EXCEEDED` | `422` | `6` |
| `PayloadTooLarge` | `ERR_PAYLOAD_TOO_LARGE` | `413` | `2` |
| — (not a `KernelError`: transports map `ClaimResponse.hash_conflict != null`, `CLM-02`) | `ERR_HASH_CONFLICT` | `409` | `5` |
| `Busy` | `ERR_STORAGE_BUSY` | `503` | `10` |
| `InvariantViolation` (`verify_invariant!` failed closed, `ENG-04`) | `ERR_INTERNAL_INVARIANT` | `500` | `10` |
| `Storage` | `ERR_STORAGE` | `500` | `10` |

---

## 6. Limits & Budgets (`CON-13`)

Single source of truth for every number the behavioral specs enforce. If a number elsewhere in the kit disagrees with this table, this table wins and the other file has a bug.

| Budget | Value | Owner |
| :--- | :--- | :--- |
| Zone 1 `L0 TOC` | `<= 800` estimated tokens (`<= 680` for pins, `>= 120` reserved for Memory Map) | `ZON-01` |
| Gate recall card | default `180` (`GatePolicy.max_card_tokens`), hard cap `250`; `400` only when carrying peer alerts or `[CONFLICT ESCALATION]` | `GAT-02` |
| Resume Packet | target `400–600`, hard cap `650` tokens | `RES-02` |
| `memory_query` *(Post-v1)* | `500 ms`, `50` rows, `16,384` bytes of JSON output | `SBX-04` |
| Sandbox SQL text *(Post-v1)* | `<= 16,384` bytes (`SQLITE_LIMIT_SQL_LENGTH`) | `SBX-01` |
| Read value/row length | `1,048,576` bytes (`SQLITE_LIMIT_LENGTH`; must exceed the largest storable row) | `SBX-01` |
| Ingest fields | `title <= 4 KiB`, `body <= 256 KiB`, `raw` accepted `<= 1 MiB`, stored `raw <= 65,536` bytes incl. marker | `ING-01`, `ING-03` |
| `memd` request *(if built in `VS-04`)* | body `<= 4 MiB`, NDJSON `<= 500` lines | `DAE-01` |
| `memd` batcher *(conditional, `OPEN-05`)* | `25 ms` / `64` ops / queue `512` (only if embedded WAL fails `Fixture 6`) | `DAE-02` |
| Scope hierarchy | depth `<= 16`; bound chain `<= 32` scopes | `STO-05`, `STO-06` |
| Claim TTL | `30..=3600 s`, default `300 s` | `CLM-01` |
| Anchors | file read `<= 1 MiB`; relocation scan `<= 5,000` lines; verify only top `<= 12` candidates | `ANC-01`..`ANC-03` |
| Watchlist | `<= 256` watched resources per session | `WCH-02` |
| Latency | Gate p50 `< 30 ms`, p99 `< 50 ms`; Resume `< 25 ms` excluding workspace-snapshot acquisition; both measured at the scale envelope below | `GAT-*`, `RES-01` |
| Scale envelope | Provisional: `1M` events, `50k` items, `2 GB` store, laptop-class SSD (tunable after dogfooding `VS-01`..`VS-04`) | `VS-05` perf criteria |
| Trace retention | `30` days (`KernelConfig.trace_retention_days`) | `TRC-04` |
