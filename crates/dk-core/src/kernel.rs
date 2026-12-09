//! Deep `Kernel<C, F, E>` implementation (`CON-06`, `STO-01`).

use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

use crate::diff;
use crate::doctor;
use crate::error::KernelError;
use crate::gate;
use crate::ingest::{IngestPipeline, persist_envelopes};
use crate::items;
use crate::os_adapters::ensure_db_parent_dir;
use crate::replay;
use crate::sandbox::SandboxedReadHandle;
use crate::scopes::{ensure_scope_in_tx, gc_ephemeral_scopes_in_tx};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::search::{self, RetrieveOptions, select_mmr};
use crate::sessions;
use crate::slice;
use crate::tokenizer::extract_citation_tokens;
use crate::tombstones;
use crate::traces::{self, CommitReadTraceParams, ReadTracePayload};
use crate::types::{
    AuthorId, DiffReport, DoctorReport, EnsureScopeRequest, EpochMs, FeedbackReceipt,
    FinalizeTurnReceipt, FinalizeTurnRequest, ForgetMode, GateRequest, GateResponse, GcReport,
    HumanApproval, InboxRequest, IngestReceipt, IngestRequest, ItemId, ItemRecord, KernelConfig,
    PruneReport, QuarantineReport, ReplayReport, ReplayRequest, RequestContext, ResourceKey,
    SaveItemReceipt, SaveItemRequest, ScopeChainRequest, ScopeId, ScopeRecord, SearchRequest,
    SearchResponse, SearchTraceCandidate, SessionId, SessionState, SessionTurn, SliceRequest,
    SliceResponse, TombstoneRecord, TombstoneTarget, TraceCitationEntry, TraceFeedback, TraceId,
    TraceOpKind, TraceRecord, TraceStats, TurnOutcomeReceipt, Zone1Packet, Zone1Request,
};
use crate::verify_invariant;
use crate::zones;

const SCHEMA_SQL: &str = include_str!("schema.sql");
pub(crate) const CURRENT_SCHEMA_VERSION: i64 = 2;

const MIGRATION_V1_TO_V2_SQL: &str = "
CREATE TABLE IF NOT EXISTS session_turns (
  session_id      TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
  turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
  trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
  cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
  finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
  updated_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);
";

/// Deep embedded memory kernel (`CON-06`, ADR-0002).
pub struct Kernel<C: Clock, F: WorkspaceFs, E: Entropy> {
    writer: Mutex<Connection>,
    config: KernelConfig,
    clock: C,
    fs: F,
    entropy: E,
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Open or initialize the SQLite WAL database with verified PRAGMAs (`STO-01`).
    pub fn open(config: KernelConfig, clock: C, fs: F, entropy: E) -> Result<Self, KernelError> {
        ensure_db_parent_dir(&config.db_path)?;

        let mut conn = Connection::open_with_flags(
            &config.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;

        // STO-01 step 3: Apply busy_timeout first (prevents first-open WAL race), then WAL/synchronous/FK outside any tx.
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout = {};\n\
             PRAGMA journal_mode = WAL;\n\
             PRAGMA synchronous = {};\n\
             PRAGMA foreign_keys = ON;",
            config.busy_timeout_ms,
            config.synchronous.as_sql(),
        ))?;

        let jm: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if !jm.eq_ignore_ascii_case("wal") {
            return Err(KernelError::Storage(format!(
                "failed to enable WAL mode: got journal_mode='{jm}'"
            )));
        }
        let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        if fk != 1 {
            return Err(KernelError::Storage(format!(
                "failed to enable foreign_keys: got {fk}"
            )));
        }

        // STO-01 step 4: Check user_version and initialize or migrate atomically inside BEGIN IMMEDIATE.
        let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
            return Err(KernelError::Storage(format!(
                "unsupported database schema version {user_version} (supported: 0..={CURRENT_SCHEMA_VERSION})"
            )));
        }
        if user_version < CURRENT_SCHEMA_VERSION {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let locked_ver: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            match locked_ver {
                0 => {
                    tx.execute_batch(SCHEMA_SQL)?;
                    tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;
                }
                1 => {
                    tx.execute_batch(MIGRATION_V1_TO_V2_SQL)?;
                    tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;
                }
                v if v == CURRENT_SCHEMA_VERSION => {}
                other => {
                    return Err(KernelError::Storage(format!(
                        "unsupported database schema version {other} (supported: 0..={CURRENT_SCHEMA_VERSION})"
                    )));
                }
            }
            tx.commit()?;
        }

        Ok(Self {
            writer: Mutex::new(conn),
            config,
            clock,
            fs,
            entropy,
        })
    }

    /// Borrow kernel configuration.
    pub fn config(&self) -> &KernelConfig {
        &self.config
    }

    /// Borrow injected clock seam.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Borrow injected filesystem seam.
    pub fn fs(&self) -> &F {
        &self.fs
    }

    /// Borrow injected entropy seam.
    pub fn entropy(&self) -> &E {
        &self.entropy
    }

    pub(crate) fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.writer
            .lock()
            .map_err(|_| KernelError::Storage("writer mutex poisoned".to_owned()))
    }

    /// Resolve a requested scope chain (validating narrowing against `binding`) and open a fresh `SandboxedReadHandle`.
    pub(crate) fn open_read_handle(
        &self,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
    ) -> Result<(SandboxedReadHandle, Vec<(ScopeId, usize)>), KernelError> {
        SandboxedReadHandle::open_scoped(
            &self.config.db_path,
            scope_chain,
            binding,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }

    // ------------------------------------------------------------------------
    // Scopes (STO-05..STO-07)
    // ------------------------------------------------------------------------

    /// Idempotently create or verify a Scope (`STO-05`).
    pub fn ensure_scope(&self, req: EnsureScopeRequest) -> Result<ScopeRecord, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let rec = ensure_scope_in_tx(&tx, &req, now_ms)?;
        tx.commit()?;
        Ok(rec)
    }

    /// Garbage-collect eligible ephemeral scopes without ever deleting `session_state` (`STO-07`).
    pub fn gc_ephemeral_scopes(&self, older_than_ms: EpochMs) -> Result<GcReport, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let report = gc_ephemeral_scopes_in_tx(&tx, older_than_ms, now_ms)?;
        tx.commit()?;
        Ok(report)
    }

    // ------------------------------------------------------------------------
    // Ingest & Session State (ING-01..ING-06, TNT-02, STO-07)
    // ------------------------------------------------------------------------

    /// Single batch-only ingest entry point (`CON-06`, `ING-01`..`ING-06`).
    pub fn ingest(&self, reqs: Vec<IngestRequest>) -> Result<Vec<IngestReceipt>, KernelError> {
        let mut validated = Vec::with_capacity(reqs.len());
        for req in &reqs {
            validated.push(IngestPipeline::validate(req, &self.config)?);
        }
        let mut conn = self.lock_writer()?;
        persist_envelopes(&mut conn, validated, &self.clock, &self.entropy)
    }

    /// Monotonically mark a session as tainted (`TNT-02`).
    pub fn mark_session_tainted(
        &self,
        session_id: &SessionId,
        scope_id: &ScopeId,
        author_id: &AuthorId,
        reason: &str,
    ) -> Result<SessionState, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        sessions::mark_session_tainted_in_tx(&tx, session_id, scope_id, author_id, reason, now_ms)?;
        let state = sessions::read_session_state(&tx, session_id)?;
        verify_invariant!(state.tainted, "mark_session_tainted must leave tainted = 1");
        tx.commit()?;
        Ok(state)
    }

    /// Clear session taint under explicit `HumanApproval` and record audit Event (`TNT-02`).
    pub fn clear_session_taint(
        &self,
        session_id: &SessionId,
        approval: HumanApproval,
    ) -> Result<SessionState, KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let updated = sessions::clear_session_taint_in_tx(
            &tx,
            session_id,
            &approval,
            &self.clock,
            &self.entropy,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Record watched resources for a session (deduplicated, capped at 256; `WCH-02`).
    pub fn record_watched_resources(
        &self,
        session_id: &SessionId,
        scope_id: &ScopeId,
        author_id: &AuthorId,
        resources: &[ResourceKey],
    ) -> Result<SessionState, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let state = sessions::record_watched_resources_in_tx(
            &tx, session_id, scope_id, author_id, resources, now_ms,
        )?;
        tx.commit()?;
        Ok(state)
    }

    /// Human-approved deletion of old `session_state` rows and matching/orphan `session_turns` (`STO-07`).
    pub fn prune_sessions(
        &self,
        older_than_ms: EpochMs,
        include_tainted: bool,
        approval: HumanApproval,
    ) -> Result<PruneReport, KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let report =
            sessions::prune_sessions_in_tx(&tx, older_than_ms, include_tainted, &approval)?;
        tx.commit()?;
        Ok(report)
    }

    /// Inspect the active unfinalized turn trace ledger for `session_id` (`CON-02`, Sidecar 5).
    pub fn active_turn(&self, session_id: &SessionId) -> Result<Option<SessionTurn>, KernelError> {
        let conn = self.lock_writer()?;
        sessions::read_active_turn(&conn, session_id)
    }

    /// Store an opaque JSON object cursor (`<= 4096` bytes) on the session's active unfinalized turn (`CON-02`).
    pub fn set_turn_cursor(
        &self,
        session_id: &SessionId,
        cursor: Value,
    ) -> Result<(), KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        sessions::set_turn_cursor_in_tx(&tx, session_id, &cursor, now_ms)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically consume a session's active turn, backfill `model_id`, and run citation checks (`CON-02`, `TRC-02`).
    pub fn finalize_turn(
        &self,
        req: FinalizeTurnRequest,
    ) -> Result<FinalizeTurnReceipt, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let receipt = sessions::finalize_turn_in_tx(&tx, &req, now_ms)?;
        tx.commit()?;
        Ok(receipt)
    }

    // ------------------------------------------------------------------------
    // Items & Governance (TNT-03..TNT-07, STO-09)
    // ------------------------------------------------------------------------

    /// Save a curated L0/L1 Item (`TNT-03`..`TNT-06`) and atomically record an `op_kind = "save"` trace (`CON-02`).
    pub fn save_item(&self, req: SaveItemRequest) -> Result<SaveItemReceipt, KernelError> {
        let start_us = self.clock.monotonic_us();
        let mut conn = self.lock_writer()?;
        items::save_item(
            &mut conn,
            &self.config.db_path,
            &self.config,
            &self.clock,
            &self.entropy,
            &req,
            start_us,
        )
    }

    /// List quarantined items for operator inbox review (`TNT-07`).
    pub fn list_quarantined(&self, req: InboxRequest) -> Result<Vec<ItemRecord>, KernelError> {
        let conn = self.lock_writer()?;
        items::list_quarantined(&conn, &req)
    }

    /// Promote a quarantined item under `HumanApproval` (`TNT-07`).
    pub fn approve_item(
        &self,
        item_id: &ItemId,
        pin: bool,
        approval: HumanApproval,
    ) -> Result<ItemRecord, KernelError> {
        let mut conn = self.lock_writer()?;
        items::approve_item(
            &mut conn,
            item_id,
            pin,
            &approval,
            &self.clock,
            &self.entropy,
        )
    }

    /// Quarantine an item and cascade to copies and relying dependents (`TNT-07`).
    pub fn quarantine_item(
        &self,
        item_id: &ItemId,
        reason: &str,
    ) -> Result<QuarantineReport, KernelError> {
        let mut conn = self.lock_writer()?;
        items::quarantine_item(&mut conn, item_id, reason, &self.clock)
    }

    /// Hide (`Tombstone`) or physically scrub (`Purge`) an Event or Item (`STO-09`, ADR-0007).
    pub fn forget(
        &self,
        target: TombstoneTarget,
        mode: ForgetMode,
        reason: &str,
        approval: HumanApproval,
    ) -> Result<TombstoneRecord, KernelError> {
        let mut conn = self.lock_writer()?;
        tombstones::forget_target(
            &mut conn,
            &target,
            mode,
            reason,
            &approval,
            &self.clock,
            &self.entropy,
        )
    }

    // ------------------------------------------------------------------------
    // Scoped Reads, Gate & Zone 1 (SRC-01..04, GAT-01..03, ZON-01..02)
    // ------------------------------------------------------------------------

    /// Execute 4-slot weighted FTS5 + Origin Root dedup + lexical MMR search (`SRC-01`..`SRC-04`).
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        let limit = req.limit.clamp(1, 25);
        let (handle, resolved) = self.open_read_handle(&req.scope_chain, &req.ctx.binding)?;

        let deduped = search::retrieve_scored_candidates(
            &handle,
            &RetrieveOptions {
                query: &req.query,
                kind: req.kind.as_deref(),
                include_events: req.include_events,
                include_items: req.include_items,
                compact: req.compact,
                exclude_session_id: None,
                exclude_pinned_items: false,
            },
        )?;
        let total_candidates = deduped.len();
        let selected = select_mmr(&deduped, limit, self.config.gate_policy.mmr_lambda);
        let trace_candidates: Vec<SearchTraceCandidate> = selected
            .iter()
            .map(|c| SearchTraceCandidate {
                id: c.hit.id.clone(),
                root_id: c.hit.root_id.clone(),
                source: c.hit.source,
                score: c.hit.score,
                bm25_norm: c.hit.bm25_norm,
                entity_boost: c.hit.entity_boost,
                scope_bonus: c.hit.scope_bonus,
                kind_bonus: c.hit.kind_bonus,
                trust_mult: c.hit.trust_mult,
                scope_depth: c.hit.scope_depth,
                has_exact_entity_hit: c.hit.has_exact_entity_hit,
                citation_tokens: c.citation_tokens.clone(),
            })
            .collect();
        let hits: Vec<_> = selected.into_iter().map(|c| c.hit).collect();
        let emitted_ids: Vec<String> = hits.iter().map(|h| h.id.clone()).collect();
        drop(handle);

        let primary_scope = resolved
            .first()
            .map(|(s, _)| s)
            .unwrap_or(&req.scope_chain.primary);
        let mut conn = self.lock_writer()?;
        let trace_id = traces::commit_read_trace(
            &mut conn,
            CommitReadTraceParams {
                scope_id: primary_scope,
                channel: &req.ctx.channel,
                model_id: &self.config.default_model_id,
                session_id: req.ctx.session_id.as_ref(),
                emitted_ids,
                payload: ReadTracePayload::Search {
                    total_candidates,
                    candidates: trace_candidates,
                },
                start_us,
                retention_days: self.config.trace_retention_days,
            },
            &self.clock,
            &self.entropy,
        )?;

        Ok(SearchResponse {
            hits,
            total_candidates,
            trace_id,
        })
    }

    /// Execute scoped causal L2 Event slice (`CON-08`).
    pub fn slice_events(&self, req: SliceRequest) -> Result<SliceResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        let (handle, resolved) = self.open_read_handle(&req.scope_chain, &req.ctx.binding)?;
        let events = slice::execute_slice(&handle, &req.event_id, req.window)?;
        let emitted_ids: Vec<String> = events.iter().map(|e| e.id.as_str().to_owned()).collect();
        let trace_candidates: Vec<TraceCitationEntry> = events
            .iter()
            .map(|e| TraceCitationEntry {
                id: e.id.as_str().to_owned(),
                root_id: e.root_id.clone(),
                citation_tokens: extract_citation_tokens(&e.title, &e.body, &e.entities),
            })
            .collect();
        drop(handle);

        let primary_scope = resolved
            .first()
            .map(|(s, _)| s)
            .unwrap_or(&req.scope_chain.primary);
        let mut conn = self.lock_writer()?;
        let trace_id = traces::commit_read_trace(
            &mut conn,
            CommitReadTraceParams {
                scope_id: primary_scope,
                channel: &req.ctx.channel,
                model_id: &self.config.default_model_id,
                session_id: req.ctx.session_id.as_ref(),
                emitted_ids,
                payload: ReadTracePayload::Slice {
                    candidates: trace_candidates,
                },
                start_us,
                retention_days: self.config.trace_retention_days,
            },
            &self.clock,
            &self.entropy,
        )?;

        Ok(SliceResponse {
            center_event_id: req.event_id,
            events,
            trace_id,
        })
    }

    /// Compile or warm-verify Zone 1 `L0 TOC` (`ZON-01`, `ZON-02`).
    pub fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError> {
        let (handle, resolved) = self.open_read_handle(&req.scope_chain, &req.ctx.binding)?;
        let mut conn = self.lock_writer()?;
        let (pkt, staged_update) = zones::prepare_zone1(
            &handle,
            &conn,
            &req.ctx,
            &resolved,
            req.force_cold_refresh,
            &self.config.gate_policy,
            &self.clock,
        )?;
        if let Some(ref update) = staged_update {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            sessions::apply_zone1_update_in_tx(&tx, update)?;
            tx.commit()?;
        }
        Ok(pkt)
    }

    /// Execute the calibrated `<50 ms` pre-turn Gate (`GAT-01`..`GAT-03`, `ZON-02`, `TRC-01`).
    pub fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        let (handle, resolved) = self.open_read_handle(&req.scope_chain, &req.ctx.binding)?;
        let mut conn = self.lock_writer()?;
        gate::run_gate(
            &handle,
            &mut conn,
            &resolved,
            &req,
            &self.config,
            &self.clock,
            &self.entropy,
            start_us,
        )
    }

    // ------------------------------------------------------------------------
    // Observability, Replay & Diagnostics (TRC-01..04, STO-04, CON-06)
    // ------------------------------------------------------------------------

    /// List recent `traces` (`CON-06`, `CON-11`).
    pub fn list_traces(
        &self,
        limit: usize,
        scope_id: Option<&ScopeId>,
    ) -> Result<Vec<TraceRecord>, KernelError> {
        let conn = self.lock_writer()?;
        traces::list_traces(&conn, limit, scope_id)
    }

    /// List recent `traces` filtered by optional `scope_id` and `op_kind` (`US-24`).
    pub fn list_traces_filtered(
        &self,
        limit: usize,
        scope_id: Option<&ScopeId>,
        op_kind: Option<TraceOpKind>,
    ) -> Result<Vec<TraceRecord>, KernelError> {
        let conn = self.lock_writer()?;
        traces::list_traces_filtered(&conn, limit, scope_id, op_kind)
    }

    /// Fetch a single `TraceRecord` by `TraceId` for detailed inspection (`US-24`).
    pub fn get_trace(&self, trace_id: &TraceId) -> Result<TraceRecord, KernelError> {
        let conn = self.lock_writer()?;
        traces::get_trace(&conn, trace_id)
    }

    /// Compute aggregate observability telemetry (silence rate, latency percentiles, citation rate, Zone 1 reuse).
    pub fn trace_stats(
        &self,
        last_n: usize,
        scope_id: Option<&ScopeId>,
        op_kind: Option<TraceOpKind>,
    ) -> Result<TraceStats, KernelError> {
        let conn = self.lock_writer()?;
        traces::compute_trace_stats(&conn, last_n, scope_id, op_kind)
    }

    /// Deterministic `$0` citation check inside `dk-core` (`TRC-02`).
    pub fn record_turn_outcome(
        &self,
        trace_id: &TraceId,
        assistant_text: &str,
    ) -> Result<TurnOutcomeReceipt, KernelError> {
        let mut conn = self.lock_writer()?;
        traces::record_turn_outcome(&mut conn, trace_id, assistant_text)
    }

    /// Backfill `traces.model_id` when a trace was recorded with `"unknown"` and the harness later
    /// reports the observed model ID (e.g. from Claude Code Stop/transcript metadata).
    pub fn update_trace_model_if_unknown(
        &self,
        trace_id: &TraceId,
        model_id: &str,
    ) -> Result<bool, KernelError> {
        let mut conn = self.lock_writer()?;
        traces::update_trace_model_if_unknown(&mut conn, trace_id, model_id)
    }

    /// Record explicit `helped` or `hurt` operator feedback on a trace (`TRC-03`).
    pub fn record_feedback(
        &self,
        trace_id: &TraceId,
        feedback: TraceFeedback,
    ) -> Result<FeedbackReceipt, KernelError> {
        let conn = self.lock_writer()?;
        traces::record_feedback(&conn, trace_id, feedback)
    }

    /// Run offline non-regression replay over logged `gate` traces (`TRC-03`, `RT-30`).
    pub fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError> {
        let conn = self.lock_writer()?;
        replay::replay_traces(&conn, &req)
    }

    /// Show visible items, events, and tombstones changed at or after `since_ms` (`CON-06`).
    pub fn diff(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        since_ms: EpochMs,
    ) -> Result<DiffReport, KernelError> {
        let (handle, _resolved) = self.open_read_handle(scope_chain, &ctx.binding)?;
        diff::compute_diff(&handle, since_ms)
    }

    /// Run database, FTS5, and read-view integrity checks (`STO-04`).
    pub fn doctor(&self) -> Result<DoctorReport, KernelError> {
        let conn = self.lock_writer()?;
        doctor::run_doctor(
            &conn,
            &self.config.db_path,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }
}
