# 05 — Cross-Model Resume, Day-1 Sidecars (`anchors`, `claims`), Traces/Replay, and Extension Seams

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02`, `CON-05`, `CON-06`, `CON-08`, `CON-10`). This spec defines `memory_resume(scope)`, the opt-in `anchors` freshness verifier, advisory `claims` with optimistic concurrency, `traces` + offline `mem replay`, and the exact future sidecar extension seams (not built on Day 1).

---

## 1. Cross-Model `memory_resume(scope)` (`RES-*`)

`Kernel::resume(req)` compiles a crisp, live-verified `Zone 2` `Resume Packet` in `<25 ms` so a user can stop work in one model/harness and type `"continue <project>"` in another with zero raw-transcript replay.

### Compilation Algorithm (`RES-01`)

1. Resolve `scope_chain` (`STO-06`) and open a `SandboxedReadHandle`.
2. **Nearest-Scope Checkpoint**: Query `scoped_items`:
   ```sql
   SELECT * FROM scoped_items
   WHERE kind = 'checkpoint'
   ORDER BY scope_depth ASC, updated_at DESC, id ASC
   LIMIT 1;
   ```
   (Verify its `anchors` if any; tag `[DRIFTED]` or `[MISSING]` if stale.)
3. **Live Workspace Reality (App-Blind via `WorkspaceFs`)**:
   - Use `req.workspace_snapshot` if caller supplied one (the expected path: the harness hook already ran `git status`). Otherwise, if `req.ctx.workspace_root` is `Some(root)`, invoke `self.fs.workspace_snapshot(root)`: `OsWorkspaceFs` reads `<root>/.git/HEAD` for `branch`/`head_sha` and returns empty `status_lines`, because spawning `git` from `dk-core` violates `INV-05` and `git status` on a large repository alone exceeds the `25 ms` budget. `SimWorkspaceFs` returns deterministic sim state per root; when `workspace_root` is `None` (non-code personal scopes), returns `None` at `0 ms`.
   - Label caller-supplied status `[WORKSPACE (reported)]`, not `[LIVE WORKSPACE]`: the kernel did not observe it.
4. **Recent Dead-Ends / Anti-Patterns**:
   - Fetch up to `3` active items with `kind IN ('anti_pattern', 'warning')` ordered by `(scope_depth ASC, updated_at DESC, id ASC)` (excluding any `missing`-anchored items and any already listed verbatim inside the checkpoint body).
5. **Active Peer Claims**:
   - Fetch non-expired `claims` (`expires_at > clock.now_ms()`) across `scope_chain` (up to `5`, prioritizing `author_id != ctx.author_id`).
6. **L2 Drill-Down Pointers**:
   - Collect `source_ids` from the checkpoint plus up to `3` most recent `kind IN ('diff', 'file_change', 'outcome', 'turn')` events in `scoped_events` (depth 0 preferred), returning `(event_id, title, author_id, event_time)` so the receiving model can call `memory_slice(event_id)` on demand.
7. **Token Budget (`RES-02`)**:
   - Target `400–600` tokens; hard cap `<= 650` tokens (always-on runtime assertion).
   - Packing priority (never drop earlier tiers for later ones):
     1. `[CHECKPOINT]` (truncate body with `"...[cut by kernel]"` only if > 320 tokens)
     2. `[LIVE WORKSPACE]` (up to 12 status lines + last test summary)
     3. `[ACTIVE CLAIMS]`
     4. `[RULED OUT / ANTI-PATTERNS]`
     5. `[L2 POINTERS]`
8. **Canonical Packet Format (`RES-03`)**:
   ```xml
   <mem-recall op="resume" scope="ws:feat-jwt">
   [CHECKPOINT · it_01J8... · author: alice:sol · 4m ago]
     Title: Fix JWT refresh mutex
     Body: ...
   [LIVE WORKSPACE] branch: feat-jwt | M src/auth/session.ts (+38/-11) | tests: PASS
   [ACTIVE CLAIM] alice:codex editing file:src/auth/middleware.ts (4m left — "rate limit")
   [ANTI-PATTERNS]
     - [it_01J7...] Never add >2 auto-retries on JWT refresh (ev_01J6...)
   [L2 POINTERS]
     - memory_slice("ev_01J8...") — Added JWT refresh mutex in session.ts
   </mem-recall>
   ```
9. **Mechanical vs. Semantic Checkpoint Updates (`RES-04`)**:
   - Post-turn hooks MAY refresh mechanical pointers (live workspace status + latest L2 `event_id`s) at `$0` LLM cost, while semantic Goal / Ruled-Out / Next prose is written ONLY when the active agent or user calls `memory_save(kind = "checkpoint")`.

---

## 2. Sidecar 1: Opt-In Per-Worktree Ground-Truth `anchors` (`ANC-*`)

`anchors` eliminates stale-memory regressions (`MemDev-Bench`) while keeping `0 ms` disk overhead for personal notes and non-anchored items.

**Per-worktree freshness (`OPEN-03` closed)**: `Freshness` is a read-time, per-worktree observation — NEVER a global `items.status` mutation. The `anchors` table stores the immutable anchor definition (`verifier`, `ref_json`, `fingerprint`), while `anchor_cache(anchor_id, workspace_root, status, cached_mtime_ms, cached_size, shifted_ref_json, checked_at)` caches verification results per worktree (persisted in SQLite so short-lived CLI hooks still hit the `0`-file-read stat fast path). `drifted` is removed from `items.status` (`CON-02`, `CON-04`), so two agents on different Git branches never thrash shared item state. When `req.ctx.workspace_root` is `None`, anchored items resolve to `AnchorStatus::Unknown` with zero filesystem calls.

### Zero-Cost Opt-In Rule (`ANC-01`)

- An `Item` with zero rows in `anchors` MUST incur **zero** `WorkspaceFs` calls (`0 ms` no-op) during `verify_items`, `search`, `run_gate`, and `resume`, and is treated as `unanchored` (`anchor_mult = 1.0`).
- Verification MUST run ONLY on explicit `verify_items(item_ids)` or on the top `<= 12` ranked candidates inside `search` / `run_gate` / `resume` / `compile_zone1`, using `req.ctx.workspace_root`.

### Secret & Size Guardrails (`ANC-02`)

Before reading any file via `WorkspaceFs`:
1. **Path Traversal Guard**: `ref_json.path` MUST be a normalized relative workspace path containing no `..` traversal components and no leading `/` or drive prefix; invalid paths immediately resolve to `AnchorStatus::Unknown`.
2. **Secret Path Exclusion**: Any path matching `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `*credentials*`, `*secrets*.json`, `*secrets*.yaml`, `.netrc`, `.npmrc`, or `.aws/*` MUST NOT be read by `WorkspaceFs` (`ReadOutcome::SecretWithheld`) and MUST ALWAYS resolve to `AnchorStatus::Unknown` so guesses about secrets can never be confirmed or falsified.
3. **1 MiB Cap**: Files with `size_bytes > 1_048_576` MUST NOT be read into memory (`ReadOutcome::TooLarge`) and MUST resolve to `AnchorStatus::Unknown`.

### Day-1 Verifiers (`ANC-03`)

`anchors.verifier` is an open string. Day-1 Core ships three built-in verifiers; any unknown future verifier string resolves gracefully to `AnchorStatus::Unknown` without erroring.

- **Racy stat fast path**: an `mtime+size` match in `anchor_cache` for `(anchor_id, workspace_root)` is trusted only when the cached `mtime` is at least `2 s` older than the `checked_at` that recorded it. Otherwise read the file. This is Git's "racy clean" rule: a same-size edit within the filesystem's mtime granularity is otherwise reported `Current`.
- **Relocation cost**: hash each line once, then slide a rolling hash over the per-line hashes (O(lines), not O(lines × span)). Twelve anchors × 5,000 lines × a 30-line span, rehashed per window, does not fit the Gate's `50 ms`. If several positions match, report the one nearest the original `start_line` (ties: lower line).

| Verifier | `ref_json` Schema | Fingerprint | Fast Path & Verification Algorithm |
| :--- | :--- | :--- | :--- |
| `file_exists` | `{ "path": "src/a.ts" }` | `""` | `fs.stat(root, path)`: if `is_secret_path` → `Unknown`; if `exists` → `Current`; else → `Missing`. Zero file reads! |
| `code_span` | `{ "path": "src/a.ts", "start_line": 12, "end_line": 40 }` | SHA-256 of canonicalized cited lines (`\r\n`→`\n`, joined by `\n`) | 1. `fs.stat(root, path)`: secret → `Unknown`; `!exists` → `Missing`; `size > 1 MiB` → `Unknown`.<br>2. **Stat fast-path**: check `anchor_cache(anchor_id, root)`: if `status == 'current'` AND `cached_mtime_ms == meta.mtime_ms` AND `cached_size == meta.size_bytes` AND `checked_at - cached_mtime_ms >= 2000` → return `Current` (`0` file reads!).<br>3. Read file (`read_capped(root, path, 1 MiB)`), hash lines `[start_line..=end_line]` (1-indexed, using `shifted_ref_json` lines first if cached for this worktree). If hash matches `fingerprint` → `Current` (update `anchor_cache`).<br>4. **Line-shift relocation**: scan sliding window of width `(end_line - start_line + 1)` lines across file (up to 5,000 lines). If an exact hash match is found at `[new_start..=new_end]`, return `Current` AND report `shifted_to: Some((new_start, new_end))` (storing shifted lines in `anchor_cache.shifted_ref_json` for this worktree)!<br>5. Otherwise → `Drifted`. |
| `markdown_section` | `{ "path": "notes/maya.md", "heading": "## Diet" }` | SHA-256 of normalized section body under `heading` up to next heading of same or higher level (`#..######`) | Same per-worktree stat fast-path (`Secret → Unknown`, `!exists → Missing`, `>1 MiB → Unknown`, racy-safe `mtime+size` match → `Current`). On read: find exact heading line (trimmed), hash body until next heading of level `<= heading_level` or EOF. Match → `Current`; heading missing or body changed → `Drifted`. |

### Multi-Anchor Aggregation & Per-Worktree Cache Sync (`ANC-04`)

- When an `Item` has multiple `Anchor` rows, its aggregate freshness for `workspace_root` follows worst-wins precedence:
  `Missing > Drifted > Unknown > Current`.
- Persist updated `anchor_cache(anchor_id, workspace_root, status, cached_mtime_ms, cached_size, shifted_ref_json, checked_at)` on the writer connection when status, cached stat, or shifted lines change.
- **Never mutate `items.status` on drift.** Freshness is returned on read (`SearchHit.anchor_status`, `ItemVerificationResult`, Gate `anchor_mult`) and automatically reverts to `Current` if the worktree switches branches or reverts the file.

---

## 3. Sidecar 2: Advisory `claims` & Optimistic Concurrency (`CLM-*`)

- **`CLM-01` (Open-String Resources & TTL)**:
  - `ResourceKey` MUST follow `<prefix>:<value>` (recommended prefixes: `file:`, `sym:`, `task:`, `port:`, `env:`; any lowercase ASCII prefix `[a-z0-9_-]{1,16}:.+` is accepted).
  - Default `ttl_sec = 300` (5 min), clamped/validated to `30..=3600`. `expires_at = clock.now_ms() + ttl_sec * 1000`.
  - Expired rows (`expires_at <= clock.now_ms()`) are ignored on read and lazily purged on write.
  - **Where a claim lives**: `claim_resource` records the claim in the nearest *non-ephemeral* ancestor of the request scope (the request scope itself if it is not ephemeral). Subagents run in private ephemeral scopes (`US-15`); a claim stored there is outside every sibling's scope chain, so the collision it exists to surface would be invisible.
- **`CLM-02` (Advisory Lease Acquisition & Renewal)**:
  - Calling `claim_resource` with `check_only = false`:
    1. Purge expired claims in `scope_id`.
    2. Query active peer claims (`author_id != ctx.author_id AND expires_at > now`) matching `resource` across the scope chain.
    3. If `expected_hash` is `Some(exp)` and `resource` starts with `file:`: hash the current file via `WorkspaceFs::read_capped(root, path, ...)` using `req.ctx.workspace_root` (if `workspace_root` is `None`, yield `hash_conflict` with `actual = null`) as SHA-256 of its raw bytes (no newline normalization; unlike `code_span`), respecting `ANC-02` secret/size guardrails (a withheld or oversized file yields `hash_conflict` with `actual = null`). If current SHA-256 != `exp`, do NOT upsert the claim; return `Ok(ClaimResponse { granted: false, hash_conflict: Some(HashConflict { expected, actual }), .. })`. This is a successful kernel call carrying a conflict, not a `KernelError`. Transports map a non-null `hash_conflict` to HTTP `409` / CLI exit `5` / `ERR_HASH_CONFLICT` (`CON-12`).
    4. Upsert `(scope_id, resource, author_id, intent, expires_at)` (`ON CONFLICT DO UPDATE` renews the caller's own lease).
    5. Return `granted = active_peer_claims.is_empty()` alongside `active_peer_claims` so callers always see concurrent writers even when the lease is advisory.
- **`CLM-03` (Check-Only Mode)**:
  - When `check_only = true`, perform steps 1–3 without writing to `claims` and return `active_peer_claims` + optional `hash_conflict`.

---

## 4. Traces, Deterministic `$0` Citation Check, and Offline `mem replay` (`TRC-*`)

- **`TRC-01` (Trace Recording)**:
  - Every `run_gate`, `resume`, `search`, and `slice_events` logs one row in `traces` (`<1 ms` overhead, capturing `op_kind`, `latency_ms`, `zone1_hash`, `gate_fired`, `injected_tokens`, `emitted_ids_json`, and `candidates_json`).
  - `emitted_ids_json` stores the exact ordered list of `ItemId`/`EventId` strings emitted in the `Recall Card` (along with their anchored file paths / distinctive symbols inside `candidates_json`) so citation matching and replay can check retention of specific cited evidence.
  - `candidates_json` for `run_gate` MUST store the top `10` scored candidate summaries (`{ id, source, score, raw_bm25, bm25_norm, entity_boost, scope_bonus, kind_bonus, trust_mult, anchor_mult, scope_depth, anchor_status, has_exact_entity_hit, token_cost, root_id, citation_tokens }`) plus the `10 × 10` pairwise lexical Jaccard matrix (45 floats) so `mem replay` can re-evaluate alternative thresholds, margins, `mmr_lambda`, and token caps offline. The earlier `jaccard_to_top` field alone could not replay MMR, which needs similarity to every already-selected candidate.
- **`TRC-02` (Kernel-Internal `$0` Turn Outcome & Cited-ID Recording)**:
  - `Kernel::record_turn_outcome(trace_id, assistant_text) -> Result<TurnOutcomeReceipt, KernelError>` lives inside `dk-core` (keeping citation logic out of outer harnesses).
  - Purely deterministically (`$0` LLM), it checks each emitted ID in the trace's `emitted_ids_json` against `assistant_text`: an emitted candidate counts as cited if `assistant_text` references its `item_id`/`event_id`, its anchored file path, or a distinctive code symbol from `citation_tokens`.
  - Persists `cited = 1` if at least one emitted ID matched (else `0`) AND stores the matched IDs in `cited_ids_json`.
- **`TRC-03` (Offline Non-Regression `mem replay`)**:
  - `Kernel::replay_traces(ReplayRequest { last_n, candidate_policy })` reads the last `N` `gate` traces (default 50), re-applies `candidate_policy` (`score_threshold`, `margin_threshold`, `mmr_lambda`, `max_card_tokens`) over each trace's saved `candidates_json` (computing both whether the Gate fires AND the exact set of `replayed_emitted_ids` packed within `max_card_tokens`), and reports:
    - `total_traces`, `baseline_fired`, `candidate_fired`, `silence_rate_baseline`, `silence_rate_candidate`
    - `newly_fired_ids`, `newly_silenced_ids`, `dropped_cited_trace_ids`
    - `helped_retained`, `helped_lost`: a trace counts as `helped_lost` if:
      - it has `feedback == 'helped'` or `cited == 1` AND is newly silenced (`candidate_fired == false`), **OR**
      - it has non-empty `cited_ids_json` AND **any ID in `cited_ids_json` is absent from `replayed_emitted_ids`** (even when `candidate_fired == true`!). Checking only `gate_fired` lets a smaller `max_card_tokens` or altered `mmr_lambda` drop the one cited item while passing every check.
    - `hurt_eliminated`, `hurt_retained` (traces with `feedback == 'hurt'` or `cited == 0` that would still fire)
    - `token_delta_total`
  - **Non-regression check**: `ReplayReport.passed_non_regression` is `true` ONLY when ALL hold:
    1. `helped_lost <= max_allowed_helped_loss` (default `0`, including zero dropped cited IDs);
    2. `hurt_retained <= hurt_baseline`;
    3. `silence_rate_candidate >= silence_rate_baseline - max_silence_drop` (default `0.02`);
    4. `token_delta_total <= max_token_delta` (default `0`).
    Conditions 1–2 alone pass *any* more permissive policy: a policy that fires on every turn loses no `helped` trace and retains no extra `hurt` trace, because newly fired traces carry no feedback label at all. Conditions 3–4 bound exactly the noisy-auto-RAG regression `INV-02` exists to prevent.
  - **What replay can and cannot evaluate**: replay re-decides over *stored* candidates, so it covers `score_threshold`, `margin_threshold`, `mmr_lambda`, `max_card_tokens`, and re-weighting of the stored score components. It cannot evaluate changes to the tokenizer, FTS5 query construction, candidate retrieval, anchor verification, or Zone 1 compilation, because those change *which* candidates exist. Such changes MUST pass the golden fixtures and eval suite (`VER-05`, `EVL-01`) instead.
  - `cited` from `record_turn_outcome` is a weak label. An assistant that mentions a file path it would have mentioned anyway counts as "cited". Treat `feedback` as primary and `cited`/`cited_ids` as tie-breaking evidence.
- **`TRC-04` (Retention)**: `traces` rows older than `KernelConfig.trace_retention_days` (default `30`, `CON-13`) are deleted by a lazy purge on write. Traces carry no user content beyond IDs, citation tokens, and scores, so they are not subject to `Tombstone` semantics.

---

## 5. Future Extension Seams (Zero Core Edits — Do NOT Build on Day 1)

Because `store.sql` keeps core tables minimal and uses open strings, future capabilities attach strictly as independent sidecar tables or external processes with zero edits to the 5 core tables:

| Future Capability | Extension Table / Seam | Joins Core On |
| :--- | :--- | :--- |
| Hybrid semantic / analogical recall | `item_embeddings(item_id, model, vec)` + `links(src_id, dst_id, rel)` | `items.id` |
| Human-editable Obsidian Vault sync | External `vault_sync` projector (YAML frontmatter ↔ `mem ingest` / `memory_save`) | `items.id`, `events.external_ref` |
| Closed-loop continual learning (ACE) | External frontier callback emitting surgical `ADD`/`supersedes_id`/`corrects_id` deltas, gated by `mem replay` | `items.id`, `traces.trace_id` |
| Procedural macro & flake tracking | `macro_stats(item_id, fingerprint, passes, fails, flakes)` + `transitions(from_id, to_id, rel)` | `items.id` |
| Multi-human ACL & team sync | `scope_members(scope_id, principal_id, role)` + Git `refs/mem/*` or CRDT relay over `(scope_id, replica_id, lamport_ts, root_id)`; a `replica_id` sidecar is required because Lamport timestamps from two stores collide (`STO-03`) | `scopes.id`, `events.lamport_ts` |
