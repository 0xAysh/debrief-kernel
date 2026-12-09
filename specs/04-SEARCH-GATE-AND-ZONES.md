# 04 — Search, Calibrated `<50 ms` Gate, Two-Zone KV Compiler, and Collision Watchlist

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-06`, `CON-08`, `CON-10`). This spec defines the exact positive-is-better FTS5 scoring math, read-time lexical MMR, the `<50 ms` proactive `Gate`, the Two-Zone KV-cache compiler ([ADR-0005](../docs/adr/0005-two-zone-kv-split-and-session-state.md)), and the 4-layer collision `Watchlist`.

---

## 1. 4-Slot Weighted FTS5 Search & Scoring (`SRC-*`)

### Query Preprocessing & Safe FTS5 Escaping (`SRC-01`)

1. Run the same deterministic code-identifier tokenizer from `ING-04` over `req.query` to extract:
   - `raw_terms`: lowercased alphanumeric/identifier terms (`len >= 2`, dropping English stopwords `the, a, an, is, are, was, were, to, of, in, for, on, with, at, by, from, it, this, that, and, or, can, you, do, we, my, me, please` ONLY when at least one non-stopword remains).
   - `code_tokens`: whole compound tokens containing `/`, `\`, `.`, `:`, `_`, or internal `camelCase`/`PascalCase` transitions (e.g., `src/auth/session.ts`, `verifySession`, `refresh_token`), plus each path's basename (`session.ts`). Their split sub-tokens (`src`, `ts`, `auth`) go to `raw_terms`, NOT to `code_tokens`. If sub-tokens counted as code tokens, any prompt that mentions any path would hand an exact-entity boost to every Item titled with `src` or `ts` (see `SRC-03` arithmetic).
2. Construct a safe SQLite FTS5 `MATCH` expression by double-quoting each sanitized token (`"` escaped as `""`) and joining with `OR` (max 24 query tokens; never pass raw unescaped user text to `MATCH` so FTS5 syntax characters `-`, `:`, `*`, `NEAR`, `NOT`, `(` never trigger SQLite syntax errors or operator injection).
   - Each compound `code_token` is sent as an FTS5 *phrase* of its parts (`"src auth session ts"`), which matches the parts adjacent and in order. That is the only way to match a path exactly, since `unicode61` never keeps it as one term.
   - Drop any single term whose document frequency exceeds 50% of the table's rows. Read the frequency from `temp` `fts5vocab` tables (`CREATE VIRTUAL TABLE temp.ev_vocab USING fts5vocab(main, events_fts, 'row')`), which must be created during `SBX-01` step 5, before `query_only` is switched on (verified to work on a read-only connection). Above that line FTS5 floors the term's IDF at `1e-6`, so it adds ~0 to `bm25()` (verified: a term in 20/22 rows scores `-1.9e-6`). All it adds is candidates, and every candidate must be joined, scored, and sorted inside the 50 ms budget.
3. If `raw_terms` is empty after sanitization, return an empty hit list immediately (`0 ms`).

### Trusted Scoped FTS5 Execution (`SRC-02`)

`memory_search` MUST execute inside a `SandboxedReadHandle` joining `events_fts` ONLY against `scoped_events` and `items_fts` ONLY against `scoped_items` (never returning tombstoned, tainted, quarantined, retired, out-of-scope, or shadowed rows):

```sql
-- Events (4 salience slots: entities=5.0, title=3.0, body=2.0, raw=0.5)
SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
       e.entities, e.title, e.body, e.event_time, e.lamport_ts,
       bm25(events_fts, 0.0, 5.0, 3.0, 2.0, 0.5) AS raw_bm25
FROM events_fts f
JOIN scoped_events e ON e.id = f.id
WHERE events_fts MATCH ?1
ORDER BY raw_bm25 ASC
LIMIT 40;

-- Items (3 slots: tags=4.0, title=3.0, body=2.0)
SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
       i.status, i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at,
       bm25(items_fts, 0.0, 4.0, 3.0, 2.0) AS raw_bm25
FROM items_fts f
JOIN scoped_items i ON i.id = f.id
WHERE items_fts MATCH ?1
ORDER BY raw_bm25 ASC
LIMIT 40;
```

*Cold-start fallback*: When an exact `code_token` is present and FTS5 returns `< 5` hits (e.g., punctuation-heavy path), also check `scoped_items`/`scoped_events` with bounded exact substring match (`instr(lower(entities || ' ' || title), ?1) > 0`, `LIMIT 10`) and assign `raw_bm25 = 0.0`.

### Exact Positive-Is-Better Scoring Formula (`SRC-03`)

SQLite FTS5 `bm25()` returns **negative** floats (more negative = better). It does not return `0.0` on cold start: FTS5 floors each term's IDF at `1e-6` whenever the term occurs in at least about half the rows, so a 1- or 2-row store, or any very common term, yields values near `-1e-6` (verified: `-1.375e-06` for 1 row, `-1.32e-06` for 2 rows). Tests MUST compare rankings, never `bm25() == 0.0`. To prevent sign-flip bugs, ALL ranking MUST convert to a strictly positive-is-better score.

**Every numeric default in `SRC-03` and `GAT-01` is an uncalibrated prior.** No calibration dataset exists yet. `VS-05` MUST fit them by `mem replay` over your dogfooded traces and golden episodes and record the fitted values and dataset in an ADR before `GatePolicy` defaults are frozen.

Worked check of the priors (why `code_tokens` excludes sub-tokens): an `Item` at `scope_depth = 0` with an exact code-token hit and **zero** lexical relevance scores `0.60·0 + 0.35 + 0.15 + 0.10 = 0.60 >= 0.52`. `has_exact_entity_hit` also satisfies the margin clause, so the Gate fires on the entity boost alone. That is acceptable for a real symbol (`verifySession`) and disastrous for `src`.

1. **Saturating BM25 normalization** (`[0.0, 1.0)`):
   $$\text{bm25\_mag} = \max(0.0, -\text{raw\_bm25}), \qquad \text{bm25\_norm} = \frac{\text{bm25\_mag}}{\text{bm25\_mag} + 4.0}$$
2. **Cold-start & exact-entity boost (`entity_boost`)**:
   - Let `haystack_tokens` = normalized token set of `entities + title` (for `Events`) or `tags + title` (for `Items`).
   - If ANY `code_token` of length `>= 4` (whole compound, basename, or symbol; never a split sub-token) is in `haystack_tokens`:
     `entity_boost = 0.35`, `has_exact_entity_hit = true`.
   - Else if `raw_terms` has `h > 0` exact matches in `haystack_tokens`:
     `entity_boost = 0.20 * (h as f64 / raw_terms.len() as f64)`, `has_exact_entity_hit = (h == raw_terms.len())`.
   - Else: `entity_boost = 0.0`, `has_exact_entity_hit = false`.
3. **Scope-depth proximity bonus**:
   $$\text{scope\_bonus} = \frac{0.15}{1.0 + \text{scope\_depth}}$$
4. **Source & kind bonus**:
   - `Items`: base `+0.10`; plus `+0.08` if `kind IN ("anti_pattern", "warning", "rule")`.
   - `Events`: base `+0.00`; plus `+0.04` if `kind IN ("file_change", "contract", "outcome")`.
5. **Trust & anchor freshness multipliers**:
   - `trust_mult`: `trusted = 1.00`, `provisional = 0.85`.
   - `anchor_mult` (evaluated ONLY on top `12` pre-ranked item candidates via [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md); `0 ms` no-op when unanchored):
     - `unanchored` or `current` → `1.00`
     - `unknown` → `0.90`
     - `drifted` → `0.55`
     - `missing` → `0.00` in `run_gate` (excluded from proactive Zone 2!); `0.25` in explicit `memory_search` with explicit `[STALE · MISSING]` badge so the agent knows the old file was deleted.
6. **Final score**:
   $$\text{score} = \big(0.60 \cdot \text{bm25\_norm} + \text{entity\_boost} + \text{scope\_bonus} + \text{kind\_bonus}\big) \cdot \text{trust\_mult} \cdot \text{anchor\_mult}$$

### `Origin Root` Deduplication & Read-Time Lexical MMR (`SRC-04`)

Applied strictly at **read time** (`memory_search` and `run_gate`)—NEVER at write time:

1. **Root deduplication**: Group candidates by `root_id`. Keep the highest-scoring candidate per `root_id` (tie-break: `Item > Event`, smaller `scope_depth`, newer timestamp, lexicographically smaller `id` for 100% determinism).
   - Compute `independent_roots` for claims sharing normalized titles across *distinct* `root_id`s (5 copies sharing one `root_id` = `1` source; 2 distinct `root_id`s from distinct authors = `2` independent confirmations).
2. **Greedy Lexical MMR** (`mmr_lambda = 0.70`, configurable in `GatePolicy`):
   - Tokenize each candidate's `title + body` into a lowercase word set $T(d)$.
   - Select top candidate $d_1 = \arg\max_d \text{score}(d)$.
   - For each subsequent slot up to `limit`, pick:
     $$d_k = \arg\max_{d \notin S} \Big( \lambda \cdot \text{score}(d) - (1 - \lambda) \cdot \max_{s \in S} \text{Jaccard}(T(d), T(s)) \Big)$$
   - Tie-break deterministically by `(score DESC, scope_depth ASC, id ASC)`.

---

## 2. Calibrated `<50 ms` Proactive Gate (`GAT-*`)

`Kernel::run_gate(req)` executes before the model streams a turn, targeting `<30 ms` median and `<50 ms` p99 locally with `$0` LLM calls.

### `GatePolicy` Parameters (`GAT-01`)

All thresholds live in a serializable `GatePolicy` struct (replayable offline via `mem replay`):

```rust
pub struct GatePolicy {
    pub score_threshold: f64,          // default: 0.52
    pub margin_threshold: f64,         // default: 0.06
    pub mmr_lambda: f64,               // default: 0.70
    pub max_card_tokens: u32,          // default: 180 (hard runtime cap: 250)
    pub max_hits_in_card: usize,       // default: 3
    pub conflict_window_sec: u64,      // default: 1800 (30 min)
    pub conflict_min_authors: usize,   // default: 2
    pub conflict_min_alternations: usize, // default: 3 (A→B→A→B); see WCH-03
    pub cold_cache_ttl_sec: u64,       // default: 300 (5 min) — provider/harness-specific, see ZON-02
}
```

### Exact Gate Decision Rule (`GAT-02`)

1. **Phase 1 — Collision & Watchlist Check (`WCH-01`..`WCH-03`)**:
   - Evaluate active peer `claims` overlapping `req.open_files` / `req.active_resources` AND reverse `Watchlist` peer `file_change`/`contract` events since `session_state.last_watch_lamport_ts`.
   - If ANY active peer claim conflict, peer breakage alert, or ping-pong escalation triggers → **`gate_fired = true`** immediately (collision alerts bypass recall silence!).
2. **Phase 2 — Candidate Recall & Opt-In Anchor Verification**:
   - Run `SRC-01`..`SRC-04` over `req.prompt` (+ `req.open_files` paths appended as query hints if non-empty), dropping `missing` anchored items (`anchor_mult == 0.0`).
   - Exclude Events whose `session_id == req.ctx.session_id`. They are this session's own ingested turns, already in the model's context. Without this, the turn the `Stop` hook ingested a minute ago is the best lexical match for the next prompt, and the Gate keeps "recalling" the conversation back to itself (self-echo).
   - Let `top` be the highest-scoring non-pinned candidate (pinned items are already in Zone 1 `L0 TOC` and MUST NOT be redundantly echoed in Zone 2 unless their anchor just flipped to `drifted`).
   - Recall fires IF AND ONLY IF:
     - `top.score >= policy.score_threshold`, AND
     - (`top.has_exact_entity_hit == true` OR `candidates.len() == 1` OR `(top.score - second_unrelated_score) >= policy.margin_threshold`), where `second_unrelated_score` is the highest score among candidates with `Jaccard(top, c) < 0.30`.
3. **Phase 3 — Silence Is Default (`INV-02`)**:
   - If neither Phase 1 nor Phase 2 triggers: emit `zone2_xml = None`, `injected_tokens = 0`, `gate_fired = false`, and log the trace row with top candidate scores in `candidates_json` (for offline `mem replay`).
4. **Phase 4 — Token-Capped Zone-2 Emission**:
   - Pack collision alerts first (never dropped), then up to `policy.max_hits_in_card` compact pointer lines until `TokenCount <= policy.max_card_tokens`.
   - Always-on runtime invariant (`ENG-04`): assert `injected_tokens <= 250` for recall gate cards (up to `400` only when carrying a `[CONFLICT ESCALATION]` + peer alerts) and assert ZERO `tainted`, `quarantined`, `tombstoned`, or `missing`-anchored items appear in the emitted XML.

### Canonical Zone-2 Gate Card Format (`GAT-03`)

```xml
<mem-recall op="gate" scope="ws:feat-jwt">
[ACTIVE CLAIM] agent:b editing file:src/auth/session.ts (4m left — "rate limiter")
[RECALL · it_01J8... · CURRENT] anti_pattern: Never add >2 auto-retries on JWT refresh (PgBouncer exhaustion; slice ev_01J8...)
[RECALL · it_01J7... · DRIFTED — re-check before trusting] fact: Auth middleware check in src/auth/session.ts:12-40
</mem-recall>
```

---

## 3. Two-Zone KV-Cache Compiler (`ZON-*`)

### Zone 1 `L0 TOC` Compilation & Hard `<= 800` Token Cap (`ZON-01`)

`Kernel::compile_zone1(req)` builds the epoch-frozen `L0 TOC` for `req.scope_chain`:

1. Fetch all visible `pinned = 1` items from `scoped_items` ordered by `(scope_depth ASC, updated_at DESC, id ASC)`.
2. Run opt-in anchor check on any anchored pinned items:
   - If a pinned item's anchor is `missing`, exclude it from `Hard Invariants`, flag `critical_invalidation = true`, and append a one-line `[INVALIDATED PIN]` notice for the operator.
3. Render `## Hard Invariants` (pinned items) and `## Memory Map` (per-scope active item/event counts bucketed per `CON-10` + top 5 frequent tags/entities for Information Scent).
   - **Compile determinism**: two compiles with the same pinned set, the same bucketed counts, and the same top tags MUST produce byte-identical output (`P6`). Raw counts or timestamps in the TOC would change the bytes on every ingested turn and bust the KV cache at every recompile.
4. **Hard `<= 800` Token Enforcement**:
   - Measure deterministic `TokenCount = ceil(utf8_bytes / 4)`.
   - Always-on runtime invariant: emitted `Zone 1` `L0 TOC` MUST satisfy `token_count <= 800`.
   - If pinned items exceed `800` tokens (leaving at least `120` tokens reserved for the `Memory Map` header/lines):
     - Include pinned items greedily in `(scope_depth ASC, updated_at DESC)` order while `tokens <= 680`.
     - Populate `Zone1Packet.overflow_warning = Some(OverflowWarning { omitted_pinned_ids, suggested_unpin_ids })`, where `suggested_unpin_ids` ranks pinned items by **lowest historical citation count** in `traces` (last 30 days) so the user knows exactly which pinned rules to unpin.
5. Compute `zone1_hash = sha256(toc_markdown)` (first 12 hex chars displayed in header, full 64 hex chars stored in `session_state.zone1_hash`) and persist the exact list of rendered pinned `ItemId`s in `session_state.zone1_pinned_ids_json`.

### Cold-Cache Refresh & Pull-Verified Pin Invalidation Policy (`ZON-02`)

`Zone 1` MUST remain byte-identical across turns while the prompt KV cache is warm (`INV-03`). When `req.ctx.session_id` has an existing `session_state.zone1_hash`:

| Condition | Action |
| :--- | :--- |
| `zone1_hash` is `NULL` (first turn or post-compaction) | Recompile Zone 1, persist `zone1_hash`, `zone1_compiled_at`, and `zone1_pinned_ids_json`, return `recompiled = true` |
| **Pull-verified Pin invalidation**: any `ItemId` in `session_state.zone1_pinned_ids_json` is no longer visible with `pinned = 1` in `scoped_items` (due to `forget`, `corrects_id`, `quarantine_item`, or unpinning) OR now verifies as `Missing` anchor for `req.ctx.workspace_root` | Recompile Zone 1 immediately, update `session_state`, return `recompiled = true`, `critical_invalidation = true` |
| Scope chain changed (`sha256(resolved chain) != session_state.scope_chain_hash`) — the whole chain including `extra_roots`, not just the primary scope | Recompile Zone 1, update `session_state`, return `recompiled = true` |
| `clock.now_ms() - last_turn_at >= cold_cache_ttl_sec * 1000` (KV cache already cold) | Recompile Zone 1, update `session_state`, return `recompiled = true` |
| `req.force_cold_refresh == true` (harness signals compaction or explicit refresh) | Recompile Zone 1, update `session_state`, return `recompiled = true` |
| Otherwise (KV cache is **warm**; note that *newly added* Pins wait for the next cold-cache boundary) | Return `recompiled = false` with the frozen `zone1_hash` unchanged (zero KV prefix invalidation) |

- **Why pull-verify `zone1_pinned_ids_json` instead of push-invalidation**: checking the ~5–20 rendered Pin IDs against `scoped_items` takes `<0.2 ms` indexed and makes it impossible for any write path (`forget`, `corrects_id`, `quarantine_item`, unpin, future sidecars) or multi-root `extra_roots` binding to keep serving a removed `Pin` in a warm `Zone 1` (`STO-09`, [ADR-0005](../docs/adr/0005-two-zone-kv-split-and-session-state.md)).
- Every `run_gate` sets `last_turn_at = clock.now_ms()` after deciding. Coldness is measured from the **last use**, not from the last compile, because provider prompt caches refresh their TTL on every hit. Measuring from `zone1_compiled_at` recompiled a busy session every 5 minutes, and with live counts in the Memory Map every recompile busted a warm cache.
- Comparing only `session_state.scope_id` missed `extra_roots` changes. A session first bound with `user:alice` and then rebound as a pair session kept serving Alice's private pinned items from a "warm" Zone 1, which violates `US-18`.
- `cold_cache_ttl_sec` is a property of the model provider and harness (e.g. 5-minute vs 1-hour cache tiers), so it belongs in per-harness config, not a global constant.
- **What the kernel can and cannot promise**: the kernel guarantees that Zone 1 *bytes* are deterministic and change only under this table. Whether those bytes sit in the cached prompt *prefix* is decided by the harness: a per-turn hook such as `UserPromptSubmit` adds context next to the turn, not at the prefix. Each harness connector MUST document its prefix injection point (e.g. a session-start hook or an untracked local instructions file) and how it applies a recompiled Zone 1. A KV-cache hit rate is a harness-level metric and cannot be verified by kernel tests (`Fixture 5` verifies byte stability only).
- Harnesses MUST NEVER mutate Git-tracked `AGENTS.md` or `CLAUDE.md` to inject Zone 1.

---

## 4. 4-Layer Parallel Collision Watchlist & Ping-Pong Circuit Breaker (`WCH-*`)

Built on existing `events`, `claims`, `session_state`, and the `event_resources` sidecar (`CON-02`) with zero new core tables. A **peer** is a different `Author` (`CONTEXT.md`). Parallel agents MUST therefore run under distinct `AuthorId`s (`RequestContext`); two agents sharing one author id are invisible to each other here.

- **`WCH-01` (Forward Awareness)**: When `run_gate` receives `open_files` or `active_resources`:
  1. Surface any non-expired `claims` held by `author_id != ctx.author_id` on overlapping resources across `scope_chain`.
  2. Surface the most recent peer `file_change` or `contract` event (`author_id != ctx.author_id`, `ingested_at` within `conflict_window_sec`) touching those resources (via `event_resources`) so the agent sees *what + why + invariants* before editing.
- **`WCH-02` (Reverse Breakage Watchlist)**:
  - Whenever an agent reads or edits files/symbols, the harness calls `record_watched_resources(session_id, resources)` (deduplicated, capped at `256` most recent resources in `session_state.watched_resources_json`).
  - On the session's next `run_gate`, filter by resource **in SQL, before the limit**. The watched set is bound as one JSON-array parameter, because `query_only = ON` forbids filling a `temp` table on the handle:
    ```sql
    SELECT e.id, e.scope_id, e.author_id, e.lamport_ts, e.kind, e.title, e.body, e.meta_json
    FROM scoped_events e
    JOIN event_resources r ON r.event_id = e.id
    JOIN json_each(?3) w ON w.value = r.resource
    WHERE e.kind IN ('file_change', 'contract')
      AND e.author_id != ?1
      AND e.lamport_ts > ?2
    GROUP BY e.id
    ORDER BY e.lamport_ts ASC
    LIMIT 20;
    ```
    The earlier form took `LIMIT 20` over *all* peer changes and filtered `meta_json` in Rust afterwards. In a 20–50 agent swarm, irrelevant changes filled every page, so relevant alerts arrived turns late, and the resource lookup had no index.
  - Advance `session_state.last_watch_lamport_ts` to the max `lamport_ts` of the rows *returned* (not merely scanned) after constructing the alert card. Delivery is at-least-once with respect to a kernel crash. It is not exactly-once: a harness crash after the card is built loses that alert.
  - Emit `<mem-recall op="peer_change_alert" scope="...">` citing peer author, resource, what/why, and `memory_slice("<event_id>")`.
- **`WCH-03` (Ping-Pong Conflict Escalation Circuit Breaker)**:
  - For each watched/open resource touched by a new peer `file_change`, take the `file_change` events on that resource (via `event_resources`) with `ingested_at` in `[now - conflict_window_sec, now]`, ordered by `lamport_ts`. Use `ingested_at`, never the caller-supplied `event_time`: back-filled events would otherwise count as fresh edits.
  - Count **alternations**: consecutive edits whose authors differ.
  - If `distinct_authors >= policy.conflict_min_authors` (default `2`) AND `alternations >= policy.conflict_min_alternations` (default `3`, i.e. `A→B→A→B`):
    - Emit `<mem-recall op="conflict_escalation" scope="...">` with `[CONFLICT ESCALATION]` listing the competing authors, recent edit count, and event IDs, instructing the agent to pause editing and coordinate/escalate to the human operator.
  - Why alternations, not raw edit count: the earlier rule (`>= 2` authors, `>= 3` edits) fired on an ordinary handoff (`A` writes, `B` reviews and edits, `A` fixes) and would interrupt healthy multi-agent work constantly. A stronger optional signal for Day 2: a `file_change` whose `meta.after_hash` equals an earlier `after_hash` in the window, meaning the file is oscillating between states.
