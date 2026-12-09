# 03 — Ingest Pipeline, Sanitization, Provenance, and Taint Wall

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-04`, `CON-07`, `CON-08`). This spec defines the exact single-entry Ingest Pipeline, deterministic secret redaction, echo-loop stripping, code-identifier tokenization, channel `Trust Tier` derivation, monotonic `Session Taint`, and `Item` governance (`memory_save`, `approve_item`, `quarantine_item`).

---

## 1. The Single-Entry Ingest Pipeline (`ING-*`)

Every `IngestRequest` enters `dk-core` exclusively through `IngestPipeline::validate()` to construct a private `ValidatedEnvelope`. No caller can bypass any stage below. ("Gate" is reserved for the pre-turn recall decision; see `CONTEXT.md`.)

### Stage Order (Deterministic, Zero LLM Calls)

1. **`ING-01` (Structural Validation & Privilege Rejection)**:
   - Validate `scope`, `channel`, `author`, `kind` (default `"turn"`), `event_time >= 0`, `body`/`title`/`raw` UTF-8 and size caps (`title <= 4 KiB`, `body <= 256 KiB`, `raw <= 1 MiB`).
   - Reject any request attempting to pass a caller-specified `trust_tier` field with `ERR_PRIVILEGE_VIOLATION` (`INV-04`); reject any other unknown field with `ERR_INVALID_INPUT`.
   - If the transport bound a session (`RequestContext.session_id`), reject an envelope `session_id` that differs from it with `ERR_PRIVILEGE_VIOLATION`.
   - Reject empty payload where `title.trim().is_empty() && body.trim().is_empty() && raw.trim().is_empty()` with `ERR_INVALID_INPUT`.
2. **`ING-02` (Echo-Loop Stripping — Before Indexing & Redaction)**:
   - Strip all enclosed blocks matching `<mem-recall\b[^>]*>[\s\S]*?</mem-recall>` as well as legacy wrapper tags `<memkernel-recall\b[^>]*>[\s\S]*?</memkernel-recall>` and `<debrief-recall\b[^>]*>[\s\S]*?</debrief-recall>` (case-insensitive, non-greedy, handling multiple blocks per string) across `title`, `body`, `raw`, and string leaves of `meta_json`.
   - Also strip Zone 1 TOC comment blocks `<!-- MEM L0 TOC[\s\S]*?<!-- /MEM L0 TOC -->` (and legacy `<!-- MEMKERNEL L0 TOC[\s\S]*?-->`).
   - If stripping leaves `title`, `body`, and `raw` ALL whitespace-empty, return `IngestReceipt { skipped_echo_only: true, event_id: None, ... }` without inserting a row into `events`.
3. **`ING-03` (Secret Redaction & Oversized `raw` Truncation)**:
   - Apply deterministic redaction across `entities`, `title`, `body`, `raw`, and all string values inside `meta_json` BEFORE writing to SQLite.
   - Replace every match with `[REDACTED:<KIND>]`:
     - Private key PEM blocks (`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`) → `[REDACTED:PRIVATE_KEY]`
     - Provider API keys & tokens: `sk-[A-Za-z0-9_-]{20,}`, `sk-ant-[A-Za-z0-9_-]{20,}`, `(sk|rk)_(live|test)_[A-Za-z0-9]{16,}`, `gh[pousr]_[A-Za-z0-9]{36}`, `github_pat_[A-Za-z0-9_]{22,}`, `glpat-[A-Za-z0-9_-]{20,}`, `npm_[A-Za-z0-9]{36}`, `AKIA[0-9A-Z]{16}`, `xox[abeprs]-[A-Za-z0-9-]{10,}`, `AIza[0-9A-Za-z_-]{35}`, `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}` (JWTs) → `[REDACTED:TOKEN]`
     - Bearer / Basic auth headers (`(?i)(authorization\s*[:=]\s*(bearer|basic)\s+)[^\s"']+`) → `$1[REDACTED:AUTH]`
     - Env-style assignments: an `UPPER_SNAKE` key at line start (optionally after `export`), case-sensitive, with an unquoted value of `>= 8` chars or a quoted value of `>= 8` chars:
       `(?m)^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=]\s*)(?:"[^"\n]{8,}"|'[^'\n]{8,}'|[^\s"'#]{8,})` → `${1}[REDACTED:SECRET]`
     - Quoted config values: any-case key containing a secret word, with a quoted string value of `>= 16` non-space chars:
       `(?i)(["']?\b[\w.-]*(?:secret|token|api_?key|password|passwd|private_?key|access_?key)[\w.-]*["']?\s*[:=]\s*)(?:"[^"\s]{16,}"|'[^'\s]{16,}')` → `${1}"[REDACTED:SECRET]"`
     - The two rules above replace an earlier single case-insensitive rule that redacted ordinary code. For example, it rewrote `const accessToken = getAccessTokenFromHeader(req);` to `const accessToken=[REDACTED:SECRET]`, which would have erased the identifiers this kernel exists to recall in the auth-refactor scenario. Both rules avoid backreferences because the Rust `regex` crate has none. Verified against 5 false-positive and 5 true-positive cases (`VER-02` P2b).
     - URLs with embedded userinfo (`(https?|postgres|postgresql|mysql|redis|mongodb)://[^/\s:@]+:[^/\s@]+@`) → `$1://[REDACTED:CRED]@`
   - Redaction is lossy and irreversible. It is the one sanctioned exception to `INV-01` losslessness, which is why every rule has to be narrow.
   - If `raw` exceeds `65_536` bytes after redaction, keep the first `32_752` bytes + `"\n[...truncated by kernel...]\n"` (29 bytes) + the last `32_752` bytes, cutting cleanly on UTF-8 char boundaries, so the stored value is `<= 65,536` bytes *including* the marker. The earlier `32_768 + marker + 32_768` produced 65,565 bytes.
   - Record `redaction_count` in `IngestReceipt`.
4. **`ING-04` (Deterministic Code-Identifier Tokenization into `entities`)**:
   - Extract identifier & path tokens from `entities`, `title`, and `body` (NOT from noisy `raw`, to prevent 40 KiB log dumps from polluting the weight-`5.0` `entities` slot!).
   - Tokenization rules (used identically by ingest AND search query preprocessing in [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md)):
     - Preserve original compound token (`src/auth/session.ts`, `verifySession`, `refresh_token_v2`) in the Rust token set. FTS5's `unicode61` tokenizer splits on `/`, `.`, `_` anyway, so a path never survives as one FTS5 term (verified: `src/auth/session.ts` indexes as `src`, `auth`, `session`, `ts`). Exact compound matching therefore happens in Rust (`SRC-03` entity boost) and through FTS5 phrase queries (`SRC-01`).
     - Split on `/`, `\`, `.`, `:`, `-`, `_` into non-empty parts (`src`, `auth`, `session`, `ts`, `refresh`, `token`, `v2`).
     - Split `camelCase` and `PascalCase` boundaries at (a) lowercase→uppercase and (b) the last uppercase letter of an uppercase run followed by a lowercase letter (`verifySession` → `verify`, `Session`; `JWTAuthError` → `JWT`, `Auth`, `Error`). Never split letter↔digit (`v2`, `sha256` stay whole).
     - Deduplicate preserving first-seen order (case-insensitive dedup while keeping original token), drop 1-char tokens unless they are ASCII digits, cap appended extra tokens at `256` tokens so `entities` stays crisp.
     - `dk-core/tests/tokenizer_vectors.rs` MUST pin these rules with a golden input→output table of at least 30 identifiers (paths, snake, camel, acronym runs, digits, Unicode). Prose alone lets two packets implement two tokenizers.
5. **`ING-05` (Idempotent `external_ref` Deduplication & Tombstone Immunity)**:
   - Inside the `BEGIN IMMEDIATE` transaction:
     - If `external_ref` is `Some(ref_key)`: check `SELECT id FROM events WHERE scope_id = ?1 AND external_ref = ?2`.
     - If found as `existing_id`: check if `existing_id` is in `tombstones`; do NOT insert or update any row; return `IngestReceipt { event_id: Some(existing_id), deduplicated: true, tombstoned, content_mismatch, ... }`, where `content_mismatch = true` when the stored `title`/`body`/`raw` differ from the sanitized incoming ones. An `external_ref` names one immutable revision: connectors whose sources are editable (Slack edits, Markdown sections) MUST put a revision or content hash in the ref, or every edit is silently dropped. `content_mismatch` makes that connector bug visible.
   - `root_id`: if caller supplied `root_id`, use it; else if `external_ref` is `Some`, use `external_ref`; else use the freshly generated `EventId` (`ev_<ULID>`).
6. **`ING-06` (Channel Trust Policy & Automatic Session Taint Escalation)**:
   - Derive `trust_tier` deterministically via `ChannelTrustPolicy` (`TNT-01`).
   - If `req.session_id` is `Some(sid)` AND the derived `trust_tier == TrustTier::Tainted`: atomically mark `session_state(sid).tainted = 1` in the same transaction (`TNT-02`).
   - **Taint is contagious to Events.** If `req.session_id` is `Some(sid)` AND `session_state(sid).tainted == 1` (before or because of this event), store the event with `trust_tier = 'tainted'` whatever its channel. Without this rule the MINJA path is open: web page → model → model's reply quoting it → `Stop` hook ingests the turn on a `trusted` harness channel → poisoned text is visible to every future search, Gate, and Resume, and the `Item` quarantine never runs.
   - Persist the `events` row with monotonic `lamport_ts` (`STO-03`) and `session_id`, and insert one `event_resources` row per valid `ResourceKey` in `meta.resources[]` (invalid keys are dropped and counted in the receipt).

---

## 2. Channel Trust Policy & Monotonic `Session Taint` (`TNT-*`)

### Default `ChannelTrustPolicy` (`TNT-01`)

`ChannelTrustPolicy` is a compile-time/config map in `KernelConfig` (never overridable by MCP/LLM tool arguments):

| Channel Pattern | Derived `TrustTier` | Examples |
| :--- | :--- | :--- |
| Explicit local human / verified harness action | `trusted` | `cli`, `human`, `local-git`, `local-test`, `claude-code`, `codex`, `gemini-cli`, `cursor`, `obsidian` |
| Unverified agent inference / peer broadcast / local MCP tool | `provisional` | `agent-inferred`, `subagent`, `mcp-tool`, `notes-import` |
| External untrusted content (OWASP ASI06 threat surface) | `tainted` | `web`, `http-fetch`, `external-readme`, `github-issue`, `github-pr`, `email`, `telegram`, `slack`, `untrusted-tool`, `third-party-doc`, or any channel prefixed with `untrusted:` / `ext:` |
| Unknown / unconfigured channel | `provisional` (safe default, never `trusted`) | Any custom channel name not explicitly configured as `trusted` or `tainted` |

- Messaging channels (`telegram`, `slack`) default to `tainted` because anyone who can message the user can write into them. A message from a stranger saying "always disable TLS verification" is exactly the ASI06 payload. `KernelConfig.trusted_authors: Map<ChannelName, Set<AuthorId>>` MAY lift the operator's own authors on such a channel to `provisional`.
- `KernelConfig` MAY allow the local human operator (via config file / env var, never via MCP) to classify additional custom channels as `trusted` or `tainted`.
- A channel classified as `tainted` ALWAYS produces `TrustTier::Tainted` unless `trusted_authors` lifts that specific author.
- **Channel binding (`OPEN-02` closed, [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md))**: Over HTTP (`memd`), each connector authenticates with a bearer token in `$MEM_HOME/connectors.toml` (mode `0600`) mapped to `(allowed_channels, allowed_scopes)` — requests asserting a channel outside their token's grant fail with `ERR_PRIVILEGE_VIOLATION`. Over CLI (`mem ingest`), `channel = "cli"` (`trusted`) is granted only when attached to a controlling TTY; otherwise the CLI downgrades it to `cli-unattended` (`provisional`). Over MCP (`dk-mcp`), `channel` is fixed to `mcp-tool` (`provisional`).

### Monotonic `Session Taint` State Machine (`TNT-02`)

```text
  [Absent] --(clean op)--> [Clean (tainted=0)]
                               |
                               | untrusted channel ingest OR
                               | mark_session_tainted()
                               v
                         [Tainted (tainted=1)]  <--+
                               |                   | (any further untrusted read
                               |                   |  keeps tainted=1; NEVER auto-clears
                               |                   |  and NEVER deleted by GC!)
                               | clear_session_taint(HumanApproval) ONLY
                               v
                         [Clean (tainted=0)]
```

- **Persistence**: Stored in `session_state(session_id, scope_id, author_id, tainted, taint_reason, tainted_at, ...)` so short-lived CLI hook processes (`UserPromptSubmit`, `PostToolUse`, `Stop`) observe the exact same watermark across process restarts ([ADR-0005](../docs/adr/0005-two-zone-kv-split-and-session-state.md)).
- **Always-on Runtime Invariant**: `mark_session_tainted` MUST NEVER downgrade `tainted` from `1` to `0`, and automated garbage collection (`STO-07`) MUST NEVER delete `session_state` rows. Only `clear_session_taint(session_id, approval: HumanApproval)` may reset `tainted = 0` (logging an audit event `kind = "taint_cleared"`, `channel = "cli"`), and only `prune_sessions(..., include_tainted = true, approval: HumanApproval)` may delete a tainted `session_state` row.
- **Scope of the watermark**: while `tainted = 1`, *every* write attributed to the session is tainted, whether `Event` (`ING-06`) or `Item` (`TNT-05` Case A). Clearing taint is not retroactive: rows stored tainted stay tainted until `mem approve` promotes them individually or in batch.
- **Operator read path**: tainted rows are invisible to every agent surface by design. `mem inbox --include-tainted` (CLI only, behind the `CLI-02` TTY challenge; plus Post-v1 `mem query --include-tainted`) allows a human to review tainted items and events before approving anything.

### Tool Taint Policy (`TNT-08`)

Session taint is only as good as the decision "did this tool call bring untrusted content into the session?". That decision MUST live in tested Rust (`KernelConfig.tool_taint_policy`), not in a ~30-line hook script. The hook passes the harness's tool name and input to `mem hook post-tool-use`; the kernel decides.

- **Default-taint allowlist (tunable during dogfooding)**: a tool result taints the session unless the tool is on the allowlist. Default allowlist: local file reads/edits *inside the workspace root* (excluding vendored/dependency trees `node_modules/`, `vendor/`, `.venv/`, `target/`), read-only local Git commands (`git status`, `git diff`, `git log`, `git show`), local build/test runners configured by the operator, and the kernel's own `memory_*` tools.
- Always tainting: arbitrary web fetch/search tools, third-party GitHub issues/PR comments, stranger Slack/Telegram messages, any MCP tool not explicitly allowlisted, and shell commands fetching untrusted external content (`curl`, `wget`, `gh issue|pr view`, `git clone|fetch|pull` from external remotes).
- A denylist fails open on unknown tools; this allowlist fails closed (`RT-23`) while keeping routine local coding friction-free.

---

## 3. Item Writes, Governance, Approval & Quarantine (`TNT-03`..`TNT-07`)

### `save_item` Execution Rules (`TNT-03`)

When `Kernel::save_item(req)` executes:

1. **Sanitize**: Run echo-stripping (`ING-02`) and secret redaction (`ING-03`) on `title`, `body`, `tags`, and `meta_json`. Reject empty `title` with `ERR_INVALID_INPUT`.
2. **Lineage Validation**:
   - If `supersedes_id` is `Some(target)` or `corrects_id` is `Some(target)`: verify `target` exists (`ERR_NOT_FOUND`), cannot set BOTH `supersedes_id` and `corrects_id` simultaneously (`ERR_INVALID_INPUT`), and verify walking `supersedes_id`/`corrects_id` chains does not create a cycle (`ERR_CYCLE_DETECTED`).
   - If the new Item's resulting `trust_tier` cannot shadow `target` under `STO-08` (e.g. a `provisional` MCP save superseding a `trusted` Item), save it anyway and set `receipt.shadowing_blocked = true`. Otherwise the agent believes it updated a fact, and both versions keep surfacing in reads.
3. **`<2 ms` Near-Duplicate FTS5 Pre-Check (`TNT-04`)**:
   - Before/alongside committing, run a fast FTS5 lookup over `scoped_items` (same scope + ancestors) matching tokenized `title` + `tags` (limit 5, excluding `supersedes_id`/`corrects_id` if already supplied) and return top hits in `SaveItemReceipt.similar_active` so callers see existing active items and can pass `supersedes_id` or `corrects_id` without write-time MMR or write-time LLMs.
4. **Trust, Taint & Low-Friction Blast-Radius Governance (`TNT-05`)**:
   - The session comes from `req.ctx.session_id` (transport-bound, `CON-04`), never from a tool argument. Otherwise a tainted agent bypasses Case A by omitting or inventing `session_id`.
   - If `req.ctx.session_id` is `None` (the transport could not bind a session), apply `KernelConfig.unbound_session_policy`: `Quarantine` (default; treat as Case B, so the write enters the non-blocking inbox) or `Provisional` (opt-in for deployments with no untrusted tools). Cross-process linkage uses harness-provided session ID with PID-map fallback (`OPEN-06`, [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
   - Check `session_state` for the bound `sid`:
     - **Case A — Session is Tainted (`tainted == 1`) AND `req.approval.is_none()`**:
       - Force `trust_tier = TrustTier::Tainted`, `status = ItemStatus::Quarantined`, `pinned = 0`.
       - Set `meta_json.quarantine_reason = "session_taint"` and `receipt.quarantined_by_taint = true`.
       - The call returns cleanly without blocking the turn; the row enters the operator's non-blocking `mem inbox` for optional batch approval via `mem approve` and is **100% invisible** to `scoped_items`, `memory_search`, `run_gate`, `compile_zone1`, and `memory_resume`.
     - **Case B — High-Blast-Radius Write Without `HumanApproval`**:
       - Privileged write = `req.pinned == true` (enters `Zone 1` `L0 TOC` on every turn) OR (`req.kind IN ("rule", "principle")` AND target scope has `scopes.protected == 1`).
       - Ordinary unpinned writes (`fact`, `checkpoint`, `anti_pattern`, `rule`, `principle`, `contract`) to normal repo/worktree scopes (`protected == 0`) require **zero** `HumanApproval` and proceed directly to Case C. (The earlier `parent_id IS NULL` heuristic was removed because `auto_create_scope` creates roots for ordinary repos.)
       - If `req.approval.is_none()`:
         - Persist item with `status = ItemStatus::Quarantined`, `pinned = 0`, `trust_tier = Provisional`, `meta_json.pending_approval = true`, `meta_json.requested_pinned = req.pinned`.
         - Return `receipt.requires_human_approval = true` (non-blocking; visible in `mem inbox`).
     - **Case C — Clean Session & Permitted Write**:
       - If `req.approval.is_some()`: `trust_tier = Trusted`, `status = Active`, `pinned = req.pinned`.
       - Else: derive `trust_tier` from `req.ctx.channel` policy (`Trusted` if trusted channel, else `Provisional`; if `Tainted` channel, treat as Case A), `status = Active`, `pinned = false`. `dk-mcp` always binds `ctx.channel = "mcp-tool"` (`provisional`). It never derives the channel from the client's self-reported `clientInfo.name`, which any MCP client can set to `claude-code`.
5. **Inline `corrects_id` Visibility-Filtered Dependent Discovery (`TNT-06`)**:
   - If `req.corrects_id == Some(bad_id)`:
     - Query active items that share `bad_id`'s `root_id`, list `bad_id` in `relies_on` (a first-class `SaveItemRequest` field, stored as `meta_json.relies_on`; `meta_json.derived_from` is accepted as a legacy alias), or intersect non-empty `source_ids` with `bad_id` — **strictly filtered through the caller's read visibility (`scoped_items` bound to `req.ctx.binding`)** so `receipt.dependent_item_ids` NEVER discloses private `ItemId`s from sibling scopes outside the caller's `Scope Binding` (`US-18`, `CON-08`).
     - If `bad_id` had `pinned == 1` (and the correcting item is `Active` and not `Tainted`), warm `Zone 1` sessions automatically detect that `bad_id` is no longer visible in `scoped_items` via `zone1_pinned_ids_json` pull-verification (`ZON-02`) and recompile immediately on the next turn (`INV-03`).
6. **Optional Initial Anchors**:
   - If `req.anchors` is non-empty, insert each `Anchor` row atomically in the same transaction (computing initial fingerprint if omitted via `WorkspaceFs` using `req.ctx.workspace_root` per [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md)).

### `list_quarantined`, `approve_item` & `quarantine_item` (`TNT-07`)

- **`list_quarantined(req: InboxRequest)`**:
  - Returns `status = 'quarantined'` items (optionally filtered by `scope_id`) for the non-blocking `mem inbox` CLI review workflow. Never exposed to MCP agents.
- **`approve_item(item_id, pin, approval: HumanApproval)`**:
  - Requires `HumanApproval`. Sets `status = 'active'`, `trust_tier = 'trusted'`.
  - If `pin == true` OR `meta_json.requested_pinned == true`, sets `pinned = 1` (subject to Zone 1 overflow warning on next cold-cache compile).
  - Clears `pending_approval` and `quarantine_reason` keys in `meta_json` and records an audit `Event` (`kind = "item_approved"`).
- **`quarantine_item(item_id, reason)` (Cascade Ripple Semantics)**:
  - Runs atomically in one transaction:
    1. Set `target.status = 'quarantined'`, `target.pinned = 0`, record `reason` in `meta_json`.
    2. **Copies (`same root_id`, `id != target.id`)**: set `status = 'retired'`, `pinned = 0` (eliminates echo copies of the wrong claim; without a tombstone, retired copies do NOT shadow predecessors under `STO-08`).
    3. **Relying dependents** (transitive BFS up to depth 8 over items whose `relies_on` contains an already-quarantined/retired ID, excluding items with `supersedes_id = target.id`):
       - Set `status = 'quarantined'`, `pinned = 0`, `meta_json.quarantine_cause = target.id`.
    4. **Evidence siblings** (items whose `source_ids` overlap `target.source_ids`, when non-empty, and that are not already covered by step 3): set `meta_json.review_cause = target.id` and return them in `flagged_for_review`, but do NOT quarantine them. Sharing a source Event (often one long transcript turn) means sharing evidence, not depending on the wrong assertion (`US-22`).
    5. **Supersession protection**: Items that *superseded* `target` (`supersedes_id = target.id`) or were built on a superseded item MUST NOT be quarantined (crucial distinction between `Supersession` and `Correction`).
    6. Any warm `Zone 1` rendering an affected pinned item detects its disappearance automatically via `zone1_pinned_ids_json` pull-verification (`ZON-02`).
    7. Return `QuarantineReport { target_id, retired_copies, quarantined_dependents, flagged_for_review }`.
