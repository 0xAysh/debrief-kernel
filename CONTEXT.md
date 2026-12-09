# Debrief Kernel

An embedded, local-first memory kernel that records raw agent activity, maintains versioned knowledge across isolated workspaces, verifies code-linked facts against live reality, and compiles cache-safe recall for any model or harness.

## Language

### Memory Hierarchy

**Event**:
An immutable, timestamped record of something that happened in a workspace or channel, forming the lossless L2 ground-truth log.
_Avoid_: Log entry, message, transcript row, episode

**Item**:
A curated, versioned unit of knowledge (such as a fact, rule, principle, anti-pattern, or checkpoint) derived above the Event log, living in L0 when pinned and L1 otherwise.
_Avoid_: Memory, note, document, snippet, fact (when referring to the general record)

**L0 / L1 / L2**:
The three memory layers: L2 is the lossless Event log, L1 is every unpinned Item, and L0 is the pinned Items shown on every turn.
_Avoid_: Tier (reserved for Trust Tier), level, cache layer

**Pin**:
Promoting an Item into L0 so it appears in the L0 TOC on every turn; always requires Human Approval.
_Avoid_: Sticky, favorite, star

**Checkpoint**:
An Item that records a Scope's semantic working state (goal, ruled-out paths, next step), written only by an agent or human and used as the spine of a Resume Packet.
_Avoid_: Snapshot, save point, session summary

**L0 TOC**:
The compact, epoch-frozen Table of Contents of pinned invariants and memory-map signposts loaded in Zone 1 to provide information scent without blowing token budgets.
_Avoid_: System prompt dump, memory block, summary file

**Zone 1**:
The prefix region of a prompt that stays byte-identical across turns while the prompt KV cache is warm, refreshed only at cold-cache boundaries or on critical invalidation.
_Avoid_: Static prompt, header, pinned context

**Zone 2**:
The dynamic tail region appended near the current turn for Recall Cards, Resume Packets, and collision alerts without invalidating the Zone 1 KV cache.
_Avoid_: RAG injection, suffix, dynamic prompt

### Scoping and Lifecycle

**Scope**:
A named isolation context arranged in a parent-child hierarchy (such as a user, personal space, repository, workstream, run, or ephemeral subagent) that governs visibility and Copy-on-Write overrides.
_Avoid_: Namespace, bucket, tenant, project, workspace (when referring to the hierarchy node)

**Scope Chain**:
The ordered set of Scopes visible to a single read operation, ranked by depth from most specific (depth 0) to broadest ancestor or secondary root.
_Avoid_: Visibility list, search path, context list

**Scope Binding**:
The widest Scope Chain a session may read and write, fixed by whoever launches the session rather than chosen by the agent; requests may only narrow it.
_Avoid_: Parent scopes, allowed scopes, ACL

**Supersession**:
Replacing an Item that was true in the past with a newer Item reflecting changed reality while preserving historical records and dependent Items intact.
_Avoid_: Overwrite, update, edit, correction

**Correction**:
Replacing an Item that was wrong when recorded, flagging dependent Items derived from it for review or quarantine.
_Avoid_: Supersession, patch, fix

**Quarantine**:
Holding an Item out of every agent read until a human approves it, because a tainted session wrote it, it requested privileges, or it relied on a corrected Item.
_Avoid_: Soft delete, hidden flag, pending

**Tombstone**:
A durable erasure marker that hides a forgotten Event or Item from all reads and stops re-ingest of the same external reference from resurrecting it.
_Avoid_: Soft delete, archive flag, purge (a Tombstone hides; it does not remove bytes)

### Provenance and Security

**Channel**:
The named source an Event or Item arrived through (such as cli, slack, or web), and the input to its default Trust Tier.
_Avoid_: Source, connector, integration

**Author**:
One acting human or agent instance; parallel agents are distinct Authors, and a "peer" is always a different Author.
_Avoid_: User, owner, agent type

**Session**:
One continuous run of one agent in one harness, spanning many short-lived hook processes, to which Session Taint and the Watchlist attach.
_Avoid_: Conversation, thread, process

**Trust Tier**:
The kernel-assigned provenance rank of an Event or Item (`trusted`, `provisional`, or `tainted`), derived deterministically from channel policy and session state rather than caller assertions.
_Avoid_: Confidence, permission, safety level

**Origin Root**:
The identifier linking repeated copies or restatements of the same assertion back to its original source so repetition never inflates corroboration.
_Avoid_: Source ID, dedup key, parent event

**Session Taint**:
A monotonic security watermark on an active Session that flips once untrusted external content enters it and forces every later write from that Session into tainted or quarantined status until explicit Human Approval.
_Avoid_: Dirty flag, injection flag, warning state

**Human Approval**:
An explicit confirmation by the local human operator, required for high-blast-radius mutations: pinning into `Zone 1`, writing rules to explicitly protected scopes, approving quarantined Items, clearing `Session Taint`, forgetting or purging records, pruning session state, or inspecting tainted rows.
_Avoid_: Consent, sign-off, admin override, `--yes`

**Sandbox**:
The read-only query environment that restricts caller-supplied SQL to scoped, non-tainted, non-tombstoned views under strict time and output limits.
_Avoid_: SQL filter, query validator, read mode

**Echo**:
Kernel-emitted recall text that comes back through a transcript and is stripped at ingest so recall never corroborates itself.
_Avoid_: Duplicate, feedback loop, re-ingest

### Retrieval, Verification, and Coordination

**Ingest Pipeline**:
The single entry path every Event passes through (validation, echo stripping, redaction, tokenization, trust assignment) before it is stored.
_Avoid_: Ingest gate, intake gate, 1-Gate

**Gate**:
The pre-turn decision step that evaluates candidate recalls, active claims, and peer changes, emitting a compact Zone 2 Recall Card only when confidence or collision rules clear their bar and staying silent otherwise.
_Avoid_: Auto-RAG, pre-fetch, router, ingest gate, verification gate (use Ingest Pipeline and verification commands)

**Recall Card**:
A compact Zone 2 block emitted by the Gate, always marked so it is recognized as Echo if it is ever re-ingested.
_Avoid_: RAG chunk, snippet, injection, pointer card

**Resume Packet**:
A compact, live-verified working-state handoff compiled for a Scope so a fresh model or harness can continue work mid-stride without replaying raw transcripts.
_Avoid_: Bootstrap dump, session summary, transcript replay

**Anchor**:
An opt-in binding between an Item and an external ground-truth reference (such as a file path, code span, or Markdown section) whose content fingerprint is verified on read.
_Avoid_: Citation, file link, mtime check

**Freshness**:
The verified agreement between an Anchor and its ground truth: current, drifted, missing, or unknown.
_Avoid_: Staleness score, validity, age

**Claim**:
A short-lived, expiring advisory lease declaring that an Author is actively modifying a named resource (such as a file, symbol, task, or port) within a Scope.
_Avoid_: Lock, mutex, reservation, assertion (a Claim is never a factual statement)

**Watchlist**:
The per-session set of resources a session has read or edited, paired with a causal cursor used to surface peer changes and detect edit ping-pong.
_Avoid_: Subscription, file watcher, feed

**Conflict Escalation**:
A Zone 2 alert raised when two or more Authors keep alternating edits on one resource, telling the agents to stop and involve the human.
_Avoid_: Merge conflict, lock contention, collision (for the single-change peer alert)

**Trace**:
A telemetry record of one kernel operation, later annotated with citation and feedback, used for offline non-regression replay.
_Avoid_: Audit log, span, metric
