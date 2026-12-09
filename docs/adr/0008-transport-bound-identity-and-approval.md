---
status: accepted (2026-12-08, closes OPEN-02 and OPEN-06)
---

# Transport-Bound Identity, Channel Tokens, and Low-Friction Human Approval

Every security wall in `INV-04` keys on an identity: the `Session` (`Session Taint`), the `Scope Binding` (compartments), the `Channel` (`Trust Tier`), and the human (`Human Approval`). Taking session, author, or scope from LLM tool arguments lets a prompt-injected tool call escape taint or read another compartment. Taking channel from an unauthenticated HTTP payload lets any caller self-certify `trusted`. Treating every CLI invocation as human fails when coding agents have shell access.

## Decisions

1. **Edge-bound `RequestContext` (`CON-04`, `MCP-05`)**: Edge transport adapters (`dk-mcp`, `mem` CLI) build `RequestContext` (`session_id`, `author_id`, `channel`, `binding`, `workspace_root`) from their *launch configuration* (`MEM_SESSION_ID`, `MEM_AUTHOR`, `MEM_SCOPE`, `MEM_EXTRA_ROOTS`, `MEM_WORKSPACE_ROOT`; `channel = mcp-tool` for MCP), never from LLM tool arguments. Tool arguments may only narrow `binding`. When a session cannot be bound, `unbound_session_policy = Quarantine` fails closed.
2. **Daemon (`memd`) per-client contract (`DAE-01`, `CON-09`)**:
   - **Unix Domain Socket (`0600`, same UID)**: Edge adapters (`dk-mcp`, `mem`) forward their launch-bound `RequestContext` explicitly in the UDS request envelope (`ctx`). `memd` enforces narrowing against `ctx.binding` and never accepts `HumanApproval` over the wire. On a shared local UID, any local process allowed to connect to `memd.sock` can already open `store.db` directly, so UDS trusts local adapters while edge adapters enforce the LLM tool wall.
   - **Loopback HTTP (`127.0.0.1:<port>`)**: Every HTTP request carries `Authorization: Bearer <token>`, exact `Host`, no `Origin`, and JSON/NDJSON `Content-Type`. Per-connector tokens in `$MEM_HOME/connectors.toml` (mode `0600`) bind each token to `(allowed_channels, allowed_scopes)` — HTTP callers cannot self-assert `channel = "cli"` or widen scope beyond their token's grant.
   - **CLI ingest**: `mem ingest` uses `channel = "cli"` (`trusted`) only when attached to a controlling TTY; otherwise it downgrades to `cli-unattended` (`provisional`).
3. **Low-friction `Human Approval` (`CLI-02`, `TNT-05`)**:
   - **Day-1 trust anchor**: `/dev/tty` 4-word challenge + refusal without a controlling TTY + harness permission deny rules for `mem approve*`, `mem forget*`, and `mem save*--pin`/`--approve`. Residual risk (an agent driving a pseudo-terminal under the same UID) is stated plainly in user docs; OS-level confirmation (macOS `LocalAuthentication` / Touch ID) is planned Post-v1.
   - **Low-friction blast-radius gating**: Normal unpinned writes (`fact`, `checkpoint`, `anti_pattern`, `rule`, `principle`) to ordinary repo/worktree scopes require **zero** `Human Approval`. Approval is required only for high-blast-radius mutations: `pinned = 1` (`Zone 1`), `rule`/`principle` on an explicitly `protected = 1` scope, promoting tainted-session `Quarantine` items (via a non-blocking `mem inbox` / batch `mem approve` workflow), clearing `Session Taint`, `mem forget --purge`, and `mem session prune`.
4. **Cross-process `Session` linkage (`OPEN-06`)**: Prefer the harness-provided session ID passed into both hooks and MCP launch env (`MEM_SESSION_ID`). When a harness cannot pass its session ID into the MCP server environment, hooks write `{harness_pid -> session_id}` into `$MEM_HOME/sessions/<pid>.session` (mode `0600`), and `dk-mcp` resolves its parent PID on startup as a fallback.

## Consequences

- MCP tool schemas exclude `session_id` and `author_id`; `parent_scopes` is narrowing-only (`RT-24`, `RT-25`).
- Normal daily coding triggers almost zero approval interruptions while keeping `Zone 1`, protected scopes, and tainted-session writes locked behind non-blocking `Quarantine`.
- Documentation explicitly states that on a shared local UID, `Trust Tier` and `/dev/tty` challenges defend against prompt-injected tool calls, untrusted content, and buggy connectors, and that stronger same-UID shell isolation requires Post-v1 OS-level confirmation.
