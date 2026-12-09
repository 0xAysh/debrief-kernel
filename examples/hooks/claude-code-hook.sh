#!/usr/bin/env bash
# Reference Claude Code hook adapter for Debrief Kernel (CNN-01, CLI-05).
#
# Zero tracked repository files (such as AGENTS.md or CLAUDE.md) are ever modified (INV-03).
# All taint classification (TNT-08) and citation tracking (TRC-02) execute inside tested Rust.
#
# Usage in .claude/settings.local.json (untracked):
#   {
#     "hooks": {
#       "UserPromptSubmit": [{ "type": "command", "command": "/path/to/claude-code-hook.sh user-prompt-submit" }],
#       "PostToolUse":      [{ "type": "command", "command": "/path/to/claude-code-hook.sh post-tool-use" }],
#       "Stop":             [{ "type": "command", "command": "/path/to/claude-code-hook.sh stop" }]
#     },
#     "permissions": {
#       "deny": [
#         "Bash(mem approve*)",
#         "Bash(mem forget*)",
#         "Bash(mem session prune*)",
#         "Bash(mem save*--pin*)",
#         "Bash(mem save*--approve*)"
#       ]
#     }
#   }
#
# Identity & Cross-Process Session Linkage (OPEN-06, ADR-0008):
#   Pass the same MEM_SESSION_ID, MEM_AUTHOR, MEM_SCOPE, and MEM_WORKSPACE_ROOT to both
#   this hook and the `mem mcp` server launch environment. If your harness cannot pass
#   MEM_SESSION_ID to MCP, `mem hook user-prompt-submit` records
#   `$MEM_HOME/sessions/<harness_pid>.session` (mode 0600) so `mem mcp` resolves it via PPID.
#
# Zone 1 Prefix Injection Point (ZON-02):
#   `UserPromptSubmit` injects context near the turn (Zone 2). To keep Zone 1 in the cached
#   prompt prefix, capture the `<!-- MEM L0 TOC ... -->` block at session start (or on
#   `recompiled = true`) into an untracked local harness instructions file, never tracked Git files.

set -euo pipefail

EVENT="${1:-}"
if [ -z "$EVENT" ]; then
  echo "usage: claude-code-hook.sh <user-prompt-submit|post-tool-use|stop>" >&2
  exit 2
fi

MEM_BIN="${MEM_BIN:-mem}"
RAW_REPO="$(basename "${PWD}" | tr -c 'A-Za-z0-9:._-' '-' | sed 's/^-*//;s/-*$//')"
SAFE_REPO="${RAW_REPO:-default}"
SCOPE="${MEM_SCOPE:-repo:${SAFE_REPO}}"
export MEM_HARNESS_PID="${MEM_HARNESS_PID:-$PPID}"

exec "$MEM_BIN" hook "$EVENT" --scope "$SCOPE"
