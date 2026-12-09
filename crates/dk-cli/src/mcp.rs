//! `mem mcp` subcommand launching the `VS-01` 3-tool MCP stdio server (`MCP-01`..`MCP-05`, `OPEN-06`).
//!
//! This is the ONLY module in `dk-cli` that imports `dk_mcp`.

use dk_core::{Clock, Entropy, Kernel, KernelError, WorkspaceFs};
use dk_mcp::McpServer;

use crate::config::LaunchConfig;
use crate::io::CliIo;

/// Run the JSON-RPC 2.0 MCP stdio server over injected `io` against an already-opened `Kernel`.
pub(crate) fn run_mcp_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    io: &mut CliIo<'_>,
) -> Result<(), KernelError> {
    let ctx = launch.build_mcp_context()?;
    launch.ensure_launch_scopes(kernel, &ctx.binding)?;
    let parent_pid = launch.harness_pid.unwrap_or(0);
    let server =
        McpServer::new_with_pid_fallback(kernel, ctx, launch.mem_home.clone(), parent_pid)?
            .with_debug(launch.debug);
    server.serve_io(&mut io.stdin, &mut io.stdout)
}
