//! MCP stdio adapter crate (`dk-mcp`, `VS-01`: 3 core tools).

pub mod server;
pub mod tools;

pub use server::McpServer;
pub use tools::{dispatch_tool_call, list_tools_json};
