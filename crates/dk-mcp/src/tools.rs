//! `VS-01` 3-tool MCP registry and strict `serde(deny_unknown_fields)` handlers (`MCP-01`, `MCP-02`, `CON-08`).
//!
//! Compile-time privilege wall (`MCP-02`): this crate NEVER imports or constructs `HumanApproval`.

use serde::Deserialize;
use serde_json::{Value, json};

use dk_core::{
    AnchorInput, Clock, Entropy, EventId, ItemId, Kernel, KernelError, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest, SliceRequest, WorkspaceFs,
};

/// Return the MCP `tools/list` schema array advertising ONLY the 3 `VS-01` tools (`MCP-01`).
pub fn list_tools_json() -> Value {
    json!([
        {
            "name": "memory_search",
            "description": "Search scoped L0/L1 curated Items and L2 Events using 4-slot weighted FTS5 and lexical MMR.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["query", "scope"],
                "properties": {
                    "query": { "type": "string" },
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } },
                    "kind": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 25, "default": 8 },
                    "include_events": { "type": "boolean", "default": true },
                    "include_items": { "type": "boolean", "default": true },
                    "verify_anchors": { "type": "boolean", "default": true },
                    "compact": { "type": "boolean", "default": true }
                }
            }
        },
        {
            "name": "memory_slice",
            "description": "Retrieve a scoped causal window of raw L2 Events surrounding a given event_id.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["event_id", "scope"],
                "properties": {
                    "event_id": { "type": "string" },
                    "scope": { "type": "string" },
                    "parent_scopes": { "type": "array", "items": { "type": "string" } },
                    "window": { "type": "integer", "minimum": 0, "maximum": 20, "default": 6 }
                }
            }
        },
        {
            "name": "memory_save",
            "description": "Save a curated L0/L1 Item with optional Supersession/Correction lineage. Privileged writes (pinned or protected-scope rules) enter non-blocking Quarantine.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["scope", "kind", "title", "body"],
                "properties": {
                    "scope": { "type": "string" },
                    "kind": { "type": "string" },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "tags": { "type": "string", "default": "" },
                    "pinned": { "type": "boolean", "default": false },
                    "supersedes_id": { "type": "string" },
                    "corrects_id": { "type": "string" },
                    "source_ids": { "type": "array", "items": { "type": "string" } },
                    "relies_on": { "type": "array", "items": { "type": "string" } },
                    "root_id": { "type": "string" },
                    "anchors": { "type": "array", "items": { "type": "object" } },
                    "meta": { "type": "object" }
                }
            }
        }
    ])
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemorySearchArgs {
    query: String,
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default = "default_search_limit")]
    limit: usize,
    #[serde(default = "default_true")]
    include_events: bool,
    #[serde(default = "default_true")]
    include_items: bool,
    #[serde(default = "default_true")]
    verify_anchors: bool,
    #[serde(default = "default_true")]
    compact: bool,
}

fn default_search_limit() -> usize {
    8
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemorySliceArgs {
    event_id: String,
    scope: String,
    #[serde(default)]
    parent_scopes: Vec<String>,
    #[serde(default = "default_slice_window")]
    window: usize,
}

fn default_slice_window() -> usize {
    6
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemorySaveArgs {
    scope: String,
    kind: String,
    title: String,
    body: String,
    #[serde(default)]
    tags: String,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    supersedes_id: Option<String>,
    #[serde(default)]
    corrects_id: Option<String>,
    #[serde(default)]
    source_ids: Vec<String>,
    #[serde(default)]
    relies_on: Vec<String>,
    #[serde(default)]
    root_id: Option<String>,
    #[serde(default)]
    anchors: Vec<AnchorInput>,
    #[serde(default)]
    meta: Option<Value>,
}

/// Dispatch a single `tools/call` invocation against `Kernel` using transport-bound `ctx` (`MCP-01`..`MCP-05`).
pub fn dispatch_tool_call<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    tool_name: &str,
    raw_args: Value,
) -> Result<Value, KernelError> {
    // Reject caller-supplied `trust_tier` with ERR_PRIVILEGE_VIOLATION before serde (MCP-01, CON-07).
    if let Some(obj) = raw_args.as_object() {
        if obj.contains_key("trust_tier") {
            return Err(KernelError::PrivilegeViolation(
                "caller-supplied 'trust_tier' is prohibited".to_owned(),
            ));
        }
    } else {
        return Err(KernelError::InvalidInput(
            "tool arguments must be a JSON object".to_owned(),
        ));
    }

    match tool_name {
        "memory_search" => {
            let args: MemorySearchArgs = serde_json::from_value(raw_args).map_err(|e| {
                KernelError::InvalidInput(format!("invalid memory_search args: {e}"))
            })?;
            if args.limit == 0 || args.limit > 25 {
                return Err(KernelError::InvalidInput("limit must be 1..=25".to_owned()));
            }
            let scope_chain = parse_scope_chain(&args.scope, &args.parent_scopes)?;
            let resp = kernel.search(SearchRequest {
                ctx: ctx.clone(),
                scope_chain,
                query: args.query,
                kind: args.kind,
                limit: args.limit,
                include_events: args.include_events,
                include_items: args.include_items,
                verify_anchors: args.verify_anchors,
                compact: args.compact,
            })?;
            Ok(serde_json::to_value(resp)?)
        }
        "memory_slice" => {
            let args: MemorySliceArgs = serde_json::from_value(raw_args).map_err(|e| {
                KernelError::InvalidInput(format!("invalid memory_slice args: {e}"))
            })?;
            let scope_chain = parse_scope_chain(&args.scope, &args.parent_scopes)?;
            let event_id = EventId::parse(args.event_id)?;
            let resp = kernel.slice_events(SliceRequest {
                ctx: ctx.clone(),
                scope_chain,
                event_id,
                window: args.window,
            })?;
            Ok(serde_json::to_value(resp)?)
        }
        "memory_save" => {
            let args: MemorySaveArgs = serde_json::from_value(raw_args)
                .map_err(|e| KernelError::InvalidInput(format!("invalid memory_save args: {e}")))?;
            let scope = ScopeId::parse(args.scope)?;
            let supersedes_id = args.supersedes_id.map(ItemId::parse).transpose()?;
            let corrects_id = args.corrects_id.map(ItemId::parse).transpose()?;
            let mut relies_on = Vec::with_capacity(args.relies_on.len());
            for id in args.relies_on {
                relies_on.push(ItemId::parse(id)?);
            }
            let meta = args.meta.unwrap_or_else(|| json!({}));
            let receipt = kernel.save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope,
                kind: args.kind,
                title: args.title,
                body: args.body,
                tags: args.tags,
                pinned: args.pinned,
                supersedes_id,
                corrects_id,
                source_ids: args.source_ids,
                relies_on,
                root_id: args.root_id,
                anchors: args.anchors,
                meta,
                // MCP-02: NEVER construct HumanApproval in dk-mcp.
                approval: None,
            })?;
            Ok(serde_json::to_value(receipt)?)
        }
        other => Err(KernelError::InvalidInput(format!(
            "unknown or unavailable tool: '{other}'"
        ))),
    }
}

fn parse_scope_chain(
    scope: &str,
    parent_scopes: &[String],
) -> Result<ScopeChainRequest, KernelError> {
    let primary = ScopeId::parse(scope)?;
    let mut extra_roots = Vec::with_capacity(parent_scopes.len());
    for ps in parent_scopes {
        extra_roots.push(ScopeId::parse(ps)?);
    }
    Ok(ScopeChainRequest {
        primary,
        extra_roots,
    })
}
