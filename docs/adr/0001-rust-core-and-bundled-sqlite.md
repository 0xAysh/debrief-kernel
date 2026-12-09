---
status: accepted
---

# Rust Core with Bundled SQLite C-API

We implement the core kernel and local binaries (`mem`, `memd`) in Rust using `rusqlite` with a bundled SQLite 3.x build (`FTS5`, `hooks`, `limits`) instead of TypeScript/Node. Native `sqlite3_set_authorizer`, `sqlite3_progress_handler`, `sqlite3_limit`, and `sqlite3_stmt_isexplain` are security-critical invariants that popular JS SQLite bindings do not expose reliably, whereas Rust gives us a single bundled SQLite build, compile-time enforcement of module seams via the Cargo crate graph, static bans on wall-clock/OS-FS calls in core via `clippy.toml`, and first-class property, snapshot, fuzz, and mutation testing (`proptest`, `insta`, `cargo-fuzz`, `cargo-mutants`).

## Consequences

- External channel connectors and editor hooks remain language-agnostic (plain JSONL over `mem ingest`, `POST /v1/ingest`, or MCP stdio).
- All contributors and CI runners use the pinned Rust toolchain and bundled SQLite version so FTS5 tokenization and authorizer behavior are identical across macOS and Linux.
