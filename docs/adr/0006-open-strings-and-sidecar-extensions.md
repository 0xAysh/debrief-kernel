---
status: accepted
---

# Open-String Kinds and Sidecar Extension Tables Over Speculative Schema Columns

We keep the 5 core tables (`scopes`, `events`, `items`, `tombstones`, `traces`) minimal with open `TEXT` strings for `channel`, `events.kind`, `items.kind`, `anchors.verifier`, and `claims.resource` prefixes, and we place Day-1 optional capabilities (`anchors`, `claims`, `session_state`, `event_resources`) and all future extensions (`item_embeddings`, `links`, `macro_stats`, `scope_members`, sync relays) in independent sidecar tables joined by `item_id`, `scope_id`, or `event_id`. Pre-baking speculative columns or rigid SQL `CHECK` enums for future features freezes premature assumptions and forces destructive migrations, while open strings plus sidecar tables let new workflows snap on with zero edits to the core schema.

## Consequences

- Neutral wire names (`memory_*`, `POST /v1/ingest`, `<mem-recall>`, `mem`/`memd`) and a single centralized `BrandConfig` keep external protocols stable even if the repository or product is renamed later.
- Core validates structural invariants (non-empty bounded strings, valid UTF-8, valid JSON) while leaving domain taxonomy extensible.
