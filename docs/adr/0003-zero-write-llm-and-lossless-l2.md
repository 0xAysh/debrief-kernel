---
status: accepted
---

# Zero Write-Time LLM Calls and Lossless L2 Ground Truth

Core never invokes an LLM or generates embeddings during ingest or background maintenance; raw channel activity appends losslessly into `events` (L2) with 4-slot weighted FTS5 at `$0` write cost, while curated `items` (L0/L1) are written explicitly by the active agent or user. Empirical evaluations (Hatchery Tardigrade on DolphinBench/LongMemEval/BEAM and CL-Bench) show open-loop write extraction loses details permanently, costs up to 20× more, and fails to scale as frontier models improve, whereas lossless L2 paired with high-scent L0/L1 pointers compounds automatically with stronger models.

## Consequences

- Semantic/vector recall and closed-loop procedural curation (ACE delta patches) are strictly out-of-core extensions gated by offline `mem replay`.
- Code-identifier splitting (`camelCase`, `snake_case`, file paths) and cold-start exact-entity boosts live deterministically inside core so Day-1 lexical search performs well without embeddings.
