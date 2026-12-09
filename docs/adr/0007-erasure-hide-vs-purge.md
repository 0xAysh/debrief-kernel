---
status: accepted (2026-12-08, closes OPEN-01)
---

# Erasure: Tombstones Hide, a Privileged Purge Removes Bytes

A `Tombstone` alone only hides a row. The payload stays in `events`/`items`, in the FTS5 index, in the WAL, and in every backup. Restoring a pre-`forget` backup brings the row back without its tombstone. Re-ingesting the same content under a different `external_ref` is not blocked. That falls short of `US-05` ("erasing sensitive information") and is the wrong remedy when a secret slips past ingest redaction (`ING-03`).

**Decision**: keep `Tombstone` (`ForgetMode::Hide`) as the default `forget`, and ship `mem forget --purge` (`ForgetMode::Purge`) behind `HumanApproval`. Purge:
1. Inserts the `Tombstone` row (and for an `active` `Item`, sets `status = 'retired'`, `pinned = 0`, and deletes its `anchors` / `anchor_cache` rows; a `quarantined` `Item` remains `status = 'quarantined'` per `STO-08`).
2. Overwrites the row's payload columns (`title`, `body`, `raw`, `entities`, `meta_json`, `tags`) with `''` / `'{}'` while preserving `id`, `scope_id`, `lamport_ts`, and `root_id` so causal order and lineage survive.
3. Issues the FTS5 `'delete'` command with the *old* values, then `'optimize'` (FTS5 deletes are delete-markers, so old terms stay physically present in index segments until a merge rewrites them; `'optimize'` rewrites the index in O(index size), so batch purges when erasing many rows).
4. Runs with `PRAGMA secure_delete = ON`, then `wal_checkpoint(TRUNCATE)`, so freed SQLite pages are zeroed and the WAL no longer holds old payload bytes.
5. Records a `purged` audit `Event` containing no payload.

Backups taken prior to purge remain out of reach by construction; user documentation states this plainly.

## Considered Options

- **Hide only**: simplest and keeps `INV-01` absolute, but leaves leaked credentials on disk indefinitely.
- **Hard `DELETE` of the row**: breaks FK references, lineage, external-content FTS5 mapping, and causal replay.
- **Crypto-shredding (per-scope keys, destroy the key)**: the only option that also reaches backups, but adds encryption and key management to a boring local kernel. Revisit if multi-device sync lands.

## Consequences

- `INV-01` has three sanctioned lossy steps: secret redaction (`ING-03`), oversized-`raw` truncation (`ING-03`), and human-approved physical purge (`STO-09`).
- `STO-04`'s "events are never `UPDATE`d" becomes "never `UPDATE`d except by `ForgetMode::Purge`"; monotonic `lamport_ts` is unaffected.
- `Zone 1` pull-verification (`ZON-02`) ensures forgetting or purging a pinned `Item` removes it from every warm session immediately on the next turn.
