//! CoW hierarchical scopes, chain resolution, narrowing validation, and GC (`STO-05`..`STO-07`).

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::error::KernelError;
use crate::sandbox::hex_lower;
use crate::types::{
    EnsureScopeRequest, EpochMs, GcReport, ScopeChainRequest, ScopeId, ScopeRecord, Sha256Hex,
};

/// Maximum allowed scope ancestor depth (`CON-13`, `STO-05`).
pub(crate) const MAX_SCOPE_DEPTH: usize = 16;
/// Maximum total scopes in a resolved Scope Chain (`CON-13`, `STO-06`).
pub(crate) const MAX_SCOPE_CHAIN_LEN: usize = 32;

/// Create or verify a Scope inside an existing transaction or connection (`STO-05`).
pub(crate) fn ensure_scope_in_tx(
    conn: &Connection,
    req: &EnsureScopeRequest,
    now_ms: EpochMs,
) -> Result<ScopeRecord, KernelError> {
    let existing: Option<(Option<String>, i64, i64, i64)> = conn
        .query_row(
            "SELECT parent_id, ephemeral, protected, created_at FROM scopes WHERE id = ?1",
            params![req.id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;

    if let Some((parent_raw, eph, prot, created_at)) = existing {
        let existing_parent = parent_raw.map(ScopeId::parse).transpose()?;
        if existing_parent != req.parent_id {
            return Err(KernelError::InvalidInput(format!(
                "scope '{}' already exists with a different parent_id",
                req.id
            )));
        }
        return Ok(ScopeRecord {
            id: req.id.clone(),
            parent_id: existing_parent,
            ephemeral: eph != 0,
            protected: prot != 0,
            created_at: EpochMs(created_at),
        });
    }

    if let Some(parent_id) = &req.parent_id {
        if parent_id == &req.id {
            return Err(KernelError::ScopeCycle(format!(
                "scope '{}' cannot be its own parent",
                req.id
            )));
        }
        let mut cur = Some(parent_id.clone());
        let mut depth = 1usize;
        while let Some(node) = cur {
            if node == req.id {
                return Err(KernelError::ScopeCycle(format!(
                    "scope cycle detected involving '{}'",
                    req.id
                )));
            }
            if depth >= MAX_SCOPE_DEPTH {
                return Err(KernelError::ScopeCycle(format!(
                    "scope hierarchy depth exceeds maximum ({MAX_SCOPE_DEPTH})"
                )));
            }
            let next_parent: Option<Option<String>> = conn
                .query_row(
                    "SELECT parent_id FROM scopes WHERE id = ?1",
                    params![node.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            match next_parent {
                None => {
                    return Err(KernelError::ScopeNotFound(format!(
                        "parent scope '{}' does not exist",
                        node
                    )));
                }
                Some(opt_p) => {
                    cur = opt_p.map(ScopeId::parse).transpose()?;
                    depth += 1;
                }
            }
        }
    }

    conn.execute(
        "INSERT INTO scopes(id, parent_id, ephemeral, protected, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            req.id.as_str(),
            req.parent_id.as_ref().map(ScopeId::as_str),
            i64::from(req.ephemeral),
            i64::from(req.protected),
            now_ms.0
        ],
    )?;

    Ok(ScopeRecord {
        id: req.id.clone(),
        parent_id: req.parent_id.clone(),
        ephemeral: req.ephemeral,
        protected: req.protected,
        created_at: now_ms,
    })
}

/// Resolve a `ScopeChainRequest` into ordered `(ScopeId, depth)` pairs (`STO-06`).
pub(crate) fn resolve_scope_chain(
    conn: &Connection,
    req: &ScopeChainRequest,
) -> Result<Vec<(ScopeId, usize)>, KernelError> {
    let mut resolved: Vec<(ScopeId, usize)> = Vec::new();
    let mut seen: BTreeSet<ScopeId> = BTreeSet::new();
    let mut next_depth = 0usize;

    let mut walk_root = |root: &ScopeId| -> Result<(), KernelError> {
        let mut cur = Some(root.clone());
        let mut hops = 0usize;
        while let Some(node) = cur {
            hops += 1;
            if hops > MAX_SCOPE_DEPTH + 1 {
                return Err(KernelError::ScopeCycle(format!(
                    "cycle or excessive depth while resolving scope '{}'",
                    root
                )));
            }
            let parent_opt: Option<Option<String>> = conn
                .query_row(
                    "SELECT parent_id FROM scopes WHERE id = ?1",
                    params![node.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(parent_raw) = parent_opt else {
                return Err(KernelError::ScopeNotFound(format!(
                    "scope '{}' does not exist",
                    node
                )));
            };
            if seen.insert(node.clone()) {
                resolved.push((node, next_depth));
                next_depth += 1;
                if resolved.len() > MAX_SCOPE_CHAIN_LEN {
                    return Err(KernelError::InvalidInput(format!(
                        "resolved scope chain exceeds maximum ({MAX_SCOPE_CHAIN_LEN})"
                    )));
                }
            }
            cur = parent_raw.map(ScopeId::parse).transpose()?;
        }
        Ok(())
    };

    walk_root(&req.primary)?;
    for extra in &req.extra_roots {
        walk_root(extra)?;
    }

    Ok(resolved)
}

/// Validate that `requested` narrows `binding` (`CON-08`, `RT-25`) and return `requested`'s resolved chain.
pub(crate) fn resolve_and_validate_narrowing(
    conn: &Connection,
    requested: &ScopeChainRequest,
    binding: &ScopeChainRequest,
) -> Result<Vec<(ScopeId, usize)>, KernelError> {
    let bound_chain = resolve_scope_chain(conn, binding)?;
    let bound_set: BTreeSet<&ScopeId> = bound_chain.iter().map(|(id, _)| id).collect();

    // Check explicit requested roots before resolving so nonexistent foreign scopes still fail as PrivilegeViolation
    // when they are clearly outside the binding.
    if !bound_set.contains(&requested.primary) {
        return Err(KernelError::PrivilegeViolation(format!(
            "requested scope '{}' is outside caller Scope Binding",
            requested.primary
        )));
    }
    for extra in &requested.extra_roots {
        if !bound_set.contains(extra) {
            return Err(KernelError::PrivilegeViolation(format!(
                "requested extra root '{}' is outside caller Scope Binding",
                extra
            )));
        }
    }

    let req_chain = resolve_scope_chain(conn, requested)?;
    for (scope_id, _) in &req_chain {
        if !bound_set.contains(scope_id) {
            return Err(KernelError::PrivilegeViolation(format!(
                "resolved ancestor scope '{}' is outside caller Scope Binding",
                scope_id
            )));
        }
    }
    Ok(req_chain)
}

/// Validate that a single target scope lies within `binding` (`CON-08`).
pub(crate) fn validate_scope_in_binding(
    conn: &Connection,
    target: &ScopeId,
    binding: &ScopeChainRequest,
) -> Result<Vec<(ScopeId, usize)>, KernelError> {
    let bound_chain = resolve_scope_chain(conn, binding)?;
    if !bound_chain.iter().any(|(id, _)| id == target) {
        return Err(KernelError::PrivilegeViolation(format!(
            "target scope '{}' is outside caller Scope Binding",
            target
        )));
    }
    Ok(bound_chain)
}

/// Deterministic SHA-256 hash of a full resolved scope chain (`ZON-02`, `RT-26`).
pub(crate) fn scope_chain_hash(resolved: &[(ScopeId, usize)]) -> Sha256Hex {
    let mut hasher = Sha256::new();
    for (scope_id, depth) in resolved {
        hasher.update(scope_id.as_str().as_bytes());
        hasher.update(b"=");
        hasher.update(depth.to_string().as_bytes());
        hasher.update(b"\n");
    }
    let hex = hex_lower(&hasher.finalize());
    Sha256Hex::parse(hex).unwrap_or_else(|_| {
        #[allow(clippy::expect_used)]
        Sha256Hex::parse("0".repeat(64)).expect("valid zero sha256")
    })
}

/// Garbage-collect eligible ephemeral scopes without EVER deleting `session_state` (`STO-07`, `RT-27`).
pub(crate) fn gc_ephemeral_scopes_in_tx(
    conn: &Connection,
    older_than_ms: EpochMs,
    now_ms: EpochMs,
) -> Result<GcReport, KernelError> {
    let mut report = GcReport::default();

    let eligible_scopes: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT s.id
             FROM scopes s
             WHERE s.ephemeral = 1
               AND s.created_at < ?1
               AND NOT EXISTS (SELECT 1 FROM scopes c WHERE c.parent_id = s.id)
               AND NOT EXISTS (
                 SELECT 1 FROM items i
                 LEFT JOIN tombstones t ON t.target_id = i.id
                 WHERE i.scope_id = s.id AND i.pinned = 1 AND t.target_id IS NULL
               )
             ORDER BY s.id ASC",
        )?;
        let rows = stmt.query_map(params![older_than_ms.0], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    for scope_raw in eligible_scopes {
        let scope_id = ScopeId::parse(&scope_raw)?;

        // 1. Tombstone non-tombstoned events in this scope.
        let ev_count = conn.execute(
            "INSERT OR IGNORE INTO tombstones(target_id, deleted_at, reason)
             SELECT e.id, ?2, 'ephemeral_scope_gc'
             FROM events e
             LEFT JOIN tombstones t ON t.target_id = e.id
             WHERE e.scope_id = ?1 AND t.target_id IS NULL",
            params![scope_id.as_str(), now_ms.0],
        )?;

        // 2. Tombstone non-tombstoned items in this scope.
        let it_count = conn.execute(
            "INSERT OR IGNORE INTO tombstones(target_id, deleted_at, reason)
             SELECT i.id, ?2, 'ephemeral_scope_gc'
             FROM items i
             LEFT JOIN tombstones t ON t.target_id = i.id
             WHERE i.scope_id = ?1 AND t.target_id IS NULL",
            params![scope_id.as_str(), now_ms.0],
        )?;

        // 3. Delete claims bound to this scope and anchors (cascades to anchor_cache) of its items.
        conn.execute(
            "DELETE FROM claims WHERE scope_id = ?1",
            params![scope_id.as_str()],
        )?;
        conn.execute(
            "DELETE FROM anchors WHERE item_id IN (SELECT id FROM items WHERE scope_id = ?1)",
            params![scope_id.as_str()],
        )?;

        // 4. Mark tombstoned active items retired (leave quarantined items quarantined per STO-07 / OPEN-04).
        conn.execute(
            "UPDATE items SET status = 'retired', pinned = 0, updated_at = ?2
             WHERE scope_id = ?1 AND status = 'active'",
            params![scope_id.as_str(), now_ms.0],
        )?;

        // 5. Delete the scope row ONLY if nothing FK-references it (including session_state!).
        let has_refs: i64 = conn.query_row(
            "SELECT
               (SELECT COUNT(*) FROM events WHERE scope_id = ?1)
             + (SELECT COUNT(*) FROM items WHERE scope_id = ?1)
             + (SELECT COUNT(*) FROM session_state WHERE scope_id = ?1)",
            params![scope_id.as_str()],
            |row| row.get(0),
        )?;
        if has_refs == 0 {
            conn.execute(
                "DELETE FROM scopes WHERE id = ?1",
                params![scope_id.as_str()],
            )?;
        }

        report.scopes_collected.push(scope_id);
        report.tombstoned_events += ev_count;
        report.tombstoned_items += it_count;
    }

    Ok(report)
}
