//! Pure in-memory `ReferenceOracle` for differential conformance testing (`VER-01`, `STO-08`).
//!
//! Deliberately uses plain `BTreeMap`/`BTreeSet` loops with zero SQLite and zero caching
//! so the oracle stays obviously simpler than the SQLite views it verifies.

use std::collections::{BTreeMap, BTreeSet};

use dk_core::{
    EventId, ForgetMode, ItemId, ItemStatus, ScopeChainRequest, ScopeId, TombstoneTarget, TrustTier,
};

/// Minimal scope row mirrored by `ReferenceOracle`.
#[derive(Clone, Debug)]
pub struct OracleScope {
    /// Scope ID.
    pub id: ScopeId,
    /// Optional parent Scope ID.
    pub parent_id: Option<ScopeId>,
    /// Ephemeral flag.
    pub ephemeral: bool,
    /// Protected flag.
    pub protected: bool,
}

/// Minimal event row mirrored by `ReferenceOracle`.
#[derive(Clone, Debug)]
pub struct OracleEvent {
    /// Event ID.
    pub id: EventId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Trust tier.
    pub trust_tier: TrustTier,
}

/// Minimal item row mirrored by `ReferenceOracle`.
#[derive(Clone, Debug)]
pub struct OracleItem {
    /// Item ID.
    pub id: ItemId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Lifecycle status.
    pub status: ItemStatus,
    /// Trust tier.
    pub trust_tier: TrustTier,
    /// Superseded item, if any.
    pub supersedes_id: Option<ItemId>,
    /// Corrected item, if any.
    pub corrects_id: Option<ItemId>,
    /// Pinned flag.
    pub pinned: bool,
}

/// Pure in-memory reference model of `scopes`, `events`, `items`, and `tombstones`.
#[derive(Default, Debug)]
pub struct ReferenceOracle {
    /// Stored scopes.
    pub scopes: BTreeMap<ScopeId, OracleScope>,
    /// Stored events.
    pub events: BTreeMap<EventId, OracleEvent>,
    /// Stored items.
    pub items: BTreeMap<ItemId, OracleItem>,
    /// Tombstoned IDs (`EventId` or `ItemId` strings).
    pub tombstones: BTreeSet<String>,
}

impl ReferenceOracle {
    /// Create an empty `ReferenceOracle`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a scope idempotently, rejecting immutable parent changes (`STO-05`).
    pub fn ensure_scope(
        &mut self,
        id: ScopeId,
        parent_id: Option<ScopeId>,
        ephemeral: bool,
        protected: bool,
    ) -> Result<(), String> {
        if let Some(existing) = self.scopes.get(&id) {
            if existing.parent_id != parent_id {
                return Err(format!("scope '{id}' already exists with different parent"));
            }
            return Ok(());
        }
        if let Some(ref pid) = parent_id {
            if pid == &id {
                return Err(format!("scope '{id}' cannot be its own parent"));
            }
            if !self.scopes.contains_key(pid) {
                return Err(format!("parent scope '{pid}' does not exist"));
            }
        }
        self.scopes.insert(
            id.clone(),
            OracleScope {
                id,
                parent_id,
                ephemeral,
                protected,
            },
        );
        Ok(())
    }

    /// Record an ingested event.
    pub fn record_event(&mut self, id: EventId, scope_id: ScopeId, trust_tier: TrustTier) {
        self.events.insert(
            id.clone(),
            OracleEvent {
                id,
                scope_id,
                trust_tier,
            },
        );
    }

    /// Record a saved item.
    pub fn record_item(&mut self, item: OracleItem) {
        self.items.insert(item.id.clone(), item);
    }

    /// Record a `forget` (`Hide` or `Purge`) operation (`STO-09`, `OPEN-04`).
    pub fn forget(&mut self, target: &TombstoneTarget, _mode: ForgetMode) {
        self.tombstones.insert(target.as_str().to_owned());
        if let TombstoneTarget::Item(id) = target
            && let Some(item) = self.items.get_mut(id)
        {
            item.pinned = false;
            if item.status == ItemStatus::Active {
                item.status = ItemStatus::Retired;
            }
        }
    }

    /// Resolve a `ScopeChainRequest` into `(ScopeId -> depth)` using plain parent walks (`STO-06`).
    pub fn resolve_scope_chain(&self, req: &ScopeChainRequest) -> BTreeMap<ScopeId, usize> {
        let mut depths = BTreeMap::new();
        let mut next_depth = 0usize;

        let mut walk = |root: &ScopeId| {
            let mut cur = Some(root.clone());
            while let Some(node) = cur {
                let Some(scope) = self.scopes.get(&node) else {
                    break;
                };
                if !depths.contains_key(&node) {
                    depths.insert(node.clone(), next_depth);
                    next_depth += 1;
                }
                cur = scope.parent_id.clone();
            }
        };

        walk(&req.primary);
        for extra in &req.extra_roots {
            walk(extra);
        }
        depths
    }

    /// Exact pure-Rust `scoped_events` set (`CON-03`).
    pub fn visible_events(&self, req: &ScopeChainRequest) -> BTreeMap<EventId, usize> {
        let depths = self.resolve_scope_chain(req);
        let mut out = BTreeMap::new();
        for ev in self.events.values() {
            if let Some(&depth) = depths.get(&ev.scope_id)
                && !self.tombstones.contains(ev.id.as_str())
                && ev.trust_tier != TrustTier::Tainted
            {
                out.insert(ev.id.clone(), depth);
            }
        }
        out
    }

    /// Exact pure-Rust `scoped_items` visibility & CoW shadowing predicate (`STO-08`, `OPEN-04`).
    pub fn visible_items(&self, req: &ScopeChainRequest) -> BTreeMap<ItemId, usize> {
        let depths = self.resolve_scope_chain(req);
        let mut out = BTreeMap::new();

        for i in self.items.values() {
            let Some(&s_depth) = depths.get(&i.scope_id) else {
                continue;
            };
            if self.tombstones.contains(i.id.as_str()) {
                continue;
            }
            if i.trust_tier == TrustTier::Tainted {
                continue;
            }
            if i.status != ItemStatus::Active {
                continue;
            }

            let shadowed = self.items.values().any(|c| {
                let Some(&s2_depth) = depths.get(&c.scope_id) else {
                    return false;
                };
                if c.id == i.id || c.trust_tier == TrustTier::Tainted {
                    return false;
                }
                let c_shadows_by_status = c.status == ItemStatus::Active
                    || (c.status == ItemStatus::Retired && self.tombstones.contains(c.id.as_str()));
                if !c_shadows_by_status {
                    return false;
                }
                if s2_depth > s_depth {
                    return false;
                }
                let trust_ok =
                    c.trust_tier == TrustTier::Trusted || i.trust_tier != TrustTier::Trusted;
                if !trust_ok {
                    return false;
                }
                c.supersedes_id.as_ref() == Some(&i.id) || c.corrects_id.as_ref() == Some(&i.id)
            });

            if !shadowed {
                out.insert(i.id.clone(), s_depth);
            }
        }

        out
    }
}
