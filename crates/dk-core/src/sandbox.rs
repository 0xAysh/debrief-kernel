//! Per-request read-only scoped SQLite handle (`SBX-01`, `SBX-05`, `CON-03`).

use std::path::Path;

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, params};

use crate::error::KernelError;
use crate::scopes::resolve_and_validate_narrowing;
use crate::seams::Entropy;
use crate::types::{ScopeChainRequest, ScopeId};

/// Compile-time-constant SQL executed only by internal `dk-core` read helpers (`SBX-01`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct TrustedSql(pub(crate) &'static str);

/// Private single-use read-only connection with materialized `_ctx_scopes` and double-layer nonce views.
pub(crate) struct SandboxedReadHandle {
    conn: Connection,
}

impl SandboxedReadHandle {
    /// Steps 1–3 of `SBX-01`: read-only open, per-connection pragmas, 4 `DbConfig` locks, 6 `Limit` caps.
    fn open_base(db_path: &Path, busy_timeout_ms: u32) -> Result<Connection, KernelError> {
        // 1. Open strictly read-only.
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;

        // Per-connection pragmas (STO-01 / STO-02) before query_only.
        conn.execute_batch(&format!(
            "PRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = {busy_timeout_ms};"
        ))?;

        // 2. Disable dangerous DB configs (SBX-01 step 2).
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false)?;

        // 3. Apply SQLite resource limits (SBX-01 step 3).
        conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 16_384)?;
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1_048_576)?;
        conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64)?;
        conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 10)?;
        conn.set_limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 64)?;
        conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;

        Ok(conn)
    }

    /// Steps 4–6 of `SBX-01`: nonce, `_ctx_scopes`, double-layer TEMP VIEWs, vocab tables, `query_only = ON`.
    fn finalize_with_scopes(
        conn: Connection,
        resolved_scopes: &[(ScopeId, usize)],
        entropy: &dyn Entropy,
    ) -> Result<Self, KernelError> {
        // 4. Generate 128-bit lowercase hex nonce from the Entropy seam (32 chars).
        let mut nonce_bytes = [0u8; 16];
        entropy.fill(&mut nonce_bytes);
        let nonce = hex_lower(&nonce_bytes);

        // 5. Materialize _ctx_scopes, double-layer nonce TEMP VIEWs (CON-03), and temp fts5vocab tables (SRC-01).
        conn.execute_batch(
            "CREATE TEMP TABLE _ctx_scopes (\n\
               scope_id TEXT PRIMARY KEY,\n\
               depth    INTEGER NOT NULL CHECK (depth >= 0)\n\
             );",
        )?;
        {
            let mut stmt =
                conn.prepare("INSERT INTO _ctx_scopes(scope_id, depth) VALUES (?1, ?2)")?;
            for (scope_id, depth) in resolved_scopes {
                let depth_i64 = i64::try_from(*depth).unwrap_or(i64::MAX);
                stmt.execute(params![scope_id.as_str(), depth_i64])?;
            }
        }

        let views_sql = format!(
            "CREATE TEMP VIEW _dk_ev_{nonce} AS\n\
             SELECT e.*, s.depth AS scope_depth\n\
             FROM events e\n\
             JOIN _ctx_scopes s ON s.scope_id = e.scope_id\n\
             LEFT JOIN tombstones t ON t.target_id = e.id\n\
             WHERE t.target_id IS NULL\n\
               AND e.trust_tier != 'tainted';\n\
             \n\
             CREATE TEMP VIEW scoped_events AS\n\
             SELECT * FROM _dk_ev_{nonce};\n\
             \n\
             CREATE TEMP VIEW _dk_it_{nonce} AS\n\
             SELECT i.*, s.depth AS scope_depth\n\
             FROM items i\n\
             JOIN _ctx_scopes s ON s.scope_id = i.scope_id\n\
             LEFT JOIN tombstones t ON t.target_id = i.id\n\
             WHERE t.target_id IS NULL\n\
               AND i.trust_tier != 'tainted'\n\
               AND i.status = 'active'\n\
               AND NOT EXISTS (\n\
                 SELECT 1\n\
                 FROM items c\n\
                 JOIN _ctx_scopes s2 ON s2.scope_id = c.scope_id\n\
                 LEFT JOIN tombstones t2 ON t2.target_id = c.id\n\
                 WHERE c.id != i.id\n\
                   AND c.trust_tier != 'tainted'\n\
                   AND (c.status = 'active' OR (c.status = 'retired' AND t2.target_id IS NOT NULL))\n\
                   AND s2.depth <= s.depth\n\
                   AND (c.trust_tier = 'trusted' OR i.trust_tier != 'trusted')\n\
                   AND (c.supersedes_id = i.id OR c.corrects_id = i.id)\n\
               );\n\
             \n\
             CREATE TEMP VIEW scoped_items AS\n\
             SELECT * FROM _dk_it_{nonce};\n\
             \n\
             CREATE VIRTUAL TABLE temp.ev_vocab USING fts5vocab(main, events_fts, 'row');\n\
             CREATE VIRTUAL TABLE temp.it_vocab USING fts5vocab(main, items_fts, 'row');"
        );
        conn.execute_batch(&views_sql)?;

        // 6. Lock connection read-only (blocks writes even to TEMP tables like _ctx_scopes).
        conn.execute_batch("PRAGMA query_only = ON;")?;

        Ok(Self { conn })
    }

    /// Open a fresh per-request read-only handle for a pre-resolved scope list (`SBX-01`).
    pub(crate) fn open(
        db_path: &Path,
        resolved_scopes: &[(ScopeId, usize)],
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<Self, KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        Self::finalize_with_scopes(conn, resolved_scopes, entropy)
    }

    /// Resolve `scope_chain` against `binding` and bind TEMP VIEWs on a single read-only connection (`SBX-01`, `STO-02`).
    pub(crate) fn open_scoped(
        db_path: &Path,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
        busy_timeout_ms: u32,
        entropy: &dyn Entropy,
    ) -> Result<(Self, Vec<(ScopeId, usize)>), KernelError> {
        let conn = Self::open_base(db_path, busy_timeout_ms)?;
        let resolved = resolve_and_validate_narrowing(&conn, scope_chain, binding)?;
        let handle = Self::finalize_with_scopes(conn, &resolved, entropy)?;
        Ok((handle, resolved))
    }

    /// Prepare a compile-time-constant internal query against scoped views.
    pub(crate) fn prepare_trusted(
        &self,
        sql: TrustedSql,
    ) -> Result<rusqlite::Statement<'_>, KernelError> {
        Ok(self.conn.prepare(sql.0)?)
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
