//! Database integrity, FTS5 sync, and sandbox read-view diagnostics (`STO-04`, `CON-11`).

use std::path::Path;

use rusqlite::Connection;

use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::seams::Entropy;
use crate::types::DoctorReport;

/// Run full `Kernel::doctor` diagnostics (`STO-04`).
pub(crate) fn run_doctor(
    writer: &Connection,
    db_path: &Path,
    busy_timeout_ms: u32,
    entropy: &dyn Entropy,
) -> Result<DoctorReport, KernelError> {
    let mut errors = Vec::new();

    let journal_mode: String = writer.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        errors.push(format!("expected journal_mode=wal, got '{journal_mode}'"));
    }

    let user_version: i64 = writer.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if user_version != crate::kernel::CURRENT_SCHEMA_VERSION {
        errors.push(format!(
            "expected user_version={}, got {user_version}",
            crate::kernel::CURRENT_SCHEMA_VERSION
        ));
    }

    let quick_check: String = writer.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if !quick_check.eq_ignore_ascii_case("ok") {
        errors.push(format!("quick_check failed: {quick_check}"));
    }

    let foreign_key_violations = {
        let mut stmt = writer.prepare("PRAGMA foreign_key_check")?;
        let mut count = 0usize;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {
            count += 1;
        }
        count
    };
    if foreign_key_violations > 0 {
        errors.push(format!(
            "foreign_key_check found {foreign_key_violations} violation(s)"
        ));
    }

    // External-content integrity check (`rank = 1` compares FTS5 index tokens against live base table rows).
    let events_fts_ok = match writer.execute(
        "INSERT INTO events_fts(events_fts, rank) VALUES('integrity-check', 1)",
        [],
    ) {
        Ok(_) => true,
        Err(err) => {
            errors.push(format!("events_fts integrity-check failed: {err}"));
            false
        }
    };

    let items_fts_ok = match writer.execute(
        "INSERT INTO items_fts(items_fts, rank) VALUES('integrity-check', 1)",
        [],
    ) {
        Ok(_) => true,
        Err(err) => {
            errors.push(format!("items_fts integrity-check failed: {err}"));
            false
        }
    };

    let view_self_test_ok = match SandboxedReadHandle::open(db_path, &[], busy_timeout_ms, entropy)
    {
        Ok(handle) => {
            let ev_ok = handle
                .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_events"))
                .and_then(|mut s| {
                    let c: i64 = s.query_row([], |r| r.get(0))?;
                    Ok(c == 0)
                });
            let it_ok = handle
                .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_items"))
                .and_then(|mut s| {
                    let c: i64 = s.query_row([], |r| r.get(0))?;
                    Ok(c == 0)
                });
            match (ev_ok, it_ok) {
                (Ok(true), Ok(true)) => true,
                (res_e, res_i) => {
                    errors.push(format!(
                        "scoped view self-test failed: events={res_e:?}, items={res_i:?}"
                    ));
                    false
                }
            }
        }
        Err(err) => {
            errors.push(format!("failed to open SandboxedReadHandle: {err}"));
            false
        }
    };

    let ok = errors.is_empty();
    Ok(DoctorReport {
        ok,
        journal_mode,
        user_version,
        quick_check,
        foreign_key_violations,
        events_fts_ok,
        items_fts_ok,
        view_self_test_ok,
        errors,
    })
}
