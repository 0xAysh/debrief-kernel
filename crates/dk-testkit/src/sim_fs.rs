//! Deterministic in-memory per-worktree filesystem (`SimWorkspaceFs`) (`CON-05`, `OPEN-03`).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use dk_core::seams::{is_safe_relative_path, is_secret_path};
use dk_core::{FileMeta, KernelError, ReadOutcome, WorkspaceFs, WorkspaceRoot, WorkspaceSnapshot};

#[derive(Clone, Debug)]
struct SimFile {
    bytes: Vec<u8>,
    mtime_ms: i64,
}

#[derive(Default, Debug)]
struct SimFsState {
    files: BTreeMap<(String, String), SimFile>,
    snapshots: BTreeMap<String, WorkspaceSnapshot>,
}

/// Deterministic in-memory per-worktree filesystem for tests and DST.
#[derive(Default, Debug)]
pub struct SimWorkspaceFs {
    state: Mutex<SimFsState>,
    stat_calls: AtomicU64,
    read_calls: AtomicU64,
}

impl SimWorkspaceFs {
    /// Create an empty `SimWorkspaceFs`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Write or overwrite a simulated file in `root`.
    pub fn write_file(
        &self,
        root: &WorkspaceRoot,
        rel_path: &str,
        bytes: impl Into<Vec<u8>>,
        mtime_ms: i64,
    ) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.files.insert(
            (root.as_str().to_owned(), rel_path.replace('\\', "/")),
            SimFile {
                bytes: bytes.into(),
                mtime_ms,
            },
        );
    }

    /// Remove a simulated file from `root`.
    pub fn remove_file(&self, root: &WorkspaceRoot, rel_path: &str) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .files
            .remove(&(root.as_str().to_owned(), rel_path.replace('\\', "/")));
    }

    /// Set a deterministic workspace snapshot for `root`.
    pub fn set_snapshot(&self, root: &WorkspaceRoot, snapshot: WorkspaceSnapshot) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.snapshots.insert(root.as_str().to_owned(), snapshot);
    }

    /// Count of `stat` calls made so far (used to assert 0 FS calls on unanchored items).
    pub fn stat_calls(&self) -> u64 {
        self.stat_calls.load(Ordering::SeqCst)
    }

    /// Count of `read_capped` calls made so far.
    pub fn read_calls(&self) -> u64 {
        self.read_calls.load(Ordering::SeqCst)
    }
}

impl WorkspaceFs for SimWorkspaceFs {
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError> {
        self.stat_calls.fetch_add(1, Ordering::SeqCst);
        if !is_safe_relative_path(rel_path) {
            return Ok(FileMeta {
                exists: false,
                size_bytes: 0,
                mtime_ms: 0,
                is_secret_path: false,
            });
        }
        if is_secret_path(rel_path) {
            return Ok(FileMeta {
                exists: false,
                size_bytes: 0,
                mtime_ms: 0,
                is_secret_path: true,
            });
        }
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let key = (root.as_str().to_owned(), rel_path.replace('\\', "/"));
        if let Some(file) = guard.files.get(&key) {
            Ok(FileMeta {
                exists: true,
                size_bytes: u64::try_from(file.bytes.len()).unwrap_or(u64::MAX),
                mtime_ms: file.mtime_ms,
                is_secret_path: false,
            })
        } else {
            Ok(FileMeta {
                exists: false,
                size_bytes: 0,
                mtime_ms: 0,
                is_secret_path: false,
            })
        }
    }

    fn read_capped(
        &self,
        root: &WorkspaceRoot,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<ReadOutcome, KernelError> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        if !is_safe_relative_path(rel_path) {
            return Ok(ReadOutcome::NotFound);
        }
        if is_secret_path(rel_path) {
            return Ok(ReadOutcome::SecretWithheld);
        }
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let key = (root.as_str().to_owned(), rel_path.replace('\\', "/"));
        let Some(file) = guard.files.get(&key) else {
            return Ok(ReadOutcome::NotFound);
        };
        if file.bytes.len() > max_bytes {
            return Ok(ReadOutcome::TooLarge {
                size_bytes: u64::try_from(file.bytes.len()).unwrap_or(u64::MAX),
            });
        }
        Ok(ReadOutcome::Bytes(file.bytes.clone()))
    }

    fn workspace_snapshot(
        &self,
        root: &WorkspaceRoot,
    ) -> Result<Option<WorkspaceSnapshot>, KernelError> {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Ok(guard.snapshots.get(root.as_str()).cloned())
    }
}
