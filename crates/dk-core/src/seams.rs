//! The only three internal port traits inside `dk-core` (`CON-05`, ADR-0002).

use serde::{Deserialize, Serialize};

use crate::error::KernelError;
use crate::types::{EpochMs, WorkspaceRoot};

/// Time source seam (Production: `OsClock`, DST: `SimClock`).
pub trait Clock: Send + Sync {
    /// Current Unix epoch time in milliseconds.
    fn now_ms(&self) -> EpochMs;
    /// Monotonic instant in milliseconds for latency and timeout measurement.
    fn monotonic_ms(&self) -> u64;
    /// Monotonic instant in microseconds for sub-millisecond trace latency measurement.
    fn monotonic_us(&self) -> u64 {
        self.monotonic_ms().saturating_mul(1000)
    }
}

/// Sole source of randomness in `dk-core` (view nonces + ULID random bits).
pub trait Entropy: Send + Sync {
    /// Fill `buf` with cryptographically strong (OS) or deterministic seeded (Sim) bytes.
    fn fill(&self, buf: &mut [u8]);
}

/// Result of a bounded workspace file read (`ANC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    /// File bytes read within cap.
    Bytes(Vec<u8>),
    /// File does not exist.
    NotFound,
    /// File path matches a secret exclusion pattern (`.env`, `*.pem`, `*.key`, etc.).
    SecretWithheld,
    /// File exceeds maximum allowed byte size (`> 1 MiB`).
    TooLarge {
        /// Observed size on disk in bytes.
        size_bytes: u64,
    },
}

/// Lightweight file stat metadata (`ANC-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
    /// Whether the file exists.
    pub exists: bool,
    /// Size in bytes (`0` if missing).
    pub size_bytes: u64,
    /// Modification time in Unix epoch milliseconds (`0` if missing).
    pub mtime_ms: i64,
    /// Whether the path matches a secret exclusion rule (`ANC-02`).
    pub is_secret_path: bool,
}

/// Optional live workspace snapshot (`RES-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    /// Current Git branch name, if detected.
    pub branch: Option<String>,
    /// Current Git HEAD SHA, if detected.
    pub head_sha: Option<String>,
    /// Caller-supplied status lines (e.g. `M src/auth/session.ts (+38/-11)`).
    pub status_lines: Vec<String>,
    /// Optional latest test summary.
    pub last_test_summary: Option<String>,
}

/// App-blind, per-worktree filesystem seam (`OPEN-03`, `INV-05`).
pub trait WorkspaceFs: Send + Sync {
    /// Stat a relative path inside `root`.
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError>;
    /// Read a relative path inside `root` up to `max_bytes`.
    fn read_capped(
        &self,
        root: &WorkspaceRoot,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<ReadOutcome, KernelError>;
    /// Read lightweight workspace metadata without spawning external subprocesses (`INV-05`).
    fn workspace_snapshot(
        &self,
        root: &WorkspaceRoot,
    ) -> Result<Option<WorkspaceSnapshot>, KernelError>;
}

/// Validate a relative workspace path and return `false` if it attempts traversal or is absolute (`ANC-02`).
pub fn is_safe_relative_path(rel_path: &str) -> bool {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return false;
    }
    let normalized = rel_path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with('~') {
        return false;
    }
    // Reject Windows drive prefixes like "C:/..." or "C:..."
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    for segment in normalized.split('/') {
        if segment == ".." {
            return false;
        }
    }
    true
}

/// Return `true` if `rel_path` matches a secret-file exclusion pattern (`ANC-02`).
pub fn is_secret_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm.trim_start_matches("./");
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);

    if basename == ".env"
        || basename.starts_with(".env.")
        || basename == ".netrc"
        || basename == ".npmrc"
        || basename.starts_with("id_rsa")
        || basename.starts_with("id_ed25519")
        || basename.ends_with(".pem")
        || basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
        || trimmed.contains("credentials")
        || trimmed.starts_with(".aws/")
        || trimmed.contains("/.aws/")
    {
        return true;
    }

    if basename.contains("secrets")
        && (basename.ends_with(".json")
            || basename.ends_with(".yaml")
            || basename.ends_with(".yml"))
    {
        return true;
    }

    false
}
