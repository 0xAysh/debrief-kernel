//! Canonical kernel errors and stable wire codes (`CON-12`).

use thiserror::Error;

/// Canonical error type returned by every fallible `dk-core` operation.
#[derive(Debug, Error)]
pub enum KernelError {
    /// Caller supplied malformed or out-of-range input.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Referenced scope does not exist.
    #[error("scope not found: {0}")]
    ScopeNotFound(String),

    /// Referenced item does not exist.
    #[error("item not found: {0}")]
    ItemNotFound(String),

    /// Referenced event does not exist.
    #[error("event not found: {0}")]
    EventNotFound(String),

    /// Referenced trace does not exist.
    #[error("trace not found: {0}")]
    TraceNotFound(String),

    /// Scope hierarchy cycle or max depth exceeded.
    #[error("scope cycle detected: {0}")]
    ScopeCycle(String),

    /// Item `supersedes_id` / `corrects_id` cycle detected.
    #[error("lineage cycle detected: {0}")]
    LineageCycle(String),

    /// Caller attempted a privileged action or scope widening without authorization.
    #[error("privilege violation: {0}")]
    PrivilegeViolation(String),

    /// Transport authentication or header check failed.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Read sandbox denied an operation.
    #[error("sandbox denied: {0}")]
    SandboxDenied(String),

    /// Query exceeded its execution timeout.
    #[error("query timeout: {0}")]
    QueryTimeout(String),

    /// Output or token budget was exceeded.
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),

    /// Payload exceeded its maximum allowed byte size.
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    /// SQLite storage layer reported busy/locked contention.
    #[error("storage busy: {0}")]
    Busy(String),

    /// Always-on runtime invariant failed closed (`ENG-04`).
    #[error("internal invariant violated: {0}")]
    InvariantViolation(String),

    /// Underlying SQLite or filesystem storage failure.
    #[error("storage error: {0}")]
    Storage(String),
}

impl KernelError {
    /// Stable wire error code (`CON-12`).
    pub const fn wire_code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_INVALID_INPUT",
            Self::ScopeNotFound(_)
            | Self::ItemNotFound(_)
            | Self::EventNotFound(_)
            | Self::TraceNotFound(_) => "ERR_NOT_FOUND",
            Self::ScopeCycle(_) | Self::LineageCycle(_) => "ERR_CYCLE_DETECTED",
            Self::PrivilegeViolation(_) => "ERR_PRIVILEGE_VIOLATION",
            Self::Unauthorized(_) => "ERR_UNAUTHORIZED",
            Self::SandboxDenied(_) => "ERR_SANDBOX_DENIED",
            Self::QueryTimeout(_) => "ERR_QUERY_TIMEOUT",
            Self::BudgetExceeded(_) => "ERR_BUDGET_EXCEEDED",
            Self::PayloadTooLarge(_) => "ERR_PAYLOAD_TOO_LARGE",
            Self::Busy(_) => "ERR_STORAGE_BUSY",
            Self::InvariantViolation(_) => "ERR_INTERNAL_INVARIANT",
            Self::Storage(_) => "ERR_STORAGE",
        }
    }

    /// Canonical HTTP status code (`CON-12`).
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::ScopeNotFound(_)
            | Self::ItemNotFound(_)
            | Self::EventNotFound(_)
            | Self::TraceNotFound(_) => 404,
            Self::ScopeCycle(_) | Self::LineageCycle(_) => 409,
            Self::PrivilegeViolation(_) | Self::SandboxDenied(_) => 403,
            Self::Unauthorized(_) => 401,
            Self::QueryTimeout(_) => 408,
            Self::BudgetExceeded(_) => 422,
            Self::PayloadTooLarge(_) => 413,
            Self::Busy(_) => 503,
            Self::InvariantViolation(_) | Self::Storage(_) => 500,
        }
    }

    /// Canonical CLI exit code (`CON-11`, `CON-12`).
    pub const fn cli_exit_code(&self) -> i32 {
        match self {
            Self::InvalidInput(_) | Self::PayloadTooLarge(_) => 2,
            Self::PrivilegeViolation(_) | Self::Unauthorized(_) | Self::SandboxDenied(_) => 3,
            Self::ScopeNotFound(_)
            | Self::ItemNotFound(_)
            | Self::EventNotFound(_)
            | Self::TraceNotFound(_) => 4,
            Self::ScopeCycle(_) | Self::LineageCycle(_) => 5,
            Self::QueryTimeout(_) | Self::BudgetExceeded(_) => 6,
            Self::Busy(_) | Self::InvariantViolation(_) | Self::Storage(_) => 10,
        }
    }
}

impl From<rusqlite::Error> for KernelError {
    fn from(err: rusqlite::Error) -> Self {
        match &err {
            rusqlite::Error::SqliteFailure(ffi_err, _) => match ffi_err.code {
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                    Self::Busy(err.to_string())
                }
                rusqlite::ErrorCode::OperationInterrupted => Self::QueryTimeout(err.to_string()),
                rusqlite::ErrorCode::AuthorizationForStatementDenied => {
                    Self::SandboxDenied(err.to_string())
                }
                _ => Self::Storage(err.to_string()),
            },
            _ => Self::Storage(err.to_string()),
        }
    }
}

impl From<serde_json::Error> for KernelError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidInput(format!("json error: {err}"))
    }
}
