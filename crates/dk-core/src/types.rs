//! Frozen domain newtypes, configs, and request/response contracts (`CON-04`, `CON-06a`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::KernelError;
use crate::seams::{Clock, Entropy};

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn is_crockford_ulid(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b)) && s.as_bytes()[0] <= b'7'
}

/// Encode a 48-bit millisecond timestamp + 80-bit random payload into a 26-char Crockford ULID.
pub(crate) fn generate_ulid(clock: &dyn Clock, entropy: &dyn Entropy) -> String {
    let ts_ms = u64::try_from(clock.now_ms().0.max(0)).unwrap_or(0) & ((1u64 << 48) - 1);
    let mut rand_bytes = [0u8; 10];
    entropy.fill(&mut rand_bytes);

    let mut value: u128 = u128::from(ts_ms) << 80;
    for (idx, byte) in rand_bytes.iter().enumerate() {
        let shift = (9 - idx) * 8;
        value |= u128::from(*byte) << shift;
    }

    let mut out = [0u8; 26];
    for i in (0..26).rev() {
        let digit = (value & 0x1F) as usize;
        out[i] = CROCKFORD_ALPHABET[digit];
        value >>= 5;
    }

    // All bytes come from ASCII CROCKFORD_ALPHABET.
    String::from_utf8(out.to_vec()).unwrap_or_else(|_| "00000000000000000000000000".to_owned())
}

fn validate_non_control_utf8(s: &str, max_bytes: usize, label: &str) -> Result<(), KernelError> {
    if s.is_empty() || s.len() > max_bytes {
        return Err(KernelError::InvalidInput(format!(
            "{label} must be 1..={max_bytes} bytes"
        )));
    }
    if s.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(KernelError::InvalidInput(format!(
            "{label} must not contain NUL or control characters"
        )));
    }
    Ok(())
}

/// Validated Scope identifier (`1..=128` ASCII `[a-zA-Z0-9:._/-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScopeId(String);

impl ScopeId {
    /// Parse and validate a `ScopeId`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        if s.is_empty() || s.len() > 128 {
            return Err(KernelError::InvalidInput(
                "scope_id must be 1..=128 bytes".to_owned(),
            ));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'/' | b'-'))
        {
            return Err(KernelError::InvalidInput(format!(
                "scope_id contains invalid characters: {s}"
            )));
        }
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ScopeId {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ScopeId> for String {
    fn from(value: ScopeId) -> Self {
        value.0
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

macro_rules! define_ulid_id {
    ($name:ident, $prefix:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parse and validate a prefixed Crockford ULID.
            pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
                let s = s.into();
                let Some(rest) = s.strip_prefix($prefix) else {
                    return Err(KernelError::InvalidInput(format!(
                        "{} must start with '{}'",
                        stringify!($name),
                        $prefix
                    )));
                };
                if !is_crockford_ulid(rest) {
                    return Err(KernelError::InvalidInput(format!(
                        "{} must be '{}' + 26-char Crockford ULID",
                        stringify!($name),
                        $prefix
                    )));
                }
                Ok(Self(s))
            }

            /// Generate a new prefixed Crockford ULID using the injected `Clock` and `Entropy` seams.
            pub fn generate(clock: &dyn Clock, entropy: &dyn Entropy) -> Self {
                Self(format!("{}{}", $prefix, generate_ulid(clock, entropy)))
            }

            /// Borrow inner string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = KernelError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_ulid_id!(EventId, "ev_", "Validated Event identifier (`ev_<ULID>`).");
define_ulid_id!(ItemId, "it_", "Validated Item identifier (`it_<ULID>`).");
define_ulid_id!(TraceId, "tr_", "Validated Trace identifier (`tr_<ULID>`).");
define_ulid_id!(
    AnchorId,
    "an_",
    "Validated Anchor identifier (`an_<ULID>`)."
);

/// Validated Session identifier (`1..=128` non-control UTF-8).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

impl SessionId {
    /// Parse and validate a `SessionId`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 128, "session_id")?;
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SessionId {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<SessionId> for String {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Author identifier (`1..=128` non-control UTF-8).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AuthorId(String);

impl AuthorId {
    /// Parse and validate an `AuthorId`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 128, "author_id")?;
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AuthorId {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<AuthorId> for String {
    fn from(value: AuthorId) -> Self {
        value.0
    }
}

impl fmt::Display for AuthorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Channel name (`1..=64` lowercase ASCII `[a-z0-9:._-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ChannelName(String);

impl ChannelName {
    /// Parse and validate a `ChannelName`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        if s.is_empty() || s.len() > 64 {
            return Err(KernelError::InvalidInput(
                "channel must be 1..=64 bytes".to_owned(),
            ));
        }
        if !s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'_' | b'-')
        }) {
            return Err(KernelError::InvalidInput(format!(
                "channel must be lowercase [a-z0-9:._-]: {s}"
            )));
        }
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChannelName {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ChannelName> for String {
    fn from(value: ChannelName) -> Self {
        value.0
    }
}

impl fmt::Display for ChannelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Resource key (`1..=256` `<prefix>:<value>`, e.g. `file:src/auth/session.ts`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceKey(String);

impl ResourceKey {
    /// Parse and validate a `ResourceKey` (`CLM-01`).
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 256, "resource_key")?;
        let Some((prefix, value)) = s.split_once(':') else {
            return Err(KernelError::InvalidInput(format!(
                "resource_key must follow <prefix>:<value>: {s}"
            )));
        };
        if prefix.is_empty()
            || prefix.len() > 16
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            || value.is_empty()
        {
            return Err(KernelError::InvalidInput(format!(
                "resource_key has invalid prefix or empty value: {s}"
            )));
        }
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ResourceKey {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ResourceKey> for String {
    fn from(value: ResourceKey) -> Self {
        value.0
    }
}

impl fmt::Display for ResourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic causal sequence timestamp (`>= 1` for persisted events; `0` for empty cursor).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LamportTs(pub u64);

impl LamportTs {
    /// Empty watchlist cursor value.
    pub const ZERO: Self = Self(0);

    /// Construct an event Lamport timestamp (must be `>= 1`).
    pub fn new_event(v: u64) -> Result<Self, KernelError> {
        if v == 0 {
            return Err(KernelError::InvalidInput(
                "event lamport_ts must be >= 1".to_owned(),
            ));
        }
        Ok(Self(v))
    }
}

/// Unix epoch timestamp in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EpochMs(pub i64);

impl EpochMs {
    /// Construct a non-negative event timestamp.
    pub fn parse_non_negative(ms: i64) -> Result<Self, KernelError> {
        if ms < 0 {
            return Err(KernelError::InvalidInput(
                "event_time must be >= 0".to_owned(),
            ));
        }
        Ok(Self(ms))
    }
}

/// Deterministic estimated token count (`ceil(utf8_bytes / 4)`, `CON-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TokenCount(pub u32);

impl TokenCount {
    /// Estimate token count as `ceil(utf8_bytes / 4)`.
    pub fn estimate(text: &str) -> Self {
        let bytes = text.len();
        let tokens = bytes.div_ceil(4);
        Self(u32::try_from(tokens).unwrap_or(u32::MAX))
    }
}

/// Validated 64-character lowercase SHA-256 hex digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Parse and validate a 64-char lowercase hex SHA-256 string.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(KernelError::InvalidInput(
                "sha256 must be 64 lowercase hex characters".to_owned(),
            ));
        }
        Ok(Self(s))
    }

    /// Borrow inner hex string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Sha256Hex {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<Sha256Hex> for String {
    fn from(value: Sha256Hex) -> Self {
        value.0
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated canonical non-empty workspace root path (`1..=1024` bytes, no NUL/control chars, `OPEN-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorkspaceRoot(String);

impl WorkspaceRoot {
    /// Parse and validate a `WorkspaceRoot`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 1024, "workspace_root")?;
        Ok(Self(s))
    }

    /// Borrow inner path string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for WorkspaceRoot {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<WorkspaceRoot> for String {
    fn from(value: WorkspaceRoot) -> Self {
        value.0
    }
}

impl fmt::Display for WorkspaceRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Target of `Kernel::forget`: strictly an `EventId` or `ItemId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TombstoneTarget {
    /// Erase an L2 Event.
    Event(EventId),
    /// Erase an L0/L1 Item.
    Item(ItemId),
}

impl TombstoneTarget {
    /// Parse a target string starting with `ev_` or `it_`.
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        if raw.starts_with("ev_") {
            Ok(Self::Event(EventId::parse(raw)?))
        } else if raw.starts_with("it_") {
            Ok(Self::Item(ItemId::parse(raw)?))
        } else {
            Err(KernelError::InvalidInput(format!(
                "tombstone target must start with 'ev_' or 'it_': {raw}"
            )))
        }
    }

    /// Borrow the underlying ID string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Event(id) => id.as_str(),
            Self::Item(id) => id.as_str(),
        }
    }
}

/// Erasure mode for `Kernel::forget` (`ADR-0007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgetMode {
    /// Insert a Tombstone hiding the record from all reads (default).
    Hide,
    /// Hide AND scrub payload bytes from SQLite, FTS5, and WAL (`mem forget --purge`).
    Purge,
}

/// Ordered Scope Chain request (primary scope + optional extra ancestor roots).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeChainRequest {
    /// Most specific scope (depth 0).
    pub primary: ScopeId,
    /// Additional roots walked after `primary`'s ancestor chain.
    #[serde(default)]
    pub extra_roots: Vec<ScopeId>,
}

impl ScopeChainRequest {
    /// Construct a single-root scope chain request.
    pub fn single(primary: ScopeId) -> Self {
        Self {
            primary,
            extra_roots: Vec::new(),
        }
    }
}

/// Caller identity bound by edge adapters from launch config, NEVER from LLM tool arguments (`CON-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestContext {
    /// Active harness session ID, if bound.
    pub session_id: Option<SessionId>,
    /// Acting human or agent instance ID.
    pub author_id: AuthorId,
    /// Channel bound by the transport adapter.
    pub channel: ChannelName,
    /// Widest Scope Chain this caller may read or write; requests may only narrow it.
    pub binding: ScopeChainRequest,
    /// Per-request worktree root for read-time Anchor freshness (`OPEN-03`).
    pub workspace_root: Option<WorkspaceRoot>,
}

/// Kernel-assigned provenance trust tier (`Tainted < Provisional < Trusted`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Untrusted external content or tainted session.
    Tainted,
    /// Unverified agent/tool write or unknown channel.
    Provisional,
    /// Verified local human or trusted harness action.
    Trusted,
}

impl TrustTier {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tainted => "tainted",
            Self::Provisional => "provisional",
            Self::Trusted => "trusted",
        }
    }

    /// Parse from SQLite text representation.
    pub fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "tainted" => Ok(Self::Tainted),
            "provisional" => Ok(Self::Provisional),
            "trusted" => Ok(Self::Trusted),
            other => Err(KernelError::Storage(format!("unknown trust_tier: {other}"))),
        }
    }
}

/// Item lifecycle status (`OPEN-03`: freshness is read-time only, never stored here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    /// Active and eligible for scoped reads.
    Active,
    /// Held out of every agent read pending human review.
    Quarantined,
    /// Retired (e.g., forgotten active item or echo copy retired by quarantine).
    Retired,
}

impl ItemStatus {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Quarantined => "quarantined",
            Self::Retired => "retired",
        }
    }

    /// Parse from SQLite text representation.
    pub fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "active" => Ok(Self::Active),
            "quarantined" => Ok(Self::Quarantined),
            "retired" => Ok(Self::Retired),
            other => Err(KernelError::Storage(format!(
                "unknown item status: {other}"
            ))),
        }
    }
}

/// Read-time per-worktree Anchor freshness status (`OPEN-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorStatus {
    /// Matches live ground truth on disk.
    Current,
    /// File exists but anchored lines/section changed.
    Drifted,
    /// Referenced file no longer exists on disk.
    Missing,
    /// Could not verify (secret path, oversized, invalid path, unknown verifier, or no workspace root).
    Unknown,
}

/// Proof token required for privileged mutations (`CON-04`, `MCP-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanApproval {
    approver: AuthorId,
    reason: String,
    _sealed: (),
}

impl HumanApproval {
    /// Construct a `HumanApproval` after an explicit local human confirmation (`CLI-02`).
    pub fn from_explicit_human(
        approver: AuthorId,
        reason: impl Into<String>,
    ) -> Result<Self, KernelError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "human approval reason must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            approver,
            reason,
            _sealed: (),
        })
    }

    /// Approver's `AuthorId`.
    pub fn approver(&self) -> &AuthorId {
        &self.approver
    }

    /// Approval reason string.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// SQLite WAL `PRAGMA synchronous` setting (`STO-01`, `OPEN-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SynchronousLevel {
    /// Default WAL setting: process-crash safe.
    Normal,
    /// Power-loss durable fsync per commit.
    Full,
}

impl SynchronousLevel {
    /// SQLite `PRAGMA synchronous` keyword.
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
        }
    }
}

/// Policy when `RequestContext.session_id` is `None` during `save_item` (`TNT-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnboundSessionPolicy {
    /// Fail closed: route writes into non-blocking Quarantine inbox (default).
    Quarantine,
    /// Opt-in for deployments with no untrusted tools: allow as Provisional.
    Provisional,
}

/// Channel-to-TrustTier policy (`TNT-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelTrustPolicy {
    /// Channels mapped to `TrustTier::Trusted`.
    pub trusted_channels: BTreeSet<String>,
    /// Channels mapped to `TrustTier::Tainted`.
    pub tainted_channels: BTreeSet<String>,
    /// Prefixes mapped to `TrustTier::Tainted` (e.g. `untrusted:`, `ext:`).
    pub tainted_prefixes: Vec<String>,
    /// Operator-configured trusted authors on tainted channels lifted to `Provisional`.
    pub trusted_authors: BTreeMap<String, BTreeSet<String>>,
}

impl Default for ChannelTrustPolicy {
    fn default() -> Self {
        let trusted_channels = [
            "cli",
            "human",
            "local-git",
            "local-test",
            "claude-code",
            "codex",
            "gemini-cli",
            "cursor",
            "obsidian",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let tainted_channels = [
            "web",
            "http-fetch",
            "external-readme",
            "github-issue",
            "github-pr",
            "email",
            "telegram",
            "slack",
            "untrusted-tool",
            "third-party-doc",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        Self {
            trusted_channels,
            tainted_channels,
            tainted_prefixes: vec!["untrusted:".to_owned(), "ext:".to_owned()],
            trusted_authors: BTreeMap::new(),
        }
    }
}

impl ChannelTrustPolicy {
    /// Deterministically derive `TrustTier` from channel and author (`TNT-01`).
    pub fn classify(&self, channel: &ChannelName, author: &AuthorId) -> TrustTier {
        let ch = channel.as_str();
        let is_tainted = self.tainted_channels.contains(ch)
            || self.tainted_prefixes.iter().any(|p| ch.starts_with(p));
        if is_tainted {
            if let Some(authors) = self.trusted_authors.get(ch)
                && authors.contains(author.as_str())
            {
                return TrustTier::Provisional;
            }
            return TrustTier::Tainted;
        }
        if self.trusted_channels.contains(ch) {
            return TrustTier::Trusted;
        }
        TrustTier::Provisional
    }
}

/// Default-taint allowlist for tool calls (`TNT-08`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolTaintPolicy {
    /// Explicitly allowlisted safe tool names.
    pub allowed_tools: BTreeSet<String>,
    /// Allowed MCP server name prefixes whose `memory_*` tools are trusted as kernel tools.
    #[serde(default = "default_allowed_mcp_servers")]
    pub allowed_mcp_servers: BTreeSet<String>,
}

fn default_allowed_mcp_servers() -> BTreeSet<String> {
    ["debrief-kernel", "debrief_kernel", "mem"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

const KERNEL_MCP_TOOLS: &[&str] = &[
    "memory_search",
    "memory_slice",
    "memory_save",
    "memory_resume",
    "memory_verify",
    "memory_claim",
];

impl Default for ToolTaintPolicy {
    fn default() -> Self {
        let allowed_tools = [
            "Read",
            "Edit",
            "Write",
            "MultiEdit",
            "Glob",
            "Grep",
            "LS",
            "TodoWrite",
            "TodoRead",
            "memory_search",
            "memory_slice",
            "memory_save",
            "memory_resume",
            "memory_verify",
            "memory_claim",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        Self {
            allowed_tools,
            allowed_mcp_servers: default_allowed_mcp_servers(),
        }
    }
}

impl ToolTaintPolicy {
    /// Return `true` if the tool invocation may bring untrusted external content into the session (`TNT-08`, `RT-23`).
    pub fn should_taint(
        &self,
        tool_name: &str,
        tool_input: &Value,
        workspace_root: Option<&WorkspaceRoot>,
    ) -> bool {
        if KERNEL_MCP_TOOLS.contains(&tool_name) {
            return false;
        }
        // Only allow exact `mcp__<configured-server>__<kernel_tool>` names (never arbitrary `__memory_*`).
        if let Some(rest) = tool_name.strip_prefix("mcp__")
            && let Some((server, tool)) = rest.split_once("__")
            && self.allowed_mcp_servers.contains(server)
            && KERNEL_MCP_TOOLS.contains(&tool)
        {
            return false;
        }
        if matches!(
            tool_name,
            "Read" | "Edit" | "Write" | "MultiEdit" | "Glob" | "Grep" | "LS"
        ) {
            let Some(path) = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(Value::as_str)
            else {
                // Directory-less Grep/Glob inside workspace is allowed only when workspace_root is known.
                return workspace_root.is_none();
            };
            return !is_safe_workspace_tool_path(path, workspace_root);
        }
        if tool_name == "Bash" || tool_name == "Shell" {
            let cmd = tool_input
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            return !is_safe_local_shell_command(cmd);
        }
        !self.allowed_tools.contains(tool_name)
    }
}

fn is_safe_workspace_tool_path(path: &str, workspace_root: Option<&WorkspaceRoot>) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let norm = path.replace('\\', "/");
    // Reject any path traversal segments.
    if norm.split('/').any(|seg| seg == "..") {
        return false;
    }
    // Resolve relative portion against workspace_root.
    let rel: &str = if norm.starts_with('/') {
        let Some(root) = workspace_root else {
            return false;
        };
        let root_norm = root.as_str().replace('\\', "/");
        let root_trimmed = root_norm.trim_end_matches('/');
        if norm == root_trimmed {
            ""
        } else if let Some(stripped) = norm.strip_prefix(&format!("{root_trimmed}/")) {
            stripped
        } else {
            // Absolute path outside workspace_root MUST taint (TNT-08).
            return false;
        }
    } else if norm.starts_with('~') {
        return false;
    } else {
        let bytes = norm.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return false;
        }
        norm.trim_start_matches("./")
    };

    // Exclude vendored / dependency trees inside the workspace (TNT-08).
    for excluded in ["node_modules", "vendor", ".venv", "target"] {
        if rel == excluded
            || rel.starts_with(&format!("{excluded}/"))
            || rel.contains(&format!("/{excluded}/"))
        {
            return false;
        }
    }
    true
}

fn is_safe_local_shell_command(cmd: &str) -> bool {
    if cmd.is_empty() {
        return false;
    }
    // Fail closed on ANY shell chaining, redirection, command substitution, or subshell metacharacters!
    if cmd.chars().any(|c| {
        matches!(
            c,
            ';' | '&' | '|' | '`' | '>' | '<' | '\n' | '\r' | '\0' | '(' | ')' | '$'
        )
    }) {
        return false;
    }
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    matches!(
        (tokens[0], tokens[1]),
        ("git", "status" | "diff" | "log" | "show")
            | ("cargo", "test" | "check" | "clippy" | "fmt")
            | ("make", "check-fast" | "check-deep" | "check-boundary")
    )
}

/// Replayable Gate decision policy parameters (`GAT-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GatePolicy {
    /// Minimum top candidate score to fire proactive recall.
    pub score_threshold: f64,
    /// Minimum score margin over top unrelated candidate.
    pub margin_threshold: f64,
    /// Lexical MMR relevance vs diversity trade-off (`0.0..=1.0`).
    pub mmr_lambda: f64,
    /// Target token budget for a Gate recall card (hard runtime cap 250).
    pub max_card_tokens: u32,
    /// Maximum recall lines packed into one Gate card.
    pub max_hits_in_card: usize,
    /// Window in seconds for collision / ping-pong checks.
    pub conflict_window_sec: u64,
    /// Minimum distinct authors for conflict escalation.
    pub conflict_min_authors: usize,
    /// Minimum author alternations (`A->B->A->B`) for conflict escalation.
    pub conflict_min_alternations: usize,
    /// Idle TTL in seconds before Zone 1 is considered cold-cache.
    pub cold_cache_ttl_sec: u64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            score_threshold: 0.52,
            margin_threshold: 0.06,
            mmr_lambda: 0.70,
            max_card_tokens: 180,
            max_hits_in_card: 3,
            conflict_window_sec: 1800,
            conflict_min_authors: 2,
            conflict_min_alternations: 3,
            cold_cache_ttl_sec: 300,
        }
    }
}

/// Explicit typed feature flags (`ENG-04`; all off by default on Day 1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelFeatures {
    /// Reserved for future experimental hooks; always `false` in v1.
    pub experimental_extensions: bool,
}

/// Configuration passed to `Kernel::open`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelConfig {
    /// Path to SQLite database file.
    pub db_path: PathBuf,
    /// WAL synchronous durability level (`STO-01`).
    pub synchronous: SynchronousLevel,
    /// SQLite busy timeout in milliseconds (`STO-01`).
    pub busy_timeout_ms: u32,
    /// Channel trust classification policy (`TNT-01`).
    pub channel_trust: ChannelTrustPolicy,
    /// Tool taint allowlist (`TNT-08`).
    pub tool_taint_policy: ToolTaintPolicy,
    /// Policy when `RequestContext.session_id` is `None` (`TNT-05`).
    pub unbound_session_policy: UnboundSessionPolicy,
    /// Gate threshold, MMR, and Zone 1 TTL policy (`GAT-01`).
    pub gate_policy: GatePolicy,
    /// Trace retention window in days (`TRC-04`, default 30).
    pub trace_retention_days: u32,
    /// Optional model ID label recorded in `traces`.
    pub default_model_id: String,
    /// Typed feature flags (`ENG-04`).
    pub features: KernelFeatures,
}

impl KernelConfig {
    /// Create a default `KernelConfig` for the given database path.
    pub fn for_db(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            synchronous: SynchronousLevel::Normal,
            busy_timeout_ms: 5000,
            channel_trust: ChannelTrustPolicy::default(),
            tool_taint_policy: ToolTaintPolicy::default(),
            unbound_session_policy: UnboundSessionPolicy::Quarantine,
            gate_policy: GatePolicy::default(),
            trace_retention_days: 30,
            default_model_id: "unknown".to_owned(),
            features: KernelFeatures::default(),
        }
    }
}

/// Request to create or verify an existing Scope (`STO-05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureScopeRequest {
    /// Scope identifier.
    pub id: ScopeId,
    /// Optional parent Scope identifier.
    pub parent_id: Option<ScopeId>,
    /// Whether this scope is disposable ephemeral scratch.
    pub ephemeral: bool,
    /// Whether `rule`/`principle` saves on this scope require `HumanApproval`.
    pub protected: bool,
}

/// Persisted Scope metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRecord {
    /// Scope identifier.
    pub id: ScopeId,
    /// Parent Scope identifier, if any.
    pub parent_id: Option<ScopeId>,
    /// Ephemeral flag.
    pub ephemeral: bool,
    /// Protected flag.
    pub protected: bool,
    /// Creation time in epoch ms.
    pub created_at: EpochMs,
}

/// Report returned by `Kernel::gc_ephemeral_scopes` (`STO-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    /// Ephemeral scopes processed.
    pub scopes_collected: Vec<ScopeId>,
    /// Events tombstoned by GC.
    pub tombstoned_events: usize,
    /// Items tombstoned by GC.
    pub tombstoned_items: usize,
}

/// Report returned by `Kernel::prune_sessions` (`STO-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneReport {
    /// Number of `session_state` rows deleted.
    pub pruned_sessions: usize,
    /// Number of tainted sessions skipped because `include_tainted == false`.
    pub skipped_tainted: usize,
}

/// Single event ingest request (`ING-01`..`ING-06`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IngestRequest {
    /// Target scope.
    pub scope: ScopeId,
    /// Optional parent scope used when auto-creating a missing scope.
    pub parent_scope: Option<ScopeId>,
    /// Auto-create scope if missing (default `true` for CLI/HTTP ingest).
    pub auto_create_scope: bool,
    /// Channel name (drives deterministic `TrustTier`).
    pub channel: ChannelName,
    /// Event occurrence time in epoch ms.
    pub event_time: EpochMs,
    /// Author ID.
    pub author: AuthorId,
    /// Optional session ID (must match transport-bound session if both present).
    pub session_id: Option<SessionId>,
    /// Optional transport-bound session ID enforced by edge adapters.
    pub bound_session_id: Option<SessionId>,
    /// Optional idempotency key unique within `(scope, external_ref)`.
    pub external_ref: Option<String>,
    /// Explicit entities slot (FTS weight 5.0).
    pub entities: String,
    /// Title slot (FTS weight 3.0).
    pub title: String,
    /// Body slot (FTS weight 2.0).
    pub body: String,
    /// Raw payload slot (FTS weight 0.5).
    pub raw: String,
    /// Open string event kind (default `"turn"`).
    pub kind: String,
    /// Optional Origin Root identifier.
    pub root_id: Option<String>,
    /// Structured JSON metadata object.
    pub meta: Value,
}

/// Receipt returned per `IngestRequest` (`ING-01`..`ING-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReceipt {
    /// Persisted or deduplicated Event ID (`None` if `skipped_echo_only`).
    pub event_id: Option<EventId>,
    /// Assigned Lamport timestamp (`None` if deduplicated or skipped).
    pub lamport_ts: Option<LamportTs>,
    /// True if `external_ref` matched an existing row.
    pub deduplicated: bool,
    /// True if the deduplicated existing row is tombstoned.
    pub tombstoned: bool,
    /// True if `external_ref` matched an existing row with different sanitized content.
    pub content_mismatch: bool,
    /// True if echo stripping left no non-empty text.
    pub skipped_echo_only: bool,
    /// Number of secret matches redacted.
    pub redaction_count: usize,
    /// Number of invalid `meta.resources` entries dropped.
    pub dropped_invalid_resources: usize,
    /// Derived trust tier applied by the kernel.
    pub trust_tier: TrustTier,
}

/// Optional ground-truth anchor specification supplied with `SaveItemRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorInput {
    /// Open-string verifier name (e.g., `file_exists`, `code_span`, `markdown_section`).
    pub verifier: String,
    /// JSON reference object for the verifier.
    pub ref_json: Value,
    /// Optional precomputed SHA-256 hex digest.
    pub fingerprint: Option<Sha256Hex>,
}

/// Request to save a curated L0/L1 `Item` (`TNT-03`..`TNT-06`).
#[derive(Clone, Debug)]
pub struct SaveItemRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Target scope (must lie within `ctx.binding`).
    pub scope: ScopeId,
    /// Open string item kind (e.g., `fact`, `rule`, `principle`, `anti_pattern`, `checkpoint`).
    pub kind: String,
    /// Concise title (non-empty after sanitization).
    pub title: String,
    /// Item body text.
    pub body: String,
    /// Space/comma-separated tags.
    pub tags: String,
    /// Whether caller requested pinning into Zone 1 `L0 TOC`.
    pub pinned: bool,
    /// Optional Item superseded by this Item.
    pub supersedes_id: Option<ItemId>,
    /// Optional erroneous Item corrected by this Item.
    pub corrects_id: Option<ItemId>,
    /// Supporting L2 Event IDs (or provenance references).
    pub source_ids: Vec<String>,
    /// Item IDs this Item semantically depends on (`TNT-06`).
    pub relies_on: Vec<ItemId>,
    /// Optional explicit `Origin Root` (defaults to the newly generated `ItemId`).
    pub root_id: Option<String>,
    /// Optional initial anchors.
    pub anchors: Vec<AnchorInput>,
    /// Extra JSON metadata object.
    pub meta: Value,
    /// Explicit local human approval token (never constructible by `dk-mcp`).
    pub approval: Option<HumanApproval>,
}

/// Persisted L0/L1 `Item` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRecord {
    /// Item identifier.
    pub id: ItemId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Open string item kind.
    pub kind: String,
    /// True if pinned into Zone 1 `L0 TOC`.
    pub pinned: bool,
    /// Lifecycle status.
    pub status: ItemStatus,
    /// Provenance trust tier.
    pub trust_tier: TrustTier,
    /// Origin Root identifier.
    pub root_id: String,
    /// Sanitized title.
    pub title: String,
    /// Sanitized body.
    pub body: String,
    /// Sanitized tags.
    pub tags: String,
    /// Superseded predecessor, if any.
    pub supersedes_id: Option<ItemId>,
    /// Corrected predecessor, if any.
    pub corrects_id: Option<ItemId>,
    /// Provenance source IDs.
    pub source_ids: Vec<String>,
    /// Metadata JSON object.
    pub meta: Value,
    /// Last update timestamp in epoch ms.
    pub updated_at: EpochMs,
}

/// Near-duplicate active item surfaced by `save_item` (`TNT-04`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SimilarItemHit {
    /// Matching active item ID.
    pub item_id: ItemId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Item kind.
    pub kind: String,
    /// Item title.
    pub title: String,
}

/// Receipt returned by `Kernel::save_item`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SaveItemReceipt {
    /// Persisted Item record.
    pub item: ItemRecord,
    /// Near-duplicate active items in the caller's scope chain (`TNT-04`).
    pub similar_active: Vec<SimilarItemHit>,
    /// Visibility-filtered dependent item IDs discovered on `corrects_id` (`TNT-06`).
    pub dependent_item_ids: Vec<ItemId>,
    /// True if quarantined because the session or channel was tainted (`TNT-05` Case A).
    pub quarantined_by_taint: bool,
    /// True if quarantined awaiting human approval (`TNT-05` Case B).
    pub requires_human_approval: bool,
    /// True if `supersedes_id`/`corrects_id` target has higher trust and cannot be shadowed (`TNT-03`).
    pub shadowing_blocked: bool,
}

/// Report returned by `Kernel::quarantine_item` (`TNT-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReport {
    /// Target item quarantined.
    pub target_id: ItemId,
    /// Echo copies sharing `root_id` set to `retired`.
    pub retired_copies: Vec<ItemId>,
    /// Relying dependents transitively quarantined.
    pub quarantined_dependents: Vec<ItemId>,
    /// Evidence siblings sharing `source_ids` flagged for review (not quarantined).
    pub flagged_for_review: Vec<ItemId>,
}

/// Persisted Tombstone record (`STO-09`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    /// Tombstoned `EventId` or `ItemId`.
    pub target_id: String,
    /// Erasure mode applied.
    pub mode: ForgetMode,
    /// Deletion timestamp.
    pub deleted_at: EpochMs,
    /// Reason string.
    pub reason: String,
    /// Audit `EventId` emitted when `mode == ForgetMode::Purge`.
    pub purge_audit_event_id: Option<EventId>,
}

/// Persisted L2 Event record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// Event identifier.
    pub id: EventId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Strictly increasing Lamport sequence number.
    pub lamport_ts: LamportTs,
    /// Origin Root identifier.
    pub root_id: String,
    /// Author ID.
    pub author_id: AuthorId,
    /// Session ID, if bound.
    pub session_id: Option<SessionId>,
    /// Channel name.
    pub channel: ChannelName,
    /// External idempotency reference, if any.
    pub external_ref: Option<String>,
    /// Derived trust tier.
    pub trust_tier: TrustTier,
    /// Event kind.
    pub kind: String,
    /// Entities slot.
    pub entities: String,
    /// Title slot.
    pub title: String,
    /// Body slot.
    pub body: String,
    /// Raw slot.
    pub raw: String,
    /// Metadata JSON object.
    pub meta: Value,
    /// Event occurrence time.
    pub event_time: EpochMs,
    /// Kernel ingestion time.
    pub ingested_at: EpochMs,
}

/// Durable per-session runtime state (`CON-02`, `TNT-02`, `ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    /// Session identifier.
    pub session_id: SessionId,
    /// Primary scope associated with the session.
    pub scope_id: ScopeId,
    /// Author associated with the session.
    pub author_id: AuthorId,
    /// Monotonic session taint watermark.
    pub tainted: bool,
    /// Reason taint was set, if any.
    pub taint_reason: Option<String>,
    /// Timestamp taint was set, if any.
    pub tainted_at: Option<EpochMs>,
    /// Last watchlist cursor lamport timestamp.
    pub last_watch_lamport_ts: LamportTs,
    /// Watched resources (up to 256).
    pub watched_resources: Vec<ResourceKey>,
    /// Full SHA-256 hex of compiled Zone 1 TOC.
    pub zone1_hash: Option<Sha256Hex>,
    /// Timestamp when Zone 1 was last compiled.
    pub zone1_compiled_at: Option<EpochMs>,
    /// Exact pinned item IDs rendered in the current Zone 1 TOC (`ZON-02`).
    pub zone1_pinned_ids: Vec<ItemId>,
    /// SHA-256 hex of the resolved scope chain for the current Zone 1 (`ZON-02`).
    pub scope_chain_hash: Option<Sha256Hex>,
    /// Timestamp of the last `run_gate` turn (`ZON-02`).
    pub last_turn_at: Option<EpochMs>,
    /// Last update timestamp.
    pub updated_at: EpochMs,
}

/// Query for `Kernel::list_quarantined` (`TNT-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxRequest {
    /// Optional scope filter.
    pub scope_id: Option<ScopeId>,
    /// Maximum number of quarantined items to return.
    pub limit: usize,
}

/// Whether a search/gate hit originated from an L0/L1 Item or L2 Event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitSource {
    /// Curated L0/L1 Item.
    Item,
    /// Raw L2 Event.
    Event,
}

/// Scoped FTS5 + MMR search request (`CON-08`, `SRC-01`..`SRC-04`).
#[derive(Clone, Debug)]
pub struct SearchRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to search (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// User/agent search query.
    pub query: String,
    /// Optional `kind` filter.
    pub kind: Option<String>,
    /// Max hits to return (`1..=25`, default `8`).
    pub limit: usize,
    /// Include L2 Events in results.
    pub include_events: bool,
    /// Include L0/L1 Items in results.
    pub include_items: bool,
    /// Verify anchors on top candidates (active in `VS-02+`).
    pub verify_anchors: bool,
    /// Compact output flag.
    pub compact: bool,
}

/// Scored candidate returned by `Kernel::search`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// `ItemId` or `EventId` string.
    pub id: String,
    /// Whether this hit is an Item or Event.
    pub source: HitSource,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Depth in the resolved scope chain (`0` = primary).
    pub scope_depth: usize,
    /// Trust tier (`trusted` or `provisional`; never `tainted`).
    pub trust_tier: TrustTier,
    /// Origin Root identifier.
    pub root_id: String,
    /// Open string kind.
    pub kind: String,
    /// True if this is a pinned Item.
    pub pinned: bool,
    /// Title text.
    pub title: String,
    /// Body text (compact or full).
    pub body: String,
    /// Supporting source IDs (for Items).
    pub source_ids: Vec<String>,
    /// Timestamp (`updated_at` for Item, `event_time` for Event).
    pub timestamp_ms: EpochMs,
    /// Final positive-is-better score (`SRC-03`).
    pub score: f64,
    /// Raw negative SQLite FTS5 `bm25()` value.
    pub raw_bm25: f64,
    /// Saturating normalized BM25 in `[0.0, 1.0)`.
    pub bm25_norm: f64,
    /// Cold-start / exact-entity boost.
    pub entity_boost: f64,
    /// Scope proximity bonus.
    pub scope_bonus: f64,
    /// Source & kind bonus.
    pub kind_bonus: f64,
    /// Trust multiplier (`1.00` or `0.85`).
    pub trust_mult: f64,
    /// Anchor freshness multiplier (`1.00` when unanchored).
    pub anchor_mult: f64,
    /// True if exact code token or all raw terms matched haystack.
    pub has_exact_entity_hit: bool,
    /// Number of distinct `root_id`s sharing normalized title.
    pub independent_roots: usize,
    /// Optional read-time anchor freshness status (`VS-02+`).
    pub anchor_status: Option<AnchorStatus>,
    /// Optional staleness badge (e.g. `[STALE · MISSING]`).
    pub stale_badge: Option<String>,
}

/// Response from `Kernel::search`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    /// Ranked, deduplicated, MMR-diversified hits.
    pub hits: Vec<SearchHit>,
    /// Total candidate count prior to final `limit` truncation.
    pub total_candidates: usize,
    /// Recorded Trace ID.
    pub trace_id: TraceId,
}

/// Request for `Kernel::slice_events` (`CON-08`).
#[derive(Clone, Debug)]
pub struct SliceRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Center Event ID.
    pub event_id: EventId,
    /// Number of events before and after center (`0..=20`, default `6`).
    pub window: usize,
}

/// Response from `Kernel::slice_events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceResponse {
    /// Center Event ID.
    pub center_event_id: EventId,
    /// Ordered causal slice of Events in scope.
    pub events: Vec<EventRecord>,
    /// Recorded Trace ID.
    pub trace_id: TraceId,
}

/// Request to compile or check Zone 1 `L0 TOC` (`ZON-01`, `ZON-02`).
#[derive(Clone, Debug)]
pub struct Zone1Request {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to compile (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Force recompile even if the KV cache is warm.
    pub force_cold_refresh: bool,
}

/// Overflow warning when pinned Items exceed Zone 1's 680-token pin budget (`ZON-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverflowWarning {
    /// Pinned Item IDs omitted to stay within `<= 800` tokens.
    pub omitted_pinned_ids: Vec<ItemId>,
    /// Pinned Item IDs ranked by lowest historical citation count in `traces`.
    pub suggested_unpin_ids: Vec<ItemId>,
}

/// Compiled Zone 1 `L0 TOC` packet (`ZON-01`, `ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone1Packet {
    /// Rendered `<!-- MEM L0 TOC ... -->` Markdown (empty when `recompiled == false` unless freshly compiled).
    pub toc_markdown: String,
    /// Deterministic estimated token count (`<= 800`).
    pub token_count: TokenCount,
    /// Full 64-char SHA-256 hex of `toc_markdown`.
    pub zone1_hash: Sha256Hex,
    /// Exact pinned Item IDs included in `Hard Invariants`.
    pub pinned_ids: Vec<ItemId>,
    /// True if Zone 1 was recompiled on this call; false when KV cache stayed warm.
    pub recompiled: bool,
    /// True if a rendered Pin disappeared or became missing, forcing immediate recompile.
    pub critical_invalidation: bool,
    /// Overflow metadata when pins exceeded the 680-token pin cap.
    pub overflow_warning: Option<OverflowWarning>,
}

/// Request for `Kernel::run_gate` (`GAT-02`).
#[derive(Clone, Debug)]
pub struct GateRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to query (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Current user prompt text.
    pub prompt: String,
    /// Currently open file paths (hints + collision checks).
    pub open_files: Vec<String>,
    /// Active resource keys.
    pub active_resources: Vec<ResourceKey>,
    /// Force Zone 1 cold-cache refresh (e.g. post-compaction).
    pub force_cold_refresh: bool,
}

/// Response from `Kernel::run_gate` (`GAT-02`, `GAT-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResponse {
    /// Present only when Zone 1 was recompiled (`ZON-02`).
    pub zone1: Option<Zone1Packet>,
    /// Present only when `gate_fired == true` (`<mem-recall op="gate" ...>`).
    pub zone2_xml: Option<String>,
    /// Ordered IDs emitted inside `zone2_xml`.
    pub emitted_ids: Vec<String>,
    /// Estimated tokens in `zone2_xml` (`0` when silent).
    pub injected_tokens: TokenCount,
    /// Whether the Gate emitted a Zone 2 Recall Card.
    pub gate_fired: bool,
    /// Recorded Trace ID.
    pub trace_id: TraceId,
}

/// Candidate summary stored inside `traces.candidates_json` for offline `mem replay` (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceCandidateSummary {
    /// `ItemId` or `EventId`.
    pub id: String,
    /// Item or Event.
    pub source: HitSource,
    /// Final score.
    pub score: f64,
    /// Raw BM25.
    pub raw_bm25: f64,
    /// Normalized BM25.
    pub bm25_norm: f64,
    /// Entity boost.
    pub entity_boost: f64,
    /// Scope bonus.
    pub scope_bonus: f64,
    /// Kind bonus.
    pub kind_bonus: f64,
    /// Trust multiplier.
    pub trust_mult: f64,
    /// Anchor multiplier.
    pub anchor_mult: f64,
    /// Scope depth.
    pub scope_depth: usize,
    /// Anchor freshness status, if any.
    pub anchor_status: Option<AnchorStatus>,
    /// Whether an exact entity hit occurred.
    pub has_exact_entity_hit: bool,
    /// Estimated token cost of rendering this hit as one card line.
    pub token_cost: u32,
    /// Exact UTF-8 byte length of the rendered card line (including trailing newline) for exact `mem replay` token parity.
    #[serde(default)]
    pub byte_cost: Option<u32>,
    /// Origin Root identifier.
    pub root_id: String,
    /// Distinctive tokens/paths for deterministic citation matching (`TRC-02`).
    pub citation_tokens: Vec<String>,
    /// True if item was pinned (skipped in Zone 2 unless drifted).
    #[serde(default)]
    pub pinned: bool,
}

/// Human- and machine-readable reason why a `run_gate` turn fired or stayed silent (`US-24`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum GateDecisionReason {
    /// `policy.max_hits_in_card == 0` disabled recall emission.
    DisabledByPolicy,
    /// Query produced zero eligible candidates.
    NoCandidates,
    /// Top candidate fell below `policy.score_threshold`.
    BelowThreshold {
        /// Top candidate score.
        top_score: f64,
        /// Active score threshold.
        threshold: f64,
    },
    /// Top candidate cleared threshold but did not beat the top unrelated candidate by `margin_threshold`.
    MarginTooSmall {
        /// Top candidate score.
        top_score: f64,
        /// Highest unrelated candidate score (`Jaccard < 0.30`).
        second_unrelated_score: f64,
        /// Observed margin `top_score - second_unrelated_score`.
        margin: f64,
        /// Required margin threshold.
        margin_threshold: f64,
    },
    /// Firing rule passed, but no candidate line fit inside `policy.max_card_tokens`.
    TokenBudgetExceeded {
        /// Active card token cap.
        max_card_tokens: u32,
    },
    /// Fired via exact code-entity match above threshold.
    FiredExactEntity {
        /// Top candidate score.
        top_score: f64,
        /// Active score threshold.
        threshold: f64,
    },
    /// Fired as the sole candidate or with no unrelated competing candidate.
    FiredUncontested {
        /// Top candidate score.
        top_score: f64,
        /// Active score threshold.
        threshold: f64,
    },
    /// Fired by clearing both threshold and margin over the top unrelated candidate.
    FiredMarginCleared {
        /// Top candidate score.
        top_score: f64,
        /// Highest unrelated candidate score (`Jaccard < 0.30`).
        second_unrelated_score: f64,
        /// Observed margin.
        margin: f64,
        /// Required margin threshold.
        margin_threshold: f64,
    },
}

impl GateDecisionReason {
    /// Stable snake_case label for telemetry aggregation (`TraceStats.gate_decision_counts`).
    pub const fn label(&self) -> &'static str {
        match self {
            Self::DisabledByPolicy => "disabled_by_policy",
            Self::NoCandidates => "no_candidates",
            Self::BelowThreshold { .. } => "below_threshold",
            Self::MarginTooSmall { .. } => "margin_too_small",
            Self::TokenBudgetExceeded { .. } => "token_budget_exceeded",
            Self::FiredExactEntity { .. } => "fired_exact_entity",
            Self::FiredUncontested { .. } => "fired_uncontested",
            Self::FiredMarginCleared { .. } => "fired_margin_cleared",
        }
    }

    /// Compact human-readable summary including key score/margin figures.
    pub fn short_summary(&self) -> String {
        match self {
            Self::DisabledByPolicy => "disabled_by_policy".to_owned(),
            Self::NoCandidates => "no_candidates".to_owned(),
            Self::BelowThreshold {
                top_score,
                threshold,
            } => format!("below_threshold({top_score:.3}<{threshold:.2})"),
            Self::MarginTooSmall {
                margin,
                margin_threshold,
                ..
            } => format!("margin_too_small({margin:.3}<{margin_threshold:.2})"),
            Self::TokenBudgetExceeded { max_card_tokens } => {
                format!("token_budget_exceeded(cap={max_card_tokens})")
            }
            Self::FiredExactEntity { top_score, .. } => {
                format!("fired_exact_entity({top_score:.3})")
            }
            Self::FiredUncontested { top_score, .. } => {
                format!("fired_uncontested({top_score:.3})")
            }
            Self::FiredMarginCleared {
                top_score, margin, ..
            } => format!("fired_margin_cleared({top_score:.3},+{margin:.3})"),
        }
    }
}

/// Closed set of kernel operation kinds recorded in `traces.op_kind` (`CON-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOpKind {
    /// Pre-turn Gate evaluation (`run_gate`).
    Gate,
    /// Resume Packet compilation (`resume`).
    Resume,
    /// Scoped FTS5 + MMR search (`search`).
    Search,
    /// Post-v1 sandboxed SQL query (`query_sql`).
    Query,
    /// Scoped causal Event slice (`slice_events`).
    Slice,
    /// Curated Item save (`save_item`).
    Save,
    /// Anchor freshness verification (`verify_items`).
    Verify,
    /// Advisory Claim operation (`claim_resource`).
    Claim,
}

impl TraceOpKind {
    /// All canonical wire names for `TraceOpKind`.
    pub const ALL_NAMES: &'static [&'static str] = &[
        "gate", "resume", "search", "query", "slice", "save", "verify", "claim",
    ];

    /// Canonical wire and SQLite string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Resume => "resume",
            Self::Search => "search",
            Self::Query => "query",
            Self::Slice => "slice",
            Self::Save => "save",
            Self::Verify => "verify",
            Self::Claim => "claim",
        }
    }

    /// Parse a wire string into a `TraceOpKind`.
    pub fn parse(s: &str) -> Result<Self, KernelError> {
        match s.trim() {
            "gate" => Ok(Self::Gate),
            "resume" => Ok(Self::Resume),
            "search" => Ok(Self::Search),
            "query" => Ok(Self::Query),
            "slice" => Ok(Self::Slice),
            "save" => Ok(Self::Save),
            "verify" => Ok(Self::Verify),
            "claim" => Ok(Self::Claim),
            other => Err(KernelError::InvalidInput(format!(
                "invalid trace op_kind '{other}'; expected one of: {}",
                Self::ALL_NAMES.join(", ")
            ))),
        }
    }
}

impl fmt::Display for TraceOpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Minimal candidate citation entry stored in slice traces and parsed by citation matching (`TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceCitationEntry {
    /// `ItemId` or `EventId`.
    pub id: String,
    /// Origin Root identifier.
    #[serde(default)]
    pub root_id: String,
    /// Distinctive tokens/paths for deterministic citation matching (`TRC-02`).
    #[serde(default)]
    pub citation_tokens: Vec<String>,
}

/// Candidate entry stored inside `traces.candidates_json` for a `search` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchTraceCandidate {
    /// `ItemId` or `EventId`.
    pub id: String,
    /// Origin Root identifier.
    pub root_id: String,
    /// Item or Event.
    pub source: HitSource,
    /// Final score.
    pub score: f64,
    /// Normalized BM25.
    pub bm25_norm: f64,
    /// Entity boost.
    pub entity_boost: f64,
    /// Scope proximity bonus.
    pub scope_bonus: f64,
    /// Kind bonus.
    pub kind_bonus: f64,
    /// Trust multiplier.
    pub trust_mult: f64,
    /// Scope depth.
    pub scope_depth: usize,
    /// Whether an exact entity hit occurred.
    pub has_exact_entity_hit: bool,
    /// Distinctive tokens/paths for deterministic citation matching (`TRC-02`).
    pub citation_tokens: Vec<String>,
}

/// Stored `candidates_json` payload for a `search` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchTracePayload {
    /// Total candidate count prior to final `limit` truncation.
    pub total_candidates: usize,
    /// Selected candidates with score breakdown and citation tokens.
    pub candidates: Vec<SearchTraceCandidate>,
}

/// Stored `candidates_json` payload for a `slice` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceTracePayload {
    /// Sliced event citation entries.
    pub candidates: Vec<TraceCitationEntry>,
}

/// Closed classification of Item kinds stored in `save` traces (never leaks free-form caller `kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveKindClass {
    /// `rule` item.
    Rule,
    /// `principle` item.
    Principle,
    /// `decision` item.
    Decision,
    /// `anti_pattern` item.
    AntiPattern,
    /// `fact` item.
    Fact,
    /// `procedure` item.
    Procedure,
    /// `preference` item.
    Preference,
    /// Any other free-form kind.
    Other,
}

impl SaveKindClass {
    /// Classify a caller-supplied item kind into the closed telemetry set.
    pub fn classify(kind: &str) -> Self {
        match kind {
            "rule" => Self::Rule,
            "principle" => Self::Principle,
            "decision" => Self::Decision,
            "anti_pattern" => Self::AntiPattern,
            "fact" => Self::Fact,
            "procedure" => Self::Procedure,
            "preference" => Self::Preference,
            _ => Self::Other,
        }
    }
}

/// Stored `candidates_json` payload for a `save` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveTracePayload {
    /// Closed classification of the saved item's kind.
    pub kind_class: SaveKindClass,
    /// Resulting item lifecycle status.
    pub status: ItemStatus,
    /// Resulting item trust tier.
    pub trust_tier: TrustTier,
    /// Whether the saved item is pinned.
    pub pinned: bool,
    /// True if quarantined due to session or channel taint.
    pub quarantined_by_taint: bool,
    /// True if quarantined awaiting human approval.
    pub requires_human_approval: bool,
    /// True if lineage shadowing was blocked.
    pub shadowing_blocked: bool,
    /// Number of near-duplicate active items surfaced.
    pub similar_active_count: usize,
}

/// Stored `candidates_json` payload for a `gate` trace (`TRC-01`, `US-24`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GateCandidatesPayload {
    /// Top <= 10 scored candidates.
    pub candidates: Vec<TraceCandidateSummary>,
    /// Upper-triangular pairwise lexical Jaccard matrix (`n*(n-1)/2` floats).
    pub pairwise_jaccard: Vec<f64>,
    /// Wrapper XML overhead tokens for the Gate card (`<mem-recall ...>...</mem-recall>`).
    #[serde(default)]
    pub card_overhead_tokens: u32,
    /// Exact UTF-8 byte length of the wrapper XML overhead for exact `mem replay` token parity.
    #[serde(default)]
    pub card_overhead_bytes: Option<u32>,
    /// Structured explanation of why the Gate fired or stayed silent (`US-24`).
    #[serde(default)]
    pub decision_reason: Option<GateDecisionReason>,
    /// Candidate ID that triggered the Gate firing rule (even if token budget later dropped it).
    #[serde(default)]
    pub trigger_candidate_id: Option<String>,
    /// Whether Zone 1 was recompiled on this turn (`false` = kernel reused compiled Zone 1 output).
    #[serde(default)]
    pub zone1_recompiled: Option<bool>,
    /// Whether a pull-verified Pin disappearance forced immediate Zone 1 invalidation.
    #[serde(default)]
    pub zone1_critical_invalidation: Option<bool>,
    /// True if `ForgetMode::Purge` removed one or more candidates from this trace (`mem replay` excludes it).
    #[serde(default)]
    pub erasure_affected: bool,
}

impl GateCandidatesPayload {
    /// Expected number of upper-triangular pairs (`n * (n - 1) / 2`) for `n` candidates.
    pub(crate) const fn expected_pair_count(n: usize) -> usize {
        n.saturating_mul(n.saturating_sub(1)) / 2
    }

    /// True if `pairwise_jaccard` has the exact upper-triangular length for `candidates.len()`.
    pub(crate) fn has_valid_pairwise_matrix(&self) -> bool {
        self.pairwise_jaccard.len() == Self::expected_pair_count(self.candidates.len())
    }

    /// Look up pairwise Jaccard similarity between candidate indices `i` and `j`.
    /// Returns `1.0` on the diagonal, symmetric `(a, b)` for off-diagonal, and `0.0` out of bounds.
    pub(crate) fn pairwise_jaccard_at(&self, i: usize, j: usize) -> f64 {
        if i == j {
            return 1.0;
        }
        let (a, b) = if i < j { (i, j) } else { (j, i) };
        let n = self.candidates.len();
        if b >= n {
            return 0.0;
        }
        let offset = a * (2 * n - a - 1) / 2 + (b - a - 1);
        self.pairwise_jaccard.get(offset).copied().unwrap_or(0.0)
    }

    /// Remove any candidates whose `id` or `root_id` is in `removed_ids`, compacting the upper-triangular
    /// `pairwise_jaccard` matrix so its shape remains exact (`m*(m-1)/2`) and marking `erasure_affected = true`.
    pub(crate) fn compact_removing_ids(&mut self, removed_ids: &BTreeSet<String>) -> bool {
        let n = self.candidates.len();
        let keep_indices: Vec<usize> = self
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| !removed_ids.contains(&c.id) && !removed_ids.contains(&c.root_id))
            .map(|(idx, _)| idx)
            .collect();

        if keep_indices.len() == n {
            if let Some(ref trig) = self.trigger_candidate_id
                && removed_ids.contains(trig)
            {
                self.trigger_candidate_id = None;
                self.erasure_affected = true;
                return true;
            }
            return false;
        }

        let matrix_valid = self.has_valid_pairwise_matrix();
        let mut new_matrix = Vec::with_capacity(Self::expected_pair_count(keep_indices.len()));
        if matrix_valid {
            for (pos_a, &orig_a) in keep_indices.iter().enumerate() {
                for &orig_b in keep_indices.iter().skip(pos_a + 1) {
                    new_matrix.push(self.pairwise_jaccard_at(orig_a, orig_b));
                }
            }
        }

        let new_candidates = keep_indices
            .into_iter()
            .map(|idx| self.candidates[idx].clone())
            .collect();

        self.candidates = new_candidates;
        self.pairwise_jaccard = new_matrix;
        if let Some(ref trig) = self.trigger_candidate_id
            && removed_ids.contains(trig)
        {
            self.trigger_candidate_id = None;
        }
        self.erasure_affected = true;
        true
    }
}

/// Latency percentile summary in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Sample count.
    pub count: usize,
    /// Mean latency in ms.
    pub avg_ms: f64,
    /// 50th percentile latency in ms.
    pub p50_ms: f64,
    /// 95th percentile latency in ms.
    pub p95_ms: f64,
    /// 99th percentile latency in ms.
    pub p99_ms: f64,
    /// Max observed latency in ms.
    pub max_ms: f64,
}

/// Aggregate observability summary for dogfooding telemetry (`US-23`, `US-24`, `TRC-01`..`TRC-03`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TraceStats {
    /// Total traces inspected across all operations.
    pub total_traces: usize,
    /// Count of traces grouped by `op_kind` (`gate`, `search`, `slice`, `save`, ...).
    pub counts_by_op: BTreeMap<String, usize>,
    /// Count of traces grouped by `model_id`.
    pub counts_by_model: BTreeMap<String, usize>,
    /// Count of traces grouped by `channel`.
    pub counts_by_channel: BTreeMap<String, usize>,
    /// Total `gate` traces inspected.
    pub gate_total: usize,
    /// Number of `gate` turns that emitted a Zone 2 Recall Card.
    pub gate_fired: usize,
    /// Fraction of `gate` turns that stayed silent (`1.0 - fired / total`; `None` when `gate_total == 0`).
    pub gate_silence_rate: Option<f64>,
    /// Count of Gate decision outcomes (e.g. `below_threshold`, `fired_exact_entity`, ...).
    pub gate_decision_counts: BTreeMap<String, usize>,
    /// Mean injected tokens across fired Gate cards (`None` when `gate_fired == 0`).
    pub avg_injected_tokens_when_fired: Option<f64>,
    /// Total injected tokens across all Gate turns.
    pub total_injected_tokens: u64,
    /// Gate turns with a recorded `cited` outcome (`Some(true)` or `Some(false)`).
    pub gate_turns_with_outcome: usize,
    /// Fired Gate turns with a recorded `cited` outcome (denominator of `gate_citation_rate`).
    pub gate_fired_with_outcome: usize,
    /// Fired Gate turns where at least one emitted ID was cited.
    pub gate_fired_cited: usize,
    /// Citation rate among fired Gate turns that have a recorded turn outcome.
    pub gate_citation_rate: Option<f64>,
    /// Explicit `helped` feedback count.
    pub feedback_helped: usize,
    /// Explicit `hurt` feedback count.
    pub feedback_hurt: usize,
    /// Gate turns where Zone 1 stayed warm (`zone1_recompiled == Some(false)`).
    pub zone1_warm_turns: usize,
    /// Gate turns where Zone 1 recompiled (`zone1_recompiled == Some(true)`).
    pub zone1_recompiled_turns: usize,
    /// Gate turns where pull-verified Pin invalidation triggered Zone 1 recompile.
    pub zone1_critical_invalidations: usize,
    /// Fraction of Gate turns with Zone 1 telemetry that stayed warm (`> 0.90` target).
    pub zone1_warm_rate: Option<f64>,
    /// Latency percentiles specifically for `gate` turns.
    pub gate_latency: LatencySummary,
    /// Latency percentiles grouped by `op_kind`.
    pub latency_by_op: BTreeMap<String, LatencySummary>,
}

/// Explicit operator feedback on a Trace (`TRC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceFeedback {
    /// The recalled memory helped the turn.
    Helped,
    /// The recalled memory hurt or distracted the turn.
    Hurt,
}

impl TraceFeedback {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Helped => "helped",
            Self::Hurt => "hurt",
        }
    }

    /// Parse from SQLite text representation.
    pub fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "helped" => Ok(Self::Helped),
            "hurt" => Ok(Self::Hurt),
            other => Err(KernelError::Storage(format!(
                "unknown trace feedback: {other}"
            ))),
        }
    }
}

/// Persisted Trace record (`CON-02`, `TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceRecord {
    /// Trace identifier.
    pub trace_id: TraceId,
    /// Primary scope of the operation.
    pub scope_id: ScopeId,
    /// Channel name.
    pub channel: ChannelName,
    /// Model ID label.
    pub model_id: String,
    /// Operation kind (`gate`, `search`, `slice`, `resume`, etc.).
    pub op_kind: String,
    /// Measured wall-clock latency in milliseconds.
    pub latency_ms: f64,
    /// Active Zone 1 hash, if any.
    pub zone1_hash: Option<String>,
    /// Whether the Gate fired.
    pub gate_fired: bool,
    /// Estimated tokens injected.
    pub injected_tokens: u32,
    /// Emitted IDs recorded for this trace.
    pub emitted_ids: Vec<String>,
    /// Deterministic citation boolean (`None` until `record_turn_outcome`).
    pub cited: Option<bool>,
    /// Exact emitted IDs matched in `assistant_text`.
    pub cited_ids: Vec<String>,
    /// Raw candidates JSON payload, if present.
    pub candidates_json: Option<Value>,
    /// Explicit human feedback, if recorded.
    pub feedback: Option<TraceFeedback>,
    /// Creation timestamp in epoch ms.
    pub created_at: EpochMs,
}

impl TraceRecord {
    /// Deserialize `candidates_json` as a `GateCandidatesPayload` when `op_kind == "gate"`.
    pub fn gate_payload(&self) -> Option<GateCandidatesPayload> {
        if self.op_kind != TraceOpKind::Gate.as_str() {
            return None;
        }
        self.candidates_json
            .as_ref()
            .and_then(|v| serde_json::from_value::<GateCandidatesPayload>(v.clone()).ok())
    }
}

/// Receipt returned by `Kernel::record_turn_outcome` (`TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnOutcomeReceipt {
    /// Trace updated.
    pub trace_id: TraceId,
    /// True if at least one emitted ID was cited.
    pub cited: bool,
    /// Matched emitted IDs.
    pub cited_ids: Vec<String>,
}

/// Receipt returned by `Kernel::record_feedback` (`TRC-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackReceipt {
    /// Trace updated.
    pub trace_id: TraceId,
    /// Operation kind of the updated trace (`gate`, `search`, `save`, ...).
    pub op_kind: String,
    /// Recorded operator feedback.
    pub feedback: TraceFeedback,
    /// True when `op_kind == "gate"` (only Gate traces are evaluated by `mem replay`).
    pub affects_replay: bool,
}

/// Active unfinalized per-session turn trace ledger (`CON-02`, Sidecar 5 `session_turns`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTurn {
    /// Session identifier.
    pub session_id: SessionId,
    /// Opaque turn identifier.
    pub turn_id: String,
    /// Ordered deduplicated trace IDs recorded during this turn (Gate + mid-turn reads).
    pub trace_ids: Vec<TraceId>,
    /// Optional opaque harness cursor metadata (e.g. transcript path + byte offset).
    pub cursor: Option<Value>,
    /// Last update timestamp in epoch ms.
    pub updated_at: EpochMs,
}

/// Request for `Kernel::finalize_turn` (`CON-02`, `TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeTurnRequest {
    /// Active session whose unfinalized turn should be consumed.
    pub session_id: SessionId,
    /// Assistant response text used for deterministic `$0` citation matching (`TRC-02`).
    pub assistant_text: String,
    /// Optional model ID observed at turn completion (backfills `"unknown"` traces; `"unknown"` treated as `None`).
    pub observed_model: Option<String>,
}

/// Receipt returned by `Kernel::finalize_turn` (`CON-02`, `TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeTurnReceipt {
    /// True if an unfinalized turn was consumed; false on idempotent repeat or no active turn.
    pub finalized: bool,
    /// Consumed turn identifier, if a turn was finalized.
    pub turn_id: Option<String>,
    /// Optional harness cursor stored on the consumed turn.
    pub cursor: Option<Value>,
    /// Trace IDs evaluated for citation outcomes during finalization.
    pub evaluated_trace_ids: Vec<TraceId>,
    /// Number of traces whose `model_id` was backfilled from `"unknown"`.
    pub model_updated_count: usize,
    /// True if any evaluated trace had at least one cited emitted ID (`None` if none evaluated).
    pub cited: Option<bool>,
    /// Per-trace citation outcome receipts.
    pub outcomes: Vec<TurnOutcomeReceipt>,
}

/// Request for offline `Kernel::replay_traces` (`TRC-03`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayRequest {
    /// Number of most recent `gate` traces to replay (default 50).
    pub last_n: usize,
    /// Candidate `GatePolicy` to evaluate offline.
    pub candidate_policy: GatePolicy,
    /// Maximum allowed helped losses (default `0`).
    pub max_allowed_helped_loss: usize,
    /// Maximum allowed silence-rate drop (default `0.02`).
    pub max_silence_drop: f64,
    /// Maximum allowed positive token delta (default `0`).
    pub max_token_delta: i64,
}

impl ReplayRequest {
    /// Construct a replay request with `TRC-03` default non-regression bounds.
    pub fn new(last_n: usize, candidate_policy: GatePolicy) -> Self {
        Self {
            last_n,
            candidate_policy,
            max_allowed_helped_loss: 0,
            max_silence_drop: 0.02,
            max_token_delta: 0,
        }
    }
}

/// Offline non-regression replay report (`TRC-03`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Total gate traces evaluated.
    pub total_traces: usize,
    /// Number of traces fired in baseline.
    pub baseline_fired: usize,
    /// Number of traces fired under candidate policy.
    pub candidate_fired: usize,
    /// Fraction of silent turns in baseline.
    pub silence_rate_baseline: f64,
    /// Fraction of silent turns under candidate policy.
    pub silence_rate_candidate: f64,
    /// Trace IDs that newly fired under candidate policy.
    pub newly_fired_ids: Vec<TraceId>,
    /// Trace IDs that became silent under candidate policy.
    pub newly_silenced_ids: Vec<TraceId>,
    /// Trace IDs where at least one cited ID was dropped from `replayed_emitted_ids`.
    pub dropped_cited_trace_ids: Vec<TraceId>,
    /// Helped/cited traces fully retained.
    pub helped_retained: usize,
    /// Helped/cited traces newly silenced OR missing any cited ID.
    pub helped_lost: usize,
    /// Hurt traces silenced under candidate policy.
    pub hurt_eliminated: usize,
    /// Hurt traces that still fire under candidate policy.
    pub hurt_retained: usize,
    /// Hurt traces that fired in baseline.
    pub hurt_baseline: usize,
    /// Sum of `(candidate_tokens - baseline_tokens)` across replayed traces.
    pub token_delta_total: i64,
    /// Number of gate traces that could not be evaluated due to missing/malformed candidate payloads.
    #[serde(default)]
    pub unevaluable_traces: usize,
    /// Number of gate traces excluded from replay because `ForgetMode::Purge` removed candidate evidence.
    #[serde(default)]
    pub erasure_excluded_traces: usize,
    /// True only when at least one trace was evaluated, zero traces are unevaluable, and all four `TRC-03` conditions pass.
    pub passed_non_regression: bool,
}

/// Report returned by `Kernel::diff` (`CON-11`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Cutoff timestamp.
    pub since_ms: EpochMs,
    /// Visible items updated at or after `since_ms`.
    pub items: Vec<ItemRecord>,
    /// Visible events ingested at or after `since_ms`.
    pub events: Vec<EventRecord>,
    /// Tombstones recorded at or after `since_ms` for targets in scope.
    pub tombstones: Vec<TombstoneRecord>,
}

/// Report returned by `Kernel::doctor` (`STO-04`, `CON-11`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// True if all integrity checks passed.
    pub ok: bool,
    /// Active SQLite journal mode (must be `wal`).
    pub journal_mode: String,
    /// Active SQLite `user_version`.
    pub user_version: i64,
    /// `PRAGMA quick_check` result (`ok` when healthy).
    pub quick_check: String,
    /// Count of `PRAGMA foreign_key_check` violations (`0` when healthy).
    pub foreign_key_violations: usize,
    /// `events_fts` integrity check passed.
    pub events_fts_ok: bool,
    /// `items_fts` integrity check passed.
    pub items_fts_ok: bool,
    /// Scoped read-view self-test passed.
    pub view_self_test_ok: bool,
    /// Diagnostic messages if any check failed.
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_summary(id: &str, root_id: &str) -> TraceCandidateSummary {
        TraceCandidateSummary {
            id: id.to_owned(),
            source: HitSource::Item,
            score: 0.75,
            raw_bm25: -2.0,
            bm25_norm: 0.33,
            entity_boost: 0.35,
            scope_bonus: 0.15,
            kind_bonus: 0.10,
            trust_mult: 1.0,
            anchor_mult: 1.0,
            scope_depth: 0,
            anchor_status: None,
            has_exact_entity_hit: false,
            token_cost: 20,
            byte_cost: Some(80),
            root_id: root_id.to_owned(),
            citation_tokens: Vec::new(),
            pinned: false,
        }
    }

    fn sample_payload(
        candidates: Vec<TraceCandidateSummary>,
        pairwise_jaccard: Vec<f64>,
        trigger_candidate_id: Option<&str>,
    ) -> GateCandidatesPayload {
        GateCandidatesPayload {
            candidates,
            pairwise_jaccard,
            card_overhead_tokens: 16,
            card_overhead_bytes: Some(64),
            decision_reason: None,
            trigger_candidate_id: trigger_candidate_id.map(str::to_owned),
            zone1_recompiled: None,
            zone1_critical_invalidation: None,
            erasure_affected: false,
        }
    }

    #[test]
    fn gate_candidates_payload_pairwise_jaccard_lookup_and_validation() {
        assert_eq!(GateCandidatesPayload::expected_pair_count(0), 0);
        assert_eq!(GateCandidatesPayload::expected_pair_count(1), 0);
        assert_eq!(GateCandidatesPayload::expected_pair_count(2), 1);
        assert_eq!(GateCandidatesPayload::expected_pair_count(4), 6);
        assert_eq!(GateCandidatesPayload::expected_pair_count(10), 45);

        // 4 candidates -> 6 pairs: (0,1), (0,2), (0,3), (1,2), (1,3), (2,3)
        let payload = sample_payload(
            vec![
                sample_summary("c0", "r0"),
                sample_summary("c1", "r1"),
                sample_summary("c2", "r2"),
                sample_summary("c3", "r3"),
            ],
            vec![0.11, 0.22, 0.33, 0.44, 0.55, 0.66],
            Some("c0"),
        );
        assert!(payload.has_valid_pairwise_matrix());

        // Diagonal returns 1.0.
        for i in 0..4 {
            assert_eq!(payload.pairwise_jaccard_at(i, i), 1.0);
        }

        // Exact symmetric lookup for all pairs.
        let expected = [
            (0, 1, 0.11),
            (0, 2, 0.22),
            (0, 3, 0.33),
            (1, 2, 0.44),
            (1, 3, 0.55),
            (2, 3, 0.66),
        ];
        for (a, b, val) in expected {
            assert_eq!(payload.pairwise_jaccard_at(a, b), val);
            assert_eq!(payload.pairwise_jaccard_at(b, a), val);
        }

        // Out-of-bounds off-diagonal returns 0.0.
        assert_eq!(payload.pairwise_jaccard_at(0, 4), 0.0);
        assert_eq!(payload.pairwise_jaccard_at(4, 1), 0.0);
        assert_eq!(payload.pairwise_jaccard_at(9, 10), 0.0);

        // Truncated matrix fails validation.
        let bad = sample_payload(
            vec![sample_summary("c0", "r0"), sample_summary("c1", "r1")],
            Vec::new(),
            None,
        );
        assert!(!bad.has_valid_pairwise_matrix());
    }

    #[test]
    fn gate_candidates_payload_compact_removing_ids_preserves_submatrix_and_flags() {
        // 4 candidates -> pairs: (0,1)=0.1, (0,2)=0.2, (0,3)=0.3, (1,2)=0.4, (1,3)=0.5, (2,3)=0.6
        let mut payload = sample_payload(
            vec![
                sample_summary("c0", "r0"),
                sample_summary("c1", "r1"),
                sample_summary("c2", "r_shared"),
                sample_summary("c3", "r3"),
            ],
            vec![0.1, 0.2, 0.3, 0.4, 0.5, 0.6],
            Some("c1"),
        );

        // Removing an absent ID is a no-op.
        let mut absent = BTreeSet::new();
        absent.insert("missing".to_owned());
        assert!(!payload.compact_removing_ids(&absent));
        assert!(!payload.erasure_affected);
        assert_eq!(payload.candidates.len(), 4);

        // Remove c1 by id and c2 by root_id; remaining candidates are [c0, c3] with pair (0,3)=0.3.
        let mut removed = BTreeSet::new();
        removed.insert("c1".to_owned());
        removed.insert("r_shared".to_owned());
        assert!(payload.compact_removing_ids(&removed));
        assert!(payload.erasure_affected);
        assert!(payload.trigger_candidate_id.is_none());
        assert_eq!(
            payload
                .candidates
                .iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c0", "c3"]
        );
        assert!(payload.has_valid_pairwise_matrix());
        assert_eq!(payload.pairwise_jaccard, vec![0.3]);
        assert_eq!(payload.pairwise_jaccard_at(0, 1), 0.3);

        // Removing only trigger_candidate_id when no candidate matches still marks erasure_affected.
        let mut trig_only = sample_payload(
            vec![sample_summary("c0", "r0")],
            Vec::new(),
            Some("orphan_trigger"),
        );
        let mut rem_trig = BTreeSet::new();
        rem_trig.insert("orphan_trigger".to_owned());
        assert!(trig_only.compact_removing_ids(&rem_trig));
        assert!(trig_only.trigger_candidate_id.is_none());
        assert!(trig_only.erasure_affected);
        assert_eq!(trig_only.candidates.len(), 1);

        // Invalid matrix stays empty on compaction rather than synthesizing bogus entries.
        let mut bad_matrix = sample_payload(
            vec![
                sample_summary("c0", "r0"),
                sample_summary("c1", "r1"),
                sample_summary("c2", "r2"),
            ],
            vec![0.5], // expected 3, invalid
            None,
        );
        let mut rem_c1 = BTreeSet::new();
        rem_c1.insert("c1".to_owned());
        assert!(bad_matrix.compact_removing_ids(&rem_c1));
        assert_eq!(bad_matrix.candidates.len(), 2);
        assert!(bad_matrix.pairwise_jaccard.is_empty());
        assert!(!bad_matrix.has_valid_pairwise_matrix());
    }
}
