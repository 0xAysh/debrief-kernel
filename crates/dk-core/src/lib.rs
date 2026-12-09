//! Debrief Kernel core (`dk-core`) — deep embedded Rust + SQLite WAL memory kernel.

pub mod brand;
mod diff;
mod doctor;
pub mod error;
mod gate;
pub mod ingest;
pub mod invariants;
mod items;
pub mod kernel;
pub mod os_adapters;
mod replay;
pub(crate) mod sandbox;
pub(crate) mod sanitize;
pub(crate) mod scopes;
pub mod seams;
mod search;
mod sessions;
mod slice;
pub mod tokenizer;
pub(crate) mod tombstones;
mod traces;
pub mod types;
mod zones;

pub use brand::BrandConfig;
pub use error::KernelError;
pub use ingest::{IngestEnvelopeDefaults, parse_ingest_envelope_json};
pub use kernel::Kernel;
pub use os_adapters::{
    OsClock, OsEntropy, OsWorkspaceFs, current_parent_pid, read_pid_session_file,
    resolve_harness_pid_from, resolve_mem_home, resolve_mem_home_from, write_pid_session_file,
};
pub use seams::{Clock, Entropy, FileMeta, ReadOutcome, WorkspaceFs, WorkspaceSnapshot};
pub use types::*;
