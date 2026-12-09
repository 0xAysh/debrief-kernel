//! Deterministic simulation clock (`SimClock`) for `dk-testkit` (`CON-05`).

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use dk_core::{Clock, EpochMs};

/// Deterministic, manually-advancing clock for tests and DST.
#[derive(Debug)]
pub struct SimClock {
    now_ms: AtomicI64,
    mono_ms: AtomicU64,
}

impl SimClock {
    /// Create a `SimClock` initialized to `initial_epoch_ms`.
    pub fn new(initial_epoch_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(initial_epoch_ms),
            mono_ms: AtomicU64::new(0),
        }
    }

    /// Advance both epoch and monotonic clocks by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        let delta_i64 = i64::try_from(delta_ms).unwrap_or(i64::MAX);
        self.now_ms.fetch_add(delta_i64, Ordering::SeqCst);
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Set the current epoch clock explicitly.
    pub fn set_now_ms(&self, epoch_ms: i64) {
        self.now_ms.store(epoch_ms, Ordering::SeqCst);
    }
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new(1_765_000_000_000)
    }
}

impl Clock for SimClock {
    fn now_ms(&self) -> EpochMs {
        EpochMs(self.now_ms.load(Ordering::SeqCst))
    }

    fn monotonic_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}
