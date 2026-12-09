//! Deterministic seeded PRNG (`SimEntropy`) for `dk-testkit` (`CON-05`, `VER-03`).

use std::sync::Mutex;

use dk_core::Entropy;

/// Deterministic SplitMix64-backed entropy source seeded by `u64`.
#[derive(Debug)]
pub struct SimEntropy {
    state: Mutex<u64>,
}

impl SimEntropy {
    /// Create a new `SimEntropy` from a `u64` seed.
    pub fn new(seed: u64) -> Self {
        Self {
            state: Mutex::new(seed),
        }
    }

    fn next_u64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Default for SimEntropy {
    fn default() -> Self {
        Self::new(0x000d_eb1e_f000_0001)
    }
}

impl Entropy for SimEntropy {
    fn fill(&self, buf: &mut [u8]) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut idx = 0;
        while idx < buf.len() {
            let chunk = Self::next_u64(&mut guard).to_le_bytes();
            let take = (buf.len() - idx).min(chunk.len());
            buf[idx..idx + take].copy_from_slice(&chunk[..take]);
            idx += take;
        }
    }
}
