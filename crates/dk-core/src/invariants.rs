//! Always-on fail-closed runtime invariant checks (`ENG-04`).
//!
//! Never compiled out in `--release`: fails closed with `KernelError::InvariantViolation`
//! in production (never crashing `memd` or MCP stdio), while additionally failing loudly
//! in test builds (`cfg(test)`).

/// Verify a runtime invariant that must hold in both debug and release builds.
#[macro_export]
macro_rules! verify_invariant {
    ($cond:expr, $msg:expr $(,)?) => {{
        if !($cond) {
            let detail = format!("{}", $msg);
            #[cfg(test)]
            {
                // Fail tests loudly without triggering clippy::panic in non-test builds.
                #[allow(clippy::panic)]
                {
                    panic!("invariant violation: {detail}");
                }
            }
            #[cfg(not(test))]
            {
                return Err($crate::error::KernelError::InvariantViolation(detail));
            }
        }
    }};
    ($cond:expr, $fmt:literal, $($arg:tt)+) => {{
        if !($cond) {
            let detail = format!($fmt, $($arg)+);
            #[cfg(test)]
            {
                #[allow(clippy::panic)]
                {
                    panic!("invariant violation: {detail}");
                }
            }
            #[cfg(not(test))]
            {
                return Err($crate::error::KernelError::InvariantViolation(detail));
            }
        }
    }};
}
