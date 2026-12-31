//! Process-wide `SIGINT` counter for interactive clients such as `srx chat`.
//!
//! The handler only adds to an atomic, which is async-signal-safe. A caller
//! polls the count and reacts (ask the daemon to stop, then quit on a second
//! press), so the first `Ctrl-C` no longer ends the client.

#[cfg(unix)]
mod imp {
    use std::sync::atomic::{AtomicU32, Ordering};

    static HITS: AtomicU32 = AtomicU32::new(0);

    extern "C" fn on_sigint(_sig: libc::c_int) {
        HITS.fetch_add(1, Ordering::SeqCst);
    }

    /// Installs the counting `SIGINT` handler. Call once at the start of an
    /// interactive command, before worker threads start.
    pub fn arm_sigint_counter() {
        // SAFETY: a zeroed `sigaction` is a valid empty struct, and every field
        // is set before the call. `on_sigint` only adds to an atomic, which is
        // async-signal-safe. The mask is emptied and the flags are zero, so the
        // call matches the libc ABI.
        #[allow(unsafe_code)]
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_sigaction = on_sigint as *const () as libc::sighandler_t;
            // SA_RESTART so a press does not fail a blocking read on the worker
            // thread with EINTR; only the polling loop reacts to the count.
            action.sa_flags = libc::SA_RESTART;
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        }
    }

    /// Restores the default `SIGINT` disposition. Call when an interactive
    /// command returns, so a later `Ctrl-C` ends the process as usual.
    pub fn restore_default_sigint() {
        // SAFETY: `SIG_DFL` is the default disposition and a valid handler value.
        // The mask is emptied and the flags are zero, so the call resets `SIGINT`
        // to the kernel default and matches the libc ABI.
        #[allow(unsafe_code)]
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_sigaction = libc::SIG_DFL;
            action.sa_flags = 0;
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        }
    }

    /// Returns the number of `SIGINT` presses since [`arm_sigint_counter`].
    pub fn sigint_hits() -> u32 {
        HITS.load(Ordering::SeqCst)
    }
}

#[cfg(not(unix))]
mod imp {
    /// No-op on non-unix targets, which handle console interrupts elsewhere.
    pub fn arm_sigint_counter() {}

    /// No-op on non-unix targets.
    pub fn restore_default_sigint() {}

    /// Always zero on non-unix targets.
    pub fn sigint_hits() -> u32 {
        0
    }
}

pub use imp::{arm_sigint_counter, restore_default_sigint, sigint_hits};

#[cfg(all(test, unix))]
mod tests {
    use super::{arm_sigint_counter, restore_default_sigint, sigint_hits};

    #[test]
    fn arm_then_raise_increments_the_count() {
        arm_sigint_counter();
        let before = sigint_hits();
        // SAFETY: the counting handler is installed above, so raising SIGINT only
        // adds to the atomic and does not end the test process.
        #[allow(unsafe_code)]
        unsafe {
            libc::raise(libc::SIGINT);
        }
        assert!(sigint_hits() > before);
        // Leave the default disposition so a later signal behaves as usual.
        restore_default_sigint();
    }
}
