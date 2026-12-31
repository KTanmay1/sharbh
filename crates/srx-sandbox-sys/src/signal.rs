//! Process-wide interrupt-signal counter for clients such as `srx chat` and
//! headless `srx -p`.
//!
//! The handler only adds to an atomic and records the signal number, which is
//! async-signal-safe. A caller polls the count and reacts (ask the daemon to
//! stop, then quit on a second press), so the first signal no longer ends the
//! client. `srx chat` watches `SIGINT`; headless `srx -p` also watches
//! `SIGTERM`, so a terminated or `timeout`-killed one-shot stops the turn too.

#[cfg(unix)]
mod imp {
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

    static HITS: AtomicU32 = AtomicU32::new(0);
    static LAST: AtomicI32 = AtomicI32::new(0);

    extern "C" fn on_interrupt(sig: libc::c_int) {
        LAST.store(sig, Ordering::SeqCst);
        HITS.fetch_add(1, Ordering::SeqCst);
    }

    /// Sets the disposition of one signal.
    ///
    /// # Safety
    ///
    /// `handler` must be `SIG_DFL` or a function that is async-signal-safe.
    #[allow(unsafe_code)]
    unsafe fn set_handler(signum: libc::c_int, handler: libc::sighandler_t, flags: libc::c_int) {
        // SAFETY: a zeroed `sigaction` is a valid empty struct, and every field
        // is set before the call. The mask is emptied, so the call matches the
        // libc ABI. The caller supplies a valid handler.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_sigaction = handler;
            action.sa_flags = flags;
            libc::sigaction(signum, &action, std::ptr::null_mut());
        }
    }

    /// Installs the counting handler for `SIGINT`, and for `SIGTERM` when
    /// `catch_sigterm` is true. Call once at the start of a command, before
    /// worker threads start.
    pub fn arm_interrupt_counter(catch_sigterm: bool) {
        // SAFETY: `on_interrupt` only writes to atomics, which is
        // async-signal-safe.
        #[allow(unsafe_code)]
        unsafe {
            let handler = on_interrupt as *const () as libc::sighandler_t;
            // SA_RESTART so a press does not fail a blocking read on the worker
            // thread with EINTR; only the polling loop reacts to the count.
            set_handler(libc::SIGINT, handler, libc::SA_RESTART);
            if catch_sigterm {
                set_handler(libc::SIGTERM, handler, libc::SA_RESTART);
            }
        }
    }

    /// Restores the default disposition of the signals [`arm_interrupt_counter`]
    /// armed. Call when the command returns, so a later signal ends the process.
    pub fn restore_default_interrupt(catch_sigterm: bool) {
        // SAFETY: `SIG_DFL` is the default disposition and a valid handler value.
        #[allow(unsafe_code)]
        unsafe {
            set_handler(libc::SIGINT, libc::SIG_DFL, 0);
            if catch_sigterm {
                set_handler(libc::SIGTERM, libc::SIG_DFL, 0);
            }
        }
    }

    /// Returns the number of watched-signal presses since [`arm_interrupt_counter`].
    pub fn interrupt_hits() -> u32 {
        HITS.load(Ordering::SeqCst)
    }

    /// Returns the number of the most recent watched signal, or `SIGINT` before
    /// any arrives, so the caller can exit with `128 + signal`.
    pub fn last_interrupt_signal() -> i32 {
        let last = LAST.load(Ordering::SeqCst);
        if last == 0 { libc::SIGINT } else { last }
    }
}

#[cfg(not(unix))]
mod imp {
    /// No-op on non-unix targets, which handle console interrupts elsewhere.
    pub fn arm_interrupt_counter(_catch_sigterm: bool) {}

    /// No-op on non-unix targets.
    pub fn restore_default_interrupt(_catch_sigterm: bool) {}

    /// Always zero on non-unix targets.
    pub fn interrupt_hits() -> u32 {
        0
    }

    /// Always `SIGINT` (2) on non-unix targets.
    pub fn last_interrupt_signal() -> i32 {
        2
    }
}

pub use imp::{
    arm_interrupt_counter, interrupt_hits, last_interrupt_signal, restore_default_interrupt,
};

#[cfg(all(test, unix))]
mod tests {
    use super::{
        arm_interrupt_counter, interrupt_hits, last_interrupt_signal, restore_default_interrupt,
    };

    #[cfg_attr(
        miri,
        ignore = "sigemptyset/sigaction/raise are unsupported by Miri on Linux"
    )]
    #[test]
    fn arm_then_raise_counts_and_records_the_signal() {
        arm_interrupt_counter(true);
        let before = interrupt_hits();
        // SAFETY: the counting handler is installed above, so raising SIGTERM only
        // adds to the atomic and does not end the test process.
        #[allow(unsafe_code)]
        unsafe {
            libc::raise(libc::SIGTERM);
        }
        assert!(interrupt_hits() > before);
        assert_eq!(last_interrupt_signal(), libc::SIGTERM);
        // Leave the default disposition so a later signal behaves as usual.
        restore_default_interrupt(true);
    }
}
