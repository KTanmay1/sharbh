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
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

    static HITS: AtomicU32 = AtomicU32::new(0);
    static LAST: AtomicI32 = AtomicI32::new(0);

    static RESTORE_ESCAPES: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
    static RESTORE_ESCAPES_LEN: AtomicUsize = AtomicUsize::new(0);
    static RESTORE_TERMIOS: AtomicPtr<libc::termios> = AtomicPtr::new(std::ptr::null_mut());
    static RESTORE_TTY_FD: AtomicI32 = AtomicI32::new(-1);
    static RESTORE_ARMED: AtomicBool = AtomicBool::new(false);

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

    // The fatal handler runs only async-signal-safe calls: write, tcsetattr,
    // raise. It restores the terminal, then re-raises to end the process.
    extern "C" fn on_terminal_restore(sig: libc::c_int) {
        let fd = RESTORE_TTY_FD.load(Ordering::Acquire);
        let write_fd = if fd >= 0 { fd } else { libc::STDOUT_FILENO };
        let set_fd = if fd >= 0 { fd } else { libc::STDIN_FILENO };
        let bytes = RESTORE_ESCAPES.load(Ordering::Acquire);
        if !bytes.is_null() {
            let len = RESTORE_ESCAPES_LEN.load(Ordering::Acquire);
            // SAFETY: bytes and len describe a leaked slice that lives for the
            // process; write is async-signal-safe.
            #[allow(unsafe_code)]
            unsafe {
                libc::write(write_fd, bytes as *const libc::c_void, len);
            }
        }
        let termios = RESTORE_TERMIOS.load(Ordering::Acquire);
        if !termios.is_null() {
            // SAFETY: termios points to a leaked struct captured before raw
            // mode; tcsetattr is async-signal-safe.
            #[allow(unsafe_code)]
            unsafe {
                libc::tcsetattr(set_fd, libc::TCSANOW, termios);
            }
        }
        // SA_RESETHAND restored the default disposition, so the re-raise ends
        // the process with the signal and the right exit status.
        // SAFETY: raise is async-signal-safe.
        #[allow(unsafe_code)]
        unsafe {
            libc::raise(sig);
        }
    }

    /// Installs a `SIGHUP` and `SIGTERM` handler that restores the terminal,
    /// so a closed window or a `kill` does not leave the shell in raw mode.
    /// The handler sends `escapes` and restores the saved cooked mode. Call
    /// once, before the terminal enters raw mode.
    pub fn arm_terminal_restore(escapes: Vec<u8>) {
        if RESTORE_ARMED.swap(true, Ordering::SeqCst) {
            return;
        }
        // SAFETY: open and tcgetattr take valid arguments; the fd and the boxed
        // termios leak for the process lifetime on purpose.
        #[allow(unsafe_code)]
        unsafe {
            let fd = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR);
            let tcget_fd = if fd >= 0 { fd } else { libc::STDIN_FILENO };
            RESTORE_TTY_FD.store(fd, Ordering::Release);
            let mut termios: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(tcget_fd, &mut termios) == 0 {
                RESTORE_TERMIOS.store(Box::into_raw(Box::new(termios)), Ordering::Release);
            }
        }
        let boxed = escapes.into_boxed_slice();
        RESTORE_ESCAPES_LEN.store(boxed.len(), Ordering::Release);
        RESTORE_ESCAPES.store(Box::into_raw(boxed) as *mut u8, Ordering::Release);
        // SAFETY: on_terminal_restore is async-signal-safe; SA_RESETHAND resets
        // the disposition on the first delivery, so the re-raise terminates.
        #[allow(unsafe_code)]
        unsafe {
            let handler = on_terminal_restore as *const () as libc::sighandler_t;
            set_handler(libc::SIGHUP, handler, libc::SA_RESETHAND);
            set_handler(libc::SIGTERM, handler, libc::SA_RESETHAND);
        }
    }

    /// Restores the default `SIGHUP` and `SIGTERM` disposition that
    /// [`arm_terminal_restore`] changed. Call on a clean return.
    pub fn disarm_terminal_restore() {
        if !RESTORE_ARMED.swap(false, Ordering::SeqCst) {
            return;
        }
        // SAFETY: SIG_DFL is the default disposition and a valid handler value.
        #[allow(unsafe_code)]
        unsafe {
            set_handler(libc::SIGHUP, libc::SIG_DFL, 0);
            set_handler(libc::SIGTERM, libc::SIG_DFL, 0);
        }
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

    /// No-op on non-unix targets.
    pub fn arm_terminal_restore(_escapes: Vec<u8>) {}

    /// No-op on non-unix targets.
    pub fn disarm_terminal_restore() {}
}

pub use imp::{
    arm_interrupt_counter, arm_terminal_restore, disarm_terminal_restore, interrupt_hits,
    last_interrupt_signal, restore_default_interrupt,
};

#[cfg(all(test, unix))]
mod tests {
    use super::{
        arm_interrupt_counter, arm_terminal_restore, disarm_terminal_restore, interrupt_hits,
        last_interrupt_signal, restore_default_interrupt,
    };
    use std::sync::Mutex;

    // Serializes the signal tests, because a signal disposition is
    // process-wide and one test must not change it under another.
    static SIGNAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[cfg_attr(
        miri,
        ignore = "sigemptyset/sigaction/raise are unsupported by Miri on Linux"
    )]
    #[test]
    fn arm_then_raise_counts_and_records_the_signal() {
        let _lock = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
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

    #[cfg_attr(miri, ignore = "sigaction is unsupported by Miri on Linux")]
    #[test]
    fn arm_terminal_restore_installs_then_disarm_restores_sighup() {
        let _lock = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        fn sighup_handler() -> libc::sighandler_t {
            // SAFETY: reads the current SIGHUP disposition into a zeroed struct.
            #[allow(unsafe_code)]
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut old);
                old.sa_sigaction
            }
        }
        arm_terminal_restore(b"\x1b[?1049l".to_vec());
        assert_ne!(
            sighup_handler(),
            libc::SIG_DFL,
            "a handler is installed while armed"
        );
        disarm_terminal_restore();
        assert_eq!(
            sighup_handler(),
            libc::SIG_DFL,
            "the default disposition returns on disarm"
        );
    }
}
