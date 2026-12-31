//! Idle-cutoff active review focus timer shared by `TUI` and `Desktop` (`RFC-H1`).

/// Default idle cutoff (`30 s`) for [`FocusTimer`].
pub const DEFAULT_FOCUS_IDLE_CUTOFF_MS: u64 = 30_000;

/// Monotonic focus timer clamping inter-input gaps to `idle_cutoff_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusTimer {
    idle_cutoff_ms: u64,
    active_ms: u64,
    last_input_ns: Option<i64>,
}

impl Default for FocusTimer {
    fn default() -> Self {
        Self::new(DEFAULT_FOCUS_IDLE_CUTOFF_MS)
    }
}

impl FocusTimer {
    /// Creates a new timer with the given idle cutoff in milliseconds.
    pub const fn new(idle_cutoff_ms: u64) -> Self {
        Self {
            idle_cutoff_ms,
            active_ms: 0,
            last_input_ns: None,
        }
    }

    /// Returns the configured idle cutoff in milliseconds.
    pub const fn idle_cutoff_ms(&self) -> u64 {
        self.idle_cutoff_ms
    }

    /// Returns accumulated active review time in milliseconds.
    pub const fn active_ms(&self) -> u64 {
        self.active_ms
    }

    /// Records a user interaction at `now_ns`, ignoring non-monotonic timestamps.
    pub fn record_input(&mut self, now_ns: i64) {
        if let Some(prev) = self.last_input_ns {
            if now_ns < prev {
                return;
            }
            let delta_ms = now_ns.saturating_sub(prev).cast_unsigned() / 1_000_000;
            self.active_ms = self
                .active_ms
                .saturating_add(delta_ms.min(self.idle_cutoff_ms));
        }
        self.last_input_ns = Some(now_ns);
    }

    /// Finishes timing at `now_ns`, adding the clamped trailing interval and clearing `last_input_ns`.
    pub fn finish(&mut self, now_ns: i64) -> u64 {
        self.record_input(now_ns);
        self.last_input_ns = None;
        self.active_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;

    #[test]
    fn focus_timer_clamps_gaps_ignores_backwards_clock_and_finishes_trailing_interval() {
        let mut timer = FocusTimer::new(DEFAULT_FOCUS_IDLE_CUTOFF_MS);
        assert_eq!(timer.idle_cutoff_ms(), 30_000);
        assert_eq!(timer.active_ms(), 0);

        timer.record_input(1_000 * MS);
        assert_eq!(timer.active_ms(), 0);

        // Non-monotonic timestamp ignored cleanly.
        timer.record_input(500 * MS);
        assert_eq!(timer.active_ms(), 0);

        // Normal 5s interval.
        timer.record_input(6_000 * MS);
        assert_eq!(timer.active_ms(), 5_000);

        // Idle 120s gap clamped to 30s cutoff.
        timer.record_input(126_000 * MS);
        assert_eq!(timer.active_ms(), 35_000);

        // Finish adds clamped trailing interval (45s -> 30s).
        let total = timer.finish(171_000 * MS);
        assert_eq!(total, 65_000);
        assert_eq!(timer.active_ms(), 65_000);
    }
}
