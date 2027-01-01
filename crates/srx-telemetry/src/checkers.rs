//! Bounded atomic telemetry counters for `RFC-H1C` `Lane 1` checkers and symbol OCC.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of checker lifecycle and OCC telemetry exposed to `srx diag top`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerTelemetrySnapshot {
    pub checker_pruned_total: u64,
    pub checker_quarantined_total: u64,
    pub checker_promoted_total: u64,
    pub checker_retired_total: u64,
    pub occ_lease_granted_total: u64,
    pub occ_tier2_fallbacks_total: u64,
}

/// Lock-free atomic counters for `RFC-H1C` checker lifecycle and OCC brokering.
#[derive(Debug, Default)]
pub struct CheckerTelemetryCounters {
    pruned: AtomicU64,
    quarantined: AtomicU64,
    promoted: AtomicU64,
    retired: AtomicU64,
    occ_granted: AtomicU64,
    occ_fallbacks: AtomicU64,
}

impl CheckerTelemetryCounters {
    /// Creates zero-initialized counters.
    pub const fn new() -> Self {
        Self {
            pruned: AtomicU64::new(0),
            quarantined: AtomicU64::new(0),
            promoted: AtomicU64::new(0),
            retired: AtomicU64::new(0),
            occ_granted: AtomicU64::new(0),
            occ_fallbacks: AtomicU64::new(0),
        }
    }

    /// Increments `checker_pruned_total` by `delta`.
    pub fn record_pruned(&self, delta: u64) {
        self.pruned.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `checker_quarantined_total` by `delta`.
    pub fn record_quarantined(&self, delta: u64) {
        self.quarantined.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `checker_promoted_total` by `delta`.
    pub fn record_promoted(&self, delta: u64) {
        self.promoted.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `checker_retired_total` by `delta`.
    pub fn record_retired(&self, delta: u64) {
        self.retired.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `occ_lease_granted_total` by `delta`.
    pub fn record_occ_granted(&self, delta: u64) {
        self.occ_granted.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `occ_tier2_fallbacks_total` by `delta`.
    pub fn record_occ_fallback(&self, delta: u64) {
        self.occ_fallbacks.fetch_add(delta, Ordering::Relaxed);
    }

    /// Captures a relaxed atomic snapshot of all six counters.
    pub fn snapshot(&self) -> CheckerTelemetrySnapshot {
        CheckerTelemetrySnapshot {
            checker_pruned_total: self.pruned.load(Ordering::Relaxed),
            checker_quarantined_total: self.quarantined.load(Ordering::Relaxed),
            checker_promoted_total: self.promoted.load(Ordering::Relaxed),
            checker_retired_total: self.retired.load(Ordering::Relaxed),
            occ_lease_granted_total: self.occ_granted.load(Ordering::Relaxed),
            occ_tier2_fallbacks_total: self.occ_fallbacks.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checker_counters_accumulate_and_roundtrip_json() -> Result<(), Box<dyn std::error::Error>> {
        let counters = CheckerTelemetryCounters::new();
        assert_eq!(counters.snapshot(), CheckerTelemetrySnapshot::default());
        counters.record_promoted(4);
        counters.record_quarantined(1);
        counters.record_retired(1);
        counters.record_pruned(2);
        counters.record_occ_granted(3);
        counters.record_occ_fallback(5);

        let snap = counters.snapshot();
        assert_eq!(snap.checker_promoted_total, 4);
        assert_eq!(snap.checker_quarantined_total, 1);
        assert_eq!(snap.checker_retired_total, 1);
        assert_eq!(snap.checker_pruned_total, 2);
        assert_eq!(snap.occ_lease_granted_total, 3);
        assert_eq!(snap.occ_tier2_fallbacks_total, 5);

        let json = serde_json::to_string(&snap)?;
        let decoded: CheckerTelemetrySnapshot = serde_json::from_str(&json)?;
        assert_eq!(decoded, snap);
        assert!(serde_json::from_str::<CheckerTelemetrySnapshot>(r#"{"extra":1}"#).is_err());
        Ok(())
    }
}
