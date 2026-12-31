//! Bounded atomic telemetry counters for `RFC-H1B` speculative drafts.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of speculative draft telemetry counters exposed to `srx diag top`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateMetricsSnapshot {
    pub speculative_evictions_total: u64,
    pub ac_power_skips_total: u64,
    pub speculative_drafts_ready_total: u64,
    pub speculative_drafts_opened_total: u64,
}

/// Lock-free atomic counters for `RFC-H1B` speculative pre-builds.
#[derive(Debug, Default)]
pub struct SpeculateTelemetryCounters {
    evictions: AtomicU64,
    ac_power_skips: AtomicU64,
    drafts_ready: AtomicU64,
    drafts_opened: AtomicU64,
}

impl SpeculateTelemetryCounters {
    /// Creates zero-initialized counters.
    pub const fn new() -> Self {
        Self {
            evictions: AtomicU64::new(0),
            ac_power_skips: AtomicU64::new(0),
            drafts_ready: AtomicU64::new(0),
            drafts_opened: AtomicU64::new(0),
        }
    }

    /// Increments `speculative_evictions_total` by `delta`.
    pub fn record_evictions(&self, delta: u64) {
        self.evictions.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `ac_power_skips_total` by `delta`.
    pub fn record_ac_power_skips(&self, delta: u64) {
        self.ac_power_skips.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `speculative_drafts_ready_total` by `delta`.
    pub fn record_drafts_ready(&self, delta: u64) {
        self.drafts_ready.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `speculative_drafts_opened_total` by `delta`.
    pub fn record_drafts_opened(&self, delta: u64) {
        self.drafts_opened.fetch_add(delta, Ordering::Relaxed);
    }

    /// Captures a relaxed atomic snapshot of all four counters.
    pub fn snapshot(&self) -> SpeculateMetricsSnapshot {
        SpeculateMetricsSnapshot {
            speculative_evictions_total: self.evictions.load(Ordering::Relaxed),
            ac_power_skips_total: self.ac_power_skips.load(Ordering::Relaxed),
            speculative_drafts_ready_total: self.drafts_ready.load(Ordering::Relaxed),
            speculative_drafts_opened_total: self.drafts_opened.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_and_snapshot_roundtrips_json() -> Result<(), Box<dyn std::error::Error>>
    {
        let counters = SpeculateTelemetryCounters::new();
        assert_eq!(counters.snapshot(), SpeculateMetricsSnapshot::default());
        counters.record_evictions(3);
        counters.record_ac_power_skips(2);
        counters.record_drafts_ready(5);
        counters.record_drafts_opened(1);
        let snap = counters.snapshot();
        assert_eq!(snap.speculative_evictions_total, 3);
        assert_eq!(snap.ac_power_skips_total, 2);
        assert_eq!(snap.speculative_drafts_ready_total, 5);
        assert_eq!(snap.speculative_drafts_opened_total, 1);

        let json = serde_json::to_string(&snap)?;
        let decoded: SpeculateMetricsSnapshot = serde_json::from_str(&json)?;
        assert_eq!(decoded, snap);
        assert!(serde_json::from_str::<SpeculateMetricsSnapshot>(r#"{"extra":1}"#).is_err());
        Ok(())
    }
}
