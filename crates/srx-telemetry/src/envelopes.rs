//! Bounded atomic telemetry counters for `RFC-H2` delegated policy envelopes.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of delegated envelope telemetry counters exposed to `srx diag top`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeMetricsSnapshot {
    pub delegated_envelope_denials_total: u64,
    pub delegated_envelopes_revoked_total: u64,
    pub ratification_proposals_decided_total: u64,
    pub a2a_negotiation_steps_total: u64,
}

/// Lock-free atomic counters for `RFC-H2` delegated envelopes and A2A contracts.
#[derive(Debug, Default)]
pub struct EnvelopeTelemetryCounters {
    denials: AtomicU64,
    revoked: AtomicU64,
    proposals_decided: AtomicU64,
    a2a_steps: AtomicU64,
}

impl EnvelopeTelemetryCounters {
    /// Creates zero-initialized counters.
    pub const fn new() -> Self {
        Self {
            denials: AtomicU64::new(0),
            revoked: AtomicU64::new(0),
            proposals_decided: AtomicU64::new(0),
            a2a_steps: AtomicU64::new(0),
        }
    }

    /// Increments `delegated_envelope_denials_total` by `delta`.
    pub fn record_denials(&self, delta: u64) {
        self.denials.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `delegated_envelopes_revoked_total` by `delta`.
    pub fn record_revoked(&self, delta: u64) {
        self.revoked.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `ratification_proposals_decided_total` by `delta`.
    pub fn record_proposals_decided(&self, delta: u64) {
        self.proposals_decided.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `a2a_negotiation_steps_total` by `delta`.
    pub fn record_a2a_steps(&self, delta: u64) {
        self.a2a_steps.fetch_add(delta, Ordering::Relaxed);
    }

    /// Captures a relaxed atomic snapshot of all four counters.
    pub fn snapshot(&self) -> EnvelopeMetricsSnapshot {
        EnvelopeMetricsSnapshot {
            delegated_envelope_denials_total: self.denials.load(Ordering::Relaxed),
            delegated_envelopes_revoked_total: self.revoked.load(Ordering::Relaxed),
            ratification_proposals_decided_total: self.proposals_decided.load(Ordering::Relaxed),
            a2a_negotiation_steps_total: self.a2a_steps.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_counters_accumulate_and_roundtrip_json() -> Result<(), Box<dyn std::error::Error>> {
        let c = EnvelopeTelemetryCounters::new();
        assert_eq!(c.snapshot(), EnvelopeMetricsSnapshot::default());
        c.record_denials(3);
        c.record_revoked(2);
        c.record_proposals_decided(4);
        c.record_a2a_steps(5);
        let snap = c.snapshot();
        assert_eq!(snap.delegated_envelope_denials_total, 3);
        assert_eq!(snap.delegated_envelopes_revoked_total, 2);
        assert_eq!(snap.ratification_proposals_decided_total, 4);
        assert_eq!(snap.a2a_negotiation_steps_total, 5);

        let json = serde_json::to_string(&snap)?;
        let decoded: EnvelopeMetricsSnapshot = serde_json::from_str(&json)?;
        assert_eq!(decoded, snap);
        assert!(serde_json::from_str::<EnvelopeMetricsSnapshot>(r#"{"extra":1}"#).is_err());
        Ok(())
    }
}
