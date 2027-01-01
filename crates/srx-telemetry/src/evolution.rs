//! Bounded atomic telemetry counters for `RFC-H3` off-box LoRA and evolution gates.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of `RFC-H3` evolution telemetry counters exposed to `srx diag top`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionTelemetrySnapshot {
    pub lora_jobs_submitted_total: u64,
    pub lora_adapters_promoted_total: u64,
    pub evolution_candidates_promoted_total: u64,
    pub evolution_gate_denials_total: u64,
}

/// Lock-free atomic counters for `RFC-H3` LoRA adaptation and evolution promotion.
#[derive(Debug, Default)]
pub struct EvolutionTelemetryCounters {
    lora_jobs_submitted: AtomicU64,
    lora_adapters_promoted: AtomicU64,
    candidates_promoted: AtomicU64,
    gate_denials: AtomicU64,
}

impl EvolutionTelemetryCounters {
    /// Creates zero-initialized counters.
    pub const fn new() -> Self {
        Self {
            lora_jobs_submitted: AtomicU64::new(0),
            lora_adapters_promoted: AtomicU64::new(0),
            candidates_promoted: AtomicU64::new(0),
            gate_denials: AtomicU64::new(0),
        }
    }

    /// Increments `lora_jobs_submitted_total` by `delta`.
    pub fn record_lora_job_submitted(&self, delta: u64) {
        self.lora_jobs_submitted.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `lora_adapters_promoted_total` by `delta`.
    pub fn record_lora_adapter_promoted(&self, delta: u64) {
        self.lora_adapters_promoted
            .fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `evolution_candidates_promoted_total` by `delta`.
    pub fn record_candidate_promoted(&self, delta: u64) {
        self.candidates_promoted.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments `evolution_gate_denials_total` by `delta`.
    pub fn record_gate_denial(&self, delta: u64) {
        self.gate_denials.fetch_add(delta, Ordering::Relaxed);
    }

    /// Captures a relaxed atomic snapshot of all four counters.
    pub fn snapshot(&self) -> EvolutionTelemetrySnapshot {
        EvolutionTelemetrySnapshot {
            lora_jobs_submitted_total: self.lora_jobs_submitted.load(Ordering::Relaxed),
            lora_adapters_promoted_total: self.lora_adapters_promoted.load(Ordering::Relaxed),
            evolution_candidates_promoted_total: self.candidates_promoted.load(Ordering::Relaxed),
            evolution_gate_denials_total: self.gate_denials.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evolution_counters_accumulate_and_roundtrip_json() -> Result<(), Box<dyn std::error::Error>>
    {
        let c = EvolutionTelemetryCounters::new();
        assert_eq!(c.snapshot(), EvolutionTelemetrySnapshot::default());
        c.record_lora_job_submitted(2);
        c.record_lora_adapter_promoted(1);
        c.record_candidate_promoted(3);
        c.record_gate_denial(4);
        let snap = c.snapshot();
        assert_eq!(snap.lora_jobs_submitted_total, 2);
        assert_eq!(snap.lora_adapters_promoted_total, 1);
        assert_eq!(snap.evolution_candidates_promoted_total, 3);
        assert_eq!(snap.evolution_gate_denials_total, 4);

        let json = serde_json::to_string(&snap)?;
        let decoded: EvolutionTelemetrySnapshot = serde_json::from_str(&json)?;
        assert_eq!(decoded, snap);
        assert!(serde_json::from_str::<EvolutionTelemetrySnapshot>(r#"{"extra":1}"#).is_err());
        Ok(())
    }
}
