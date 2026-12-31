//! Deterministic counterfactual snapshot diff builder for `RFC-C2` runtime twins.

use crate::VerifyError;
use srx_proto::{
    EvidenceRef, EvidenceRefKind, EvidenceRefStatus, TwinDiffVerdict, is_invisible_or_control,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_OBSERVED_KEYS: usize = 1024;
const MAX_OBSERVED_KEY_BYTES: usize = 256;
const MAX_OBSERVED_VAL_BYTES: usize = 1024;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_observed_map(map: &BTreeMap<String, String>, label: &str) -> Result<(), VerifyError> {
    if map.len() > MAX_OBSERVED_KEYS {
        return Err(VerifyError::InvalidInput(format!(
            "{label} observed_keys count {} exceeds max {MAX_OBSERVED_KEYS}",
            map.len()
        )));
    }
    for (k, v) in map {
        if k.is_empty() || k.len() > MAX_OBSERVED_KEY_BYTES {
            return Err(VerifyError::InvalidInput(format!(
                "{label} observed key length must be 1..={MAX_OBSERVED_KEY_BYTES} bytes"
            )));
        }
        if v.len() > MAX_OBSERVED_VAL_BYTES {
            return Err(VerifyError::InvalidInput(format!(
                "{label} observed value length exceeds {MAX_OBSERVED_VAL_BYTES} bytes"
            )));
        }
        if k.chars().any(is_invisible_or_control) || v.chars().any(is_invisible_or_control) {
            return Err(VerifyError::InvalidInput(format!(
                "{label} observed_keys contains forbidden control or invisible characters"
            )));
        }
    }
    Ok(())
}

/// Summarized outcome of one runtime twin run for a fixed scrubbed `OTLP` skeleton.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinSnapshotSummary {
    pub skeleton_blake3: [u8; 32],
    pub state_digest: [u8; 32],
    pub reproduced_failure: bool,
    pub infra_diverged: bool,
    pub observed_keys: BTreeMap<String, String>,
}

/// Result produced by [`build_twin_snapshot_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinSnapshotDiffReport {
    pub verdict: TwinDiffVerdict,
    pub counterfactual_diff_digest: [u8; 32],
    pub proof_decayed: bool,
    pub changed_keys: Vec<String>,
    pub evidence_ref: EvidenceRef,
}

/// Compares base and candidate runtime twin snapshots for one scrubbed `OTLP` skeleton.
///
/// Any host, hypervisor, or driver failure (`infra_diverged == true`) classifies strictly as
/// [`TwinDiffVerdict::TwinInfraDiverged`] and [`EvidenceRefStatus::Incomplete`] — never `FixedGreen`.
pub fn build_twin_snapshot_diff(
    base: &TwinSnapshotSummary,
    candidate: &TwinSnapshotSummary,
) -> Result<TwinSnapshotDiffReport, VerifyError> {
    if base.skeleton_blake3 == [0u8; 32] || candidate.skeleton_blake3 == [0u8; 32] {
        return Err(VerifyError::InvalidInput(
            "twin skeleton_blake3 must be non-zero".to_owned(),
        ));
    }
    if !ct_eq_32(&base.skeleton_blake3, &candidate.skeleton_blake3) {
        return Err(VerifyError::InvalidInput(
            "base and candidate twin skeleton_blake3 digests must match".to_owned(),
        ));
    }
    if !base.infra_diverged
        && !candidate.infra_diverged
        && (base.state_digest == [0u8; 32] || candidate.state_digest == [0u8; 32])
    {
        return Err(VerifyError::InvalidInput(
            "non-diverged twin snapshots require non-zero state_digest".to_owned(),
        ));
    }
    validate_observed_map(&base.observed_keys, "base")?;
    validate_observed_map(&candidate.observed_keys, "candidate")?;

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    for k in base.observed_keys.keys() {
        all_keys.insert(k.as_str());
    }
    for k in candidate.observed_keys.keys() {
        all_keys.insert(k.as_str());
    }
    let mut changed_keys = Vec::new();
    for k in all_keys {
        if base.observed_keys.get(k) != candidate.observed_keys.get(k) {
            changed_keys.push(k.to_owned());
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.twin.diff.v1\0");
    hasher.update(&base.skeleton_blake3);
    hasher.update(&base.state_digest);
    hasher.update(&candidate.state_digest);
    for k in &changed_keys {
        let len_u32 = u32::try_from(k.len())
            .map_err(|_| VerifyError::InvalidInput("observed key length exceeds u32".to_owned()))?;
        hasher.update(&len_u32.to_be_bytes());
        hasher.update(k.as_bytes());
    }
    let counterfactual_diff_digest = *hasher.finalize().as_bytes();

    let (verdict, proof_decayed, status) = if base.infra_diverged || candidate.infra_diverged {
        (
            TwinDiffVerdict::TwinInfraDiverged,
            false,
            EvidenceRefStatus::Incomplete,
        )
    } else if base.reproduced_failure && !candidate.reproduced_failure {
        (
            TwinDiffVerdict::FixedGreen,
            false,
            EvidenceRefStatus::Passed,
        )
    } else if candidate.reproduced_failure {
        (
            TwinDiffVerdict::ReproducedRed,
            false,
            EvidenceRefStatus::CounterexampleFound,
        )
    } else if !ct_eq_32(&base.state_digest, &candidate.state_digest) || !changed_keys.is_empty() {
        (
            TwinDiffVerdict::ProofDecayed,
            true,
            EvidenceRefStatus::Incomplete,
        )
    } else {
        (TwinDiffVerdict::Identical, false, EvidenceRefStatus::Passed)
    };

    let evidence_ref = EvidenceRef {
        kind: EvidenceRefKind::DeterministicWitness,
        blake3_digest: counterfactual_diff_digest,
        producer_tier: 1,
        status,
        counterfactual_diff_digest: Some(counterfactual_diff_digest),
    };

    Ok(TwinSnapshotDiffReport {
        verdict,
        counterfactual_diff_digest,
        proof_decayed,
        changed_keys,
        evidence_ref,
    })
}
