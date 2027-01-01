//! Verified off-box LoRA adapter mount guard (`RFC-H3`, `P-13`).

use crate::types::LlmError;
use srx_proto::{LoraAdapterRecordV1, LoraAdapterState, MIN_LORA_EVAL_PASS3_DELTA_BP};

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Proof-carrying descriptor for a LoRA adapter cleared for local inference mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLoraMount {
    pub adapter_id: [u8; 16],
    pub base_model_sha256: [u8; 32],
    pub weights_blake3: [u8; 32],
    pub declassification_receipt_blake3: [u8; 32],
    pub eval_pass3_delta_bp: i32,
}

/// Fails closed unless the adapter is unfrozen, `Promoted`, canary-clean, `>= +5 pp`,
/// backed by a non-zero declassification receipt and weights digest, and bound to
/// `expected_base_model_sha256` using constant-time comparison.
pub fn verify_lora_adapter_mount(
    adapter: &LoraAdapterRecordV1,
    expected_base_model_sha256: &[u8; 32],
    evolution_frozen: bool,
) -> Result<VerifiedLoraMount, LlmError> {
    if evolution_frozen {
        return Err(LlmError::RouteAttestationInvalid {
            detail: "evolution scope is frozen; LoRA mount denied".to_owned(),
        });
    }
    if adapter.state != LoraAdapterState::Promoted {
        return Err(LlmError::RouteAttestationInvalid {
            detail: format!("LoRA adapter state {:?} is not Promoted", adapter.state),
        });
    }
    if !adapter.canary_pass {
        return Err(LlmError::RouteAttestationInvalid {
            detail: "LoRA adapter failed canary extraction gate".to_owned(),
        });
    }
    if adapter.eval_pass3_delta_bp < MIN_LORA_EVAL_PASS3_DELTA_BP {
        return Err(LlmError::RouteAttestationInvalid {
            detail: format!(
                "LoRA eval pass^3 delta {} bp < required {MIN_LORA_EVAL_PASS3_DELTA_BP} bp",
                adapter.eval_pass3_delta_bp
            ),
        });
    }
    if adapter.weights_blake3 == [0u8; 32] {
        return Err(LlmError::RouteAttestationInvalid {
            detail: "LoRA weights_blake3 must be non-zero".to_owned(),
        });
    }
    let receipt = adapter
        .declassification_receipt_blake3
        .filter(|d| *d != [0u8; 32])
        .ok_or_else(|| LlmError::RouteAttestationInvalid {
            detail: "LoRA adapter missing non-zero declassification_receipt_blake3".to_owned(),
        })?;
    if !ct_eq_32(&adapter.base_model_sha256, expected_base_model_sha256) {
        return Err(LlmError::WeightDigestMismatch {
            expected: "expected_base_model_sha256".to_owned(),
            actual: "adapter.base_model_sha256".to_owned(),
        });
    }
    Ok(VerifiedLoraMount {
        adapter_id: adapter.adapter_id,
        base_model_sha256: adapter.base_model_sha256,
        weights_blake3: adapter.weights_blake3,
        declassification_receipt_blake3: receipt,
        eval_pass3_delta_bp: adapter.eval_pass3_delta_bp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn promoted_adapter() -> LoraAdapterRecordV1 {
        LoraAdapterRecordV1 {
            adapter_id: [0x11; 16],
            workspace_id: [0x22; 16],
            base_model_sha256: [0x33; 32],
            weights_blake3: [0x44; 32],
            training_manifest_blake3: [0x55; 32],
            declassification_receipt_blake3: Some([0x66; 32]),
            min_host_vram_gib: 64,
            canary_pass: true,
            eval_pass3_delta_bp: 500,
            state: LoraAdapterState::Promoted,
            created_ns: 1_000,
        }
    }

    #[test]
    fn mount_accepts_promoted_and_rejects_every_failed_gate() {
        let ok = promoted_adapter();
        assert!(verify_lora_adapter_mount(&ok, &[0x33; 32], false).is_ok());

        // Frozen.
        assert!(verify_lora_adapter_mount(&ok, &[0x33; 32], true).is_err());

        // Non-promoted state.
        let mut s = ok.clone();
        s.state = LoraAdapterState::EvalPassed;
        assert!(verify_lora_adapter_mount(&s, &[0x33; 32], false).is_err());

        // Canary fail.
        let mut c = ok.clone();
        c.canary_pass = false;
        assert!(verify_lora_adapter_mount(&c, &[0x33; 32], false).is_err());

        // Insufficient pass^3 delta.
        let mut d = ok.clone();
        d.eval_pass3_delta_bp = 499;
        assert!(verify_lora_adapter_mount(&d, &[0x33; 32], false).is_err());

        // Missing or zero declassification receipt.
        let mut r = ok.clone();
        r.declassification_receipt_blake3 = None;
        assert!(verify_lora_adapter_mount(&r, &[0x33; 32], false).is_err());
        r.declassification_receipt_blake3 = Some([0u8; 32]);
        assert!(verify_lora_adapter_mount(&r, &[0x33; 32], false).is_err());

        // Zero weights digest.
        let mut w = ok.clone();
        w.weights_blake3 = [0u8; 32];
        assert!(verify_lora_adapter_mount(&w, &[0x33; 32], false).is_err());

        // Mismatched base model hash.
        assert!(verify_lora_adapter_mount(&ok, &[0x99; 32], false).is_err());
    }
}
