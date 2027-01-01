//! Off-box GPU LoRA adaptation, value ranking, and non-widening evolution contracts (`RFC-H3`).
//!
//! Negotiated via [`crate::EXT_CAP_EVOLUTION_V1`] inside `EXT_TAG_CAP_EXT_V2` (`0x0009`).
//! Opcodes occupy `0x0BE4..=0x0BE9` inside the reserved `DREAM` range (`0x0BE0..=0x0BFF`).

use crate::{ProtoError, TrustRank, is_invisible_or_control};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Monotonic `org_policy_state` scope governing self-improvement jobs and adapters (`RFC-H3`).
pub const EVOLUTION_ORG_SCOPE: &str = "evolution:global";
/// Minimum off-box GPU host VRAM (`GiB`) required for LoRA training (`P-13`).
pub const MIN_LORA_HOST_VRAM_GIB: u32 = 64;
/// Minimum blind `srx-oracle` `pass^3` delta (`+5 pp` = `500` bp) required to promote a LoRA adapter.
pub const MIN_LORA_EVAL_PASS3_DELTA_BP: i32 = 500;
/// Minimum synthetic canary secrets tested per nightly LoRA run (`OQ-H3-2`).
pub const MIN_LORA_CANARY_CORPUS_SIZE: u32 = 64;
/// Number of superseded LoRA adapter generations retained in off-box CAS (`OQ-H3-3`).
pub const LORA_ROLLBACK_RETENTION_GENERATIONS: u32 = 2;
/// Maximum number of adapters or candidates returned in one list RPC.
pub const MAX_EVOLUTION_LIST: usize = 128;
/// Maximum UTF-8 byte length for bounded string fields in evolution DTOs.
pub const MAX_EVOLUTION_TEXT_BYTES: usize = 256;
/// Hard spend multiplier cap (`2x` single-shot) for guided branch search (`SearchUsdCap`).
pub const MAX_SEARCH_BUDGET_MULTIPLIER: u64 = 2;

/// Validates a bounded, trimmed, control-free, BiDi-free text field in evolution DTOs.
pub fn validate_evolution_text(raw: &str, max_bytes: usize, label: &str) -> Result<(), ProtoError> {
    if raw.trim().is_empty() || raw.trim() != raw || raw.len() > max_bytes {
        return Err(ProtoError::Codec(format!(
            "evolution {label} must be trimmed and 1..={max_bytes} bytes"
        )));
    }
    if raw.chars().any(is_invisible_or_control) {
        return Err(ProtoError::Codec(format!(
            "evolution {label} contains forbidden control or invisible characters"
        )));
    }
    Ok(())
}

/// Lifecycle state of one row in `lora_adapters` (`KERNEL_V27_DDL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LoraAdapterState {
    Queued,
    Trained,
    EvalPassed,
    Promoted,
    Frozen,
    Retired,
}

impl LoraAdapterState {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Trained => "Trained",
            Self::EvalPassed => "EvalPassed",
            Self::Promoted => "Promoted",
            Self::Frozen => "Frozen",
            Self::Retired => "Retired",
        }
    }

    /// Parses the canonical SQLite `CHECK`-constraint string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Queued" => Ok(Self::Queued),
            "Trained" => Ok(Self::Trained),
            "EvalPassed" => Ok(Self::EvalPassed),
            "Promoted" => Ok(Self::Promoted),
            "Frozen" => Ok(Self::Frozen),
            "Retired" => Ok(Self::Retired),
            other => Err(ProtoError::Codec(format!(
                "invalid LoraAdapterState '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of one row in `evolution_candidates` (`KERNEL_V27_DDL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvolutionCandidateState {
    Draft,
    Verified,
    Promoted,
    Frozen,
    Rejected,
}

impl EvolutionCandidateState {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Verified => "Verified",
            Self::Promoted => "Promoted",
            Self::Frozen => "Frozen",
            Self::Rejected => "Rejected",
        }
    }

    /// Parses the canonical SQLite `CHECK`-constraint string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Draft" => Ok(Self::Draft),
            "Verified" => Ok(Self::Verified),
            "Promoted" => Ok(Self::Promoted),
            "Frozen" => Ok(Self::Frozen),
            "Rejected" => Ok(Self::Rejected),
            other => Err(ProtoError::Codec(format!(
                "invalid EvolutionCandidateState '{other}'"
            ))),
        }
    }
}

/// Authenticated off-box weight transfer transport (`OQ-H3-1`).
///
/// `SelfHostedIrohRelay` is explicitly disallowed for `100-500 MiB` adapter weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LoraWeightTransport {
    MtlsArtifactStore,
    OciRegistry,
    SelfHostedIrohRelay,
}

impl LoraWeightTransport {
    /// Returns `true` when this transport may carry off-box LoRA adapter weights.
    pub const fn is_allowed_for_weights(self) -> bool {
        matches!(self, Self::MtlsArtifactStore | Self::OciRegistry)
    }
}

/// Specification submitted on `CMD_LORA_JOB_SUBMIT` (`0x0BE4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraJobSpecV1 {
    pub adapter_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub base_model_sha256: [u8; 32],
    pub weights_blake3: [u8; 32],
    pub training_manifest_blake3: [u8; 32],
    pub min_host_vram_gib: u32,
    pub source_min_trust_rank: TrustRank,
    pub airgap_local: bool,
    pub transport: LoraWeightTransport,
    pub reason: Option<String>,
}

/// Wire representation of one `lora_adapters` row (`KERNEL_V27_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraAdapterRecordV1 {
    pub adapter_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub base_model_sha256: [u8; 32],
    pub weights_blake3: [u8; 32],
    pub training_manifest_blake3: [u8; 32],
    pub declassification_receipt_blake3: Option<[u8; 32]>,
    pub min_host_vram_gib: u32,
    pub canary_pass: bool,
    pub eval_pass3_delta_bp: i32,
    pub state: LoraAdapterState,
    pub created_ns: i64,
}

/// Response payload for `CMD_LORA_JOB_SUBMIT` (`0x0BE4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraJobSubmitRespV1 {
    pub adapter: LoraAdapterRecordV1,
    pub audit_event_seq: u64,
}

/// Request payload for `CMD_LORA_ADAPTER_LIST` (`0x0BE5`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraAdapterListReqV1 {
    pub workspace_id: Option<[u8; 16]>,
    pub state_filter: Option<LoraAdapterState>,
    pub limit: Option<u32>,
}

/// Response payload for `CMD_LORA_ADAPTER_LIST` (`0x0BE5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraAdapterListRespV1 {
    pub items: Vec<LoraAdapterRecordV1>,
    pub frozen: bool,
    pub total_count: u64,
}

/// Request payload for `CMD_LORA_ADAPTER_PROMOTE` (`0x0BE6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraAdapterPromoteReqV1 {
    pub adapter_id: [u8; 16],
    pub declassification_receipt_blake3: [u8; 32],
    pub canaries_tested: u32,
    pub leaks_found: u32,
    pub eval_pass3_delta_bp: i32,
    pub reason: Option<String>,
}

/// Response payload for `CMD_LORA_ADAPTER_PROMOTE` (`0x0BE6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraAdapterPromoteRespV1 {
    pub adapter: LoraAdapterRecordV1,
    pub audit_event_seq: u64,
}

/// Wire representation of one `evolution_candidates` row (`KERNEL_V27_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionCandidateV1 {
    pub candidate_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub cedar_non_widening_proof_blake3: [u8; 32],
    pub source_min_trust_rank: u8,
    pub zone01_hash_sha256: [u8; 32],
    pub eval_pass3_bp: u16,
    pub usd_per_outcome_micro: u64,
    pub state: EvolutionCandidateState,
    pub created_ns: i64,
}

/// Request payload for `CMD_EVOLUTION_CANDIDATE_LIST` (`0x0BE7`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionCandidateListReqV1 {
    pub workspace_id: Option<[u8; 16]>,
    pub state_filter: Option<EvolutionCandidateState>,
    pub limit: Option<u32>,
}

/// Response payload for `CMD_EVOLUTION_CANDIDATE_LIST` (`0x0BE7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionCandidateListRespV1 {
    pub items: Vec<EvolutionCandidateV1>,
    pub frozen: bool,
}

/// Request payload for `CMD_EVOLUTION_CANDIDATE_PROMOTE` (`0x0BE8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionCandidatePromoteReqV1 {
    pub candidate_id: [u8; 16],
    pub expected_zone01_hash_sha256: [u8; 32],
    pub has_cedar_smt_proof: bool,
    pub reason: Option<String>,
}

/// Response payload for `CMD_EVOLUTION_CANDIDATE_PROMOTE` (`0x0BE8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionCandidatePromoteRespV1 {
    pub candidate: EvolutionCandidateV1,
    pub audit_event_seq: u64,
}

/// Wire representation of one `search_value_budgets` row (`KERNEL_V27_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchValueBudgetV1 {
    pub budget_id: [u8; 16],
    pub run_id: [u8; 16],
    pub single_shot_cap_micro_usd: u64,
    pub search_cap_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub created_ns: i64,
}

/// Request payload for `CMD_EVOLUTION_FREEZE` (`0x0BE9`, `Lane::Control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionFreezeReqV1 {
    pub freeze: bool,
    pub reason: Option<String>,
}

/// Response payload for `CMD_EVOLUTION_FREEZE` (`0x0BE9`, `Lane::Control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionFreezeRespV1 {
    pub frozen: bool,
    pub freeze_epoch: u64,
    pub audit_event_seq: u64,
}
