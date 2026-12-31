//! Speculative pre-build draft wire contracts (`RFC-H1B`, `design/speculate.md`).
//!
//! Negotiated via [`crate::EXT_CAP_SPECULATE_V1`] inside `EXT_TAG_CAP_EXT_V2` (`0x0009`).
//! Opcodes occupy `0x0BE0..=0x0BE3` inside the reserved `DREAM` range (`0x0BE0..=0x0BFF`).

use crate::{ProtoError, is_invisible_or_control};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Monotonic `org_policy_state` scope governing speculative drafts (`RFC-H1B`).
pub const SPECULATE_ORG_SCOPE: &str = "speculate:drafts";
/// Maximum number of drafts returned by one `CMD_SPECULATE_DRAFT_LIST` response.
pub const MAX_SPECULATE_DRAFT_LIST: usize = 64;
/// Maximum active compile leases allowed concurrently for speculative drafts.
pub const MAX_SPECULATE_COMPILE_LEASES: usize = 2;
/// Maximum aggregate RAM budget (`12 GiB`) for speculative builds.
pub const MAX_SPECULATE_RAM_MIB: u64 = 12_288;
/// Default cloud spend ceiling (`$0.00`) for speculative pre-builds.
pub const DEFAULT_SPECULATE_CLOUD_CAP_MICRO_USD: u64 = 0;
/// Maximum UTF-8 byte length for bounded string fields in speculative DTOs.
pub const MAX_SPECULATE_TEXT_BYTES: usize = 256;

/// Validates a bounded, control-free, BiDi-free text field in speculative DTOs.
pub fn validate_speculate_text(raw: &str, max_bytes: usize, label: &str) -> Result<(), ProtoError> {
    if raw.trim().is_empty() || raw.len() > max_bytes {
        return Err(ProtoError::Codec(format!(
            "speculate {label} must be 1..={max_bytes} bytes"
        )));
    }
    if raw.chars().any(is_invisible_or_control) {
        return Err(ProtoError::Codec(format!(
            "speculate {label} contains forbidden control or invisible characters"
        )));
    }
    Ok(())
}

/// Lifecycle state of one row in `speculative_prebuilds` (`KERNEL_V24_DDL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpeculateDraftState {
    Queued,
    Building,
    Ready,
    Opened,
    Evicted,
    Failed,
}

impl SpeculateDraftState {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Building => "Building",
            Self::Ready => "Ready",
            Self::Opened => "Opened",
            Self::Evicted => "Evicted",
            Self::Failed => "Failed",
        }
    }

    /// Parses the canonical SQLite `CHECK`-constraint string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Queued" => Ok(Self::Queued),
            "Building" => Ok(Self::Building),
            "Ready" => Ok(Self::Ready),
            "Opened" => Ok(Self::Opened),
            "Evicted" => Ok(Self::Evicted),
            "Failed" => Ok(Self::Failed),
            other => Err(ProtoError::Codec(format!(
                "invalid SpeculateDraftState '{other}'"
            ))),
        }
    }
}

/// Wire representation of one speculative pre-build draft (`RFC-H1B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftRecordV1 {
    pub draft_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub plan_item_id: String,
    pub plan_digest_blake3: [u8; 32],
    pub base_head_oid: Vec<u8>,
    pub worktree_lease_id: Option<[u8; 16]>,
    pub ghost_commit_oid: Option<Vec<u8>>,
    pub state: SpeculateDraftState,
    pub evidence_cas_blake3: Option<[u8; 32]>,
    pub cloud_spend_micro_usd: u64,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub evicted_reason: Option<String>,
}

/// Request payload for `CMD_SPECULATE_DRAFT_LIST` (`0x0BE0`, `Lane::Review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftListReqV1 {
    pub workspace_id: Option<[u8; 16]>,
    pub current_head_oid: Option<Vec<u8>>,
    pub limit: u16,
}

/// Response payload for `CMD_SPECULATE_DRAFT_LIST` (`0x0BE0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftListRespV1 {
    pub drafts: Vec<SpeculateDraftRecordV1>,
    pub frozen: bool,
    pub speculative_evictions_total: u64,
    pub ac_power_skips_total: u64,
}

/// Request payload for `CMD_SPECULATE_DRAFT_OPEN` (`0x0BE1`, `Lane::Serial`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftOpenReqV1 {
    pub draft_id: [u8; 16],
    pub current_head_oid: Vec<u8>,
}

/// Response payload for `CMD_SPECULATE_DRAFT_OPEN` (`0x0BE1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftOpenRespV1 {
    pub draft_id: [u8; 16],
    pub state: SpeculateDraftState,
    pub ghost_commit_oid: Option<Vec<u8>>,
    pub evicted_reason: Option<String>,
}

/// Request payload for `CMD_SPECULATE_DRAFT_DISCARD` (`0x0BE2`, `Lane::Serial`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftDiscardReqV1 {
    pub draft_id: [u8; 16],
    pub reason: Option<String>,
}

/// Response payload for `CMD_SPECULATE_DRAFT_DISCARD` (`0x0BE2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateDraftDiscardRespV1 {
    pub draft_id: [u8; 16],
    pub state: SpeculateDraftState,
    pub cas_unpinned: u32,
}

/// Request payload for `CMD_SPECULATE_FREEZE` (`0x0BE3`, `Lane::Control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateFreezeReqV1 {
    pub freeze: bool,
    pub reason: Option<String>,
}

/// Response payload for `CMD_SPECULATE_FREEZE` (`0x0BE3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateFreezeRespV1 {
    pub scope: String,
    pub frozen: bool,
    pub policy_epoch: u64,
    pub freeze_epoch: u64,
}
