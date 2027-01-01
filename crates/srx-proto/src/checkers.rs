//! `Lane 1` `.wasm` checker lifecycle and symbol-level OCC wire contracts (`RFC-H1C`).
//!
//! Negotiated via [`crate::EXT_CAP_CHECKER_LIB_V1`] inside `EXT_TAG_CAP_EXT_V2` (`0x0009`).
//! Opcodes occupy `0x0DF6..=0x0DF8` inside the `HAVO` tail (`0x0DF6..=0x0DFF`).

use crate::{GraphCompleteness, ProtoError, TrustRank, is_invisible_or_control};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Maximum number of checker stats returned by one `CMD_CHECKER_LIB_LIST` response.
pub const MAX_CHECKER_LIB_LIST: usize = 128;
/// Maximum number of active leases returned by one `CMD_SYMBOL_LEASE_STATUS` response.
pub const MAX_SYMBOL_LEASE_LIST: usize = 128;
/// Maximum UTF-8 byte length for bounded string fields in checker DTOs.
pub const MAX_CHECKER_TEXT_BYTES: usize = 256;
/// Hard OCC retry cap, strictly below `P-09` `AttemptCap = 3`.
pub const MAX_OCC_RETRY_COUNT: u8 = 2;
/// Minimum leaf conflicts required inside one rolling window before OCC activates (`OQ-H1C-3`).
pub const MIN_OCC_LEAF_CONFLICTS: u64 = 3;
/// Rolling merge window used to gate contention-driven OCC (`OQ-H1C-3`).
pub const OCC_MERGE_WINDOW: u64 = 100;
/// Minimum runs for the first integer false-positive quarantine threshold (`OQ-H1C-1`).
pub const CHECKER_QUARANTINE_MIN_RUNS: u64 = 20;
/// False positives inside `>= 20` runs triggering auto-quarantine (`OQ-H1C-1`).
pub const CHECKER_QUARANTINE_MIN_FPS: u64 = 3;
/// Minimum runs for the `5%` integer false-positive quarantine threshold (`OQ-H1C-1`).
pub const CHECKER_QUARANTINE_RATIO_MIN_RUNS: u64 = 40;

/// Validates a bounded, trimmed, control-free, BiDi-free text field in checker DTOs.
pub fn validate_checker_text(raw: &str, max_bytes: usize, label: &str) -> Result<(), ProtoError> {
    if raw.trim().is_empty() || raw.trim() != raw || raw.len() > max_bytes {
        return Err(ProtoError::Codec(format!(
            "checker {label} must be trimmed and 1..={max_bytes} bytes"
        )));
    }
    if raw.chars().any(is_invisible_or_control) {
        return Err(ProtoError::Codec(format!(
            "checker {label} contains forbidden control or invisible characters"
        )));
    }
    Ok(())
}

/// Evaluates whether a checker's false-positive count crosses the integer quarantine bar (`OQ-H1C-1`).
///
/// Uses integer arithmetic only: `(runs >= 20 && fps >= 3) || (runs >= 40 && fps * 20 >= runs)`.
pub const fn should_quarantine_checker(runs_total: u64, false_positives_total: u64) -> bool {
    (runs_total >= CHECKER_QUARANTINE_MIN_RUNS
        && false_positives_total >= CHECKER_QUARANTINE_MIN_FPS)
        || (runs_total >= CHECKER_QUARANTINE_RATIO_MIN_RUNS
            && false_positives_total.saturating_mul(20) >= runs_total)
}

/// Lifecycle state of one row in `checker_library_stats` (`KERNEL_V25_DDL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckerLifecycleState {
    Draft,
    Active,
    Quarantined,
    Retired,
}

impl CheckerLifecycleState {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Active => "Active",
            Self::Quarantined => "Quarantined",
            Self::Retired => "Retired",
        }
    }

    /// Parses the canonical SQLite `CHECK`-constraint string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Draft" => Ok(Self::Draft),
            "Active" => Ok(Self::Active),
            "Quarantined" => Ok(Self::Quarantined),
            "Retired" => Ok(Self::Retired),
            other => Err(ProtoError::Codec(format!(
                "invalid CheckerLifecycleState '{other}'"
            ))),
        }
    }
}

/// Mutation operation requested on `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckerMutateOp {
    Promote,
    Quarantine,
    Restore,
    Retire,
}

impl CheckerMutateOp {
    /// Returns the canonical Cedar `context.checkerOp` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Promote => "Promote",
            Self::Quarantine => "Quarantine",
            Self::Restore => "Restore",
            Self::Retire => "Retire",
        }
    }

    /// Parses a mutation operation string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Promote" => Ok(Self::Promote),
            "Quarantine" => Ok(Self::Quarantine),
            "Restore" => Ok(Self::Restore),
            "Retire" => Ok(Self::Retire),
            other => Err(ProtoError::Codec(format!(
                "invalid CheckerMutateOp '{other}'"
            ))),
        }
    }
}

/// Wire representation of one `checker_library_stats` record (`KERNEL_V25_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerLibraryStatV1 {
    pub checker_id: String,
    pub wasm_blake3: [u8; 32],
    pub liveness_receipt_blake3: [u8; 32],
    pub retired_approval_blake3: Option<[u8; 32]>,
    pub state: CheckerLifecycleState,
    pub runs_total: u64,
    pub catches_total: u64,
    pub false_positives_total: u64,
    pub p95_ms: u64,
    pub updated_ns: i64,
}

/// Request payload for `CMD_CHECKER_LIB_LIST` (`0x0DF6`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerLibListReqV1 {
    pub state_filter: Option<CheckerLifecycleState>,
    pub limit: Option<u32>,
}

/// Response payload for `CMD_CHECKER_LIB_LIST` (`0x0DF6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerLibListRespV1 {
    pub items: Vec<CheckerLibraryStatV1>,
    pub quarantined_count: u64,
    pub pruned_total: u64,
}

/// Request payload for `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerMutateReqV1 {
    pub op: CheckerMutateOp,
    pub checker_id: String,
    pub wasm_blake3: Option<[u8; 32]>,
    pub liveness_receipt_blake3: Option<[u8; 32]>,
    pub retired_approval_blake3: Option<[u8; 32]>,
    pub source_trust_rank: Option<TrustRank>,
    pub session_tainted: bool,
    pub liveness_clean_passed: bool,
    pub liveness_planted_caught: bool,
    pub reason: Option<String>,
}

/// Response payload for `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerMutateRespV1 {
    pub stat: CheckerLibraryStatV1,
    pub walkthrough_required: bool,
    pub audit_event_seq: u64,
}

/// Wire representation of one `symbol_edit_leases` row (`KERNEL_V25_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolEditLeaseV1 {
    pub lease_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub symbol_id: String,
    pub file_path: String,
    pub owner_session_id: [u8; 16],
    pub graph_completeness: GraphCompleteness,
    pub retry_count: u8,
    pub expires_ns: i64,
}

/// Request payload for `CMD_SYMBOL_LEASE_STATUS` (`0x0DF8`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolLeaseStatusReqV1 {
    pub workspace_id: Option<[u8; 16]>,
    pub limit: Option<u32>,
}

/// Response payload for `CMD_SYMBOL_LEASE_STATUS` (`0x0DF8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolLeaseStatusRespV1 {
    pub occ_enabled: bool,
    pub leaf_conflicts_in_window: u64,
    pub merges_in_window: u64,
    pub graph_completeness: GraphCompleteness,
    pub partial_index_badge: bool,
    pub tier2_fallback_count: u64,
    pub leases: Vec<SymbolEditLeaseV1>,
}
