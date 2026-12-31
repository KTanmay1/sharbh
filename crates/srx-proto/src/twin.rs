//! Stateful runtime twin wire contracts (`RFC-C2`, `design/twin.md`).
//!
//! Negotiated via [`crate::EXT_CAP_TWIN_V1`] inside `EXT_TAG_CAP_EXT_V2` (`0x0009`).
//! Opcodes occupy `0x0D99..=0x0D9C` inside `MANDRH_RANGE` (`0x0D9D..=0x0D9F` reserved).

use crate::{EgressTier, ProtoError, is_invisible_or_control};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Maximum serialized byte size of a distilled scrubbed `OTLP` skeleton (`4 KiB`).
pub const MAX_TWIN_SKELETON_BYTES: usize = 4 * 1024;
/// Hard per-twin memory ceiling on `16 GiB` laptop profiles (`1.5 GiB`).
pub const MAX_TWIN_MEMORY_MIB: u32 = 1_536;
/// Maximum concurrent active VM twins permitted on `16 GiB` laptop profiles.
pub const MAX_CONCURRENT_LAPTOP_TWINS: usize = 1;
/// Graceful teardown timeout in seconds before `SIGKILL` escalation.
pub const TWIN_TEARDOWN_GRACEFUL_SECS: u64 = 5;
/// Maximum argv entries accepted in one twin replay step.
pub const MAX_TWIN_STEP_ARGS: usize = 32;
/// Maximum UTF-8 byte length for bounded twin string metadata fields.
pub const MAX_TWIN_FIELD_BYTES: usize = 256;
/// Maximum changed keys reported inside one twin snapshot diff response.
pub const MAX_TWIN_DIFF_ENTRIES: usize = 128;
/// Absolute virtual path prefix stored inside `worktree_leases.worktree_path` for active twins.
pub const RUNTIME_TWIN_LEASE_PREFIX: &str = "/runtime-twin/";

fn validate_twin_text(raw: &str, max_bytes: usize, label: &str) -> Result<(), ProtoError> {
    if raw.trim().is_empty() || raw.len() > max_bytes {
        return Err(ProtoError::Codec(format!(
            "twin {label} must be 1..={max_bytes} bytes"
        )));
    }
    if raw.chars().any(is_invisible_or_control) {
        return Err(ProtoError::Codec(format!(
            "twin {label} contains forbidden control or invisible characters"
        )));
    }
    Ok(())
}

/// Runtime backend selection for stateful twin execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TwinBackendKind {
    Auto,
    Mandrh,
    Tier1MicroVm,
}

impl TwinBackendKind {
    /// Returns the canonical Cedar and audit string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Mandrh => "Mandrh",
            Self::Tier1MicroVm => "Tier1MicroVm",
        }
    }
}

/// Lifecycle state reported for one runtime twin handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TwinLifecycleState {
    Active,
    Stopped,
    InfraDiverged,
}

impl TwinLifecycleState {
    /// Returns the canonical engine label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Stopped => "Stopped",
            Self::InfraDiverged => "InfraDiverged",
        }
    }

    /// Returns the default Developer Vocabulary label.
    pub const fn dev_label(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Stopped => "stopped",
            Self::InfraDiverged => "infra diverged",
        }
    }
}

/// Verdict emitted when comparing base and candidate runtime twin snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TwinDiffVerdict {
    Identical,
    ReproducedRed,
    FixedGreen,
    ProofDecayed,
    TwinInfraDiverged,
}

impl TwinDiffVerdict {
    /// Returns the canonical engine label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identical => "Identical",
            Self::ReproducedRed => "ReproducedRed",
            Self::FixedGreen => "FixedGreen",
            Self::ProofDecayed => "ProofDecayed",
            Self::TwinInfraDiverged => "TwinInfraDiverged",
        }
    }

    /// Returns the default Developer Vocabulary label.
    pub const fn dev_label(self) -> &'static str {
        match self {
            Self::Identical => "identical",
            Self::ReproducedRed => "reproduced failure",
            Self::FixedGreen => "verified fixed",
            Self::ProofDecayed => "assumption changed",
            Self::TwinInfraDiverged => "infra diverged",
        }
    }
}

/// Request DTO for `CMD_MN_TWIN_SPAWN` (`0x0D99`, `Lane::Sandbox`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinSpawnReq {
    pub repro_id: [u8; 16],
    pub skeleton_blake3: [u8; 32],
    pub skeleton_json: Option<String>,
    pub backend: TwinBackendKind,
    pub memory_mib: u32,
    pub egress_tier: EgressTier,
    pub repo_id: String,
    pub base_oid: String,
}

impl TwinSpawnReq {
    /// Validates bounds, non-zero digest, `AirgapLocal` ceiling, and memory limit.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.repro_id == [0u8; 16] {
            return Err(ProtoError::Codec(
                "twin repro_id must be non-zero".to_string(),
            ));
        }
        if self.skeleton_blake3 == [0u8; 32] {
            return Err(ProtoError::Codec(
                "twin skeleton_blake3 must be non-zero".to_string(),
            ));
        }
        if let Some(skel) = &self.skeleton_json {
            if skel.is_empty() || skel.len() > MAX_TWIN_SKELETON_BYTES {
                return Err(ProtoError::Codec(format!(
                    "twin skeleton_json must be 1..={MAX_TWIN_SKELETON_BYTES} bytes"
                )));
            }
            if skel.chars().any(is_invisible_or_control) {
                return Err(ProtoError::Codec(
                    "twin skeleton_json contains forbidden control or invisible characters"
                        .to_string(),
                ));
            }
        }
        if self.memory_mib == 0 || self.memory_mib > MAX_TWIN_MEMORY_MIB {
            return Err(ProtoError::Codec(format!(
                "twin memory_mib {} must be 1..={MAX_TWIN_MEMORY_MIB}",
                self.memory_mib
            )));
        }
        validate_twin_text(&self.repo_id, MAX_TWIN_FIELD_BYTES, "repo_id")?;
        validate_twin_text(&self.base_oid, MAX_TWIN_FIELD_BYTES, "base_oid")?;
        Ok(())
    }
}

/// Response DTO for `CMD_MN_TWIN_SPAWN` (`0x0D99`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinSpawnResp {
    pub twin_id: [u8; 16],
    pub backend_used: TwinBackendKind,
    pub vm_gen_id: [u8; 16],
    pub prng_reseeded: bool,
    pub memory_mib: u32,
    pub lease_id: [u8; 16],
    pub skeleton_blake3: [u8; 32],
}

/// Request DTO for `CMD_MN_TWIN_REPLAY_STEP` (`0x0D9A`, `Lane::Sandbox`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinReplayStepReq {
    pub twin_id: [u8; 16],
    pub step_seq: u64,
    pub command: String,
    pub args: Vec<String>,
    pub timeout_ms: u32,
}

impl TwinReplayStepReq {
    /// Validates twin handle, bounded command/args, and timeout.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.twin_id == [0u8; 16] {
            return Err(ProtoError::Codec("twin_id must be non-zero".to_string()));
        }
        validate_twin_text(&self.command, MAX_TWIN_FIELD_BYTES, "command")?;
        if self.args.len() > MAX_TWIN_STEP_ARGS {
            return Err(ProtoError::Codec(format!(
                "twin step args count {} exceeds max {MAX_TWIN_STEP_ARGS}",
                self.args.len()
            )));
        }
        for arg in &self.args {
            if arg.len() > MAX_TWIN_FIELD_BYTES || arg.chars().any(is_invisible_or_control) {
                return Err(ProtoError::Codec(
                    "twin step arg failed bounds or control-char check".to_string(),
                ));
            }
        }
        if self.timeout_ms == 0 || self.timeout_ms > 300_000 {
            return Err(ProtoError::Codec(
                "twin timeout_ms must be 1..=300000".to_string(),
            ));
        }
        Ok(())
    }
}

/// Response DTO for `CMD_MN_TWIN_REPLAY_STEP` (`0x0D9A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinReplayStepResp {
    pub twin_id: [u8; 16],
    pub step_seq: u64,
    pub exit_code: i32,
    pub state_digest: [u8; 32],
    pub infra_diverged: bool,
    pub detail: String,
}

/// Request DTO for `CMD_MN_TWIN_SNAPSHOT_DIFF` (`0x0D9B`, `Lane::Review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinSnapshotDiffReq {
    pub base_twin_id: [u8; 16],
    pub candidate_twin_id: [u8; 16],
    pub repro_id: Option<[u8; 16]>,
    pub skeleton_blake3: [u8; 32],
}

impl TwinSnapshotDiffReq {
    /// Validates twin handles and skeleton digest.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.base_twin_id == [0u8; 16] || self.candidate_twin_id == [0u8; 16] {
            return Err(ProtoError::Codec(
                "base_twin_id and candidate_twin_id must be non-zero".to_string(),
            ));
        }
        if self.skeleton_blake3 == [0u8; 32] {
            return Err(ProtoError::Codec(
                "twin skeleton_blake3 must be non-zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// Response DTO for `CMD_MN_TWIN_SNAPSHOT_DIFF` (`0x0D9B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinSnapshotDiffResp {
    pub verdict: TwinDiffVerdict,
    pub counterfactual_diff_digest: [u8; 32],
    pub base_digest: [u8; 32],
    pub candidate_digest: [u8; 32],
    pub proof_decayed: bool,
    pub changed_keys: Vec<String>,
    pub detail: String,
}

/// Request DTO for `CMD_MN_TWIN_TEARDOWN` (`0x0D9C`, `Lane::Control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinTeardownReq {
    pub twin_id: [u8; 16],
    pub reason: String,
    pub force_sigkill: bool,
}

impl TwinTeardownReq {
    /// Validates non-zero twin handle and clean bounded reason text.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.twin_id == [0u8; 16] {
            return Err(ProtoError::Codec("twin_id must be non-zero".to_string()));
        }
        validate_twin_text(&self.reason, MAX_TWIN_FIELD_BYTES, "reason")?;
        Ok(())
    }
}

/// Response DTO for `CMD_MN_TWIN_TEARDOWN` (`0x0D9C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinTeardownResp {
    pub twin_id: [u8; 16],
    pub released_lease: bool,
    pub unpinned_cas: u32,
    pub terminated_state: TwinLifecycleState,
}

/// Read-only status summary rendered across CLI, TUI, Desktop, Web, Mobile, and TV surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinStatusEntry {
    pub twin_id: [u8; 16],
    pub repro_id: [u8; 16],
    pub backend: TwinBackendKind,
    pub state: TwinLifecycleState,
    pub memory_mib: u32,
    pub elapsed_ms: u64,
    pub skeleton_blake3: [u8; 32],
}
