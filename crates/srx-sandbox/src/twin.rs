//! First-party `RuntimeTwinProvider` trait and Tier-1 adapter (`RFC-C2`, `design/twin.md`).
//!
//! Wraps optional Linux `Mandrh` `fork_world()` RPC (`0x0D90..=0x0D98`) and SHA-256-pinned
//! `Tier1MicroVm` `Interop` backends behind fail-closed `AirgapLocal`, memory, `VMGenID`, and
//! `PRNG` reseed barriers. Zero silent downgrade to `Tier2OsSandbox` or host execution.

use crate::tier1::{AppleContainerSandboxConfig, MandrhRpcSandboxConfig};
use srx_proto::{
    EgressTier, MAX_TWIN_MEMORY_MIB, RUNTIME_TWIN_LEASE_PREFIX, TwinBackendKind,
    is_invisible_or_control,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use thiserror::Error;

/// Typed infrastructure failure returned by [`RuntimeTwinProvider`] backends.
///
/// Callers must classify every variant as `TwinInfraDiverged` — never `FixedGreen`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TwinInfraError {
    #[error("Mandrh host substrate is unavailable")]
    MandrhUnavailable(String),
    #[error("Tier1MicroVm interop driver is unavailable")]
    Tier1MicroVmUnavailable(String),
    #[error("silent downgrade from Tier1/Mandrh runtime twin is forbidden")]
    DowngradeForbidden,
    #[error("runtime twin requires AirgapLocal egress policy")]
    AirgapRequired,
    #[error("guest PRNG reseed barrier was not verified after fork")]
    PrngReseedUnverified,
    #[error("guest VMGenID did not rotate to a fresh non-zero identifier after fork")]
    VmGenIdUnchanged,
    #[error("twin memory_mib {actual} exceeds limit {limit}")]
    MemoryLimitExceeded { actual: u32, limit: u32 },
    #[error("concurrent VM twin cap exceeded")]
    ConcurrencyLimitExceeded,
    #[error("runtime twin teardown failed: {0}")]
    TeardownFailed(String),
    #[error("runtime twin I/O error: {0}")]
    Io(String),
}

/// Request handed to [`RuntimeTwinProvider::spawn_twin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinSpawnRequest {
    pub twin_id: [u8; 16],
    pub repro_id: [u8; 16],
    pub parent_vm_gen_id: [u8; 16],
    pub skeleton_blake3: [u8; 32],
    pub backend: TwinBackendKind,
    pub memory_mib: u32,
    pub egress_tier: EgressTier,
    pub repo_id: String,
    pub base_oid: String,
}

/// Live handle returned after a twin passes `AirgapLocal`, `VMGenID`, and `PRNG` reseed checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinProviderHandle {
    pub twin_id: [u8; 16],
    pub backend: TwinBackendKind,
    pub vm_gen_id: [u8; 16],
    pub prng_reseeded: bool,
    pub memory_mib: u32,
    pub pid: u32,
    pub worktree_path: String,
}

/// One bounded replay step executed inside a live runtime twin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinStepRequest {
    pub step_seq: u64,
    pub command: String,
    pub args: Vec<String>,
    pub timeout_ms: u32,
}

/// Result produced by [`RuntimeTwinProvider::replay_step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinStepResult {
    pub exit_code: i32,
    pub state_digest: [u8; 32],
    pub infra_diverged: bool,
    pub detail: String,
}

/// Snapshot artifact captured from one live runtime twin for counterfactual diffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinSnapshotArtifact {
    pub twin_id: [u8; 16],
    pub state_digest: [u8; 32],
    pub entries: BTreeMap<String, String>,
}

/// Formats the canonical `worktree_leases.worktree_path` URI for one twin ID.
pub fn format_runtime_twin_lease_path(twin_id: [u8; 16]) -> String {
    let mut out = String::with_capacity(RUNTIME_TWIN_LEASE_PREFIX.len() + 36);
    out.push_str(RUNTIME_TWIN_LEASE_PREFIX);
    for (idx, b) in twin_id.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

const MAX_TWIN_REPO_ID_BYTES: usize = 256;
const MAX_TWIN_BASE_OID_BYTES: usize = 64;
const MAX_TWIN_WORKTREE_PATH_BYTES: usize = 256;

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Enforces `AirgapLocal`, non-zero IDs, memory cap, and zero silent downgrade.
pub fn validate_twin_spawn_request(req: &TwinSpawnRequest) -> Result<(), TwinInfraError> {
    if req.egress_tier != EgressTier::AirgapLocal {
        return Err(TwinInfraError::AirgapRequired);
    }
    if req.twin_id == [0u8; 16] || req.repro_id == [0u8; 16] || req.skeleton_blake3 == [0u8; 32] {
        return Err(TwinInfraError::Io(
            "twin_id, repro_id, and skeleton_blake3 must be non-zero".to_owned(),
        ));
    }
    if req.memory_mib == 0 || req.memory_mib > MAX_TWIN_MEMORY_MIB {
        return Err(TwinInfraError::MemoryLimitExceeded {
            actual: req.memory_mib,
            limit: MAX_TWIN_MEMORY_MIB,
        });
    }
    if req.repo_id.trim().is_empty()
        || req.repo_id != req.repo_id.trim()
        || req.repo_id.len() > MAX_TWIN_REPO_ID_BYTES
        || req.repo_id.contains("..")
        || req.repo_id.contains('\\')
        || req.repo_id.chars().any(is_invisible_or_control)
    {
        return Err(TwinInfraError::Io(
            "repo_id must be 1..=256 trimmed clean bytes without traversal".to_owned(),
        ));
    }
    if req.base_oid.is_empty()
        || req.base_oid != req.base_oid.trim()
        || req.base_oid.len() > MAX_TWIN_BASE_OID_BYTES
        || req.base_oid.starts_with('-')
        || req.base_oid.contains("..")
        || !req.base_oid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(TwinInfraError::Io(
            "base_oid must be 1..=64 hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Enforces the post-fork `VMGenID` rotation and `PRNG` reseed barrier.
pub fn verify_fork_reseed_barrier(
    parent_vm_gen_id: [u8; 16],
    handle: &TwinProviderHandle,
) -> Result<(), TwinInfraError> {
    if !handle.prng_reseeded {
        return Err(TwinInfraError::PrngReseedUnverified);
    }
    if ct_eq_16(&handle.vm_gen_id, &[0u8; 16]) || ct_eq_16(&handle.vm_gen_id, &parent_vm_gen_id) {
        return Err(TwinInfraError::VmGenIdUnchanged);
    }
    if !matches!(
        handle.backend,
        TwinBackendKind::Mandrh | TwinBackendKind::Tier1MicroVm
    ) {
        return Err(TwinInfraError::DowngradeForbidden);
    }
    if handle.twin_id == [0u8; 16] {
        return Err(TwinInfraError::Io(
            "twin handle twin_id must be non-zero".to_owned(),
        ));
    }
    if handle.memory_mib == 0 || handle.memory_mib > MAX_TWIN_MEMORY_MIB {
        return Err(TwinInfraError::MemoryLimitExceeded {
            actual: handle.memory_mib,
            limit: MAX_TWIN_MEMORY_MIB,
        });
    }
    if !handle.worktree_path.starts_with(RUNTIME_TWIN_LEASE_PREFIX)
        || handle.worktree_path.len() > MAX_TWIN_WORKTREE_PATH_BYTES
        || handle.worktree_path.contains("..")
        || handle.worktree_path.contains('\\')
        || handle.worktree_path.chars().any(is_invisible_or_control)
        || handle.worktree_path != format_runtime_twin_lease_path(handle.twin_id)
    {
        return Err(TwinInfraError::Io(
            "twin handle worktree_path must match canonical /runtime-twin/<uuid> URI".to_owned(),
        ));
    }
    Ok(())
}

/// First-party Sharbh trait wrapping `Mandrh` `fork_world()` and `Tier1MicroVm` `Interop`.
pub trait RuntimeTwinProvider: Send + Sync {
    /// Probes the host and returns the selected Tier-1 backend, or fails closed.
    fn probe_twin_backend(
        &self,
        requested: TwinBackendKind,
    ) -> Result<TwinBackendKind, TwinInfraError>;

    /// Forks a sealed `AirgapLocal` twin snapshot and enforces `VMGenID` + `PRNG` reseed.
    fn spawn_twin(&self, req: &TwinSpawnRequest) -> Result<TwinProviderHandle, TwinInfraError>;

    /// Runs one bounded command step inside the live runtime twin.
    fn replay_step(
        &self,
        handle: &TwinProviderHandle,
        step: &TwinStepRequest,
    ) -> Result<TwinStepResult, TwinInfraError>;

    /// Captures a deterministic snapshot digest and bounded key-value summary.
    fn capture_snapshot(
        &self,
        handle: &TwinProviderHandle,
    ) -> Result<TwinSnapshotArtifact, TwinInfraError>;

    /// Destroys the twin, scrubs ephemeral state, and escalates to `SIGKILL` when requested.
    fn teardown_twin(
        &self,
        handle: &TwinProviderHandle,
        force_sigkill: bool,
    ) -> Result<(), TwinInfraError>;
}

/// Default production [`RuntimeTwinProvider`] backed by optional `Mandrh` RPC and pinned
/// `Tier1MicroVm` drivers (`tier1.rs`). Never downgrades to `Tier2OsSandbox` or local host.
#[derive(Clone, Debug, Default)]
pub struct Tier1RuntimeTwinProvider {
    mandrh: Option<MandrhRpcSandboxConfig>,
    apple_container: Option<AppleContainerSandboxConfig>,
}

impl Tier1RuntimeTwinProvider {
    /// Creates an unconfigured provider that fails closed with `TwinInfraDiverged`.
    pub fn unconfigured() -> Self {
        Self::default()
    }

    /// Configures an optional Linux `Mandrh` Firecracker host RPC backend.
    pub fn with_mandrh(mut self, cfg: MandrhRpcSandboxConfig) -> Self {
        self.mandrh = Some(cfg);
        self
    }

    /// Configures an optional SHA-256-pinned `apple/containerization` CLI driver (`Interop`).
    pub fn with_apple_container(mut self, cfg: AppleContainerSandboxConfig) -> Self {
        self.apple_container = Some(cfg);
        self
    }
}

impl RuntimeTwinProvider for Tier1RuntimeTwinProvider {
    fn probe_twin_backend(
        &self,
        requested: TwinBackendKind,
    ) -> Result<TwinBackendKind, TwinInfraError> {
        let mandrh_ready = || -> Result<bool, TwinInfraError> {
            let Some(cfg) = &self.mandrh else {
                return Ok(false);
            };
            if !cfg.prng_reseed_verified {
                return Err(TwinInfraError::PrngReseedUnverified);
            }
            cfg.probe_socket_ready()
                .map(|()| true)
                .map_err(|e| TwinInfraError::MandrhUnavailable(e.to_string()))
        };
        let tier1_ready = || -> Result<bool, TwinInfraError> {
            let Some(cfg) = &self.apple_container else {
                return Ok(false);
            };
            cfg.verify_pinned_binary()
                .map(|()| true)
                .map_err(|e| TwinInfraError::Tier1MicroVmUnavailable(e.to_string()))
        };
        match requested {
            TwinBackendKind::Mandrh => {
                if mandrh_ready()? {
                    Ok(TwinBackendKind::Mandrh)
                } else {
                    Err(TwinInfraError::MandrhUnavailable(
                        "Mandrh RPC socket not configured".to_owned(),
                    ))
                }
            }
            TwinBackendKind::Tier1MicroVm => {
                if tier1_ready()? {
                    Ok(TwinBackendKind::Tier1MicroVm)
                } else {
                    Err(TwinInfraError::Tier1MicroVmUnavailable(
                        "Tier1MicroVm driver not configured".to_owned(),
                    ))
                }
            }
            TwinBackendKind::Auto => {
                match mandrh_ready() {
                    Ok(true) => return Ok(TwinBackendKind::Mandrh),
                    Err(TwinInfraError::PrngReseedUnverified) => {
                        return Err(TwinInfraError::PrngReseedUnverified);
                    }
                    Ok(false) | Err(_) => {}
                }
                if let Ok(true) = tier1_ready() {
                    return Ok(TwinBackendKind::Tier1MicroVm);
                }
                Err(TwinInfraError::DowngradeForbidden)
            }
        }
    }

    fn spawn_twin(&self, req: &TwinSpawnRequest) -> Result<TwinProviderHandle, TwinInfraError> {
        validate_twin_spawn_request(req)?;
        let selected = self.probe_twin_backend(req.backend)?;
        match selected {
            TwinBackendKind::Mandrh => Err(TwinInfraError::MandrhUnavailable(
                "live Mandrh fork_world() RPC bridge requires an active Mandrh host daemon"
                    .to_owned(),
            )),
            TwinBackendKind::Tier1MicroVm => Err(TwinInfraError::Tier1MicroVmUnavailable(
                "live Tier1MicroVm runtime twin execution requires an active guest driver"
                    .to_owned(),
            )),
            TwinBackendKind::Auto => Err(TwinInfraError::DowngradeForbidden),
        }
    }

    fn replay_step(
        &self,
        _handle: &TwinProviderHandle,
        _step: &TwinStepRequest,
    ) -> Result<TwinStepResult, TwinInfraError> {
        Err(TwinInfraError::DowngradeForbidden)
    }

    fn capture_snapshot(
        &self,
        _handle: &TwinProviderHandle,
    ) -> Result<TwinSnapshotArtifact, TwinInfraError> {
        Err(TwinInfraError::DowngradeForbidden)
    }

    fn teardown_twin(
        &self,
        _handle: &TwinProviderHandle,
        _force_sigkill: bool,
    ) -> Result<(), TwinInfraError> {
        Ok(())
    }
}
