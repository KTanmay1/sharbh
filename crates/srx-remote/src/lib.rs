#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Managed remote `srxd` servers, WSL 2 `vsock` relay verification, ephemeral cloud VM leases,
//! sanitized remote layout snapshots, loopback `host-oauth` PKCE `S256` broker, and federated
//! `--on <server>` dispatch (`specs/compute.md` §6, `FF-110..113`, `FF-118`, `FF-122`).

pub mod archive;
pub mod cloud;
pub mod devcontainer;
pub mod dispatch;
pub mod env_sync;
pub mod forward;
pub mod layout;
pub mod oauth;
pub mod ssh;
pub mod wsl;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub use archive::{
    ArchiveEntry, DeterministicTarArchive, MAX_ARCHIVE_DIR_DEPTH, MAX_ARCHIVE_REL_PATH_BYTES,
    MAX_ARCHIVE_SEGMENT_BYTES, MAX_PAX_RECORD_BYTES, validate_archive_rel_path,
};
pub use cloud::{
    CloudLeaseManager, CloudVmApproval, EnvironmentRecipe, MAX_CLOUD_CPU_CORES,
    MAX_CLOUD_MEMORY_MIB, MAX_CLOUD_TTL_SECS, MAX_ENVIRONMENT_RECIPES, MAX_RECIPES_TOML_BYTES,
    parse_environment_recipes,
};
pub use devcontainer::{
    DevContainerSessionPlan, DevContainerSpec, DevContainerTrustGrant, MAX_DEVCONTAINER_BYTES,
    MAX_FORWARD_PORTS, parse_devcontainer_jsonc, plan_devcontainer_session,
};
pub use dispatch::{
    ALLOWED_FEDERATED_TRANSPORTS, CargoOffloadPlan, DEFAULT_MESH_CACHE_QUOTA_BYTES,
    DEFAULT_PROBE_RATE_PER_SEC, DEFAULT_RESERVE_RATE_PER_SEC, DEFAULT_TENTATIVE_HOLD_TTL_MS,
    FederatedDispatchRouter, FederatedHostSpec, FederatedLeaseAssignment, GangLeaseState,
    HeadroomHintCache, LoraJobAdapter, MAX_FEDERATED_HOSTS, MAX_GANG_STAGES,
    MAX_HEADROOM_HINT_TTL_MS, MAX_MESH_PROBE_PEERS, MAX_RATE_LIMIT_PEERS, MAX_RETRY_TRACKED_PEERS,
    MESH_CACHE_EVICT_HIGH_WATER_PCT, MESH_CACHE_OWNER_MARKER, MIN_DONOR_FREE_RAM_HEADROOM_MIB,
    MeshRetryTracker, PeerProbeCandidate, PeerRateLimiter, PipelineGangCoordinator, StageHoldSlot,
    TeamVerifyPayload, check_donor_ram_prefilter, compute_mesh_cache_key, encode_hop_trailer,
    plan_mesh_cache_lru_eviction, prepare_team_verify_payload, validate_offbox_lora_dispatch,
    verify_toolchain_parity,
};
pub use env_sync::{
    ENV_SYNC_STATE_FILE, MAX_ENV_SYNC_STATE_BYTES, MAX_SYNC_ENV_KEY_BYTES,
    MAX_SYNC_ENV_TOTAL_BYTES, MAX_SYNC_ENV_VALUE_BYTES, MAX_SYNC_ENV_VARS, MAX_SYNC_TARGETS,
    SshEnvDiff, SshEnvSnapshot, SshEnvSyncPlan, SshEnvSyncPolicy, TransactionalSshEnvSyncer,
    diff_env_snapshots, is_forbidden_ssh_env_key, validate_ssh_env_key, validate_ssh_env_value,
};
pub use forward::{
    FORWARD_STATE_FILE, ForwardLeaseStore, MAX_FORWARD_STATE_BYTES, MAX_FORWARD_TTL_SECS,
    MAX_WILDCARD_FORWARDS, MIN_FORWARD_PORT, PersistedForwardLease, RemoteForwardLease,
    RemoteForwardPolicy, RemoteForwardRegistry, RemoteForwardRequest, WildcardHttpsZone,
};
pub use layout::{
    MAX_LAYOUT_DEPTH, MAX_LAYOUT_JSON_BYTES, MAX_LAYOUT_PANES, PaneLayoutNode, PaneSplitDirection,
    RemoteLayoutSnapshot, sanitize_and_validate_layout,
};
pub use oauth::{
    HostOAuthBroker, HostOAuthBrokerConfig, MAX_OAUTH_PENDING_STATES, MAX_OAUTH_STATE_TTL_SECS,
    PkceSessionTicket, compute_pkce_s256_challenge,
};
pub use ssh::{
    MAX_HEALTH_TIMEOUT_MS, MAX_STAGED_BINARY_BYTES, MAX_STAGED_REFS, MAX_STAGED_TARGETS,
    ManagedRemoteServer, RemoteServerPlan, TransactionalSshActivator, sign_remote_server_plan,
};
pub use wsl::{
    MAX_WSL_PATH_BYTES, MAX_WSL_RELAY_BINARY_BYTES, MIN_WSL_SECRET_BYTES, WslAuthChallenge,
    WslAuthResponse, WslDistroSpec, WslTransportBinding, sign_wsl_challenge, verify_wsl_challenge,
    verify_wsl_launch,
};

/// Typed errors returned by `srx-remote`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteError {
    #[error("invalid remote input: {0}")]
    InvalidInput(String),
    #[error("SHA-256 digest mismatch: {0}")]
    DigestMismatch(String),
    #[error("Ed25519 or HMAC signature invalid: {0}")]
    SignatureInvalid(String),
    #[error(
        "release_epoch_ns downgrade rejected: active={active_epoch_ns}, candidate={candidate_epoch_ns}"
    )]
    DowngradeRejected {
        active_epoch_ns: i64,
        candidate_epoch_ns: i64,
    },
    #[error("remote host protocol version too old: required {required}, host {host}")]
    ProtocolTooOld { required: String, host: String },
    #[error("remote srxd health probe failed; rolled back atomically: {0}")]
    HealthProbeFailed(String),
    #[error("WSL 2 relay requires vsock transport: {0}")]
    VsockRequired(String),
    #[error("WSL 2 guest shell profile execution is blocked")]
    ShellProfileBlocked,
    #[error("UserGlobal cloud provider opt-in is required")]
    OptInRequired,
    #[error("operator cost and TTL approval required: {0}")]
    ApprovalRequired(String),
    #[error("untrusted config layer rejected for environment_recipes: {0}")]
    UntrustedConfigLayer(String),
    #[error("command or secret field rejected in remote layout snapshot: {0}")]
    SecretRejected(String),
    #[error("host-oauth broker requires loopback bind address: {0}")]
    LoopbackRequired(String),
    #[error("PKCE S256 verifier did not match challenge")]
    PkceMismatch,
    #[error("OAuth state nonce replayed")]
    NonceReplayed,
    #[error("OAuth state expired")]
    StateExpired,
    #[error("airgap policy blocked remote host dispatch: {0}")]
    AirgapBlocked(String),
    #[error("federated target host unavailable: {0}")]
    HostNotFound(String),
    #[error("mesh availability hold ({reason:?}): {detail}")]
    Hold {
        reason: srx_proto::HoldReason,
        detail: String,
    },
    #[error("storage error: {0}")]
    Storage(String),
    #[error("io error: {0}")]
    Io(String),
}

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes raw bytes with RFC 4648 base64url alphabet and no padding (`PKCE S256`).
pub(crate) fn base64url_encode_no_pad(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(TBL[(b0 >> 2) as usize] as char);
        out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(TBL[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

pub(crate) use srx_proto::is_invisible_format as is_bidi_or_invisible;

pub(crate) fn validate_short_id(
    label: &str,
    value: &str,
    max_len: usize,
) -> Result<(), RemoteError> {
    if value.trim().is_empty()
        || value != value.trim()
        || value.len() > max_len
        || value
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(RemoteError::InvalidInput(format!(
            "{label} must be 1..={max_len} bytes without control or BiDi chars"
        )));
    }
    Ok(())
}

pub(crate) fn validate_cli_identifier(
    label: &str,
    value: &str,
    max_len: usize,
) -> Result<(), RemoteError> {
    validate_short_id(label, value, max_len)?;
    if value.starts_with('-')
        || value.contains("..")
        || value.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '<' | '>'
                )
        })
    {
        return Err(RemoteError::InvalidInput(format!(
            "{label} '{value}' contains forbidden CLI, path, or whitespace characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_state_dir(state_dir: &std::path::Path) -> Result<(), RemoteError> {
    if state_dir.as_os_str().is_empty() {
        return Err(RemoteError::InvalidInput(
            "state_dir must not be empty".to_owned(),
        ));
    }
    if state_dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(RemoteError::InvalidInput(
            "state_dir must not contain '..' parent traversal".to_owned(),
        ));
    }
    let Some(s) = state_dir.to_str() else {
        return Err(RemoteError::InvalidInput(
            "state_dir must be valid UTF-8".to_owned(),
        ));
    };
    if s.chars().any(srx_proto::is_invisible_or_control) {
        return Err(RemoteError::InvalidInput(
            "state_dir contains forbidden control or invisible characters".to_owned(),
        ));
    }
    match std::fs::symlink_metadata(state_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            Err(RemoteError::InvalidInput(
                "state_dir must be a regular non-symlink directory".to_owned(),
            ))
        }
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.mode() & 0o022 != 0 {
                    return Err(RemoteError::InvalidInput(
                        "state_dir must not be group- or world-writable".to_owned(),
                    ));
                }
            }
            let _ = meta;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(RemoteError::Storage(format!(
            "cannot stat state_dir '{}': {e}",
            state_dir.display()
        ))),
    }
}

pub(crate) fn read_bounded_state_file(
    state_dir: &std::path::Path,
    file_name: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, RemoteError> {
    use std::io::Read;

    validate_state_dir(state_dir)?;
    let state_path = state_dir.join(file_name);
    match std::fs::symlink_metadata(&state_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(RemoteError::InvalidInput(format!(
                "state file '{file_name}' must be a regular non-symlink file"
            )));
        }
        Err(e) => {
            return Err(RemoteError::Storage(format!(
                "cannot stat state file '{}': {e}",
                state_path.display()
            )));
        }
        Ok(_) => {}
    }
    let file = srx_sys::open_regular_read_nofollow(&state_path).map_err(|e| match e {
        srx_sys::SysError::PathTraversal(_) => RemoteError::InvalidInput(format!(
            "state file '{file_name}' must be a regular non-symlink file"
        )),
        other => RemoteError::Storage(format!(
            "cannot open state file '{}': {other}",
            state_path.display()
        )),
    })?;
    let meta = file.metadata().map_err(|e| {
        RemoteError::Storage(format!(
            "cannot inspect state file '{}': {e}",
            state_path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(RemoteError::InvalidInput(format!(
            "state file '{file_name}' must be a regular non-symlink file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(RemoteError::InvalidInput(format!(
                "state file '{file_name}' must not be hardlinked"
            )));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(RemoteError::InvalidInput(format!(
                "state file '{file_name}' must not be group- or world-writable"
            )));
        }
    }
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        RemoteError::Storage(format!(
            "cannot read state file '{}': {e}",
            state_path.display()
        ))
    })?;
    if buf.len() > max_bytes {
        return Err(RemoteError::InvalidInput(format!(
            "state file '{file_name}' exceeds {max_bytes} bytes"
        )));
    }
    Ok(Some(buf))
}

pub(crate) fn write_atomic_state_file_0600(
    state_dir: &std::path::Path,
    file_name: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), RemoteError> {
    validate_state_dir(state_dir)?;
    if bytes.len() > max_bytes {
        return Err(RemoteError::InvalidInput(format!(
            "state file '{file_name}' exceeds {max_bytes} bytes"
        )));
    }
    let dir_meta = match std::fs::symlink_metadata(state_dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(state_dir).map_err(|e| {
                RemoteError::Storage(format!(
                    "cannot create state_dir '{}': {e}",
                    state_dir.display()
                ))
            })?;
            std::fs::symlink_metadata(state_dir).map_err(|e| {
                RemoteError::Storage(format!(
                    "cannot stat state_dir '{}': {e}",
                    state_dir.display()
                ))
            })?
        }
        Err(e) => {
            return Err(RemoteError::Storage(format!(
                "cannot stat state_dir '{}': {e}",
                state_dir.display()
            )));
        }
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(RemoteError::InvalidInput(
            "state_dir must be a regular non-symlink directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if dir_meta.mode() & 0o022 != 0 {
            return Err(RemoteError::InvalidInput(
                "state_dir must not be group- or world-writable".to_owned(),
            ));
        }
    }

    let state_path = state_dir.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&state_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(RemoteError::InvalidInput(format!(
            "state file '{file_name}' must be a regular non-symlink file"
        )));
    }

    use srx_sys::OsFs;
    let confined = srx_sys::ConfinedDir::open(state_dir).map_err(|e| {
        RemoteError::Storage(format!(
            "cannot open state_dir '{}': {e}",
            state_dir.display()
        ))
    })?;
    srx_sys::NativeFs
        .write_atomic_under(&confined, file_name, bytes)
        .map_err(|e| RemoteError::Storage(format!("cannot write state file '{file_name}': {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invisible_format_and_unicode_tag_chars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180E}',
            '\u{200B}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{206F}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{E0001}',
            '\u{E007F}',
        ] {
            assert!(
                is_bidi_or_invisible(ch),
                "expected invisible: U+{:04X}",
                ch as u32
            );
            let bad = format!("host{ch}1");
            assert!(
                validate_short_id("host", &bad, 64).is_err(),
                "validate_short_id accepted U+{:04X}",
                ch as u32
            );
            assert!(
                validate_cli_identifier("host", &bad, 64).is_err(),
                "validate_cli_identifier accepted U+{:04X}",
                ch as u32
            );
        }
        assert!(validate_short_id("host", "prod-node-1", 64).is_ok());
        assert!(validate_cli_identifier("host", "prod-node-1", 64).is_ok());
    }
}
