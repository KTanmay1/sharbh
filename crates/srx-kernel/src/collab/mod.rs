//! Pure `L0` collab primitives: `BEP 52` bencode, CRL gossip, swarm pointers, X25519, and identity.
//!
//! Keeps `srxd` (`L0`) and `srx` (`L1`) decoupled from `srx-collab` (`L2`).

pub mod bencode;
pub mod crl;
pub mod identity;
pub mod spaces;
pub mod swarm;
pub mod x25519;

use serde::{Deserialize, Serialize};
use srx_proto::{ContentDigest, EgressTier, IdempotencyKey};
use std::path::Path;
use thiserror::Error;

pub use crl::{
    CRL_GOSSIP_DOMAIN, MAX_CRL_FUTURE_SKEW_NS, MAX_CRL_GOSSIP_DIGESTS, MAX_CRL_GOSSIP_REVOKED_IDS,
    MAX_CRL_GOSSIP_SIGNER_PINS, MAX_CRL_GOSSIP_TAPS, MAX_CRL_TTL_NS, PluginCrlGossipCache,
    PluginCrlGossipEnvelope, plugin_crl_signing_digest, sign_plugin_crl_gossip,
    verify_plugin_crl_gossip,
};
pub use identity::{
    BIND_INTENT_DOMAIN, DeviceAddPayload, DeviceRevokePayload, FEDERATION_ID_DOMAIN,
    IDLOG_SIGN_DOMAIN, IdLogDagState, IdentityError, MAX_BYOK_SECRET_BYTES, MAX_DEVICE_LABEL_BYTES,
    MAX_IDLOG_ENTRIES, MAX_IDLOG_PARENTS, MAX_IDLOG_PAYLOAD_BYTES, MAX_RECIPIENT_STANZAS,
    MAX_REVOKE_REASON_BYTES, MAX_VAULT_SNAPSHOT_BYTES, MergedDeviceState, RECOVERY_KIT_PREFIX,
    RecoveryKeySetPayload, SRX_ID_DOMAIN, SRX_ID_TEXT_PREFIX, VAULT_DISPLAY_DOC_ID,
    VAULT_HISTORY_CHUNK_DOMAIN, VAULT_HISTORY_MEMORY_DOC_ID, VAULT_PURGE_CHUNK_DOMAIN,
    VAULT_SECRETS_DOC_ID, VAULT_SECURITY_POLICY_DOC_ID, VAULT_WORKSPACE_DOC_ID,
    VAULT_WRITER_DOMAIN, build_recovery_rotation_checklist, build_recovery_rotation_entry,
    canonical_approval_receipt_digest, compute_entry_hash, compute_history_chunk_hash,
    decode_recovery_kit, derive_recovery_x25519_keypair, derive_recovery_xwing_seed,
    derive_root_ed25519_seed, derive_srx_id, encode_recovery_kit, enforce_min_envelope_ver,
    format_srx_id, merge_id_log_dag, parse_and_validate_did_web, parse_srx_id, sign_bind_intent,
    sign_id_log_entry, sign_vault_header, sign_vault_purge_chunk, validate_and_scrub_history_chunk,
    validate_byok_secret_entry, validate_config_sync_entries_for_vault,
    validate_config_sync_key_for_vault, validate_config_sync_surface_access,
    validate_rfc8628_device_auth, verify_bind_intent, verify_id_log_entry,
    verify_oidc_jwt_with_jwks, verify_policy_vault_apply, verify_secrets_jit_unwrap,
    verify_vault_purge_chunk, verify_vault_writer_sig,
};
#[cfg(feature = "identity-sync")]
pub use identity::{
    VaultCipherEnvelope, open_routed_config_vault_snapshot, open_vault_snapshot,
    seal_routed_config_vault_snapshot, seal_vault_snapshot, unwrap_dek_for_recipient,
    wrap_dek_for_recipients,
};
#[cfg(feature = "identity-pqc")]
pub use identity::{
    XWingKeypair, derive_recovery_xwing_keypair, open_routed_config_vault_snapshot_v2_xwing,
    open_vault_snapshot_v2_xwing, seal_routed_config_vault_snapshot_v2_xwing,
    seal_vault_snapshot_v2_xwing,
};
pub use spaces::{
    DetachedEpochHeader, MAX_MEMBER_STANZA_BYTES, MAX_SPACE_DAG_NODES, MAX_SPACE_DAG_PARENTS,
    MAX_SPACE_ID_BYTES, MAX_SPACE_SEATS, MemberDekStanza, MergedSpaceState, SPACE_DAG_SIGN_DOMAIN,
    SpaceDagNode, SpaceDagOp, SpaceError, check_write_epoch, compute_space_node_hash,
    merge_space_dag, sign_space_dag_node, verify_space_dag_node,
};
pub use swarm::{
    DEFAULT_PIECE_LENGTH, DiscoveryPolicy, LocalBlobSwarm, MAX_MAGNET_URI_BYTES, MAX_PIECE_LENGTH,
    MAX_SWARM_CAS_ENTRIES, MAX_TORRENT_POINTER_BYTES, MIN_PIECE_LENGTH, ParsedMagnetV2,
    blob_manifest_signing_jcs, build_layer_shard_map, check_v2_peer_wire_support,
    compute_bep52_merkle_root, encode_blob_pointer_toml, parse_blob_pointer_toml,
    parse_magnet_v2_uri, sanitize_url_for_audit, sign_blob_pointer_manifest,
    verify_blob_pointer_manifest, verify_layer_shard,
};
pub use x25519::X25519Key;

/// Maximum distinct peers tracked simultaneously by `HaveBlobRateLimiter`.
pub const MAX_HAVE_BLOB_PEERS: usize = 4_096;

/// Compact `BEP 52` pointer stored in `.srx/blobs/<name>.torrent` (`<= 2048` bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPointer {
    pub name: String,
    pub pieces_root_sha256: [u8; 32],
    pub total_bytes: u64,
    pub piece_length: u32,
    pub private_flag: bool,
    pub public_release: bool,
    pub torrent_bytes: Vec<u8>,
}

/// Outbound mutation kind queued in `sync_queue` inside `srx-kernel.db` (`W-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfflineMutationKind {
    Issue,
    Doc,
    PullRequest,
}

impl OfflineMutationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "Issue",
            Self::Doc => "Doc",
            Self::PullRequest => "PullRequest",
        }
    }
}

/// Pure-Rust `BEP 52` Merkle-tree swarm trait enforcing `BEP 27` privacy locks.
pub trait BlobSwarm: Send + Sync {
    fn create_pointer(
        &self,
        file_path: &Path,
        public_release: bool,
    ) -> Result<BlobPointer, CollabError>;
    fn validate_pointer(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError>;
    fn fetch_to_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<[u8; 32], CollabError>;
    fn seed_from_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError>;
}

/// Deterministic offline replay contract over `sync_queue` in `srx-kernel.db` (`W-13`).
pub trait OfflineSyncReplay: Send + Sync {
    fn enqueue_mutation(
        &self,
        kind: OfflineMutationKind,
        idempotency_key: &IdempotencyKey,
        payload_digest: &ContentDigest,
        policy: srx_proto::ConflictPolicy,
    ) -> Result<(), CollabError>;
    fn replay_pending(&self, tier: EgressTier) -> Result<u64, CollabError>;
    fn resolve_conflict(
        &self,
        op_id: &[u8; 32],
        policy: srx_proto::ConflictPolicy,
    ) -> Result<(), CollabError>;
}

/// Canonical error enum emitted by `srx-collab` and `srx_kernel::collab`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("collab error: {self:?}")]
pub enum CollabError {
    PointerTooLarge {
        bytes: usize,
        max_bytes: usize,
    },
    PrivateFlagMissing,
    PublicDhtDenied {
        tier: EgressTier,
    },
    SignatureInvalid {
        op_id_hex: String,
    },
    PeerRevoked {
        node_id_hex: String,
    },
    RelayDeniedByEgress {
        tier: EgressTier,
    },
    ManifestExpired,
    ProxySchemeRejected {
        scheme: String,
    },
    CrdtRssBudgetExceeded {
        rss_bytes: usize,
        limit_bytes: usize,
    },
    LiveKitFeatureDisabled,
    CycleConflict {
        nodes: Vec<String>,
    },
    GenesisMismatch {
        expected_hex: String,
    },
    ShardLimitExceeded {
        max_shards: usize,
    },
    Storage(String),
    Io(String),
    Transport(String),
}

const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const SSHSIG_END: &str = "\n-----END SSH SIGNATURE-----";

/// Encodes `bytes` as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string into raw bytes.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, CollabError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: "invalid-hex".to_owned(),
        });
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0usize;
    while idx < bytes.len() {
        let hi = hex_nibble(bytes[idx])?;
        let lo = hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CollabError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CollabError::SignatureInvalid {
            op_id_hex: "invalid-hex-digit".to_owned(),
        }),
    }
}

/// Wraps a 64-byte Ed25519 signature in `SSHSIG` armor framing.
pub fn encode_sshsig_armor(sig: &[u8; 64]) -> String {
    format!("{SSHSIG_BEGIN}ed25519:{}{SSHSIG_END}", hex_encode(sig))
}

/// Decodes a 64-byte Ed25519 signature from `SSHSIG` armor framing.
pub fn decode_sshsig_armor(armor: &str, op_id_hex: &str) -> Result<[u8; 64], CollabError> {
    if armor.len() > 512
        || armor
            .chars()
            .any(|c| (c.is_control() && c != '\n') || crate::is_invisible_format(c))
    {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        });
    }
    let trimmed = armor.trim();
    let body = trimmed
        .strip_prefix(SSHSIG_BEGIN)
        .and_then(|s| s.strip_suffix(SSHSIG_END))
        .ok_or_else(|| CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        })?;
    let hex_part = body
        .strip_prefix("ed25519:")
        .ok_or_else(|| CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        })?;
    if hex_part.len() != 128 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        });
    }
    let raw = hex_decode(hex_part).map_err(|_| CollabError::SignatureInvalid {
        op_id_hex: op_id_hex.to_owned(),
    })?;
    raw.try_into().map_err(|_| CollabError::SignatureInvalid {
        op_id_hex: op_id_hex.to_owned(),
    })
}
