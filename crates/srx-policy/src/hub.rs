//! Shared `TUF` + `DSSE` v1.0 Ed25519 verifier and trust lattice for Sharbh Hub (`ADR-0014`).

use crate::is_invisible_format;
/// Ed25519 signing key type accepted by [`sign_dsse_envelope`] and [`HubSnapshotSigningKeys`].
pub use ed25519_dalek::SigningKey as HubSigningKey;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use srx_proto::{
    DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS, HUB_DISPLAY_SHARD_SCHEMA_VERSION,
    HUB_DSSE_MANIFEST_PAYLOAD_TYPE, HUB_DSSE_REVOCATION_PAYLOAD_TYPE, HUB_DSSE_ROOT_PAYLOAD_TYPE,
    HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE, HUB_DSSE_TARGETS_PAYLOAD_TYPE, HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
    HUB_MAX_DISPLAY_SHARD_GZIP_BYTES, HUB_MAX_DISPLAY_SHARD_ROWS, HUB_MAX_SNAPSHOT_BYTES,
    HUB_MAX_WEIGHT_CHUNKS, HUB_SNAPSHOT_SCHEMA_VERSION, HUB_WASI_HARD_MAX_FUEL_BUDGET,
    HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES, HUB_WASI_HARD_MAX_TABLE_ELEMENTS,
    HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS, HUB_WASI_MAX_CAPABILITIES, HUB_WEIGHT_CHUNK_BYTES,
    HubArtifactClass, HubDisplayShard, HubDisplayShardDigest, HubDsseEnvelope, HubDsseSignature,
    HubListingStatus, HubManifest, HubTargetDigest, HubTrustTier, MAX_ALLOWED_SSH_KEY_DIGESTS,
    MAX_COHORT_NAME_BYTES, MAX_RELEASE_PQC_KEYS, MAX_RELEASE_PQC_SIGNATURES_PER_ROLE,
    MAX_RELEASE_PQC_VERIFY_OPS_PER_BUNDLE, MAX_RELEASE_ROOT_CHAIN_LEN, MAX_ROLLOUT_COHORTS,
    MirrorLocator, RELEASE_PQC_ROOT_CTX, RELEASE_PQC_SCHEMA_VERSION, RELEASE_PQC_TARGETS_CTX,
    RELEASE_TARGET_METADATA_SCHEMA_VERSION, ReleasePqcAlgorithm, ReleasePqcEnvelope,
    ReleasePqcSignature, ReleasePqcTrustAnchor, ReleaseTrustBundle, RolloutCohortRule,
    StaticHubSnapshot, TufClientState, TufRevocationMetadata, TufRoleDelegation, TufRootMetadata,
    TufSnapshotMetadata, TufTargetFileMeta, TufTargetsMetadata, TufTimestampMetadata,
    UserPinnedWeightRequest, WasiCapabilityProof,
};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

/// Compiled-in live Trinity Ed25519 TUF root v1 (`hub.sharbh.dev`, `hub.shulni.dev`, `hub.prangri.dev`).
/// Contains public keys only; never store private signing seeds in source control.
pub const DEFAULT_TRINITY_TUF_ROOT_JSON: &str = r#"{
  "schema_version": 1,
  "version": 1,
  "expires_utc_secs": 2000000000,
  "keys": {
    "evals-1": "6e6cd9c813a791c7e6599806206ec0b0910c10e00c8954a12e49e09efe3d840a",
    "policies-1": "d6967c732d9739b2a9738a50cf8b14b7e3e9b42a5c6f350ac98678655e0d609e",
    "root-1": "55288825970f3d37bd5d0d2d52dc0509b6e2e86ff1260c2a34a5bfe965acce00",
    "skills-1": "19d27d0cd146a1a663a98a4cd05637aa473bbfc77a316b5baa6cbdbe7afd9d0d",
    "themes-1": "a053efe5ad7382aef1650c1228e0ec3ae655dfc04a7a3581cae89938c1946d34"
  },
  "root": { "threshold": 1, "key_ids": ["root-1"] },
  "timestamp": { "threshold": 1, "key_ids": ["root-1"] },
  "snapshot": { "threshold": 1, "key_ids": ["root-1"] },
  "revocation": { "threshold": 1, "key_ids": ["root-1"] },
  "targets": {
    "skill": { "threshold": 1, "key_ids": ["skills-1"] },
    "cedar_policy_pack": { "threshold": 1, "key_ids": ["policies-1"] },
    "theme": { "threshold": 1, "key_ids": ["themes-1"] },
    "eval_smoke_suite": { "threshold": 1, "key_ids": ["evals-1"] }
  }
}"#;

/// Parses the compiled-in live Trinity Ed25519 TUF root metadata.
pub fn default_trinity_tuf_root() -> Result<TufRootMetadata, HubTrustError> {
    serde_json::from_str(DEFAULT_TRINITY_TUF_ROOT_JSON).map_err(|e| {
        HubTrustError::InvalidEncoding {
            detail: format!("invalid compiled-in Trinity TUF root JSON: {e}"),
        }
    })
}

/// Artifact class identifier used for OS release binaries inside [`ReleaseTrustBundle`] (`ADR-0043`).
pub const RELEASE_ARTIFACT_CLASS_ID: &str = "os_release";
/// Artifact class identifier used for the signed `FF-037` managed CLI catalog (`ADR-0046`).
pub const CLI_CATALOG_ARTIFACT_CLASS_ID: &str = "cli_catalog";
/// Maximum allowed forward clock skew (`300 s`) for online release bundle verification.
pub const RELEASE_MAX_CLOCK_SKEW_SECS: i64 = 300;
/// Maximum TTL (`7 d`) for release `TUF` timestamp metadata.
pub const RELEASE_TIMESTAMP_MAX_TTL_SECS: i64 = 7 * 24 * 3600;
/// Maximum TTL (`30 d`) for release `TUF` snapshot metadata.
pub const RELEASE_SNAPSHOT_MAX_TTL_SECS: i64 = 30 * 24 * 3600;
/// Maximum TTL (`90 d`) for release `TUF` targets metadata.
pub const RELEASE_TARGETS_MAX_TTL_SECS: i64 = 90 * 24 * 3600;
/// Maximum TTL (`365 d`) for release `TUF` root metadata.
pub const RELEASE_ROOT_MAX_TTL_SECS: i64 = 365 * 24 * 3600;

/// Disjoint compiled-in OS release Ed25519 `TUF` root v1 (`threshold: 2` of `3`, `ADR-0043`).
///
/// Separate from [`DEFAULT_TRINITY_TUF_ROOT_JSON`]. Contains public keys only; never store
/// private signing seeds in source control.
pub const DEFAULT_RELEASE_TUF_ROOT_JSON: &str = r#"{
  "schema_version": 1,
  "version": 1,
  "expires_utc_secs": 2000000000,
  "keys": {
    "release-root-1": "0a2a6ac8ff69bc5d5f3cbbf4774fe811889f4c9e5149e94c4b75dd2a57f5593a",
    "release-root-2": "e801e4b7efd0a0ea0ffa104aae98bcd044938e402b36f4a3791c3b5dd5a72226",
    "release-root-3": "a3d69bac31505054ace7439f0b293025d9e33b614a1b49e6f327e67d15594721",
    "release-timestamp-1": "a03ebe959a75715e5e5d2237eb2b3fd2b39d09ef05a1efa2fb20e744b9319986",
    "release-snapshot-1": "397dba2364d94c1b1f6e636ff3d53c1958f1925a88776abe90a9aadd11de0092",
    "release-revocation-1": "3876f670a67efcc7eac12a4d6532440c93e910ce03290ce8e0df1eed24bd63b3",
    "release-targets-1": "7aadd372225e08f4eb29aa62a93bbe4a0d4376ce11a6f04605cb7b59309bda60"
  },
  "root": { "threshold": 2, "key_ids": ["release-root-1", "release-root-2", "release-root-3"] },
  "timestamp": { "threshold": 1, "key_ids": ["release-timestamp-1"] },
  "snapshot": { "threshold": 1, "key_ids": ["release-snapshot-1"] },
  "revocation": { "threshold": 1, "key_ids": ["release-revocation-1"] },
  "targets": {
    "os_release": { "threshold": 1, "key_ids": ["release-targets-1"] }
  }
}"#;

/// Disjoint compiled-in OS release + CLI catalog Ed25519 `TUF` root v2 (`ADR-0046`).
///
/// Rotates `v1` (`DEFAULT_RELEASE_TUF_ROOT_JSON`) via `root_chain`, adding the
/// `cli-catalog-targets-1` delegation for `targets.cli_catalog`. Public keys only.
pub const DEFAULT_RELEASE_TUF_ROOT_V2_JSON: &str = r#"{
  "schema_version": 1,
  "version": 2,
  "expires_utc_secs": 2000000000,
  "keys": {
    "release-root-1": "0a2a6ac8ff69bc5d5f3cbbf4774fe811889f4c9e5149e94c4b75dd2a57f5593a",
    "release-root-2": "e801e4b7efd0a0ea0ffa104aae98bcd044938e402b36f4a3791c3b5dd5a72226",
    "release-root-3": "a3d69bac31505054ace7439f0b293025d9e33b614a1b49e6f327e67d15594721",
    "release-timestamp-1": "a03ebe959a75715e5e5d2237eb2b3fd2b39d09ef05a1efa2fb20e744b9319986",
    "release-snapshot-1": "397dba2364d94c1b1f6e636ff3d53c1958f1925a88776abe90a9aadd11de0092",
    "release-revocation-1": "3876f670a67efcc7eac12a4d6532440c93e910ce03290ce8e0df1eed24bd63b3",
    "release-targets-1": "7aadd372225e08f4eb29aa62a93bbe4a0d4376ce11a6f04605cb7b59309bda60",
    "cli-catalog-targets-1": "b4d115726386416c8d8b7b0e95f861d408cb7b1b3220cb91ea8f327b25dc83d1"
  },
  "root": { "threshold": 2, "key_ids": ["release-root-1", "release-root-2", "release-root-3"] },
  "timestamp": { "threshold": 1, "key_ids": ["release-timestamp-1"] },
  "snapshot": { "threshold": 1, "key_ids": ["release-snapshot-1"] },
  "revocation": { "threshold": 1, "key_ids": ["release-revocation-1"] },
  "targets": {
    "os_release": { "threshold": 1, "key_ids": ["release-targets-1"] },
    "cli_catalog": { "threshold": 1, "key_ids": ["cli-catalog-targets-1"] }
  }
}"#;

/// Returns the [`HubArtifactClass`] assigned to the `FF-037` managed CLI catalog.
pub fn cli_catalog_artifact_class() -> HubArtifactClass {
    HubArtifactClass::Unknown(CLI_CATALOG_ARTIFACT_CLASS_ID.to_owned())
}

/// Parses the compiled-in v2 OS release + CLI catalog Ed25519 `TUF` root metadata.
pub fn default_release_tuf_root_v2() -> Result<TufRootMetadata, HubTrustError> {
    serde_json::from_str(DEFAULT_RELEASE_TUF_ROOT_V2_JSON).map_err(|e| {
        HubTrustError::InvalidEncoding {
            detail: format!("invalid compiled-in release TUF root v2 JSON: {e}"),
        }
    })
}

/// Verifies a `FF-037` CLI catalog bundle anchored to a release root containing `targets.cli_catalog`.
///
/// Reuses [`verify_release_trust_bundle`] for full `root_chain`, timestamp, snapshot, and revocation checks,
/// then verifies the `cli_catalog` DSSE targets envelope against `active_root.targets["cli_catalog"]`.
pub fn verify_cli_catalog_bundle(
    bundle_json: &[u8],
    compiled_root: &TufRootMetadata,
    persisted_root: Option<&TufRootMetadata>,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: ReleaseVerifyOptions,
) -> Result<(VerifiedReleaseBundle, TufTargetsMetadata), HubTrustError> {
    let mut verified = verify_release_trust_bundle(
        bundle_json,
        compiled_root,
        persisted_root,
        local_state,
        now_utc_secs,
        opts,
    )?;
    let bundle: ReleaseTrustBundle =
        serde_json::from_slice(bundle_json).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!(
                "invalid ReleaseTrustBundle JSON: {}",
                sanitize_hub_detail(&e.to_string())
            ),
        })?;
    let cli_class = cli_catalog_artifact_class();
    let Some(delegation) = verified.active_root.targets.get(&cli_class) else {
        return Err(HubTrustError::CrossClassKeyViolation {
            key_id: String::new(),
            role: CLI_CATALOG_ARTIFACT_CLASS_ID.to_owned(),
        });
    };
    let Some(target_meta) = verified.snapshot.targets_versions.get(&cli_class) else {
        return Err(HubTrustError::DigestMismatch {
            context: "missing cli_catalog entry in snapshot.targets_versions".to_owned(),
        });
    };
    let Some(targets_env) = bundle.snapshot.targets_envelopes.get(&cli_class) else {
        return Err(HubTrustError::DigestMismatch {
            context: "missing cli_catalog envelope in targets_envelopes".to_owned(),
        });
    };
    let revoked_keys: BTreeSet<String> = verified
        .revocation
        .revoked_key_ids
        .iter()
        .cloned()
        .collect();
    let (targets_bytes, verified_ids) = verify_dsse_threshold(
        CLI_CATALOG_ARTIFACT_CLASS_ID,
        HUB_DSSE_TARGETS_PAYLOAD_TYPE,
        targets_env,
        &verified.active_root.keys,
        delegation,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ensure_no_revoked_signer_digests(
        CLI_CATALOG_ARTIFACT_CLASS_ID,
        &verified_ids,
        &verified.active_root.keys,
        &revoked_keys,
    )?;
    if targets_bytes.len() as u64 != target_meta.bytes {
        return Err(HubTrustError::DigestMismatch {
            context: "cli_catalog targets byte size mismatch".to_owned(),
        });
    }
    ct_eq_hex_digest(
        &targets_bytes,
        &target_meta.sha256,
        CLI_CATALOG_ARTIFACT_CLASS_ID,
    )?;
    let targets: TufTargetsMetadata =
        serde_json::from_slice(&targets_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!(
                "invalid cli_catalog TufTargetsMetadata JSON: {}",
                sanitize_hub_detail(&e.to_string())
            ),
        })?;
    if targets.version == 0 {
        return Err(HubTrustError::InvalidEncoding {
            detail: "cli_catalog targets version must be positive".to_owned(),
        });
    }
    if targets.class != cli_class || targets.version != target_meta.version {
        return Err(HubTrustError::DigestMismatch {
            context: "cli_catalog targets metadata mismatch".to_owned(),
        });
    }
    if opts.mode == ReleaseVerifyMode::Online {
        check_release_role_ttl(
            CLI_CATALOG_ARTIFACT_CLASS_ID,
            bundle.snapshot.generated_utc_secs,
            targets.expires_utc_secs,
            RELEASE_TARGETS_MAX_TTL_SECS,
            verified.next_verified_utc_secs,
        )?;
    } else if targets.expires_utc_secs <= 0 {
        return Err(HubTrustError::InvalidEncoding {
            detail: "cli_catalog targets expires_utc_secs must be positive".to_owned(),
        });
    }
    if let Some(&prev) = local_state.targets_versions.get(&cli_class)
        && targets.version < prev
    {
        return Err(HubTrustError::RollbackDetected {
            role: CLI_CATALOG_ARTIFACT_CLASS_ID.to_owned(),
            incoming: targets.version,
            pinned: prev,
        });
    }
    let revoked_manifests: BTreeSet<&str> = verified
        .revocation
        .revoked_manifest_sha256s
        .iter()
        .map(String::as_str)
        .collect();
    for digest in targets.manifests.values() {
        if revoked_manifests.contains(digest.sha256.as_str()) {
            return Err(HubTrustError::ManifestRevoked {
                sha256: digest.sha256.clone(),
            });
        }
    }
    verified
        .next_client_state
        .targets_versions
        .insert(cli_class, targets.version);
    Ok((verified, targets))
}

/// Returns the [`HubArtifactClass`] assigned to OS release binaries.
pub fn release_artifact_class() -> HubArtifactClass {
    HubArtifactClass::Unknown(RELEASE_ARTIFACT_CLASS_ID.to_owned())
}

/// Parses the compiled-in disjoint OS release Ed25519 `TUF` root metadata.
pub fn default_release_tuf_root() -> Result<TufRootMetadata, HubTrustError> {
    serde_json::from_str(DEFAULT_RELEASE_TUF_ROOT_JSON).map_err(|e| {
        HubTrustError::InvalidEncoding {
            detail: format!("invalid compiled-in release TUF root JSON: {e}"),
        }
    })
}

/// Verification mode for [`verify_release_trust_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseVerifyMode {
    /// Rejects expired roles, future skew `> 300 s`, and over-TTL metadata.
    Online,
    /// Allows stale `timestamp` with a warning while rejecting version/epoch rollbacks.
    OfflineFromDir,
}

/// Options passed to [`verify_release_trust_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseVerifyOptions {
    pub mode: ReleaseVerifyMode,
    pub last_verified_utc_secs: i64,
    pub require_min_root_threshold: u8,
}

impl Default for ReleaseVerifyOptions {
    fn default() -> Self {
        Self {
            mode: ReleaseVerifyMode::Online,
            last_verified_utc_secs: 0,
            require_min_root_threshold: 2,
        }
    }
}

/// Verification requirement for optional hybrid PQC signatures on a [`ReleaseTrustBundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleasePqcPolicy {
    /// Verify PQC signatures when both a PQC anchor and envelope are present.
    Optional,
    /// Fail closed unless a PQC anchor, envelope, and verifier all pass.
    Required,
}

/// CPU verification budget capping hybrid PQC verification work per bundle (`10.3390/electronics15153250`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasePqcBudget {
    pub max_verify_ops: usize,
    pub max_cost_units: u32,
}

impl Default for ReleasePqcBudget {
    fn default() -> Self {
        Self {
            max_verify_ops: MAX_RELEASE_PQC_VERIFY_OPS_PER_BUNDLE,
            max_cost_units: DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS,
        }
    }
}

/// Clean-room verifier trait decoupling `srx-policy` from `srx-sandbox-sys` / `srx-pqc-sys`.
pub trait ReleasePqcVerifier: Send + Sync {
    fn verify_pqc(
        &self,
        algorithm: ReleasePqcAlgorithm,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, HubTrustError>;
}

/// Clean-room signer trait used by [`attach_pqc_envelope_to_release_bundle`].
pub trait ReleasePqcSigner {
    fn sign_pqc(
        &self,
        algorithm: ReleasePqcAlgorithm,
        key_id: &str,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, HubTrustError>;
}

/// Verified OS release trust bundle returned by [`verify_release_trust_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseBundle {
    pub active_root: TufRootMetadata,
    pub active_root_json: String,
    pub timestamp: TufTimestampMetadata,
    pub snapshot: TufSnapshotMetadata,
    pub revocation: TufRevocationMetadata,
    pub targets: TufTargetsMetadata,
    pub next_client_state: TufClientState,
    pub next_verified_utc_secs: i64,
    pub warnings: Vec<String>,
    pub pqc_verified: bool,
    pub pqc_verify_ops: usize,
    pub pqc_cost_units: u32,
}

/// Computes the lowercase hex SHA-256 digest of a raw 32-byte Ed25519 public key.
pub fn ed25519_pubkey_sha256_hex(pk_hex: &str) -> Result<String, HubTrustError> {
    let pk_bytes = decode_hex_32(pk_hex)?;
    Ok(sha256_hex_lower(&pk_bytes))
}

const MAX_DSSE_SIGNATURES: usize = 32;
const MAX_TUF_METADATA_BYTES: usize = 1024 * 1024;
const MAX_MIRROR_URL_BYTES: usize = 2048;
const MAX_MANIFEST_MIRRORS: usize = 16;
const ALLOWED_BASE_SPDX: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Apache-2.0 WITH LLVM-exception",
];
const FORBIDDEN_WEIGHT_EXTS: &[&str] = &[".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt"];
const ALLOWED_WEIGHT_EXTS: &[&str] = &[".gguf", ".safetensors"];
const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Errors emitted while verifying Sharbh Hub `TUF` snapshots, `DSSE` envelopes, or pinned weights.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HubTrustError {
    #[error("hub snapshot size {actual} exceeds limit {max}")]
    SnapshotTooLarge { actual: usize, max: usize },
    #[error("invalid hub encoding: {detail}")]
    InvalidEncoding { detail: String },
    #[error("unexpected DSSE payloadType '{actual}', expected '{expected}'")]
    PayloadTypeMismatch { expected: String, actual: String },
    #[error("DSSE signature verification failed: {detail}")]
    SignatureInvalid { detail: String },
    #[error("role '{role}' threshold not met: verified {verified} of {required}")]
    ThresholdNotMet {
        role: String,
        verified: usize,
        required: usize,
    },
    #[error("signing key '{key_id}' is revoked")]
    KeyRevoked { key_id: String },
    #[error("manifest digest '{sha256}' is revoked")]
    ManifestRevoked { sha256: String },
    #[error("rollback detected for '{role}': incoming {incoming} < pinned {pinned}")]
    RollbackDetected {
        role: String,
        incoming: u64,
        pinned: u64,
    },
    #[error("metadata '{role}' expired at {expires_utc_secs} (now {now_utc_secs})")]
    MetadataExpired {
        role: String,
        expires_utc_secs: i64,
        now_utc_secs: i64,
    },
    #[error("digest mismatch for '{context}'")]
    DigestMismatch { context: String },
    #[error("artifact id '{id}' violates delegation prefix '{prefix}'")]
    DelegationPrefixViolation { id: String, prefix: String },
    #[error("key '{key_id}' is not authorized for role '{role}'")]
    CrossClassKeyViolation { key_id: String, role: String },
    #[error("license '{spdx}' is not allowed for artifact class '{class}'")]
    LicenseNotAllowed { spdx: String, class: String },
    #[error("blind holdout artifact '{id}' is forbidden on public Sharbh Hub")]
    BlindHoldoutForbidden { id: String },
    #[error("WASI 0.3 plugin artifact '{id}' is not yet enabled before v0.4.0")]
    WasiPluginNotYetEnabled { id: String },
    #[error("unsupported Hub artifact class '{class}'")]
    UnsupportedArtifactClass { class: String },
    #[error("invalid WASI 0.3 capability proof for '{id}': {detail}")]
    InvalidWasiCapabilityProof { id: String, detail: String },
    #[error("unsafe weight artifact format in URL '{url}'")]
    UnsafeArtifactFormat { url: String },
    #[error("invalid mirror URL '{url}': {detail}")]
    InvalidMirrorUrl { url: String, detail: String },
    #[error("invalid chunk layout for '{id}': {detail}")]
    InvalidChunkLayout { id: String, detail: String },
    #[error("UserPinned digest bypass is restricted to passive ModelWeight artifacts")]
    UserPinnedRequiresModelWeight,
    #[error("UserPinned digest bypass is blocked under OrgMdm policy")]
    UserPinnedBlockedByOrgMdm,
    #[error("invalid immutable commit OID '{oid}' (expected 40 lowercase hex chars)")]
    InvalidCommitOid { oid: String },
    #[error("invalid SHA-256 digest '{digest}' (expected 64 lowercase hex chars)")]
    InvalidSha256 { digest: String },
    #[error("hybrid PQC release signature required: {detail}")]
    PqcSignatureRequired { detail: String },
    #[error("hybrid PQC verification budget exceeded: required {required} > max {max}")]
    PqcBudgetExceeded { required: u32, max: u32 },
    #[error("hybrid PQC verifier unavailable: {detail}")]
    PqcVerifierUnavailable { detail: String },
}

/// Feature gates applied during static Hub snapshot verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HubVerifyOptions {
    /// Disabled by default until `srx-wasm` and `srx-wit` ship in `v0.4.0`.
    pub allow_wasi_plugins: bool,
}

/// Verified manifest entry emitted by [`verify_static_hub_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifestEntry {
    pub manifest: HubManifest,
    pub manifest_sha256: String,
    pub verified_key_ids: Vec<String>,
}

/// Verified static Sharbh Hub snapshot and updated monotonic client state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHubSnapshot {
    pub root: TufRootMetadata,
    pub timestamp: TufTimestampMetadata,
    pub snapshot: TufSnapshotMetadata,
    pub revocation: TufRevocationMetadata,
    pub manifests: BTreeMap<String, VerifiedManifestEntry>,
    pub next_client_state: TufClientState,
}

/// Signing key bundles passed to [`build_signed_hub_snapshot`].
#[derive(Debug)]
pub struct HubSnapshotSigningKeys<'a> {
    pub root: Vec<(&'a str, &'a SigningKey)>,
    pub timestamp: Vec<(&'a str, &'a SigningKey)>,
    pub snapshot: Vec<(&'a str, &'a SigningKey)>,
    pub revocation: Vec<(&'a str, &'a SigningKey)>,
    pub targets: BTreeMap<HubArtifactClass, Vec<(&'a str, &'a SigningKey)>>,
}

/// Version and expiry parameters passed to [`build_signed_hub_snapshot`].
#[derive(Debug, Clone)]
pub struct HubSnapshotVersions {
    pub generated_utc_secs: i64,
    pub expires_utc_secs: i64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_versions: BTreeMap<HubArtifactClass, u64>,
}

/// Computes exact `DSSE` v1.0 Pre-Authentication Encoding (`PAE`).
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let type_len = payload_type.len().to_string();
    let body_len = payload_bytes.len().to_string();
    let total =
        7 + type_len.len() + 1 + payload_type.len() + 1 + body_len.len() + 1 + payload_bytes.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(type_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(body_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_bytes);
    out
}

/// Encodes raw bytes with standard RFC 4648 Base64.
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHA[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHA[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decodes standard RFC 4648 Base64 bounded to `max_bytes`.
pub fn decode_base64_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, HubTrustError> {
    let raw = input.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(HubTrustError::InvalidEncoding {
            detail: "base64 length must be a positive multiple of 4".to_owned(),
        });
    }
    let max_encoded = max_bytes.div_ceil(3).saturating_mul(4);
    if raw.len() > max_encoded {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("base64 input exceeds {max_bytes}-byte limit"),
        });
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let mut iter = raw.as_chunks::<4>().0.iter().peekable();
    while let Some(q) = iter.next() {
        let is_last = iter.peek().is_none();
        let v0 = b64_value(q[0]).ok_or_else(|| HubTrustError::InvalidEncoding {
            detail: "invalid base64 character".to_owned(),
        })?;
        let v1 = b64_value(q[1]).ok_or_else(|| HubTrustError::InvalidEncoding {
            detail: "invalid base64 character".to_owned(),
        })?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' || (v1 & 0x0f) != 0 {
                return Err(HubTrustError::InvalidEncoding {
                    detail: "invalid or non-canonical base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            let v2 = b64_value(q[2]).ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "invalid base64 character".to_owned(),
            })?;
            if !is_last || (v2 & 0x03) != 0 {
                return Err(HubTrustError::InvalidEncoding {
                    detail: "invalid or non-canonical base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_value(q[2]).ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "invalid base64 character".to_owned(),
            })?;
            let v3 = b64_value(q[3]).ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "invalid base64 character".to_owned(),
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    if out.len() > max_bytes {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("decoded payload exceeds {max_bytes}-byte limit"),
        });
    }
    Ok(out)
}

/// Returns lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

/// Streams `reader` through SHA-256 using a fixed `64 KiB` buffer, capped at `max_bytes`.
pub fn sha256_hex_lower_reader<R: std::io::Read>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<(String, u64), HubTrustError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| HubTrustError::InvalidEncoding {
                detail: format!("stream read failed: {e}"),
            })?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| HubTrustError::InvalidEncoding {
                detail: "stream length overflow".to_owned(),
            })?;
        if total > max_bytes {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("stream exceeds {max_bytes}-byte limit"),
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok((encode_hex_lower(&hasher.finalize()), total))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], HubTrustError> {
    if !is_valid_sha256_lower(input) {
        return Err(HubTrustError::InvalidSha256 {
            digest: input.to_owned(),
        });
    }
    let mut out = [0u8; 32];
    let bytes = input.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble_lower(b: u8) -> Result<u8, HubTrustError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(HubTrustError::InvalidEncoding {
            detail: "expected lowercase hex digit".to_owned(),
        }),
    }
}

fn is_valid_sha256_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_commit_oid_lower(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn ct_eq_hex_digest(
    actual_bytes: &[u8],
    expected_hex: &str,
    context: &str,
) -> Result<(), HubTrustError> {
    let expected = decode_hex_32(expected_hex)?;
    let actual: [u8; 32] = Sha256::digest(actual_bytes).into();
    if actual.ct_eq(&expected).unwrap_u8() != 1 {
        return Err(HubTrustError::DigestMismatch {
            context: context.to_owned(),
        });
    }
    Ok(())
}

fn has_unsafe_text(s: &str) -> bool {
    s.is_empty()
        || s.chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
}

fn is_valid_key_id(s: &str) -> bool {
    !has_unsafe_text(s) && s.trim() == s && !s.chars().any(char::is_whitespace)
}

fn is_hub_key_revoked(
    key_id: &str,
    vk_fingerprint_lower: Option<&str>,
    revoked_keys: &BTreeSet<String>,
) -> bool {
    revoked_keys.iter().any(|rev| {
        let stripped = rev
            .strip_prefix("sigstore:")
            .or_else(|| rev.strip_prefix("sha256:"))
            .unwrap_or(rev.as_str());
        rev == key_id
            || stripped == key_id
            || vk_fingerprint_lower
                .is_some_and(|fp| stripped.len() == 64 && stripped.eq_ignore_ascii_case(fp))
    })
}

const MAX_SPDX_TOKENS: usize = 64;
const MAX_SPDX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HubSpdxToken {
    LParen,
    RParen,
    And,
    Or,
    Atom(String),
}

fn is_hub_spdx_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+' | ':')
}

fn tokenize_hub_spdx(expression: &str) -> Option<Vec<HubSpdxToken>> {
    let mut raw: Vec<String> = Vec::new();
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == '(' {
            raw.push("(".to_owned());
        } else if c == ')' {
            raw.push(")".to_owned());
        } else if is_hub_spdx_ident_char(c) {
            let mut ident = String::new();
            ident.push(c);
            while let Some(&next) = chars.peek() {
                if is_hub_spdx_ident_char(next) {
                    ident.push(next);
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            raw.push(ident);
        } else {
            return None;
        }
    }
    let mut tokens = Vec::with_capacity(raw.len());
    let mut idx = 0usize;
    while idx < raw.len() {
        if tokens.len() >= MAX_SPDX_TOKENS {
            return None;
        }
        match raw[idx].as_str() {
            "(" => tokens.push(HubSpdxToken::LParen),
            ")" => tokens.push(HubSpdxToken::RParen),
            "AND" => tokens.push(HubSpdxToken::And),
            "OR" => tokens.push(HubSpdxToken::Or),
            "WITH" => return None,
            id => {
                if idx + 1 < raw.len() && raw[idx + 1] == "WITH" {
                    let exc = raw.get(idx + 2)?;
                    if matches!(exc.as_str(), "(" | ")" | "AND" | "OR" | "WITH") {
                        return None;
                    }
                    tokens.push(HubSpdxToken::Atom(format!("{id} WITH {exc}")));
                    idx += 2;
                } else {
                    tokens.push(HubSpdxToken::Atom(id.to_owned()));
                }
            }
        }
        idx += 1;
    }
    Some(tokens)
}

struct HubSpdxParser<'a> {
    tokens: &'a [HubSpdxToken],
    pos: usize,
    depth: usize,
    allow_cc_by_4: bool,
}

impl<'a> HubSpdxParser<'a> {
    fn parse_or(&mut self) -> Option<bool> {
        let mut allowed = self.parse_and()?;
        while matches!(self.tokens.get(self.pos), Some(HubSpdxToken::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            allowed = allowed || rhs;
        }
        Some(allowed)
    }

    fn parse_and(&mut self) -> Option<bool> {
        let mut allowed = self.parse_primary()?;
        while matches!(self.tokens.get(self.pos), Some(HubSpdxToken::And)) {
            self.pos += 1;
            let rhs = self.parse_primary()?;
            allowed = allowed && rhs;
        }
        Some(allowed)
    }

    fn parse_primary(&mut self) -> Option<bool> {
        match self.tokens.get(self.pos) {
            Some(HubSpdxToken::LParen) => {
                if self.depth >= MAX_SPDX_DEPTH {
                    return None;
                }
                self.depth += 1;
                self.pos += 1;
                let inner = self.parse_or()?;
                if !matches!(self.tokens.get(self.pos), Some(HubSpdxToken::RParen)) {
                    return None;
                }
                self.pos += 1;
                self.depth -= 1;
                Some(inner)
            }
            Some(HubSpdxToken::Atom(atom)) => {
                self.pos += 1;
                if atom == "CC-BY-4.0" {
                    Some(self.allow_cc_by_4)
                } else {
                    Some(ALLOWED_BASE_SPDX.contains(&atom.as_str()))
                }
            }
            _ => None,
        }
    }
}

/// Checks whether `spdx` expression is allowed on the closed `P-13` allowlist for `class`.
///
/// Uses strict SPDX boolean algebra (`AND` requires both, `OR` accepts either) with zero
/// crate-name exceptions and `CC-BY-4.0` scoped exclusively to `ModelWeight`.
pub fn is_allowed_hub_spdx(spdx: &str, class: HubArtifactClass) -> bool {
    if !class.is_known()
        || spdx.is_empty()
        || spdx.trim() != spdx
        || spdx
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return false;
    }
    let Some(tokens) = tokenize_hub_spdx(spdx) else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }
    let mut parser = HubSpdxParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        allow_cc_by_4: class == HubArtifactClass::ModelWeight,
    };
    match parser.parse_or() {
        Some(allowed) => parser.pos == tokens.len() && allowed,
        None => false,
    }
}

fn class_name(class: &HubArtifactClass) -> &str {
    class.as_str()
}

/// Signs `payload` under `DSSE` v1.0 PAE with one or more Ed25519 keys.
pub fn sign_dsse_envelope(
    payload_type: &str,
    payload: &[u8],
    signers: &[(&str, &SigningKey)],
) -> Result<HubDsseEnvelope, HubTrustError> {
    if signers.is_empty() || signers.len() > MAX_DSSE_SIGNATURES {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("signer count must be 1..={MAX_DSSE_SIGNATURES}"),
        });
    }
    let pae = dsse_pae(payload_type, payload);
    let mut seen = BTreeSet::new();
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, sk) in signers {
        if !is_valid_key_id(key_id) || !seen.insert(key_id) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate signer keyid '{key_id}'"),
            });
        }
        let sig = sk.sign(&pae);
        signatures.push(HubDsseSignature {
            keyid: key_id.to_owned(),
            sig: encode_base64(&sig.to_bytes()),
        });
    }
    Ok(HubDsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: encode_base64(payload),
        signatures,
    })
}

fn parse_strict_verifying_key(key_id: &str, pk_hex: &str) -> Result<VerifyingKey, HubTrustError> {
    let pk_bytes = decode_hex_32(pk_hex)?;
    if pk_bytes == [0u8; 32] {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("all-zero Ed25519 public key rejected for '{key_id}'"),
        });
    }
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| HubTrustError::SignatureInvalid {
        detail: format!("invalid Ed25519 public key for '{key_id}': {e}"),
    })?;
    if vk.is_weak() {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("weak small-order Ed25519 public key rejected for '{key_id}'"),
        });
    }
    Ok(vk)
}

fn validate_delegation(
    role: &str,
    delegation: &TufRoleDelegation,
    keys: &BTreeMap<String, String>,
) -> Result<(), HubTrustError> {
    if delegation.threshold == 0 || usize::from(delegation.threshold) > delegation.key_ids.len() {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("invalid threshold for role '{role}'"),
        });
    }
    let mut seen = BTreeSet::new();
    for key_id in &delegation.key_ids {
        if !is_valid_key_id(key_id) || !seen.insert(key_id.as_str()) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate keyid '{key_id}' in role '{role}'"),
            });
        }
        let Some(pk_hex) = keys.get(key_id) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("role '{role}' references unknown keyid '{key_id}'"),
            });
        };
        let _ = parse_strict_verifying_key(key_id, pk_hex)?;
    }
    Ok(())
}

fn validate_root_structure(root: &TufRootMetadata) -> Result<(), HubTrustError> {
    if root.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported TUF root schema_version {}",
                root.schema_version
            ),
        });
    }
    if root.version == 0 {
        return Err(HubTrustError::InvalidEncoding {
            detail: "TUF root version must be >= 1".to_owned(),
        });
    }
    for (key_id, pk_hex) in &root.keys {
        if !is_valid_key_id(key_id) {
            return Err(HubTrustError::InvalidEncoding {
                detail: "invalid keyid in TUF root keys map".to_owned(),
            });
        }
        let _ = parse_strict_verifying_key(key_id, pk_hex)?;
    }
    validate_delegation("root", &root.root, &root.keys)?;
    validate_delegation("timestamp", &root.timestamp, &root.keys)?;
    validate_delegation("snapshot", &root.snapshot, &root.keys)?;
    validate_delegation("revocation", &root.revocation, &root.keys)?;
    for (class, delegation) in &root.targets {
        validate_delegation(class_name(class), delegation, &root.keys)?;
    }
    Ok(())
}

/// Signs `payload` under `DSSE` v1.0 PAE from a 32-byte Ed25519 seed and returns
/// the envelope alongside its lowercase hex verifying key.
pub fn sign_dsse_envelope_from_seed(
    payload_type: &str,
    payload: &[u8],
    key_id: &str,
    seed: &[u8; 32],
) -> Result<(HubDsseEnvelope, String), HubTrustError> {
    if seed == &[0u8; 32] {
        return Err(HubTrustError::SignatureInvalid {
            detail: "all-zero Ed25519 signing seed rejected".to_owned(),
        });
    }
    let mut seed_copy = *seed;
    let sk = SigningKey::from_bytes(&seed_copy);
    seed_copy.zeroize();
    let vk_hex = encode_hex_lower(sk.verifying_key().as_bytes());
    let envelope = sign_dsse_envelope(payload_type, payload, &[(key_id, &sk)])?;
    Ok((envelope, vk_hex))
}

/// Verifies a single-signer `DSSE` v1.0 Ed25519 envelope against a pinned hex verifying key.
pub fn verify_single_dsse_ed25519(
    expected_payload_type: &str,
    envelope: &HubDsseEnvelope,
    key_id: &str,
    verifying_key_hex: &str,
    max_payload_bytes: usize,
) -> Result<Vec<u8>, HubTrustError> {
    let mut keys = BTreeMap::new();
    keys.insert(key_id.to_owned(), verifying_key_hex.to_owned());
    let delegation = TufRoleDelegation {
        threshold: 1,
        key_ids: vec![key_id.to_owned()],
    };
    let revoked = BTreeSet::new();
    let (payload, _) = verify_dsse_threshold(
        "dsse",
        expected_payload_type,
        envelope,
        &keys,
        &delegation,
        &revoked,
        max_payload_bytes,
    )?;
    Ok(payload)
}

/// Verifies a `DSSE` v1.0 envelope against a single `TUF` role delegation and Ed25519 threshold.
pub fn verify_dsse_threshold(
    role: &str,
    expected_payload_type: &str,
    envelope: &HubDsseEnvelope,
    keys: &BTreeMap<String, String>,
    delegation: &TufRoleDelegation,
    revoked_keys: &BTreeSet<String>,
    max_payload_bytes: usize,
) -> Result<(Vec<u8>, Vec<String>), HubTrustError> {
    if envelope.payload_type != expected_payload_type {
        return Err(HubTrustError::PayloadTypeMismatch {
            expected: expected_payload_type.to_owned(),
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() || envelope.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(HubTrustError::SignatureInvalid {
            detail: format!("signature count must be 1..={MAX_DSSE_SIGNATURES}"),
        });
    }
    validate_delegation(role, delegation, keys)?;
    let allowed: BTreeSet<&str> = delegation.key_ids.iter().map(String::as_str).collect();
    let payload_bytes = decode_base64_bounded(&envelope.payload, max_payload_bytes)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    let mut seen = BTreeSet::new();
    let mut verified_key_ids = Vec::with_capacity(envelope.signatures.len());
    for entry in &envelope.signatures {
        if !is_valid_key_id(&entry.keyid) || !seen.insert(entry.keyid.as_str()) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate signature keyid '{}'", entry.keyid),
            });
        }
        if is_hub_key_revoked(&entry.keyid, None, revoked_keys) {
            return Err(HubTrustError::KeyRevoked {
                key_id: entry.keyid.clone(),
            });
        }
        if !allowed.contains(entry.keyid.as_str()) {
            if keys.contains_key(&entry.keyid) {
                return Err(HubTrustError::CrossClassKeyViolation {
                    key_id: entry.keyid.clone(),
                    role: role.to_owned(),
                });
            }
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("unknown signer keyid '{}'", entry.keyid),
            });
        }
        let Some(pk_hex) = keys.get(&entry.keyid) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("missing public key for '{}'", entry.keyid),
            });
        };
        let vk = parse_strict_verifying_key(&entry.keyid, pk_hex)?;
        let key_fp = sha256_hex_lower(vk.as_bytes());
        if is_hub_key_revoked(&entry.keyid, Some(&key_fp), revoked_keys) {
            return Err(HubTrustError::KeyRevoked {
                key_id: entry.keyid.clone(),
            });
        }
        let sig_bytes = decode_base64_bounded(&entry.sig, 64)?;
        let sig_arr: [u8; 64] =
            sig_bytes
                .try_into()
                .map_err(|_| HubTrustError::SignatureInvalid {
                    detail: "Ed25519 signature must be exactly 64 bytes".to_owned(),
                })?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&pae, &sig)
            .map_err(|e| HubTrustError::SignatureInvalid {
                detail: format!("DSSE signature mismatch for '{}': {e}", entry.keyid),
            })?;
        verified_key_ids.push(entry.keyid.clone());
    }

    if verified_key_ids.len() < usize::from(delegation.threshold) {
        return Err(HubTrustError::ThresholdNotMet {
            role: role.to_owned(),
            verified: verified_key_ids.len(),
            required: usize::from(delegation.threshold),
        });
    }
    Ok((payload_bytes, verified_key_ids))
}

fn check_not_expired(
    role: &str,
    expires_utc_secs: i64,
    now_utc_secs: i64,
) -> Result<(), HubTrustError> {
    if now_utc_secs <= 0 || expires_utc_secs <= 0 || expires_utc_secs <= now_utc_secs {
        return Err(HubTrustError::MetadataExpired {
            role: role.to_owned(),
            expires_utc_secs,
            now_utc_secs,
        });
    }
    Ok(())
}

fn parse_strict_port(url: &str, port_s: &str) -> Result<(), HubTrustError> {
    if port_s.is_empty()
        || !port_s.bytes().all(|b| b.is_ascii_digit())
        || port_s.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "invalid port".to_owned(),
        });
    }
    Ok(())
}

fn validate_hostname_labels(url: &str, host: &str) -> Result<(), HubTrustError> {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "invalid host".to_owned(),
        });
    }
    for label in host.split('.') {
        let valid_len = !label.is_empty() && label.len() <= 63;
        let valid_chars = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let valid_edges = !label.starts_with('-') && !label.ends_with('-');
        if !valid_len || !valid_chars || !valid_edges {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "invalid host label".to_owned(),
            });
        }
    }
    Ok(())
}

fn is_forbidden_ipv6_mirror(v6: std::net::Ipv6Addr) -> bool {
    if crate::relay::is_forbidden_relay_ip(std::net::IpAddr::V6(v6)) {
        return true;
    }
    let s = v6.segments();
    // Reject deprecated IPv4-compatible IPv6 addresses (`::a.b.c.d`, `::`, `::1`).
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    // Reject NAT64 well-known prefix (`64:ff9b::/96`) wrapping a forbidden IPv4 address.
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        let embedded =
            std::net::Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return crate::relay::is_forbidden_relay_ip(std::net::IpAddr::V4(embedded));
    }
    false
}

fn is_numeric_or_hex_ip_alias(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .or_else(|| label.strip_prefix("0X"))
                    .is_some_and(|hex| {
                        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    }))
    })
}

fn is_forbidden_mirror_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if let Ok(v4) = lower.parse::<std::net::Ipv4Addr>() {
        return crate::relay::is_forbidden_relay_ip(std::net::IpAddr::V4(v4));
    }
    if is_numeric_or_hex_ip_alias(&lower) {
        return true;
    }
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
}

fn validate_https_mirror_url(url: &str) -> Result<String, HubTrustError> {
    if url.is_empty()
        || url.len() > MAX_MIRROR_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format(c))
    {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "contains invalid length, whitespace, control, or BiDi characters".to_owned(),
        });
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "must use https:// scheme".to_owned(),
        });
    };
    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.split_at(idx),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "invalid authority or embedded credentials".to_owned(),
        });
    }
    let host = if let Some(h) = authority.strip_prefix('[') {
        let Some((inner, tail)) = h.split_once(']') else {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "unclosed IPv6 bracket".to_owned(),
            });
        };
        let v6 =
            inner
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| HubTrustError::InvalidMirrorUrl {
                    url: url.to_owned(),
                    detail: "invalid IPv6 literal".to_owned(),
                })?;
        if is_forbidden_ipv6_mirror(v6) {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "private, loopback, link-local, or non-public IPv6 mirror host rejected"
                    .to_owned(),
            });
        }
        if !tail.is_empty() {
            let Some(port_s) = tail.strip_prefix(':') else {
                return Err(HubTrustError::InvalidMirrorUrl {
                    url: url.to_owned(),
                    detail: "unexpected trailing characters after IPv6 literal".to_owned(),
                });
            };
            parse_strict_port(url, port_s)?;
        }
        inner
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "unexpected IPv6 bracket in authority".to_owned(),
            });
        }
        let h = match authority.split_once(':') {
            Some((h, port_s)) => {
                parse_strict_port(url, port_s)?;
                h
            }
            None => authority,
        };
        validate_hostname_labels(url, h)?;
        if is_forbidden_mirror_hostname(h) {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: url.to_owned(),
                detail: "private, loopback, link-local, or metadata mirror host rejected"
                    .to_owned(),
            });
        }
        h
    };
    let path_only = path_part.split(['?', '#']).next().unwrap_or("");
    let lower_path = path_part.to_ascii_lowercase();
    if path_part.contains('\\')
        || path_only.split('/').any(|s| s == "." || s == "..")
        || lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
        || lower_path.contains("%00")
        || lower_path.contains("%0a")
        || lower_path.contains("%0d")
    {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: url.to_owned(),
            detail: "path traversal or encoded separator rejected".to_owned(),
        });
    }
    Ok(host.to_ascii_lowercase())
}

fn validate_weight_url_format(url: &str) -> Result<String, HubTrustError> {
    let host = validate_https_mirror_url(url)?;
    let path_only = url
        .strip_prefix("https://")
        .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
        .unwrap_or("/")
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if FORBIDDEN_WEIGHT_EXTS
        .iter()
        .any(|ext| path_only.ends_with(ext))
    {
        return Err(HubTrustError::UnsafeArtifactFormat {
            url: url.to_owned(),
        });
    }
    if !ALLOWED_WEIGHT_EXTS
        .iter()
        .any(|ext| path_only.ends_with(ext))
    {
        return Err(HubTrustError::UnsafeArtifactFormat {
            url: url.to_owned(),
        });
    }
    Ok(host)
}

fn validate_artifact_id(id: &str, class: &HubArtifactClass) -> Result<(), HubTrustError> {
    let prefix = class.delegation_prefix();
    if has_unsafe_text(id) || id.contains('\\') || id.contains(' ') {
        return Err(HubTrustError::DelegationPrefixViolation {
            id: id.to_owned(),
            prefix: prefix.unwrap_or("<unknown>/").to_owned(),
        });
    }
    let suffix = match prefix {
        Some(expected_prefix) => {
            let Some(rest) = id.strip_prefix(expected_prefix) else {
                return Err(HubTrustError::DelegationPrefixViolation {
                    id: id.to_owned(),
                    prefix: expected_prefix.to_owned(),
                });
            };
            rest
        }
        None => {
            let Some((role_prefix, rest)) = id.split_once('/') else {
                return Err(HubTrustError::DelegationPrefixViolation {
                    id: id.to_owned(),
                    prefix: "<unknown>/".to_owned(),
                });
            };
            if role_prefix.is_empty() || role_prefix == "." || role_prefix == ".." {
                return Err(HubTrustError::DelegationPrefixViolation {
                    id: id.to_owned(),
                    prefix: "<unknown>/".to_owned(),
                });
            }
            rest
        }
    };
    if suffix.is_empty()
        || suffix
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(HubTrustError::DelegationPrefixViolation {
            id: id.to_owned(),
            prefix: prefix.unwrap_or("<unknown>/").to_owned(),
        });
    }
    Ok(())
}

fn is_valid_kebab_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

fn is_valid_wit_world(raw: &str) -> bool {
    if has_unsafe_text(raw) {
        return false;
    }
    let Some((left, version)) = raw.split_once('@') else {
        return false;
    };
    let mut parts = version.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if ![maj, min, pat]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let Some((ns_pkg, iface)) = left.split_once('/') else {
        return false;
    };
    let Some((ns, pkg)) = ns_pkg.split_once(':') else {
        return false;
    };
    is_valid_kebab_segment(ns) && is_valid_kebab_segment(pkg) && is_valid_kebab_segment(iface)
}

fn is_valid_wasi_capability(cap: &str) -> bool {
    if has_unsafe_text(cap) || cap.contains('*') {
        return false;
    }
    if matches!(
        cap,
        "blob_read" | "blob_write" | "event_emit" | "clock_read"
    ) {
        return true;
    }
    if let Some(tool) = cap.strip_prefix("tool_invoke:") {
        return !tool.is_empty()
            && tool.len() <= 64
            && !tool.contains("..")
            && tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    }
    if let Some(wit) = cap.strip_prefix("custom:") {
        return is_valid_wit_world(wit);
    }
    is_valid_wit_world(cap)
}

/// Validates a standalone [`WasiCapabilityProof`] against its modular `sharbh:core@2.0.0` world
/// and hard runtime ceilings without depending on `srx-wit`.
pub fn validate_standalone_wasi_capability_proof(
    proof: &WasiCapabilityProof,
) -> Result<(&'static str, usize), HubTrustError> {
    const UI_SLOT_PROVIDER_IFACES: &[&str] = &[
        "sharbh:core/cas-store@2.0.0",
        "sharbh:core/policy-gate@2.0.0",
        "sharbh:core/ui-slot-host@2.0.0",
        "wasi:clocks/monotonic-clock@0.3.0",
    ];
    const TOOL_PROVIDER_IFACES: &[&str] = &[
        "sharbh:core/cas-store@2.0.0",
        "sharbh:core/policy-gate@2.0.0",
        "sharbh:core/tool-host@2.0.0",
        "sharbh:core/event-stream@2.0.0",
        "wasi:clocks/monotonic-clock@0.3.0",
    ];
    const HOOK_OBSERVER_IFACES: &[&str] = &[
        "sharbh:core/policy-gate@2.0.0",
        "sharbh:core/event-stream@2.0.0",
        "wasi:clocks/monotonic-clock@0.3.0",
    ];
    const CODEMODE_RUNNER_IFACES: &[&str] = &[
        "sharbh:core/policy-gate@2.0.0",
        "sharbh:core/tool-host@2.0.0",
        "wasi:clocks/monotonic-clock@0.3.0",
    ];

    fn invalid(detail: impl Into<String>) -> HubTrustError {
        HubTrustError::InvalidWasiCapabilityProof {
            id: proof_id(),
            detail: detail.into(),
        }
    }
    const fn proof_id() -> String {
        String::new()
    }
    fn is_valid_kebab(s: &str) -> bool {
        !s.is_empty()
            && s.as_bytes()[0].is_ascii_lowercase()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !s.ends_with('-')
            && !s.contains("--")
    }
    fn is_valid_semver(s: &str) -> bool {
        let mut parts = s.split('.');
        let (Some(maj), Some(min), Some(pat), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        [maj, min, pat].iter().all(|p| {
            !p.is_empty()
                && !(p.len() > 1 && p.starts_with('0'))
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().is_ok()
        })
    }
    fn is_valid_iface_id(raw: &str) -> bool {
        if raw.is_empty() || raw.len() > 128 {
            return false;
        }
        let Some((left, version)) = raw.split_once('@') else {
            return false;
        };
        if !is_valid_semver(version) {
            return false;
        }
        let Some((ns_pkg, iface)) = left.split_once('/') else {
            return false;
        };
        let Some((ns, pkg)) = ns_pkg.split_once(':') else {
            return false;
        };
        is_valid_kebab(ns) && is_valid_kebab(pkg) && is_valid_kebab(iface)
    }

    let (canonical_world, allowed): (&'static str, &'static [&'static str]) =
        match proof.wit_world.as_str() {
            "sharbh:core/ui-slot-provider@2.0.0" => (
                "sharbh:core/ui-slot-provider@2.0.0",
                UI_SLOT_PROVIDER_IFACES,
            ),
            "sharbh:core/tool-provider@2.0.0" => {
                ("sharbh:core/tool-provider@2.0.0", TOOL_PROVIDER_IFACES)
            }
            "sharbh:core/hook-observer@2.0.0" => {
                ("sharbh:core/hook-observer@2.0.0", HOOK_OBSERVER_IFACES)
            }
            "sharbh:core/codemode-runner@2.0.0" => {
                ("sharbh:core/codemode-runner@2.0.0", CODEMODE_RUNNER_IFACES)
            }
            other => {
                return Err(invalid(format!(
                    "unknown sharbh:core@2.0.0 plugin world '{other}'"
                )));
            }
        };

    if !is_valid_sha256_lower(&proof.cedar_policy_sha256)
        || proof.cedar_policy_sha256.bytes().all(|b| b == b'0')
    {
        return Err(invalid(
            "cedar_policy_sha256 must be 64 non-zero lowercase hex characters",
        ));
    }
    if proof.max_fuel_budget == 0 || proof.max_fuel_budget > HUB_WASI_HARD_MAX_FUEL_BUDGET {
        return Err(invalid(format!(
            "max_fuel_budget {} must be in 1..={HUB_WASI_HARD_MAX_FUEL_BUDGET}",
            proof.max_fuel_budget
        )));
    }
    if proof.max_linear_memory_bytes == 0
        || proof.max_linear_memory_bytes > HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES
    {
        return Err(invalid(format!(
            "max_linear_memory_bytes {} must be in 1..={HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES}",
            proof.max_linear_memory_bytes
        )));
    }
    if proof.max_wall_timeout_ms == 0
        || proof.max_wall_timeout_ms > HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS
    {
        return Err(invalid(format!(
            "max_wall_timeout_ms {} must be in 1..={HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS}",
            proof.max_wall_timeout_ms
        )));
    }
    if proof.max_table_elements == 0 || proof.max_table_elements > HUB_WASI_HARD_MAX_TABLE_ELEMENTS
    {
        return Err(invalid(format!(
            "max_table_elements {} must be in 1..={HUB_WASI_HARD_MAX_TABLE_ELEMENTS}",
            proof.max_table_elements
        )));
    }
    if proof.declared_capabilities.len() > HUB_WASI_MAX_CAPABILITIES {
        return Err(invalid(format!(
            "declared_capabilities count {} exceeds {HUB_WASI_MAX_CAPABILITIES}",
            proof.declared_capabilities.len()
        )));
    }

    let mut seen = BTreeSet::new();
    for raw in &proof.declared_capabilities {
        if !is_valid_iface_id(raw) {
            return Err(invalid(format!("invalid WIT interface identifier '{raw}'")));
        }
        if !seen.insert(raw.as_str()) {
            return Err(invalid(format!(
                "duplicate capability '{raw}' in WasiCapabilityProof"
            )));
        }
        if !allowed.contains(&raw.as_str()) {
            return Err(invalid(format!(
                "interface '{raw}' is not permitted in world '{canonical_world}'"
            )));
        }
    }

    Ok((canonical_world, proof.declared_capabilities.len()))
}

/// Validates a `WASI 0.3` Hub plugin manifest's `WasiCapabilityProof` and `.wasm` mirrors.
pub fn validate_wasi_capability_proof(manifest: &HubManifest) -> Result<(), HubTrustError> {
    let Some(proof) = &manifest.wasi_capability_proof else {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "missing wasi_capability_proof".to_owned(),
        });
    };
    if !is_valid_wit_world(&proof.wit_world) {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("invalid wit_world '{}'", proof.wit_world),
        });
    }
    if proof.declared_capabilities.is_empty()
        || proof.declared_capabilities.len() > HUB_WASI_MAX_CAPABILITIES
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("capability count must be 1..={HUB_WASI_MAX_CAPABILITIES}"),
        });
    }
    let mut seen = BTreeSet::new();
    for cap in &proof.declared_capabilities {
        if !is_valid_wasi_capability(cap) || !seen.insert(cap.as_str()) {
            return Err(HubTrustError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("invalid or duplicate capability '{cap}'"),
            });
        }
    }
    if !is_valid_sha256_lower(&proof.cedar_policy_sha256)
        || proof.cedar_policy_sha256.bytes().all(|b| b == b'0')
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "invalid cedar_policy_sha256".to_owned(),
        });
    }
    if proof.max_fuel_budget == 0 || proof.max_fuel_budget > HUB_WASI_HARD_MAX_FUEL_BUDGET {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_fuel_budget out of bounds".to_owned(),
        });
    }
    if proof.max_linear_memory_bytes == 0
        || proof.max_linear_memory_bytes > HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_linear_memory_bytes out of bounds".to_owned(),
        });
    }
    if proof.max_wall_timeout_ms == 0
        || proof.max_wall_timeout_ms > HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_wall_timeout_ms out of bounds".to_owned(),
        });
    }
    if proof.max_table_elements == 0 || proof.max_table_elements > HUB_WASI_HARD_MAX_TABLE_ELEMENTS
    {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_table_elements out of bounds".to_owned(),
        });
    }
    if manifest.mirrors.is_empty() || manifest.mirrors.len() > MAX_MANIFEST_MIRRORS {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("WASI plugin manifest must declare 1..={MAX_MANIFEST_MIRRORS} mirrors"),
        });
    }
    for mirror in &manifest.mirrors {
        let _ = validate_https_mirror_url(&mirror.url)?;
        let path_only = mirror
            .url
            .strip_prefix("https://")
            .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
            .unwrap_or("")
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !path_only.ends_with(".wasm") {
            return Err(HubTrustError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("WASI plugin mirror '{}' must end with .wasm", mirror.url),
            });
        }
    }
    Ok(())
}

/// Verifies a `WASI 0.3` Hub plugin's `Cedar` forbid-only overlay digest, syntax, and capability subset.
pub fn verify_wasi_plugin_capability_proof(
    manifest: &HubManifest,
    cedar_policy_src: &str,
    allowed_capabilities: &BTreeSet<String>,
) -> Result<(), HubTrustError> {
    if manifest.class != HubArtifactClass::WasiPlugin {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "manifest class must be wasi_plugin".to_owned(),
        });
    }
    validate_wasi_capability_proof(manifest)?;
    let Some(proof) = &manifest.wasi_capability_proof else {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "missing wasi_capability_proof".to_owned(),
        });
    };
    ct_eq_hex_digest(
        cedar_policy_src.as_bytes(),
        &proof.cedar_policy_sha256,
        "wasi cedar policy",
    )?;
    let metas = crate::inspect_cedar_policies(cedar_policy_src).map_err(|e| {
        HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("invalid Cedar policy: {e}"),
        }
    })?;
    if metas.iter().any(|meta| !meta.is_forbid) {
        return Err(HubTrustError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "WASI plugin Cedar overlay must contain forbid rules only".to_owned(),
        });
    }
    for cap in &proof.declared_capabilities {
        if !allowed_capabilities.contains(cap) {
            return Err(HubTrustError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("capability '{cap}' is not permitted by operator allowlist"),
            });
        }
    }
    Ok(())
}

fn validate_manifest_contents(
    id: &str,
    class: &HubArtifactClass,
    target_digest: &HubTargetDigest,
    manifest: &HubManifest,
    opts: HubVerifyOptions,
) -> Result<(), HubTrustError> {
    if !class.is_known() {
        return Err(HubTrustError::UnsupportedArtifactClass {
            class: class.as_str().to_owned(),
        });
    }
    if manifest.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported manifest schema_version {}",
                manifest.schema_version
            ),
        });
    }
    if manifest.id != id || &manifest.class != class {
        return Err(HubTrustError::DelegationPrefixViolation {
            id: manifest.id.clone(),
            prefix: class.delegation_prefix().unwrap_or("<unknown>/").to_owned(),
        });
    }
    if manifest.is_blind_holdout {
        return Err(HubTrustError::BlindHoldoutForbidden {
            id: manifest.id.clone(),
        });
    }
    if manifest.class == HubArtifactClass::WasiPlugin {
        if !opts.allow_wasi_plugins {
            return Err(HubTrustError::WasiPluginNotYetEnabled {
                id: manifest.id.clone(),
            });
        }
        validate_wasi_capability_proof(manifest)?;
    }
    if has_unsafe_text(&manifest.version) {
        return Err(HubTrustError::InvalidEncoding {
            detail: "manifest version is empty or contains unsafe characters".to_owned(),
        });
    }
    if !is_allowed_hub_spdx(&manifest.license_spdx, manifest.class.clone())
        || manifest.license_spdx != target_digest.license_spdx
    {
        return Err(HubTrustError::LicenseNotAllowed {
            spdx: manifest.license_spdx.clone(),
            class: class_name(&manifest.class).to_owned(),
        });
    }
    if !is_valid_sha256_lower(&manifest.sha256) {
        return Err(HubTrustError::InvalidSha256 {
            digest: manifest.sha256.clone(),
        });
    }
    if manifest.byte_size == 0 || manifest.byte_size != target_digest.byte_size {
        return Err(HubTrustError::DigestMismatch {
            context: format!("manifest byte_size for '{id}'"),
        });
    }
    if manifest.mirrors.is_empty() || manifest.mirrors.len() > MAX_MANIFEST_MIRRORS {
        return Err(HubTrustError::InvalidMirrorUrl {
            url: String::new(),
            detail: format!("manifest must declare 1..={MAX_MANIFEST_MIRRORS} mirrors"),
        });
    }
    for mirror in &manifest.mirrors {
        if has_unsafe_text(&mirror.provider) {
            return Err(HubTrustError::InvalidMirrorUrl {
                url: mirror.url.clone(),
                detail: "mirror provider must not be empty".to_owned(),
            });
        }
        if let Some(oid) = &mirror.commit_oid
            && !is_valid_commit_oid_lower(oid)
        {
            return Err(HubTrustError::InvalidCommitOid { oid: oid.clone() });
        }
        if *class == HubArtifactClass::ModelWeight {
            let host = validate_weight_url_format(&mirror.url)?;
            let norm_host = host.trim_end_matches('.');
            if (norm_host == "huggingface.co" || norm_host.ends_with(".huggingface.co"))
                && !mirror
                    .commit_oid
                    .as_deref()
                    .is_some_and(is_valid_commit_oid_lower)
            {
                return Err(HubTrustError::InvalidCommitOid {
                    oid: mirror.commit_oid.clone().unwrap_or_default(),
                });
            }
        } else {
            let _ = validate_https_mirror_url(&mirror.url)?;
        }
    }
    if *class == HubArtifactClass::ModelWeight {
        if manifest.chunk_size == 0 || manifest.chunk_size > HUB_WEIGHT_CHUNK_BYTES {
            return Err(HubTrustError::InvalidChunkLayout {
                id: manifest.id.clone(),
                detail: format!("chunk_size must be 1..={HUB_WEIGHT_CHUNK_BYTES}"),
            });
        }
        let expected_chunks = manifest.byte_size.div_ceil(u64::from(manifest.chunk_size));
        if expected_chunks == 0
            || expected_chunks > HUB_MAX_WEIGHT_CHUNKS as u64
            || manifest.chunk_sha256s.len() as u64 != expected_chunks
        {
            return Err(HubTrustError::InvalidChunkLayout {
                id: manifest.id.clone(),
                detail: format!(
                    "expected {expected_chunks} chunk hashes, got {}",
                    manifest.chunk_sha256s.len()
                ),
            });
        }
        for digest in &manifest.chunk_sha256s {
            if !is_valid_sha256_lower(digest) {
                return Err(HubTrustError::InvalidSha256 {
                    digest: digest.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Verifies a static signed Sharbh Hub snapshot against a pinned `TUF` root and client state.
pub fn verify_static_hub_snapshot(
    snapshot_json: &[u8],
    pinned_root: &TufRootMetadata,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: HubVerifyOptions,
) -> Result<VerifiedHubSnapshot, HubTrustError> {
    if snapshot_json.len() > HUB_MAX_SNAPSHOT_BYTES {
        return Err(HubTrustError::SnapshotTooLarge {
            actual: snapshot_json.len(),
            max: HUB_MAX_SNAPSHOT_BYTES,
        });
    }
    validate_root_structure(pinned_root)?;
    let snap_pkg: StaticHubSnapshot =
        serde_json::from_slice(snapshot_json).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid StaticHubSnapshot JSON: {e}"),
        })?;
    if snap_pkg.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported snapshot schema_version {}",
                snap_pkg.schema_version
            ),
        });
    }

    // 1. Verify root metadata against pinned root; if rotated, verify against new root too.
    let empty_revoked = BTreeSet::new();
    let (root_bytes, _) = verify_dsse_threshold(
        "root",
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &snap_pkg.root_envelope,
        &pinned_root.keys,
        &pinned_root.root,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    let active_root: TufRootMetadata =
        serde_json::from_slice(&root_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufRootMetadata JSON: {e}"),
        })?;
    validate_root_structure(&active_root)?;
    let min_root = pinned_root.version.max(local_state.root_version);
    if active_root.version < min_root {
        return Err(HubTrustError::RollbackDetected {
            role: "root".to_owned(),
            incoming: active_root.version,
            pinned: min_root,
        });
    }
    check_not_expired("root", active_root.expires_utc_secs, now_utc_secs)?;
    if active_root.version > pinned_root.version {
        let _ = verify_dsse_threshold(
            "root",
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &snap_pkg.root_envelope,
            &active_root.keys,
            &active_root.root,
            &empty_revoked,
            MAX_TUF_METADATA_BYTES,
        )?;
    } else if active_root != *pinned_root {
        return Err(HubTrustError::SignatureInvalid {
            detail: "same-version TUF root differs from pinned root".to_owned(),
        });
    }

    // 2. Verify monotonic revocation epoch.
    let (rev_bytes, _) = verify_dsse_threshold(
        "revocation",
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &snap_pkg.revocation_envelope,
        &active_root.keys,
        &active_root.revocation,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    let revocation: TufRevocationMetadata =
        serde_json::from_slice(&rev_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufRevocationMetadata JSON: {e}"),
        })?;
    if revocation.epoch < local_state.revocation_epoch {
        return Err(HubTrustError::RollbackDetected {
            role: "revocation".to_owned(),
            incoming: revocation.epoch,
            pinned: local_state.revocation_epoch,
        });
    }
    check_not_expired("revocation", revocation.expires_utc_secs, now_utc_secs)?;
    let mut revoked_keys = BTreeSet::new();
    for key_id in &revocation.revoked_key_ids {
        if has_unsafe_text(key_id) || key_id.trim() != key_id {
            return Err(HubTrustError::InvalidEncoding {
                detail: "invalid revoked key id".to_owned(),
            });
        }
        revoked_keys.insert(key_id.clone());
    }
    let mut revoked_manifests = BTreeSet::new();
    for digest in &revocation.revoked_manifest_sha256s {
        if !is_valid_sha256_lower(digest) {
            return Err(HubTrustError::InvalidSha256 {
                digest: digest.clone(),
            });
        }
        revoked_manifests.insert(digest.clone());
    }

    // 3. Verify timestamp metadata.
    let (ts_bytes, _) = verify_dsse_threshold(
        "timestamp",
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &snap_pkg.timestamp_envelope,
        &active_root.keys,
        &active_root.timestamp,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    let timestamp: TufTimestampMetadata =
        serde_json::from_slice(&ts_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufTimestampMetadata JSON: {e}"),
        })?;
    if timestamp.version < local_state.timestamp_version {
        return Err(HubTrustError::RollbackDetected {
            role: "timestamp".to_owned(),
            incoming: timestamp.version,
            pinned: local_state.timestamp_version,
        });
    }
    check_not_expired("timestamp", timestamp.expires_utc_secs, now_utc_secs)?;
    if timestamp.revocation_epoch != revocation.epoch {
        return Err(HubTrustError::DigestMismatch {
            context: "timestamp revocation_epoch".to_owned(),
        });
    }

    // 4. Verify snapshot metadata bound to timestamp and revocation hashes.
    let (snapshot_bytes, _) = verify_dsse_threshold(
        "snapshot",
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_pkg.snapshot_envelope,
        &active_root.keys,
        &active_root.snapshot,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ct_eq_hex_digest(&snapshot_bytes, &timestamp.snapshot_sha256, "snapshot")?;
    let snapshot: TufSnapshotMetadata =
        serde_json::from_slice(&snapshot_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid TufSnapshotMetadata JSON: {e}"),
        })?;
    if snapshot.version != timestamp.snapshot_version {
        return Err(HubTrustError::DigestMismatch {
            context: "snapshot version vs timestamp".to_owned(),
        });
    }
    if snapshot.version < local_state.snapshot_version {
        return Err(HubTrustError::RollbackDetected {
            role: "snapshot".to_owned(),
            incoming: snapshot.version,
            pinned: local_state.snapshot_version,
        });
    }
    check_not_expired("snapshot", snapshot.expires_utc_secs, now_utc_secs)?;
    if snapshot.revocation_epoch != revocation.epoch {
        return Err(HubTrustError::DigestMismatch {
            context: "snapshot revocation_epoch".to_owned(),
        });
    }
    ct_eq_hex_digest(&rev_bytes, &snapshot.revocation_sha256, "revocation")?;
    validate_display_shard_digests(&snapshot.display_shards)?;

    // 5. Verify exact per-class targets set with zero extra unindexed roles.
    if snap_pkg.targets_envelopes.len() != snapshot.targets_versions.len()
        || !snap_pkg
            .targets_envelopes
            .keys()
            .all(|k| snapshot.targets_versions.contains_key(k))
    {
        return Err(HubTrustError::DigestMismatch {
            context: "targets_envelopes keys mismatch snapshot".to_owned(),
        });
    }

    let mut next_targets_versions = local_state.targets_versions.clone();
    let mut expected_manifests: BTreeMap<String, (HubArtifactClass, HubTargetDigest)> =
        BTreeMap::new();
    for (class, meta) in &snapshot.targets_versions {
        let Some(delegation) = active_root.targets.get(class) else {
            return Err(HubTrustError::CrossClassKeyViolation {
                key_id: String::new(),
                role: class_name(class).to_owned(),
            });
        };
        let Some(env) = snap_pkg.targets_envelopes.get(class) else {
            return Err(HubTrustError::DigestMismatch {
                context: format!("missing targets envelope for {}", class_name(class)),
            });
        };
        let (targets_bytes, _) = verify_dsse_threshold(
            class_name(class),
            HUB_DSSE_TARGETS_PAYLOAD_TYPE,
            env,
            &active_root.keys,
            delegation,
            &revoked_keys,
            MAX_TUF_METADATA_BYTES,
        )?;
        if targets_bytes.len() as u64 != meta.bytes {
            return Err(HubTrustError::DigestMismatch {
                context: format!("targets byte size for {}", class_name(class)),
            });
        }
        ct_eq_hex_digest(&targets_bytes, &meta.sha256, class_name(class))?;
        let targets: TufTargetsMetadata =
            serde_json::from_slice(&targets_bytes).map_err(|e| HubTrustError::InvalidEncoding {
                detail: format!("invalid TufTargetsMetadata JSON: {e}"),
            })?;
        if &targets.class != class || targets.version != meta.version {
            return Err(HubTrustError::DigestMismatch {
                context: format!("targets metadata mismatch for {}", class_name(class)),
            });
        }
        if let Some(&prev) = local_state.targets_versions.get(class)
            && targets.version < prev
        {
            return Err(HubTrustError::RollbackDetected {
                role: class_name(class).to_owned(),
                incoming: targets.version,
                pinned: prev,
            });
        }
        check_not_expired(class_name(class), targets.expires_utc_secs, now_utc_secs)?;
        next_targets_versions.insert(class.clone(), targets.version);

        for (id, digest) in targets.manifests {
            validate_artifact_id(&id, class)?;
            if expected_manifests
                .insert(id.clone(), (class.clone(), digest))
                .is_some()
            {
                return Err(HubTrustError::InvalidEncoding {
                    detail: format!("duplicate manifest id '{id}' across targets roles"),
                });
            }
        }
    }

    // 6. Verify every indexed manifest strictly against its own class delegation.
    if snap_pkg.manifest_envelopes.len() != expected_manifests.len()
        || !snap_pkg
            .manifest_envelopes
            .keys()
            .all(|k| expected_manifests.contains_key(k))
    {
        return Err(HubTrustError::DigestMismatch {
            context: "manifest_envelopes keys mismatch targets".to_owned(),
        });
    }

    let mut manifests = BTreeMap::new();
    for (id, (class, target_digest)) in expected_manifests {
        let Some(delegation) = active_root.targets.get(&class) else {
            return Err(HubTrustError::CrossClassKeyViolation {
                key_id: String::new(),
                role: class_name(&class).to_owned(),
            });
        };
        let Some(env) = snap_pkg.manifest_envelopes.get(&id) else {
            return Err(HubTrustError::DigestMismatch {
                context: format!("missing manifest envelope for '{id}'"),
            });
        };
        let (manifest_bytes, verified_key_ids) = verify_dsse_threshold(
            class_name(&class),
            HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
            env,
            &active_root.keys,
            delegation,
            &revoked_keys,
            MAX_TUF_METADATA_BYTES,
        )?;
        ct_eq_hex_digest(&manifest_bytes, &target_digest.sha256, &id)?;
        let manifest_sha256 = sha256_hex_lower(&manifest_bytes);
        if revoked_manifests.contains(&manifest_sha256) {
            return Err(HubTrustError::ManifestRevoked {
                sha256: manifest_sha256,
            });
        }
        if !class.is_known() {
            // Preserve forward compatibility across N-1..N-4 skew: verify envelope/digest/revocation,
            // then skip deserializing unknown-class manifests so older clients do not break.
            continue;
        }
        let manifest: HubManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
            HubTrustError::InvalidEncoding {
                detail: format!("invalid HubManifest JSON for '{id}': {e}"),
            }
        })?;
        if revoked_manifests.contains(&manifest.sha256) {
            return Err(HubTrustError::ManifestRevoked {
                sha256: manifest.sha256.clone(),
            });
        }
        validate_manifest_contents(&id, &class, &target_digest, &manifest, opts)?;
        manifests.insert(
            id,
            VerifiedManifestEntry {
                manifest,
                manifest_sha256,
                verified_key_ids,
            },
        );
    }

    let next_client_state = TufClientState {
        root_version: active_root.version,
        timestamp_version: timestamp.version,
        snapshot_version: snapshot.version,
        revocation_epoch: revocation.epoch,
        targets_versions: next_targets_versions,
    };

    Ok(VerifiedHubSnapshot {
        root: active_root,
        timestamp,
        snapshot,
        revocation,
        manifests,
        next_client_state,
    })
}

/// Validates a per-invocation `UserPinned` unsigned model weight request (`ADR-0014`).
pub fn authorize_user_pinned_weight(
    class: HubArtifactClass,
    req: &UserPinnedWeightRequest,
    org_mdm_active: bool,
) -> Result<HubTrustTier, HubTrustError> {
    if !class.allows_user_pinned() {
        return Err(HubTrustError::UserPinnedRequiresModelWeight);
    }
    if org_mdm_active {
        return Err(HubTrustError::UserPinnedBlockedByOrgMdm);
    }
    if !is_valid_commit_oid_lower(&req.commit_oid) {
        return Err(HubTrustError::InvalidCommitOid {
            oid: req.commit_oid.clone(),
        });
    }
    if !is_valid_sha256_lower(&req.expected_sha256) {
        return Err(HubTrustError::InvalidSha256 {
            digest: req.expected_sha256.clone(),
        });
    }
    if req.expected_bytes == 0 {
        return Err(HubTrustError::InvalidChunkLayout {
            id: req.expected_sha256.clone(),
            detail: "expected_bytes must be greater than zero".to_owned(),
        });
    }
    if !is_allowed_hub_spdx(&req.license_spdx, HubArtifactClass::ModelWeight) {
        return Err(HubTrustError::LicenseNotAllowed {
            spdx: req.license_spdx.clone(),
            class: class_name(&HubArtifactClass::ModelWeight).to_owned(),
        });
    }
    let _ = validate_weight_url_format(&req.mirror_url)?;
    Ok(HubTrustTier::UserPinned)
}

/// Builds a deterministic, signed [`StaticHubSnapshot`] for static Hub publishing and tests.
pub fn build_signed_hub_snapshot(
    root: &TufRootMetadata,
    revocation: &TufRevocationMetadata,
    manifests: &[HubManifest],
    versions: &HubSnapshotVersions,
    signing_keys: &HubSnapshotSigningKeys<'_>,
) -> Result<StaticHubSnapshot, HubTrustError> {
    let root_bytes = serde_json::to_vec(root).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize root: {e}"),
    })?;
    let root_envelope =
        sign_dsse_envelope(HUB_DSSE_ROOT_PAYLOAD_TYPE, &root_bytes, &signing_keys.root)?;

    let rev_bytes = serde_json::to_vec(revocation).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize revocation: {e}"),
    })?;
    let revocation_envelope = sign_dsse_envelope(
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &rev_bytes,
        &signing_keys.revocation,
    )?;
    let rev_sha256 = sha256_hex_lower(&rev_bytes);

    let mut grouped: BTreeMap<HubArtifactClass, BTreeMap<String, HubTargetDigest>> =
        BTreeMap::new();
    let mut manifest_envelopes = BTreeMap::new();
    for manifest in manifests {
        let Some(class_signers) = signing_keys.targets.get(&manifest.class) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!(
                    "missing signing keys for class {}",
                    class_name(&manifest.class)
                ),
            });
        };
        let m_bytes = serde_json::to_vec(manifest).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("serialize manifest '{}': {e}", manifest.id),
        })?;
        let m_sha = sha256_hex_lower(&m_bytes);
        let env = sign_dsse_envelope(HUB_DSSE_MANIFEST_PAYLOAD_TYPE, &m_bytes, class_signers)?;
        manifest_envelopes.insert(manifest.id.clone(), env);
        grouped.entry(manifest.class.clone()).or_default().insert(
            manifest.id.clone(),
            HubTargetDigest {
                sha256: m_sha,
                byte_size: manifest.byte_size,
                license_spdx: manifest.license_spdx.clone(),
                release: None,
            },
        );
    }

    let mut targets_envelopes = BTreeMap::new();
    let mut targets_meta_map = BTreeMap::new();
    for (class, map) in grouped {
        let Some(class_signers) = signing_keys.targets.get(&class) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("missing signing keys for class {}", class_name(&class)),
            });
        };
        let version = versions.targets_versions.get(&class).copied().unwrap_or(1);
        let targets = TufTargetsMetadata {
            class: class.clone(),
            version,
            expires_utc_secs: versions.expires_utc_secs,
            manifests: map,
        };
        let t_bytes = serde_json::to_vec(&targets).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("serialize targets {}: {e}", class_name(&class)),
        })?;
        let t_sha = sha256_hex_lower(&t_bytes);
        let env = sign_dsse_envelope(HUB_DSSE_TARGETS_PAYLOAD_TYPE, &t_bytes, class_signers)?;
        targets_envelopes.insert(class.clone(), env);
        targets_meta_map.insert(
            class,
            TufTargetFileMeta {
                version,
                sha256: t_sha,
                bytes: t_bytes.len() as u64,
            },
        );
    }

    let snapshot = TufSnapshotMetadata {
        version: versions.snapshot_version,
        expires_utc_secs: versions.expires_utc_secs,
        targets_versions: targets_meta_map,
        revocation_epoch: revocation.epoch,
        revocation_sha256: rev_sha256,
        display_shards: Vec::new(),
    };
    let snap_bytes = serde_json::to_vec(&snapshot).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize snapshot: {e}"),
    })?;
    let snapshot_envelope = sign_dsse_envelope(
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_bytes,
        &signing_keys.snapshot,
    )?;
    let snap_sha256 = sha256_hex_lower(&snap_bytes);

    let timestamp = TufTimestampMetadata {
        version: versions.timestamp_version,
        expires_utc_secs: versions.expires_utc_secs,
        snapshot_version: versions.snapshot_version,
        snapshot_sha256: snap_sha256,
        revocation_epoch: revocation.epoch,
    };
    let ts_bytes = serde_json::to_vec(&timestamp).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize timestamp: {e}"),
    })?;
    let timestamp_envelope = sign_dsse_envelope(
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &ts_bytes,
        &signing_keys.timestamp,
    )?;

    Ok(StaticHubSnapshot {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        generated_utc_secs: versions.generated_utc_secs,
        root_envelope,
        timestamp_envelope,
        snapshot_envelope,
        revocation_envelope,
        targets_envelopes,
        manifest_envelopes,
    })
}

/// Verifies that none of `verified_key_ids` (nor their raw Ed25519 pubkey SHA-256) is revoked.
fn ensure_no_revoked_signer_digests(
    role: &str,
    verified_key_ids: &[String],
    keys: &BTreeMap<String, String>,
    revoked_keys: &BTreeSet<String>,
) -> Result<(), HubTrustError> {
    for key_id in verified_key_ids {
        if revoked_keys.contains(key_id) {
            return Err(HubTrustError::KeyRevoked {
                key_id: key_id.clone(),
            });
        }
        if let Some(pk_hex) = keys.get(key_id) {
            let pk_sha = ed25519_pubkey_sha256_hex(pk_hex)?;
            if revoked_keys.contains(&pk_sha) {
                return Err(HubTrustError::KeyRevoked {
                    key_id: format!("{role}:{key_id}:{pk_sha}"),
                });
            }
        }
    }
    Ok(())
}

fn check_release_role_ttl(
    role: &str,
    generated_utc_secs: i64,
    expires_utc_secs: i64,
    max_ttl_secs: i64,
    effective_now: i64,
) -> Result<(), HubTrustError> {
    check_not_expired(role, expires_utc_secs, effective_now)?;
    let ttl = expires_utc_secs.saturating_sub(generated_utc_secs);
    if ttl <= 0 || ttl > max_ttl_secs {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("release '{role}' TTL {ttl}s exceeds 1..={max_ttl_secs}s"),
        });
    }
    Ok(())
}

fn validate_release_root_step(
    active_root: &TufRootMetadata,
    envelope: &HubDsseEnvelope,
    require_min_threshold: u8,
) -> Result<TufRootMetadata, HubTrustError> {
    if envelope.payload_type != HUB_DSSE_ROOT_PAYLOAD_TYPE {
        return Err(HubTrustError::PayloadTypeMismatch {
            expected: HUB_DSSE_ROOT_PAYLOAD_TYPE.to_owned(),
            actual: envelope.payload_type.clone(),
        });
    }
    let next_bytes = decode_base64_bounded(&envelope.payload, MAX_TUF_METADATA_BYTES)?;
    let next_root: TufRootMetadata =
        serde_json::from_slice(&next_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid rotated release TufRootMetadata JSON: {e}"),
        })?;
    validate_root_structure(&next_root)?;
    if next_root.root.threshold < require_min_threshold {
        return Err(HubTrustError::ThresholdNotMet {
            role: "root".to_owned(),
            verified: usize::from(next_root.root.threshold),
            required: usize::from(require_min_threshold),
        });
    }
    let expected_ver = active_root.version.saturating_add(1);
    if next_root.version != expected_ver {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "release root rotation must advance sequentially ({} -> {expected_ver}), got {}",
                active_root.version, next_root.version
            ),
        });
    }
    let old_allowed: BTreeSet<&str> = active_root
        .root
        .key_ids
        .iter()
        .map(String::as_str)
        .collect();
    let new_allowed: BTreeSet<&str> = next_root.root.key_ids.iter().map(String::as_str).collect();
    let mut old_sigs = Vec::new();
    let mut new_sigs = Vec::new();
    for sig in &envelope.signatures {
        let in_old = old_allowed.contains(sig.keyid.as_str());
        let in_new = new_allowed.contains(sig.keyid.as_str());
        if !in_old && !in_new {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!(
                    "release root rotation carries unauthorized signer keyid '{}'",
                    sig.keyid
                ),
            });
        }
        if in_old {
            old_sigs.push(sig.clone());
        }
        if in_new {
            new_sigs.push(sig.clone());
        }
    }
    let old_env = HubDsseEnvelope {
        payload_type: envelope.payload_type.clone(),
        payload: envelope.payload.clone(),
        signatures: old_sigs,
    };
    let new_env = HubDsseEnvelope {
        payload_type: envelope.payload_type.clone(),
        payload: envelope.payload.clone(),
        signatures: new_sigs,
    };
    let empty_revoked = BTreeSet::new();
    let _ = verify_dsse_threshold(
        "root",
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &old_env,
        &active_root.keys,
        &active_root.root,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    let _ = verify_dsse_threshold(
        "root",
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &new_env,
        &next_root.keys,
        &next_root.root,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    Ok(next_root)
}

fn validate_release_target_metadata(
    id: &str,
    digest: &HubTargetDigest,
    revoked_keys: &BTreeSet<String>,
    revoked_manifests: &BTreeSet<String>,
) -> Result<(), HubTrustError> {
    if !is_valid_sha256_lower(&digest.sha256) {
        return Err(HubTrustError::InvalidSha256 {
            digest: digest.sha256.clone(),
        });
    }
    if revoked_manifests.contains(&digest.sha256) {
        return Err(HubTrustError::ManifestRevoked {
            sha256: digest.sha256.clone(),
        });
    }
    let Some(meta) = digest.release.as_ref() else {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("release target '{id}' missing ReleaseTargetMetadata"),
        });
    };
    if meta.schema_version != RELEASE_TARGET_METADATA_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported ReleaseTargetMetadata schema_version {}",
                meta.schema_version
            ),
        });
    }
    if has_unsafe_text(&meta.channel)
        || has_unsafe_text(&meta.semver)
        || has_unsafe_text(&meta.target)
        || has_unsafe_text(&meta.native_sig_kind)
    {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("release target '{id}' contains empty or unsafe metadata"),
        });
    }
    if let Some(floor) = meta.min_allowed_semver.as_deref()
        && has_unsafe_text(floor)
    {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("release target '{id}' has unsafe min_allowed_semver"),
        });
    }
    if !matches!(
        meta.native_sig_kind.as_str(),
        "apple_notarized" | "windows_authenticode" | "linux_tuf_sigstore"
    ) {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "release target '{id}' has unsupported native_sig_kind '{}'",
                meta.native_sig_kind
            ),
        });
    }
    if meta.allowed_ssh_key_sha256s.is_empty()
        || meta.allowed_ssh_key_sha256s.len() > MAX_ALLOWED_SSH_KEY_DIGESTS
    {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "release target '{id}' allowed_ssh_key_sha256s count must be 1..={MAX_ALLOWED_SSH_KEY_DIGESTS}"
            ),
        });
    }
    for ssh_sha in &meta.allowed_ssh_key_sha256s {
        if !is_valid_sha256_lower(ssh_sha) {
            return Err(HubTrustError::InvalidSha256 {
                digest: ssh_sha.clone(),
            });
        }
        if revoked_keys.contains(ssh_sha) {
            return Err(HubTrustError::KeyRevoked {
                key_id: ssh_sha.clone(),
            });
        }
    }
    if meta.rollout_cohorts.len() > MAX_ROLLOUT_COHORTS {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "release target '{id}' rollout_cohorts count {} exceeds cap {MAX_ROLLOUT_COHORTS}",
                meta.rollout_cohorts.len()
            ),
        });
    }
    let mut seen_cohorts = BTreeSet::new();
    for rule in &meta.rollout_cohorts {
        if !is_valid_cohort_name(&rule.cohort) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "release target '{}' has invalid rollout cohort '{}'",
                    sanitize_hub_detail(id),
                    sanitize_hub_detail(&rule.cohort)
                ),
            });
        }
        if rule.rollout_percent > 100 {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "release target '{}' rollout cohort '{}' percent {} exceeds 100",
                    sanitize_hub_detail(id),
                    sanitize_hub_detail(&rule.cohort),
                    rule.rollout_percent
                ),
            });
        }
        if rule.not_before_utc_secs < 0 {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "release target '{}' rollout cohort '{}' has negative not_before_utc_secs",
                    sanitize_hub_detail(id),
                    sanitize_hub_detail(&rule.cohort)
                ),
            });
        }
        let folded = rule.cohort.to_ascii_lowercase();
        if !seen_cohorts.insert(folded) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "release target '{}' has duplicate rollout cohort '{}'",
                    sanitize_hub_detail(id),
                    sanitize_hub_detail(&rule.cohort)
                ),
            });
        }
    }
    Ok(())
}

fn is_hub_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E01EF}'
    )
}

fn sanitize_hub_detail(raw: &str) -> String {
    const MAX_LEN: usize = 96;
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw
        .chars()
        .filter(|c| !c.is_control() && !is_hub_bidi_or_invisible(*c))
        .enumerate()
    {
        if count >= MAX_LEN {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Domain separation prefix for deterministic staged fleet rollout bucketing (`ADR-0043`).
pub const ROLLOUT_BUCKET_DOMAIN: &[u8] = b"srx.release.rollout.v1\0";

/// Returns `true` when `name` is a valid fleet rollout cohort identifier.
pub fn is_valid_cohort_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_COHORT_NAME_BYTES
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Outcome of evaluating signed `TUF` staged fleet rollout rules (`ADR-0043`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutEligibility {
    Eligible {
        cohort: String,
        bucket: u8,
        rollout_percent: u8,
    },
    HeldByPercentage {
        cohort: String,
        bucket: u8,
        rollout_percent: u8,
    },
    HeldUntilUtc {
        cohort: String,
        not_before_utc_secs: i64,
    },
    CohortNotTargeted {
        requested_cohort: String,
    },
}

/// Deterministically maps `(cohort_seed, channel, semver, cohort)` to a bucket in `0..=99`.
pub fn compute_rollout_bucket(cohort_seed: &str, channel: &str, semver: &str, cohort: &str) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(ROLLOUT_BUCKET_DOMAIN);
    let cohort_folded = cohort.to_ascii_lowercase();
    for field in [cohort_seed, channel, semver, cohort_folded.as_str()] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    let digest = hasher.finalize();
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(head) % 100) as u8
}

/// Evaluates signed `TUF` staged fleet rollout rules for one host cohort and seed.
pub fn evaluate_rollout_cohorts(
    rules: &[RolloutCohortRule],
    requested_cohort: &str,
    cohort_seed: &str,
    channel: &str,
    semver: &str,
    now_utc_secs: i64,
) -> RolloutEligibility {
    if !is_valid_cohort_name(requested_cohort) {
        return RolloutEligibility::CohortNotTargeted {
            requested_cohort: sanitize_hub_detail(requested_cohort),
        };
    }
    if rules.is_empty() {
        return RolloutEligibility::Eligible {
            cohort: requested_cohort.to_owned(),
            bucket: 0,
            rollout_percent: 100,
        };
    }
    let matched = rules
        .iter()
        .find(|r| r.cohort.eq_ignore_ascii_case(requested_cohort))
        .or_else(|| {
            rules
                .iter()
                .find(|r| r.cohort.eq_ignore_ascii_case("default"))
        });
    let Some(rule) = matched else {
        return RolloutEligibility::CohortNotTargeted {
            requested_cohort: requested_cohort.to_owned(),
        };
    };
    if rule.not_before_utc_secs < 0 {
        return RolloutEligibility::HeldUntilUtc {
            cohort: sanitize_hub_detail(&rule.cohort),
            not_before_utc_secs: i64::MAX,
        };
    }
    if now_utc_secs < 0 || (rule.not_before_utc_secs > 0 && now_utc_secs < rule.not_before_utc_secs)
    {
        return RolloutEligibility::HeldUntilUtc {
            cohort: sanitize_hub_detail(&rule.cohort),
            not_before_utc_secs: rule.not_before_utc_secs,
        };
    }
    if rule.rollout_percent > 100 {
        return RolloutEligibility::HeldByPercentage {
            cohort: sanitize_hub_detail(&rule.cohort),
            bucket: 99,
            rollout_percent: 0,
        };
    }
    if rule.rollout_percent < 100 && cohort_seed.trim().is_empty() {
        return RolloutEligibility::HeldByPercentage {
            cohort: sanitize_hub_detail(&rule.cohort),
            bucket: 99,
            rollout_percent: rule.rollout_percent,
        };
    }
    let bucket = compute_rollout_bucket(cohort_seed, channel, semver, &rule.cohort);
    if rule.rollout_percent == 0 || bucket >= rule.rollout_percent {
        RolloutEligibility::HeldByPercentage {
            cohort: sanitize_hub_detail(&rule.cohort),
            bucket,
            rollout_percent: rule.rollout_percent,
        }
    } else {
        RolloutEligibility::Eligible {
            cohort: sanitize_hub_detail(&rule.cohort),
            bucket,
            rollout_percent: rule.rollout_percent,
        }
    }
}

fn is_all_zero_ct(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    core::hint::black_box(acc) == 0
}

type PqcKeyMap = BTreeMap<String, (ReleasePqcAlgorithm, Vec<u8>)>;

struct ValidatedPqcAnchor {
    root_threshold: u8,
    root_key_ids: BTreeSet<String>,
    targets_threshold: u8,
    targets_key_ids: BTreeSet<String>,
    keys: PqcKeyMap,
}

fn validate_release_pqc_anchor(
    anchor: &ReleasePqcTrustAnchor,
    active_root_version: u64,
) -> Result<ValidatedPqcAnchor, HubTrustError> {
    if anchor.schema_version != RELEASE_PQC_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported ReleasePqcTrustAnchor schema_version {}",
                anchor.schema_version
            ),
        });
    }
    if anchor.root_version != active_root_version {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "PQC trust anchor root_version {} does not match active root version {active_root_version}",
                anchor.root_version
            ),
        });
    }
    if anchor.keys.is_empty() || anchor.keys.len() > MAX_RELEASE_PQC_KEYS {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!("PQC trust anchor key count must be 1..={MAX_RELEASE_PQC_KEYS}"),
        });
    }
    let mut keys = PqcKeyMap::new();
    for entry in &anchor.keys {
        if !is_valid_key_id(&entry.key_id) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid PQC key_id '{}'", entry.key_id),
            });
        }
        let expected_len = entry.algorithm.public_key_bytes();
        let pk_bytes = decode_base64_bounded(&entry.public_key_b64, expected_len)?;
        if pk_bytes.len() != expected_len || is_all_zero_ct(&pk_bytes) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "PQC public key '{}' must be {expected_len} non-zero bytes",
                    entry.key_id
                ),
            });
        }
        if keys
            .insert(entry.key_id.clone(), (entry.algorithm, pk_bytes))
            .is_some()
        {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("duplicate PQC key_id '{}'", entry.key_id),
            });
        }
    }
    if anchor.root_threshold == 0 || anchor.targets_threshold == 0 {
        return Err(HubTrustError::InvalidEncoding {
            detail: "PQC root and targets thresholds must be >= 1".to_owned(),
        });
    }
    let root_key_ids = validate_pqc_role_keys(
        "pqc-root",
        anchor.root_threshold,
        &anchor.root_key_ids,
        &keys,
    )?;
    let targets_key_ids = validate_pqc_role_keys(
        "pqc-targets",
        anchor.targets_threshold,
        &anchor.targets_key_ids,
        &keys,
    )?;
    if let Some(overlap) = root_key_ids.intersection(&targets_key_ids).next() {
        return Err(HubTrustError::CrossClassKeyViolation {
            key_id: overlap.clone(),
            role: "pqc-targets".to_owned(),
        });
    }
    Ok(ValidatedPqcAnchor {
        root_threshold: anchor.root_threshold,
        root_key_ids,
        targets_threshold: anchor.targets_threshold,
        targets_key_ids,
        keys,
    })
}

fn validate_pqc_role_keys(
    role: &str,
    threshold: u8,
    raw_ids: &[String],
    keys: &PqcKeyMap,
) -> Result<BTreeSet<String>, HubTrustError> {
    if raw_ids.is_empty() || raw_ids.len() > MAX_RELEASE_PQC_SIGNATURES_PER_ROLE {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "{role} key list length must be 1..={MAX_RELEASE_PQC_SIGNATURES_PER_ROLE}"
            ),
        });
    }
    let mut set = BTreeSet::new();
    for key_id in raw_ids {
        if !is_valid_key_id(key_id) || !set.insert(key_id.clone()) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid or duplicate key_id '{key_id}' in {role}"),
            });
        }
        if !keys.contains_key(key_id) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("{role} references unknown PQC key_id '{key_id}'"),
            });
        }
    }
    if set.len() < usize::from(threshold) {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "{role} threshold {threshold} exceeds key count {}",
                set.len()
            ),
        });
    }
    Ok(set)
}

#[allow(clippy::too_many_arguments)]
fn verify_pqc_role_signatures(
    role: &str,
    threshold: u8,
    allowed_ids: &BTreeSet<String>,
    keys: &PqcKeyMap,
    revoked_keys: &BTreeSet<String>,
    pae_bytes: &[u8],
    context: &[u8],
    signatures: &[ReleasePqcSignature],
    verifier: &dyn ReleasePqcVerifier,
) -> Result<(), HubTrustError> {
    let mut seen = BTreeSet::new();
    let mut verified_count = 0usize;
    for sig in signatures {
        if !is_valid_key_id(&sig.key_id) || !seen.insert(sig.key_id.as_str()) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("invalid or duplicate PQC signature key_id '{}'", sig.key_id),
            });
        }
        if is_hub_key_revoked(&sig.key_id, None, revoked_keys) {
            return Err(HubTrustError::KeyRevoked {
                key_id: sig.key_id.clone(),
            });
        }
        if !allowed_ids.contains(sig.key_id.as_str()) {
            if keys.contains_key(&sig.key_id) {
                return Err(HubTrustError::CrossClassKeyViolation {
                    key_id: sig.key_id.clone(),
                    role: role.to_owned(),
                });
            }
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("unknown PQC signer key_id '{}'", sig.key_id),
            });
        }
        let Some((anchor_alg, pk_bytes)) = keys.get(&sig.key_id) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("missing PQC public key for '{}'", sig.key_id),
            });
        };
        if *anchor_alg != sig.algorithm {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!(
                    "PQC algorithm mismatch for '{}': expected {}, got {}",
                    sig.key_id,
                    anchor_alg.as_str(),
                    sig.algorithm.as_str()
                ),
            });
        }
        let pk_sha = sha256_hex_lower(pk_bytes);
        if is_hub_key_revoked(&sig.key_id, Some(&pk_sha), revoked_keys) {
            return Err(HubTrustError::KeyRevoked {
                key_id: sig.key_id.clone(),
            });
        }
        let expected_sig_len = sig.algorithm.signature_bytes();
        let sig_bytes = decode_base64_bounded(&sig.sig_b64, expected_sig_len)?;
        if sig_bytes.len() != expected_sig_len || is_all_zero_ct(&sig_bytes) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!(
                    "PQC signature for '{}' must be {expected_sig_len} non-zero bytes",
                    sig.key_id
                ),
            });
        }
        let ok = verifier.verify_pqc(sig.algorithm, pk_bytes, pae_bytes, context, &sig_bytes)?;
        if !ok {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("PQC signature verification failed for '{}'", sig.key_id),
            });
        }
        verified_count += 1;
    }
    if verified_count < usize::from(threshold) {
        return Err(HubTrustError::ThresholdNotMet {
            role: role.to_owned(),
            verified: verified_count,
            required: usize::from(threshold),
        });
    }
    Ok(())
}

/// Attaches detached PQC signatures over `TUF` `root` and `targets` DSSE PAE bytes to `bundle`.
pub fn attach_pqc_envelope_to_release_bundle(
    bundle: &mut ReleaseTrustBundle,
    root_signers: &[(&str, ReleasePqcAlgorithm)],
    targets_signers: &[(&str, ReleasePqcAlgorithm)],
    signer: &dyn ReleasePqcSigner,
) -> Result<(), HubTrustError> {
    if root_signers.is_empty() || root_signers.len() > MAX_RELEASE_PQC_SIGNATURES_PER_ROLE {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "root PQC signer count must be 1..={MAX_RELEASE_PQC_SIGNATURES_PER_ROLE}"
            ),
        });
    }
    if targets_signers.is_empty() || targets_signers.len() > MAX_RELEASE_PQC_SIGNATURES_PER_ROLE {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "targets PQC signer count must be 1..={MAX_RELEASE_PQC_SIGNATURES_PER_ROLE}"
            ),
        });
    }
    if bundle.snapshot.root_envelope.payload_type != HUB_DSSE_ROOT_PAYLOAD_TYPE {
        return Err(HubTrustError::PayloadTypeMismatch {
            expected: HUB_DSSE_ROOT_PAYLOAD_TYPE.to_owned(),
            actual: bundle.snapshot.root_envelope.payload_type.clone(),
        });
    }
    let root_bytes = decode_base64_bounded(
        &bundle.snapshot.root_envelope.payload,
        MAX_TUF_METADATA_BYTES,
    )?;
    let root_pae = dsse_pae(HUB_DSSE_ROOT_PAYLOAD_TYPE, &root_bytes);

    let release_class = release_artifact_class();
    let Some(targets_env) = bundle.snapshot.targets_envelopes.get(&release_class) else {
        return Err(HubTrustError::DigestMismatch {
            context: "missing os_release envelope in targets_envelopes".to_owned(),
        });
    };
    if targets_env.payload_type != HUB_DSSE_TARGETS_PAYLOAD_TYPE {
        return Err(HubTrustError::PayloadTypeMismatch {
            expected: HUB_DSSE_TARGETS_PAYLOAD_TYPE.to_owned(),
            actual: targets_env.payload_type.clone(),
        });
    }
    let targets_bytes = decode_base64_bounded(&targets_env.payload, MAX_TUF_METADATA_BYTES)?;
    let targets_pae = dsse_pae(HUB_DSSE_TARGETS_PAYLOAD_TYPE, &targets_bytes);

    let mut root_signatures = Vec::with_capacity(root_signers.len());
    for &(key_id, algorithm) in root_signers {
        let sig = signer.sign_pqc(algorithm, key_id, &root_pae, RELEASE_PQC_ROOT_CTX)?;
        if sig.len() != algorithm.signature_bytes() || is_all_zero_ct(&sig) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("signer returned invalid PQC signature for '{key_id}'"),
            });
        }
        root_signatures.push(ReleasePqcSignature {
            key_id: key_id.to_owned(),
            algorithm,
            sig_b64: encode_base64(&sig),
        });
    }

    let mut targets_signatures = Vec::with_capacity(targets_signers.len());
    for &(key_id, algorithm) in targets_signers {
        let sig = signer.sign_pqc(algorithm, key_id, &targets_pae, RELEASE_PQC_TARGETS_CTX)?;
        if sig.len() != algorithm.signature_bytes() || is_all_zero_ct(&sig) {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("signer returned invalid PQC signature for '{key_id}'"),
            });
        }
        targets_signatures.push(ReleasePqcSignature {
            key_id: key_id.to_owned(),
            algorithm,
            sig_b64: encode_base64(&sig),
        });
    }

    bundle.pqc = Some(ReleasePqcEnvelope {
        schema_version: RELEASE_PQC_SCHEMA_VERSION,
        root_signatures,
        targets_signatures,
    });
    Ok(())
}

/// Verifies a disjoint OS release [`ReleaseTrustBundle`] (`ADR-0043`).
pub fn verify_release_trust_bundle(
    bundle_json: &[u8],
    compiled_root: &TufRootMetadata,
    persisted_root: Option<&TufRootMetadata>,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: ReleaseVerifyOptions,
) -> Result<VerifiedReleaseBundle, HubTrustError> {
    verify_release_trust_bundle_with_pqc(
        bundle_json,
        compiled_root,
        persisted_root,
        local_state,
        now_utc_secs,
        opts,
        None,
        ReleasePqcPolicy::Optional,
        ReleasePqcBudget::default(),
        None,
    )
}

/// Verifies an OS release [`ReleaseTrustBundle`] with optional bounded hybrid PQC verification (`v0.3.0+`).
///
/// Classical Ed25519 `TUF` checks run first so forged bundles trigger zero PQC verification calls.
#[allow(clippy::too_many_arguments)]
pub fn verify_release_trust_bundle_with_pqc(
    bundle_json: &[u8],
    compiled_root: &TufRootMetadata,
    persisted_root: Option<&TufRootMetadata>,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: ReleaseVerifyOptions,
    pqc_anchor: Option<&ReleasePqcTrustAnchor>,
    pqc_policy: ReleasePqcPolicy,
    pqc_budget: ReleasePqcBudget,
    pqc_verifier: Option<&dyn ReleasePqcVerifier>,
) -> Result<VerifiedReleaseBundle, HubTrustError> {
    if bundle_json.len() > HUB_MAX_SNAPSHOT_BYTES {
        return Err(HubTrustError::SnapshotTooLarge {
            actual: bundle_json.len(),
            max: HUB_MAX_SNAPSHOT_BYTES,
        });
    }
    validate_root_structure(compiled_root)?;
    let mut active_root = match persisted_root {
        Some(persisted) => {
            validate_root_structure(persisted)?;
            if persisted.version >= compiled_root.version {
                persisted.clone()
            } else {
                compiled_root.clone()
            }
        }
        None => compiled_root.clone(),
    };
    if active_root.root.threshold < opts.require_min_root_threshold {
        return Err(HubTrustError::ThresholdNotMet {
            role: "root".to_owned(),
            verified: usize::from(active_root.root.threshold),
            required: usize::from(opts.require_min_root_threshold),
        });
    }

    let bundle: ReleaseTrustBundle =
        serde_json::from_slice(bundle_json).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid ReleaseTrustBundle JSON: {e}"),
        })?;
    if bundle.root_chain.len() > MAX_RELEASE_ROOT_CHAIN_LEN {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "root_chain length {} exceeds max {MAX_RELEASE_ROOT_CHAIN_LEN}",
                bundle.root_chain.len()
            ),
        });
    }
    let snap_pkg = &bundle.snapshot;
    if snap_pkg.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported release snapshot schema_version {}",
                snap_pkg.schema_version
            ),
        });
    }

    // 1. Walk sequential v -> v+1 root rotation links in root_chain.
    let empty_revoked = BTreeSet::new();
    for env in &bundle.root_chain {
        active_root =
            validate_release_root_step(&active_root, env, opts.require_min_root_threshold)?;
    }

    // Verify snapshot.root_envelope matches active_root or performs the final v -> v+1 step.
    if snap_pkg.root_envelope.payload_type != HUB_DSSE_ROOT_PAYLOAD_TYPE {
        return Err(HubTrustError::PayloadTypeMismatch {
            expected: HUB_DSSE_ROOT_PAYLOAD_TYPE.to_owned(),
            actual: snap_pkg.root_envelope.payload_type.clone(),
        });
    }
    let snap_root_bytes_peek =
        decode_base64_bounded(&snap_pkg.root_envelope.payload, MAX_TUF_METADATA_BYTES)?;
    let snap_root_peek: TufRootMetadata =
        serde_json::from_slice(&snap_root_bytes_peek).map_err(|e| {
            HubTrustError::InvalidEncoding {
                detail: format!("invalid release snapshot root JSON: {e}"),
            }
        })?;
    validate_root_structure(&snap_root_peek)?;
    let root_verified_ids = if snap_root_peek.version == active_root.version.saturating_add(1) {
        active_root = validate_release_root_step(
            &active_root,
            &snap_pkg.root_envelope,
            opts.require_min_root_threshold,
        )?;
        active_root.root.key_ids.clone()
    } else {
        let (_, verified_ids) = verify_dsse_threshold(
            "root",
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &snap_pkg.root_envelope,
            &active_root.keys,
            &active_root.root,
            &empty_revoked,
            MAX_TUF_METADATA_BYTES,
        )?;
        if snap_root_peek.version != active_root.version || snap_root_peek != active_root {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "snapshot root version {} does not match anchored root version {}",
                    snap_root_peek.version, active_root.version
                ),
            });
        }
        verified_ids
    };
    let min_root = compiled_root.version.max(local_state.root_version);
    if active_root.version < min_root {
        return Err(HubTrustError::RollbackDetected {
            role: "root".to_owned(),
            incoming: active_root.version,
            pinned: min_root,
        });
    }

    let effective_now = now_utc_secs.max(opts.last_verified_utc_secs);
    let mut warnings = Vec::new();
    if opts.mode == ReleaseVerifyMode::Online
        && snap_pkg.generated_utc_secs > effective_now.saturating_add(RELEASE_MAX_CLOCK_SKEW_SECS)
    {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "release bundle generated_utc_secs {} exceeds future skew limit ({} + {RELEASE_MAX_CLOCK_SKEW_SECS})",
                snap_pkg.generated_utc_secs, effective_now
            ),
        });
    }
    if opts.mode == ReleaseVerifyMode::Online {
        check_release_role_ttl(
            "root",
            snap_pkg.generated_utc_secs,
            active_root.expires_utc_secs,
            RELEASE_ROOT_MAX_TTL_SECS,
            effective_now,
        )?;
    }

    // 2. Verify monotonic revocation epoch and collect revoked key ids / raw pubkey digests.
    let (rev_bytes, rev_verified_ids) = verify_dsse_threshold(
        "revocation",
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &snap_pkg.revocation_envelope,
        &active_root.keys,
        &active_root.revocation,
        &empty_revoked,
        MAX_TUF_METADATA_BYTES,
    )?;
    let revocation: TufRevocationMetadata =
        serde_json::from_slice(&rev_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid release TufRevocationMetadata JSON: {e}"),
        })?;
    if revocation.epoch < local_state.revocation_epoch {
        return Err(HubTrustError::RollbackDetected {
            role: "revocation".to_owned(),
            incoming: revocation.epoch,
            pinned: local_state.revocation_epoch,
        });
    }
    if opts.mode == ReleaseVerifyMode::Online {
        check_not_expired("revocation", revocation.expires_utc_secs, effective_now)?;
    }
    let mut revoked_keys = BTreeSet::new();
    for key_id in &revocation.revoked_key_ids {
        if has_unsafe_text(key_id) || key_id.trim() != key_id {
            return Err(HubTrustError::InvalidEncoding {
                detail: "invalid revoked key id".to_owned(),
            });
        }
        revoked_keys.insert(key_id.clone());
    }
    let mut revoked_manifests = BTreeSet::new();
    for digest in &revocation.revoked_manifest_sha256s {
        if !is_valid_sha256_lower(digest) {
            return Err(HubTrustError::InvalidSha256 {
                digest: digest.clone(),
            });
        }
        revoked_manifests.insert(digest.clone());
    }
    ensure_no_revoked_signer_digests("root", &root_verified_ids, &active_root.keys, &revoked_keys)?;
    ensure_no_revoked_signer_digests(
        "revocation",
        &rev_verified_ids,
        &active_root.keys,
        &revoked_keys,
    )?;

    // 3. Verify timestamp metadata (warn-only when stale offline).
    let (ts_bytes, ts_verified_ids) = verify_dsse_threshold(
        "timestamp",
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &snap_pkg.timestamp_envelope,
        &active_root.keys,
        &active_root.timestamp,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ensure_no_revoked_signer_digests(
        "timestamp",
        &ts_verified_ids,
        &active_root.keys,
        &revoked_keys,
    )?;
    let timestamp: TufTimestampMetadata =
        serde_json::from_slice(&ts_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid release TufTimestampMetadata JSON: {e}"),
        })?;
    if timestamp.version < local_state.timestamp_version {
        return Err(HubTrustError::RollbackDetected {
            role: "timestamp".to_owned(),
            incoming: timestamp.version,
            pinned: local_state.timestamp_version,
        });
    }
    if opts.mode == ReleaseVerifyMode::Online {
        check_release_role_ttl(
            "timestamp",
            snap_pkg.generated_utc_secs,
            timestamp.expires_utc_secs,
            RELEASE_TIMESTAMP_MAX_TTL_SECS,
            effective_now,
        )?;
    } else if timestamp.expires_utc_secs <= effective_now {
        warnings.push(format!(
            "offline release timestamp expired at {} (effective now {})",
            timestamp.expires_utc_secs, effective_now
        ));
    }
    if timestamp.revocation_epoch != revocation.epoch {
        return Err(HubTrustError::DigestMismatch {
            context: "release timestamp revocation_epoch".to_owned(),
        });
    }

    // 4. Verify snapshot metadata bound to timestamp and revocation hashes.
    let (snapshot_bytes, snap_verified_ids) = verify_dsse_threshold(
        "snapshot",
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_pkg.snapshot_envelope,
        &active_root.keys,
        &active_root.snapshot,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ensure_no_revoked_signer_digests(
        "snapshot",
        &snap_verified_ids,
        &active_root.keys,
        &revoked_keys,
    )?;
    ct_eq_hex_digest(&snapshot_bytes, &timestamp.snapshot_sha256, "snapshot")?;
    let snapshot: TufSnapshotMetadata =
        serde_json::from_slice(&snapshot_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid release TufSnapshotMetadata JSON: {e}"),
        })?;
    if snapshot.version != timestamp.snapshot_version {
        return Err(HubTrustError::DigestMismatch {
            context: "release snapshot version vs timestamp".to_owned(),
        });
    }
    if snapshot.version < local_state.snapshot_version {
        return Err(HubTrustError::RollbackDetected {
            role: "snapshot".to_owned(),
            incoming: snapshot.version,
            pinned: local_state.snapshot_version,
        });
    }
    if opts.mode == ReleaseVerifyMode::Online {
        check_release_role_ttl(
            "snapshot",
            snap_pkg.generated_utc_secs,
            snapshot.expires_utc_secs,
            RELEASE_SNAPSHOT_MAX_TTL_SECS,
            effective_now,
        )?;
    }
    if snapshot.revocation_epoch != revocation.epoch {
        return Err(HubTrustError::DigestMismatch {
            context: "release snapshot revocation_epoch".to_owned(),
        });
    }
    ct_eq_hex_digest(&rev_bytes, &snapshot.revocation_sha256, "revocation")?;

    // 5. Verify os_release targets metadata and every ReleaseTargetMetadata entry.
    let release_class = release_artifact_class();
    let Some(delegation) = active_root.targets.get(&release_class) else {
        return Err(HubTrustError::CrossClassKeyViolation {
            key_id: String::new(),
            role: RELEASE_ARTIFACT_CLASS_ID.to_owned(),
        });
    };
    let Some(target_meta) = snapshot.targets_versions.get(&release_class) else {
        return Err(HubTrustError::DigestMismatch {
            context: "missing os_release entry in snapshot.targets_versions".to_owned(),
        });
    };
    let Some(targets_env) = snap_pkg.targets_envelopes.get(&release_class) else {
        return Err(HubTrustError::DigestMismatch {
            context: "missing os_release envelope in targets_envelopes".to_owned(),
        });
    };
    let (targets_bytes, tgt_verified_ids) = verify_dsse_threshold(
        RELEASE_ARTIFACT_CLASS_ID,
        HUB_DSSE_TARGETS_PAYLOAD_TYPE,
        targets_env,
        &active_root.keys,
        delegation,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ensure_no_revoked_signer_digests(
        RELEASE_ARTIFACT_CLASS_ID,
        &tgt_verified_ids,
        &active_root.keys,
        &revoked_keys,
    )?;
    if targets_bytes.len() as u64 != target_meta.bytes {
        return Err(HubTrustError::DigestMismatch {
            context: "release targets byte size mismatch".to_owned(),
        });
    }
    ct_eq_hex_digest(
        &targets_bytes,
        &target_meta.sha256,
        RELEASE_ARTIFACT_CLASS_ID,
    )?;
    let targets: TufTargetsMetadata =
        serde_json::from_slice(&targets_bytes).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("invalid release TufTargetsMetadata JSON: {e}"),
        })?;
    if targets.class != release_class || targets.version != target_meta.version {
        return Err(HubTrustError::DigestMismatch {
            context: "release targets metadata mismatch".to_owned(),
        });
    }
    if let Some(&prev) = local_state.targets_versions.get(&release_class)
        && targets.version < prev
    {
        return Err(HubTrustError::RollbackDetected {
            role: RELEASE_ARTIFACT_CLASS_ID.to_owned(),
            incoming: targets.version,
            pinned: prev,
        });
    }
    if opts.mode == ReleaseVerifyMode::Online {
        check_release_role_ttl(
            RELEASE_ARTIFACT_CLASS_ID,
            snap_pkg.generated_utc_secs,
            targets.expires_utc_secs,
            RELEASE_TARGETS_MAX_TTL_SECS,
            effective_now,
        )?;
    }
    for (id, digest) in &targets.manifests {
        validate_artifact_id(id, &release_class)?;
        validate_release_target_metadata(id, digest, &revoked_keys, &revoked_manifests)?;
    }

    // 6. Optional or required hybrid PQC verification with bounded CPU budget (after classical checks pass).
    if pqc_budget.max_verify_ops == 0
        || pqc_budget.max_verify_ops > MAX_RELEASE_PQC_VERIFY_OPS_PER_BUNDLE
        || pqc_budget.max_cost_units == 0
    {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "invalid PQC budget (ops 1..={MAX_RELEASE_PQC_VERIFY_OPS_PER_BUNDLE}, cost >= 1)"
            ),
        });
    }
    let (pqc_verified, pqc_verify_ops, pqc_cost_units) = match (&bundle.pqc, pqc_anchor) {
        (Some(pqc_env), Some(anchor)) => {
            let Some(verifier) = pqc_verifier else {
                return Err(HubTrustError::PqcVerifierUnavailable {
                    detail: "PQC anchor and envelope present without a linked PQC verifier"
                        .to_owned(),
                });
            };
            let validated_anchor = validate_release_pqc_anchor(anchor, active_root.version)?;
            if pqc_env.schema_version != RELEASE_PQC_SCHEMA_VERSION {
                return Err(HubTrustError::InvalidEncoding {
                    detail: format!(
                        "unsupported ReleasePqcEnvelope schema_version {}",
                        pqc_env.schema_version
                    ),
                });
            }
            if pqc_env.root_signatures.len() > MAX_RELEASE_PQC_SIGNATURES_PER_ROLE
                || pqc_env.targets_signatures.len() > MAX_RELEASE_PQC_SIGNATURES_PER_ROLE
            {
                return Err(HubTrustError::InvalidEncoding {
                    detail: format!(
                        "PQC signature count per role exceeds max {MAX_RELEASE_PQC_SIGNATURES_PER_ROLE}"
                    ),
                });
            }
            let total_ops = pqc_env
                .root_signatures
                .len()
                .saturating_add(pqc_env.targets_signatures.len());
            if total_ops > pqc_budget.max_verify_ops {
                return Err(HubTrustError::PqcBudgetExceeded {
                    required: total_ops.min(u32::MAX as usize) as u32,
                    max: pqc_budget.max_verify_ops.min(u32::MAX as usize) as u32,
                });
            }
            let total_cost = pqc_env
                .root_signatures
                .iter()
                .chain(pqc_env.targets_signatures.iter())
                .fold(0u32, |acc, sig| {
                    acc.saturating_add(sig.algorithm.verify_cost_units())
                });
            if total_cost > pqc_budget.max_cost_units {
                return Err(HubTrustError::PqcBudgetExceeded {
                    required: total_cost,
                    max: pqc_budget.max_cost_units,
                });
            }

            let root_pae = dsse_pae(HUB_DSSE_ROOT_PAYLOAD_TYPE, &snap_root_bytes_peek);
            verify_pqc_role_signatures(
                "pqc-root",
                validated_anchor.root_threshold,
                &validated_anchor.root_key_ids,
                &validated_anchor.keys,
                &revoked_keys,
                &root_pae,
                RELEASE_PQC_ROOT_CTX,
                &pqc_env.root_signatures,
                verifier,
            )?;
            let targets_pae = dsse_pae(HUB_DSSE_TARGETS_PAYLOAD_TYPE, &targets_bytes);
            verify_pqc_role_signatures(
                "pqc-targets",
                validated_anchor.targets_threshold,
                &validated_anchor.targets_key_ids,
                &validated_anchor.keys,
                &revoked_keys,
                &targets_pae,
                RELEASE_PQC_TARGETS_CTX,
                &pqc_env.targets_signatures,
                verifier,
            )?;
            (true, total_ops, total_cost)
        }
        (None, _) if pqc_policy == ReleasePqcPolicy::Required => {
            return Err(HubTrustError::PqcSignatureRequired {
                detail: "bundle omits ReleasePqcEnvelope".to_owned(),
            });
        }
        (Some(_), None) if pqc_policy == ReleasePqcPolicy::Required => {
            return Err(HubTrustError::PqcSignatureRequired {
                detail: "missing pinned ReleasePqcTrustAnchor".to_owned(),
            });
        }
        (Some(_), None) => {
            warnings.push(
                "bundle carries ReleasePqcEnvelope without a pinned PQC trust anchor; classical verification only"
                    .to_owned(),
            );
            (false, 0, 0)
        }
        (None, _) => (false, 0, 0),
    };

    let mut next_targets_versions = local_state.targets_versions.clone();
    next_targets_versions.insert(release_class, targets.version);
    let active_root_json =
        serde_json::to_string(&active_root).map_err(|e| HubTrustError::InvalidEncoding {
            detail: format!("serialize active release root: {e}"),
        })?;
    let next_client_state = TufClientState {
        root_version: active_root.version,
        timestamp_version: timestamp.version,
        snapshot_version: snapshot.version,
        revocation_epoch: revocation.epoch,
        targets_versions: next_targets_versions,
    };
    let next_verified_utc_secs = effective_now.max(snap_pkg.generated_utc_secs);

    Ok(VerifiedReleaseBundle {
        active_root,
        active_root_json,
        timestamp,
        snapshot,
        revocation,
        targets,
        next_client_state,
        next_verified_utc_secs,
        warnings,
        pqc_verified,
        pqc_verify_ops,
        pqc_cost_units,
    })
}

/// Builds a signed [`ReleaseTrustBundle`] for release pipelines and integration tests (`ADR-0043`).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_release_trust_bundle(
    root: &TufRootMetadata,
    root_chain: Vec<HubDsseEnvelope>,
    revocation: &TufRevocationMetadata,
    release_targets: BTreeMap<String, HubTargetDigest>,
    generated_utc_secs: i64,
    timestamp_expires_utc_secs: i64,
    snapshot_expires_utc_secs: i64,
    targets_expires_utc_secs: i64,
    timestamp_version: u64,
    snapshot_version: u64,
    targets_version: u64,
    signing_keys: &HubSnapshotSigningKeys<'_>,
) -> Result<ReleaseTrustBundle, HubTrustError> {
    let release_class = release_artifact_class();
    let root_bytes = serde_json::to_vec(root).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize release root: {e}"),
    })?;
    let root_envelope =
        sign_dsse_envelope(HUB_DSSE_ROOT_PAYLOAD_TYPE, &root_bytes, &signing_keys.root)?;

    let rev_bytes = serde_json::to_vec(revocation).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize release revocation: {e}"),
    })?;
    let revocation_envelope = sign_dsse_envelope(
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &rev_bytes,
        &signing_keys.revocation,
    )?;
    let rev_sha256 = sha256_hex_lower(&rev_bytes);

    let Some(class_signers) = signing_keys.targets.get(&release_class) else {
        return Err(HubTrustError::SignatureInvalid {
            detail: "missing os_release signing keys".to_owned(),
        });
    };
    let targets = TufTargetsMetadata {
        class: release_class.clone(),
        version: targets_version,
        expires_utc_secs: targets_expires_utc_secs,
        manifests: release_targets,
    };
    let t_bytes = serde_json::to_vec(&targets).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize release targets: {e}"),
    })?;
    let t_sha = sha256_hex_lower(&t_bytes);
    let targets_env = sign_dsse_envelope(HUB_DSSE_TARGETS_PAYLOAD_TYPE, &t_bytes, class_signers)?;

    let mut targets_envelopes = BTreeMap::new();
    targets_envelopes.insert(release_class.clone(), targets_env);
    let mut targets_meta_map = BTreeMap::new();
    targets_meta_map.insert(
        release_class,
        TufTargetFileMeta {
            version: targets_version,
            sha256: t_sha,
            bytes: t_bytes.len() as u64,
        },
    );

    let snapshot = TufSnapshotMetadata {
        version: snapshot_version,
        expires_utc_secs: snapshot_expires_utc_secs,
        targets_versions: targets_meta_map,
        revocation_epoch: revocation.epoch,
        revocation_sha256: rev_sha256,
        display_shards: Vec::new(),
    };
    let snap_bytes = serde_json::to_vec(&snapshot).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize release snapshot: {e}"),
    })?;
    let snapshot_envelope = sign_dsse_envelope(
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_bytes,
        &signing_keys.snapshot,
    )?;
    let snap_sha256 = sha256_hex_lower(&snap_bytes);

    let timestamp = TufTimestampMetadata {
        version: timestamp_version,
        expires_utc_secs: timestamp_expires_utc_secs,
        snapshot_version,
        snapshot_sha256: snap_sha256,
        revocation_epoch: revocation.epoch,
    };
    let ts_bytes = serde_json::to_vec(&timestamp).map_err(|e| HubTrustError::InvalidEncoding {
        detail: format!("serialize release timestamp: {e}"),
    })?;
    let timestamp_envelope = sign_dsse_envelope(
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &ts_bytes,
        &signing_keys.timestamp,
    )?;

    Ok(ReleaseTrustBundle {
        snapshot: StaticHubSnapshot {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            generated_utc_secs,
            root_envelope,
            timestamp_envelope,
            snapshot_envelope,
            revocation_envelope,
            targets_envelopes,
            manifest_envelopes: BTreeMap::new(),
        },
        root_chain,
        pqc: None,
    })
}

/// Convenience helper for callers creating a [`MirrorLocator`] entry.
pub fn mirror_locator(url: &str, commit_oid: Option<&str>, provider: &str) -> MirrorLocator {
    MirrorLocator {
        url: url.to_owned(),
        commit_oid: commit_oid.map(str::to_owned),
        provider: provider.to_owned(),
    }
}

const MAX_DISPLAY_SUMMARY_BYTES: usize = 512;

fn is_valid_display_tap_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

fn validate_display_shard_digests(digests: &[HubDisplayShardDigest]) -> Result<(), HubTrustError> {
    let mut seen_ids = BTreeSet::new();
    for shard in digests {
        if has_unsafe_text(&shard.shard_id) || has_unsafe_text(&shard.facet) {
            return Err(HubTrustError::InvalidEncoding {
                detail: "display shard id or facet is empty or unsafe".to_owned(),
            });
        }
        if !seen_ids.insert(shard.shard_id.as_str()) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("duplicate display shard_id '{}'", shard.shard_id),
            });
        }
        if usize::from(shard.row_count) > HUB_MAX_DISPLAY_SHARD_ROWS {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "display shard '{}' row_count {} exceeds {}",
                    shard.shard_id, shard.row_count, HUB_MAX_DISPLAY_SHARD_ROWS
                ),
            });
        }
        if shard.gzip_bytes as usize > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "display shard '{}' gzip_bytes {} exceeds {}",
                    shard.shard_id, shard.gzip_bytes, HUB_MAX_DISPLAY_SHARD_GZIP_BYTES
                ),
            });
        }
        if !is_valid_sha256_lower(&shard.sha256) {
            return Err(HubTrustError::InvalidSha256 {
                digest: shard.sha256.clone(),
            });
        }
    }
    Ok(())
}

/// Validates a decoupled paginated [`HubDisplayShard`] against `FF-173` bounds and optional digest.
pub fn validate_display_shard(
    shard: &HubDisplayShard,
    expected_digest: Option<&HubDisplayShardDigest>,
    shard_bytes: Option<&[u8]>,
) -> Result<(), HubTrustError> {
    if shard.schema_version != HUB_DISPLAY_SHARD_SCHEMA_VERSION {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "unsupported display shard schema_version {}",
                shard.schema_version
            ),
        });
    }
    if has_unsafe_text(&shard.shard_id) || has_unsafe_text(&shard.facet) {
        return Err(HubTrustError::InvalidEncoding {
            detail: "display shard id or facet is empty or unsafe".to_owned(),
        });
    }
    if shard.total_pages == 0 || shard.page >= shard.total_pages {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "invalid display shard pagination page={} total_pages={}",
                shard.page, shard.total_pages
            ),
        });
    }
    if shard.rows.len() > HUB_MAX_DISPLAY_SHARD_ROWS {
        return Err(HubTrustError::InvalidEncoding {
            detail: format!(
                "display shard '{}' rows {} exceeds {}",
                shard.shard_id,
                shard.rows.len(),
                HUB_MAX_DISPLAY_SHARD_ROWS
            ),
        });
    }
    if let Some(digest) = expected_digest {
        validate_display_shard_digests(std::slice::from_ref(digest))?;
        if digest.shard_id != shard.shard_id
            || digest.facet != shard.facet
            || digest.page != shard.page
            || usize::from(digest.row_count) != shard.rows.len()
        {
            return Err(HubTrustError::DigestMismatch {
                context: format!("display shard metadata for '{}'", shard.shard_id),
            });
        }
        if let Some(raw) = shard_bytes {
            ct_eq_hex_digest(raw, &digest.sha256, &shard.shard_id)?;
        }
    }
    for row in &shard.rows {
        if has_unsafe_text(&row.coordinate)
            || has_unsafe_text(&row.id)
            || has_unsafe_text(&row.version)
            || row.summary.len() > MAX_DISPLAY_SUMMARY_BYTES
            || row
                .summary
                .chars()
                .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
        {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid display row text for '{}'", row.id),
            });
        }
        if !is_valid_sha256_lower(&row.sha256) {
            return Err(HubTrustError::InvalidSha256 {
                digest: row.sha256.clone(),
            });
        }
        let Some((lhs, ver)) = row.coordinate.split_once('@') else {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("coordinate '{}' missing '@version'", row.coordinate),
            });
        };
        if ver != row.version || lhs.contains("..") || lhs.contains('\\') || lhs.contains(' ') {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid coordinate '{}'", row.coordinate),
            });
        }
        let Some(tap_prefix) = lhs.strip_suffix(&format!("/{}", row.id)) else {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!(
                    "coordinate '{}' does not match id '{}'",
                    row.coordinate, row.id
                ),
            });
        };
        if !is_valid_display_tap_id(tap_prefix) {
            return Err(HubTrustError::InvalidEncoding {
                detail: format!("invalid tap_id '{tap_prefix}' in coordinate"),
            });
        }
        validate_artifact_id(&row.id, &row.class)?;
        if row.status != HubListingStatus::Tombstone
            && row.class.is_known()
            && !is_allowed_hub_spdx(&row.license_spdx, row.class.clone())
        {
            return Err(HubTrustError::LicenseNotAllowed {
                spdx: row.license_spdx.clone(),
                class: class_name(&row.class).to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod dsse_seed_tests {
    use super::*;
    use srx_proto::ReleaseTargetMetadata;

    #[test]
    fn sign_from_seed_and_verify_single_dsse_roundtrip_and_rejections() {
        let seed = [0x42u8; 32];
        let payload = br#"{"hello":"world"}"#;
        let (env, vk_hex) = sign_dsse_envelope_from_seed(
            "application/vnd.in-toto+json",
            payload,
            "org-audit-1",
            &seed,
        )
        .unwrap_or_else(|e| panic!("sign failed: {e}"));
        assert_eq!(vk_hex.len(), 64);

        let verified = verify_single_dsse_ed25519(
            "application/vnd.in-toto+json",
            &env,
            "org-audit-1",
            &vk_hex,
            1024,
        )
        .unwrap_or_else(|e| panic!("verify failed: {e}"));
        assert_eq!(verified, payload);

        // All-zero seed rejected.
        assert!(
            sign_dsse_envelope_from_seed(
                "application/vnd.in-toto+json",
                payload,
                "org-audit-1",
                &[0u8; 32],
            )
            .is_err()
        );

        // Mutated payload rejected.
        let mut tampered = env;
        tampered.payload = encode_base64(br#"{"hello":"evil!"}"#);
        assert!(
            verify_single_dsse_ed25519(
                "application/vnd.in-toto+json",
                &tampered,
                "org-audit-1",
                &vk_hex,
                1024,
            )
            .is_err()
        );
    }

    #[test]
    fn sha256_reader_matches_slice_and_enforces_cap() {
        let empty = &[][..];
        let (digest, len) =
            sha256_hex_lower_reader(&mut &empty[..], 0).unwrap_or_else(|e| panic!("empty: {e}"));
        assert_eq!(len, 0);
        assert_eq!(digest, sha256_hex_lower(empty));

        let multi_chunk: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = sha256_hex_lower(&multi_chunk);
        let (actual, actual_len) =
            sha256_hex_lower_reader(&mut multi_chunk.as_slice(), multi_chunk.len() as u64)
                .unwrap_or_else(|e| panic!("exact cap: {e}"));
        assert_eq!(actual_len, multi_chunk.len() as u64);
        assert_eq!(actual, expected);

        assert!(
            sha256_hex_lower_reader(&mut multi_chunk.as_slice(), (multi_chunk.len() - 1) as u64)
                .is_err()
        );
    }

    #[test]
    fn default_trinity_tuf_root_parses_with_expected_delegations() {
        let root = default_trinity_tuf_root()
            .unwrap_or_else(|e| panic!("default_trinity_tuf_root failed: {e}"));
        assert_eq!(root.version, 1);
        assert_eq!(root.root.threshold, 1);
        assert!(root.keys.contains_key("root-1"));
        assert_eq!(root.targets.len(), 4);
        assert!(root.targets.contains_key(&HubArtifactClass::Theme));
        assert!(root.targets.contains_key(&HubArtifactClass::Skill));
        assert!(
            root.targets
                .contains_key(&HubArtifactClass::CedarPolicyPack)
        );
        assert!(root.targets.contains_key(&HubArtifactClass::EvalSmokeSuite));
    }

    #[test]
    fn wasi_capability_accepts_canonical_wit_interface_ids_and_rejects_wildcards() {
        assert!(is_valid_wasi_capability("sharbh:core/cas-store@2.0.0"));
        assert!(is_valid_wasi_capability("sharbh:core/tool-host@2.0.0"));
        assert!(is_valid_wasi_capability(
            "wasi:clocks/monotonic-clock@0.3.0"
        ));
        assert!(is_valid_wasi_capability("blob_read"));
        assert!(is_valid_wasi_capability(
            "custom:sharbh:core/policy-gate@2.0.0"
        ));
        assert!(!is_valid_wasi_capability("sharbh:core/*@2.0.0"));
        assert!(!is_valid_wasi_capability("bad"));
    }

    #[test]
    fn standalone_wasi_capability_proof_validates_worlds_bounds_and_duplicates() {
        let base = WasiCapabilityProof {
            wit_world: "sharbh:core/ui-slot-provider@2.0.0".to_owned(),
            declared_capabilities: vec![
                "sharbh:core/cas-store@2.0.0".to_owned(),
                "wasi:clocks/monotonic-clock@0.3.0".to_owned(),
            ],
            cedar_policy_sha256: "a".repeat(64),
            max_fuel_budget: 1_000,
            max_linear_memory_bytes: 1_024 * 1_024,
            max_wall_timeout_ms: 500,
            max_table_elements: 64,
        };
        assert_eq!(
            validate_standalone_wasi_capability_proof(&base).ok(),
            Some(("sharbh:core/ui-slot-provider@2.0.0", 2))
        );

        let mut esc = base.clone();
        esc.declared_capabilities
            .push("sharbh:core/tool-host@2.0.0".to_owned());
        assert!(validate_standalone_wasi_capability_proof(&esc).is_err());

        let mut unknown = base.clone();
        unknown.wit_world = "sharbh:core/unknown@2.0.0".to_owned();
        assert!(validate_standalone_wasi_capability_proof(&unknown).is_err());

        let mut dup = base.clone();
        dup.declared_capabilities
            .push("sharbh:core/cas-store@2.0.0".to_owned());
        assert!(validate_standalone_wasi_capability_proof(&dup).is_err());

        let mut zero_hash = base.clone();
        zero_hash.cedar_policy_sha256 = "0".repeat(64);
        assert!(validate_standalone_wasi_capability_proof(&zero_hash).is_err());

        let mut bad_hex = base.clone();
        bad_hex.cedar_policy_sha256 = "A".repeat(64);
        assert!(validate_standalone_wasi_capability_proof(&bad_hex).is_err());

        let mut zero_fuel = base.clone();
        zero_fuel.max_fuel_budget = 0;
        assert!(validate_standalone_wasi_capability_proof(&zero_fuel).is_err());

        let mut over_mem = base.clone();
        over_mem.max_linear_memory_bytes = HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES + 1;
        assert!(validate_standalone_wasi_capability_proof(&over_mem).is_err());

        let mut zero_timeout = base.clone();
        zero_timeout.max_wall_timeout_ms = 0;
        assert!(validate_standalone_wasi_capability_proof(&zero_timeout).is_err());

        let mut zero_table = base.clone();
        zero_table.max_table_elements = 0;
        assert!(validate_standalone_wasi_capability_proof(&zero_table).is_err());
    }

    fn make_release_root(
        version: u64,
        expires_utc_secs: i64,
        root_seeds: &[[u8; 32]; 3],
        role_seeds: &[[u8; 32]; 4],
    ) -> (TufRootMetadata, Vec<SigningKey>, [SigningKey; 4]) {
        let root_sks: Vec<SigningKey> = root_seeds.iter().map(SigningKey::from_bytes).collect();
        let ts_sk = SigningKey::from_bytes(&role_seeds[0]);
        let snap_sk = SigningKey::from_bytes(&role_seeds[1]);
        let rev_sk = SigningKey::from_bytes(&role_seeds[2]);
        let tgt_sk = SigningKey::from_bytes(&role_seeds[3]);

        let mut keys = BTreeMap::new();
        for (i, sk) in root_sks.iter().enumerate() {
            keys.insert(
                format!("release-root-{}", i + 1),
                encode_hex_lower(sk.verifying_key().as_bytes()),
            );
        }
        keys.insert(
            "release-ts".to_owned(),
            encode_hex_lower(ts_sk.verifying_key().as_bytes()),
        );
        keys.insert(
            "release-snap".to_owned(),
            encode_hex_lower(snap_sk.verifying_key().as_bytes()),
        );
        keys.insert(
            "release-rev".to_owned(),
            encode_hex_lower(rev_sk.verifying_key().as_bytes()),
        );
        keys.insert(
            "release-tgt".to_owned(),
            encode_hex_lower(tgt_sk.verifying_key().as_bytes()),
        );

        let mut targets = BTreeMap::new();
        targets.insert(
            release_artifact_class(),
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["release-tgt".to_owned()],
            },
        );

        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version,
            expires_utc_secs,
            keys,
            root: TufRoleDelegation {
                threshold: 2,
                key_ids: vec![
                    "release-root-1".to_owned(),
                    "release-root-2".to_owned(),
                    "release-root-3".to_owned(),
                ],
            },
            timestamp: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["release-ts".to_owned()],
            },
            snapshot: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["release-snap".to_owned()],
            },
            revocation: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["release-rev".to_owned()],
            },
            targets,
        };
        (root, root_sks, [ts_sk, snap_sk, rev_sk, tgt_sk])
    }

    fn sample_release_targets(ssh_sha: String) -> BTreeMap<String, HubTargetDigest> {
        let mut map = BTreeMap::new();
        map.insert(
            "releases/sharbh-cli-v0.2.0-aarch64-apple-darwin.tar.gz".to_owned(),
            HubTargetDigest {
                sha256: "c".repeat(64),
                byte_size: 4096,
                license_spdx: "Apache-2.0".to_owned(),
                release: Some(ReleaseTargetMetadata {
                    schema_version: RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                    channel: "stable".to_owned(),
                    semver: "0.2.0".to_owned(),
                    target: "aarch64-apple-darwin".to_owned(),
                    min_allowed_semver: Some("0.1.0".to_owned()),
                    native_sig_kind: "linux_tuf_sigstore".to_owned(),
                    allowed_ssh_key_sha256s: vec![ssh_sha],
                    rollout_cohorts: Vec::new(),
                }),
            },
        );
        map
    }

    #[test]
    fn default_release_tuf_root_is_disjoint_and_threshold_2_of_3() {
        let trinity = default_trinity_tuf_root().unwrap_or_else(|e| panic!("trinity: {e}"));
        let release = default_release_tuf_root().unwrap_or_else(|e| panic!("release: {e}"));
        assert_eq!(release.version, 1);
        assert_eq!(release.root.threshold, 2);
        assert_eq!(release.root.key_ids.len(), 3);
        let trinity_keys: BTreeSet<&str> = trinity.keys.values().map(String::as_str).collect();
        for pk in release.keys.values() {
            assert!(!trinity_keys.contains(pk.as_str()));
        }
        assert!(release.targets.contains_key(&release_artifact_class()));
    }

    #[test]
    fn default_release_tuf_root_v2_validates_structure_and_cli_catalog_delegation() {
        let trinity = default_trinity_tuf_root().unwrap_or_else(|e| panic!("trinity: {e}"));
        let v1 = default_release_tuf_root().unwrap_or_else(|e| panic!("v1: {e}"));
        let v2 = default_release_tuf_root_v2().unwrap_or_else(|e| panic!("v2: {e}"));
        validate_root_structure(&v2).unwrap_or_else(|e| panic!("v2 structure invalid: {e}"));
        assert_eq!(v2.version, 2);
        assert_eq!(v2.root.threshold, 2);
        assert_eq!(v2.root.key_ids.len(), 3);
        let trinity_keys: BTreeSet<&str> = trinity.keys.values().map(String::as_str).collect();
        for pk in v2.keys.values() {
            assert!(!trinity_keys.contains(pk.as_str()));
        }
        assert!(v2.targets.contains_key(&release_artifact_class()));
        assert!(v2.targets.contains_key(&cli_catalog_artifact_class()));
        let v1_keys: BTreeSet<&str> = v1.keys.values().map(String::as_str).collect();
        let cli_pk = v2
            .keys
            .get("cli-catalog-targets-1")
            .unwrap_or_else(|| panic!("missing cli-catalog-targets-1"));
        assert!(!v1_keys.contains(cli_pk.as_str()));
    }

    #[test]
    fn release_trust_bundle_verifies_threshold_rotation_revocation_and_clock() {
        let now = 1_800_000_000i64;
        let seeds1 = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let seeds2 = [[11u8; 32], [12u8; 32], [13u8; 32]];
        let seeds3 = [[21u8; 32], [22u8; 32], [23u8; 32]];
        let role_seeds = [[4u8; 32], [5u8; 32], [6u8; 32], [7u8; 32]];
        let (r1, r1_sks, roles1) = make_release_root(1, now + 86_400 * 30, &seeds1, &role_seeds);
        let (_r2, r2_sks, _) = make_release_root(2, now + 86_400 * 60, &seeds2, &role_seeds);
        let (r3, _r3_sks, roles3) = make_release_root(3, now + 86_400 * 90, &seeds3, &role_seeds);

        let rev = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: now + 86_400 * 7,
            revoked_key_ids: Vec::new(),
            revoked_manifest_sha256s: Vec::new(),
        };
        let ssh_sha = "d".repeat(64);
        let keys1 = HubSnapshotSigningKeys {
            root: vec![
                ("release-root-1", &r1_sks[0]),
                ("release-root-2", &r1_sks[1]),
            ],
            timestamp: vec![("release-ts", &roles1[0])],
            snapshot: vec![("release-snap", &roles1[1])],
            revocation: vec![("release-rev", &roles1[2])],
            targets: BTreeMap::from([(
                release_artifact_class(),
                vec![("release-tgt", &roles1[3])],
            )]),
        };
        let b1 = build_signed_release_trust_bundle(
            &r1,
            Vec::new(),
            &rev,
            sample_release_targets(ssh_sha.clone()),
            now,
            now + 86_400,
            now + 86_400 * 7,
            now + 86_400 * 30,
            1,
            1,
            1,
            &keys1,
        )
        .unwrap_or_else(|e| panic!("build b1: {e}"));
        let b1_json = serde_json::to_vec(&b1).unwrap_or_else(|e| panic!("ser b1: {e}"));
        let ok = verify_release_trust_bundle(
            &b1_json,
            &r1,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("verify b1: {e}"));
        assert_eq!(ok.next_client_state.root_version, 1);
        assert!(ok.warnings.is_empty());

        // 1-of-3 root signature fails closed.
        let keys_one = HubSnapshotSigningKeys {
            root: vec![("release-root-1", &r1_sks[0])],
            timestamp: vec![("release-ts", &roles1[0])],
            snapshot: vec![("release-snap", &roles1[1])],
            revocation: vec![("release-rev", &roles1[2])],
            targets: BTreeMap::from([(
                release_artifact_class(),
                vec![("release-tgt", &roles1[3])],
            )]),
        };
        let b_one = build_signed_release_trust_bundle(
            &r1,
            Vec::new(),
            &rev,
            sample_release_targets(ssh_sha.clone()),
            now,
            now + 86_400,
            now + 86_400 * 7,
            now + 86_400 * 30,
            1,
            1,
            1,
            &keys_one,
        )
        .unwrap_or_else(|e| panic!("build b_one: {e}"));
        assert!(
            verify_release_trust_bundle(
                &serde_json::to_vec(&b_one).unwrap_or_default(),
                &r1,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );

        let _ = r2_sks;
        let mk_named = |version: u64, prefix: &str, seeds: &[[u8; 32]; 3]| {
            let sks: Vec<SigningKey> = seeds.iter().map(SigningKey::from_bytes).collect();
            let mut keys = BTreeMap::new();
            let mut ids = Vec::new();
            for (i, sk) in sks.iter().enumerate() {
                let id = format!("{prefix}-{}", i + 1);
                keys.insert(id.clone(), encode_hex_lower(sk.verifying_key().as_bytes()));
                ids.push(id);
            }
            keys.insert(
                "release-ts".to_owned(),
                encode_hex_lower(roles3[0].verifying_key().as_bytes()),
            );
            keys.insert(
                "release-snap".to_owned(),
                encode_hex_lower(roles3[1].verifying_key().as_bytes()),
            );
            keys.insert(
                "release-rev".to_owned(),
                encode_hex_lower(roles3[2].verifying_key().as_bytes()),
            );
            keys.insert(
                "release-tgt".to_owned(),
                encode_hex_lower(roles3[3].verifying_key().as_bytes()),
            );
            let root = TufRootMetadata {
                schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
                version,
                expires_utc_secs: now + 86_400 * 90,
                keys,
                root: TufRoleDelegation {
                    threshold: 2,
                    key_ids: ids,
                },
                timestamp: r3.timestamp.clone(),
                snapshot: r3.snapshot.clone(),
                revocation: r3.revocation.clone(),
                targets: r3.targets.clone(),
            };
            (root, sks)
        };
        let (ra, ra_sks) = mk_named(1, "ra", &seeds1);
        let (rb, rb_sks) = mk_named(2, "rb", &seeds2);
        let (rc, rc_sks) = mk_named(3, "rc", &seeds3);
        let env_ab = sign_dsse_envelope(
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &serde_json::to_vec(&rb).unwrap_or_default(),
            &[
                ("ra-1", &ra_sks[0]),
                ("ra-2", &ra_sks[1]),
                ("rb-1", &rb_sks[0]),
                ("rb-2", &rb_sks[1]),
            ],
        )
        .unwrap_or_else(|e| panic!("env_ab: {e}"));
        let env_bc = sign_dsse_envelope(
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &serde_json::to_vec(&rc).unwrap_or_default(),
            &[
                ("rb-1", &rb_sks[0]),
                ("rb-2", &rb_sks[1]),
                ("rc-1", &rc_sks[0]),
                ("rc-2", &rc_sks[1]),
            ],
        )
        .unwrap_or_else(|e| panic!("env_bc: {e}"));
        let keys_c = HubSnapshotSigningKeys {
            root: vec![("rc-1", &rc_sks[0]), ("rc-2", &rc_sks[1])],
            timestamp: vec![("release-ts", &roles3[0])],
            snapshot: vec![("release-snap", &roles3[1])],
            revocation: vec![("release-rev", &roles3[2])],
            targets: BTreeMap::from([(
                release_artifact_class(),
                vec![("release-tgt", &roles3[3])],
            )]),
        };
        let b_rot = build_signed_release_trust_bundle(
            &rc,
            vec![env_ab, env_bc.clone()],
            &rev,
            sample_release_targets(ssh_sha.clone()),
            now,
            now + 86_400,
            now + 86_400 * 7,
            now + 86_400 * 30,
            2,
            2,
            2,
            &keys_c,
        )
        .unwrap_or_else(|e| panic!("b_rot: {e}"));
        let rot_ok = verify_release_trust_bundle(
            &serde_json::to_vec(&b_rot).unwrap_or_default(),
            &ra,
            None,
            &ok.next_client_state,
            now,
            ReleaseVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("verify rot: {e}"));
        assert_eq!(rot_ok.next_client_state.root_version, 3);

        // Skipped root rotation (v1 -> v3) fails closed.
        let mut b_skip = b_rot.clone();
        b_skip.root_chain = vec![env_bc];
        assert!(
            verify_release_trust_bundle(
                &serde_json::to_vec(&b_skip).unwrap_or_default(),
                &ra,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );

        // Online rejects expired timestamp, future skew > 300s, and over-TTL.
        assert!(
            verify_release_trust_bundle(
                &b1_json,
                &r1,
                None,
                &TufClientState::default(),
                now + 86_400 * 2,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );
        assert!(
            verify_release_trust_bundle(
                &b1_json,
                &r1,
                None,
                &TufClientState::default(),
                now - 301,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );
        let b_over_ttl = build_signed_release_trust_bundle(
            &r1,
            Vec::new(),
            &rev,
            sample_release_targets(ssh_sha.clone()),
            now,
            now + RELEASE_TIMESTAMP_MAX_TTL_SECS + 1,
            now + 86_400 * 7,
            now + 86_400 * 30,
            1,
            1,
            1,
            &keys1,
        )
        .unwrap_or_else(|e| panic!("b_over_ttl: {e}"));
        assert!(
            verify_release_trust_bundle(
                &serde_json::to_vec(&b_over_ttl).unwrap_or_default(),
                &r1,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );

        // Offline warns on stale timestamp and still rejects epoch rollback.
        let offline_ok = verify_release_trust_bundle(
            &b1_json,
            &r1,
            None,
            &TufClientState::default(),
            now + 86_400 * 10,
            ReleaseVerifyOptions {
                mode: ReleaseVerifyMode::OfflineFromDir,
                last_verified_utc_secs: now,
                require_min_root_threshold: 2,
            },
        )
        .unwrap_or_else(|e| panic!("offline ok: {e}"));
        assert!(!offline_ok.warnings.is_empty());
        let newer_epoch_state = TufClientState {
            revocation_epoch: 9,
            ..TufClientState::default()
        };
        assert!(
            verify_release_trust_bundle(
                &b1_json,
                &r1,
                None,
                &newer_epoch_state,
                now + 86_400 * 10,
                ReleaseVerifyOptions {
                    mode: ReleaseVerifyMode::OfflineFromDir,
                    last_verified_utc_secs: now,
                    require_min_root_threshold: 2,
                },
            )
            .is_err()
        );

        // Raw Ed25519 pubkey SHA-256 revocation blocks target role and SSH key digest.
        let tgt_pk_sha =
            ed25519_pubkey_sha256_hex(&encode_hex_lower(roles1[3].verifying_key().as_bytes()))
                .unwrap_or_else(|e| panic!("pk sha: {e}"));
        let rev_tgt = TufRevocationMetadata {
            epoch: 2,
            expires_utc_secs: now + 86_400 * 7,
            revoked_key_ids: vec![tgt_pk_sha],
            revoked_manifest_sha256s: Vec::new(),
        };
        let b_rev_tgt = build_signed_release_trust_bundle(
            &r1,
            Vec::new(),
            &rev_tgt,
            sample_release_targets(ssh_sha.clone()),
            now,
            now + 86_400,
            now + 86_400 * 7,
            now + 86_400 * 30,
            2,
            2,
            2,
            &keys1,
        )
        .unwrap_or_else(|e| panic!("b_rev_tgt: {e}"));
        assert!(
            verify_release_trust_bundle(
                &serde_json::to_vec(&b_rev_tgt).unwrap_or_default(),
                &r1,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );

        let rev_ssh = TufRevocationMetadata {
            epoch: 3,
            expires_utc_secs: now + 86_400 * 7,
            revoked_key_ids: vec![ssh_sha.clone()],
            revoked_manifest_sha256s: Vec::new(),
        };
        let b_rev_ssh = build_signed_release_trust_bundle(
            &r1,
            Vec::new(),
            &rev_ssh,
            sample_release_targets(ssh_sha),
            now,
            now + 86_400,
            now + 86_400 * 7,
            now + 86_400 * 30,
            3,
            3,
            3,
            &keys1,
        )
        .unwrap_or_else(|e| panic!("b_rev_ssh: {e}"));
        assert!(
            verify_release_trust_bundle(
                &serde_json::to_vec(&b_rev_ssh).unwrap_or_default(),
                &r1,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn rollout_cohorts_validate_and_bucket_deterministically() {
        let ssh_sha = "b".repeat(64);
        let mk_digest = |rules: Vec<RolloutCohortRule>| HubTargetDigest {
            sha256: "c".repeat(64),
            byte_size: 4096,
            license_spdx: "Apache-2.0".to_owned(),
            release: Some(ReleaseTargetMetadata {
                schema_version: RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                channel: "stable".to_owned(),
                semver: "0.3.0".to_owned(),
                target: "aarch64-apple-darwin".to_owned(),
                min_allowed_semver: Some("0.1.0".to_owned()),
                native_sig_kind: "linux_tuf_sigstore".to_owned(),
                allowed_ssh_key_sha256s: vec![ssh_sha.clone()],
                rollout_cohorts: rules,
            }),
        };
        let empty = BTreeSet::new();

        // Reject invalid name, percent > 100, negative timestamp, duplicate, and > cap.
        for bad in [
            vec![RolloutCohortRule {
                cohort: "../evil".to_owned(),
                rollout_percent: 10,
                not_before_utc_secs: 0,
            }],
            vec![RolloutCohortRule {
                cohort: "canary".to_owned(),
                rollout_percent: 101,
                not_before_utc_secs: 0,
            }],
            vec![RolloutCohortRule {
                cohort: "canary".to_owned(),
                rollout_percent: 10,
                not_before_utc_secs: -1,
            }],
            vec![
                RolloutCohortRule {
                    cohort: "canary".to_owned(),
                    rollout_percent: 10,
                    not_before_utc_secs: 0,
                },
                RolloutCohortRule {
                    cohort: "CANARY".to_owned(),
                    rollout_percent: 20,
                    not_before_utc_secs: 0,
                },
            ],
            (0..=MAX_ROLLOUT_COHORTS)
                .map(|i| RolloutCohortRule {
                    cohort: format!("c{i}"),
                    rollout_percent: 10,
                    not_before_utc_secs: 0,
                })
                .collect(),
        ] {
            assert!(
                validate_release_target_metadata("id", &mk_digest(bad), &empty, &empty).is_err()
            );
        }

        // Valid rules evaluate deterministically.
        let rules = vec![
            RolloutCohortRule {
                cohort: "canary".to_owned(),
                rollout_percent: 100,
                not_before_utc_secs: 0,
            },
            RolloutCohortRule {
                cohort: "delayed".to_owned(),
                rollout_percent: 100,
                not_before_utc_secs: 2_000,
            },
            RolloutCohortRule {
                cohort: "default".to_owned(),
                rollout_percent: 0,
                not_before_utc_secs: 0,
            },
        ];
        assert!(
            validate_release_target_metadata("id", &mk_digest(rules.clone()), &empty, &empty)
                .is_ok()
        );
        assert!(matches!(
            evaluate_rollout_cohorts(&rules, "canary", "seed-a", "stable", "0.3.0", 1_000),
            RolloutEligibility::Eligible { .. }
        ));
        assert!(matches!(
            evaluate_rollout_cohorts(&rules, "delayed", "seed-a", "stable", "0.3.0", 1_000),
            RolloutEligibility::HeldUntilUtc { .. }
        ));
        assert!(matches!(
            evaluate_rollout_cohorts(&rules, "delayed", "seed-a", "stable", "0.3.0", 2_000),
            RolloutEligibility::Eligible { .. }
        ));
        // Unknown falls back to default (0%).
        assert!(matches!(
            evaluate_rollout_cohorts(&rules, "unknown", "seed-a", "stable", "0.3.0", 1_000),
            RolloutEligibility::HeldByPercentage { .. }
        ));
        // Without default rule, unknown cohort returns CohortNotTargeted.
        let no_default = rules[..2].to_vec();
        assert!(matches!(
            evaluate_rollout_cohorts(&no_default, "unknown", "seed-a", "stable", "0.3.0", 1_000),
            RolloutEligibility::CohortNotTargeted { .. }
        ));
        // Deterministic bucket threshold split.
        let b1 = compute_rollout_bucket("seed-xyz", "stable", "0.3.0", "prod");
        let b2 = compute_rollout_bucket("seed-xyz", "stable", "0.3.0", "PROD");
        assert_eq!(b1, b2);
        assert!(b1 < 100);
        let prod_rule = vec![RolloutCohortRule {
            cohort: "prod".to_owned(),
            rollout_percent: b1,
            not_before_utc_secs: 0,
        }];
        assert!(matches!(
            evaluate_rollout_cohorts(&prod_rule, "prod", "seed-xyz", "stable", "0.3.0", 1_000),
            RolloutEligibility::HeldByPercentage { .. }
        ));
        let prod_pass = vec![RolloutCohortRule {
            cohort: "prod".to_owned(),
            rollout_percent: b1 + 1,
            not_before_utc_secs: 0,
        }];
        assert!(matches!(
            evaluate_rollout_cohorts(&prod_pass, "prod", "seed-xyz", "stable", "0.3.0", 1_000),
            RolloutEligibility::Eligible { .. }
        ));
    }

    #[test]
    fn rollout_cohorts_fail_closed_on_bad_inputs_and_sanitize_errors() {
        let ssh_sha = "b".repeat(64);
        let mk_digest = |rules: Vec<RolloutCohortRule>| HubTargetDigest {
            sha256: "c".repeat(64),
            byte_size: 4096,
            license_spdx: "Apache-2.0".to_owned(),
            release: Some(ReleaseTargetMetadata {
                schema_version: RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                channel: "stable".to_owned(),
                semver: "0.3.0".to_owned(),
                target: "aarch64-apple-darwin".to_owned(),
                min_allowed_semver: Some("0.1.0".to_owned()),
                native_sig_kind: "linux_tuf_sigstore".to_owned(),
                allowed_ssh_key_sha256s: vec![ssh_sha.clone()],
                rollout_cohorts: rules,
            }),
        };
        let empty = BTreeSet::new();

        let err = validate_release_target_metadata(
            "id\x1b[31m\u{202E}",
            &mk_digest(vec![RolloutCohortRule {
                cohort: "bad\x1b[31m\u{202E}".to_owned(),
                rollout_percent: 10,
                not_before_utc_secs: 0,
            }]),
            &empty,
            &empty,
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\u{202E}'));

        let with_default = vec![RolloutCohortRule {
            cohort: "default".to_owned(),
            rollout_percent: 100,
            not_before_utc_secs: 0,
        }];
        for bad_req in ["", "../evil", "\x1b[31m\u{202E}bad"] {
            match evaluate_rollout_cohorts(&[], bad_req, "seed", "stable", "0.3.0", 1_000) {
                RolloutEligibility::CohortNotTargeted { requested_cohort } => {
                    assert!(!requested_cohort.contains('\x1b'));
                    assert!(!requested_cohort.contains('\u{202E}'));
                }
                other => panic!("expected CohortNotTargeted for empty rules, got {other:?}"),
            }
            assert!(matches!(
                evaluate_rollout_cohorts(&with_default, bad_req, "seed", "stable", "0.3.0", 1_000),
                RolloutEligibility::CohortNotTargeted { .. }
            ));
        }

        let over_100 = vec![RolloutCohortRule {
            cohort: "prod".to_owned(),
            rollout_percent: 101,
            not_before_utc_secs: 0,
        }];
        assert!(matches!(
            evaluate_rollout_cohorts(&over_100, "prod", "seed", "stable", "0.3.0", 1_000),
            RolloutEligibility::HeldByPercentage { .. }
        ));

        let partial = vec![RolloutCohortRule {
            cohort: "prod".to_owned(),
            rollout_percent: 50,
            not_before_utc_secs: 0,
        }];
        assert!(matches!(
            evaluate_rollout_cohorts(&partial, "prod", "  ", "stable", "0.3.0", 1_000),
            RolloutEligibility::HeldByPercentage { .. }
        ));

        let neg_nbf = vec![RolloutCohortRule {
            cohort: "prod".to_owned(),
            rollout_percent: 100,
            not_before_utc_secs: -1,
        }];
        assert!(matches!(
            evaluate_rollout_cohorts(&neg_nbf, "prod", "seed", "stable", "0.3.0", 1_000),
            RolloutEligibility::HeldUntilUtc { .. }
        ));

        let valid = vec![RolloutCohortRule {
            cohort: "prod".to_owned(),
            rollout_percent: 100,
            not_before_utc_secs: 0,
        }];
        assert!(matches!(
            evaluate_rollout_cohorts(&valid, "prod", "seed", "stable", "0.3.0", -5),
            RolloutEligibility::HeldUntilUtc { .. }
        ));
    }

    struct MockPqcCrypto {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl MockPqcCrypto {
        fn new() -> Self {
            Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn pk_for(alg: ReleasePqcAlgorithm, seed: u8) -> Vec<u8> {
            vec![seed; alg.public_key_bytes()]
        }

        fn compute_tag(alg: ReleasePqcAlgorithm, pk: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
            let mut h = Sha256::new();
            h.update(alg.as_str().as_bytes());
            h.update(pk);
            h.update(ctx);
            h.update(msg);
            let digest = h.finalize();
            let mut out = vec![0u8; alg.signature_bytes()];
            out[..32].copy_from_slice(&digest);
            out
        }
    }

    impl ReleasePqcSigner for MockPqcCrypto {
        fn sign_pqc(
            &self,
            algorithm: ReleasePqcAlgorithm,
            key_id: &str,
            message: &[u8],
            context: &[u8],
        ) -> Result<Vec<u8>, HubTrustError> {
            let seed = match key_id {
                "pqc-root-1" => 0x11,
                "pqc-root-2" => 0x22,
                "pqc-tgt-1" => 0x33,
                "pqc-tgt-2" => 0x44,
                _ => 0x55,
            };
            let pk = Self::pk_for(algorithm, seed);
            Ok(Self::compute_tag(algorithm, &pk, message, context))
        }
    }

    impl ReleasePqcVerifier for MockPqcCrypto {
        fn verify_pqc(
            &self,
            algorithm: ReleasePqcAlgorithm,
            public_key: &[u8],
            message: &[u8],
            context: &[u8],
            signature: &[u8],
        ) -> Result<bool, HubTrustError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let expected = Self::compute_tag(algorithm, public_key, message, context);
            Ok(bool::from(expected.ct_eq(signature)))
        }
    }

    fn make_hybrid_pqc_anchor(root_version: u64) -> ReleasePqcTrustAnchor {
        ReleasePqcTrustAnchor {
            schema_version: RELEASE_PQC_SCHEMA_VERSION,
            root_version,
            root_threshold: 2,
            root_key_ids: vec!["pqc-root-1".to_owned(), "pqc-root-2".to_owned()],
            targets_threshold: 1,
            targets_key_ids: vec!["pqc-tgt-1".to_owned()],
            keys: vec![
                srx_proto::ReleasePqcPublicKey {
                    key_id: "pqc-root-1".to_owned(),
                    algorithm: ReleasePqcAlgorithm::MlDsa65,
                    public_key_b64: encode_base64(&MockPqcCrypto::pk_for(
                        ReleasePqcAlgorithm::MlDsa65,
                        0x11,
                    )),
                },
                srx_proto::ReleasePqcPublicKey {
                    key_id: "pqc-root-2".to_owned(),
                    algorithm: ReleasePqcAlgorithm::SlhDsaShake192s,
                    public_key_b64: encode_base64(&MockPqcCrypto::pk_for(
                        ReleasePqcAlgorithm::SlhDsaShake192s,
                        0x22,
                    )),
                },
                srx_proto::ReleasePqcPublicKey {
                    key_id: "pqc-tgt-1".to_owned(),
                    algorithm: ReleasePqcAlgorithm::MlDsa65,
                    public_key_b64: encode_base64(&MockPqcCrypto::pk_for(
                        ReleasePqcAlgorithm::MlDsa65,
                        0x33,
                    )),
                },
            ],
        }
    }

    fn build_base_release_bundle(
        now: i64,
        revoked_key_ids: Vec<String>,
    ) -> (TufRootMetadata, ReleaseTrustBundle) {
        let seeds = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let role_seeds = [[4u8; 32], [5u8; 32], [6u8; 32], [7u8; 32]];
        let (root, root_sks, roles) = make_release_root(1, now + 86_400 * 30, &seeds, &role_seeds);
        let rev = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: now + 86_400 * 7,
            revoked_key_ids,
            revoked_manifest_sha256s: Vec::new(),
        };
        let keys = HubSnapshotSigningKeys {
            root: vec![
                ("release-root-1", &root_sks[0]),
                ("release-root-2", &root_sks[1]),
            ],
            timestamp: vec![("release-ts", &roles[0])],
            snapshot: vec![("release-snap", &roles[1])],
            revocation: vec![("release-rev", &roles[2])],
            targets: BTreeMap::from([(release_artifact_class(), vec![("release-tgt", &roles[3])])]),
        };
        let bundle = build_signed_release_trust_bundle(
            &root,
            Vec::new(),
            &rev,
            sample_release_targets("d".repeat(64)),
            now,
            now + 86_400,
            now + 86_400 * 7,
            now + 86_400 * 30,
            1,
            1,
            1,
            &keys,
        )
        .unwrap_or_else(|e| panic!("build bundle: {e}"));
        (root, bundle)
    }

    #[test]
    fn hybrid_pqc_roundtrip_and_cpu_dos_guards() {
        let now = 1_800_000_000i64;
        let (root, mut bundle) = build_base_release_bundle(now, Vec::new());
        let anchor = make_hybrid_pqc_anchor(1);
        let mock = MockPqcCrypto::new();

        attach_pqc_envelope_to_release_bundle(
            &mut bundle,
            &[
                ("pqc-root-1", ReleasePqcAlgorithm::MlDsa65),
                ("pqc-root-2", ReleasePqcAlgorithm::SlhDsaShake192s),
            ],
            &[("pqc-tgt-1", ReleasePqcAlgorithm::MlDsa65)],
            &mock,
        )
        .unwrap_or_else(|e| panic!("attach pqc: {e}"));
        let json = serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("ser: {e}"));

        // 1. Happy path: 2 ML-DSA-65 (cost 1 each) + 1 SLH-DSA-SHAKE-192s (cost 4) = 3 ops, 6 cost.
        let verified = verify_release_trust_bundle_with_pqc(
            &json,
            &root,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions::default(),
            Some(&anchor),
            ReleasePqcPolicy::Required,
            ReleasePqcBudget::default(),
            Some(&mock),
        )
        .unwrap_or_else(|e| panic!("verify pqc: {e}"));
        assert!(verified.pqc_verified);
        assert_eq!(verified.pqc_verify_ops, 3);
        assert_eq!(verified.pqc_cost_units, 6);
        assert_eq!(mock.calls(), 3);

        // 2. Forged classical Ed25519 signature stops before calling PQC verifier.
        let mut forged = bundle.clone();
        forged.snapshot.timestamp_envelope.signatures[0].sig = encode_base64(&[0xAAu8; 64]);
        let forged_json = serde_json::to_vec(&forged).unwrap_or_else(|e| panic!("ser forged: {e}"));
        let mock_forged = MockPqcCrypto::new();
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &forged_json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock_forged),
            ),
            Err(HubTrustError::SignatureInvalid { .. })
        ));
        assert_eq!(mock_forged.calls(), 0);

        // 3. Budget exceeded by cost or ops rejects before calling PQC verifier.
        let mock_budget = MockPqcCrypto::new();
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget {
                    max_verify_ops: 8,
                    max_cost_units: 5,
                },
                Some(&mock_budget),
            ),
            Err(HubTrustError::PqcBudgetExceeded {
                required: 6,
                max: 5
            })
        ));
        assert_eq!(mock_budget.calls(), 0);
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget {
                    max_verify_ops: 2,
                    max_cost_units: 16,
                },
                Some(&mock_budget),
            ),
            Err(HubTrustError::PqcBudgetExceeded {
                required: 3,
                max: 2
            })
        ));
        assert_eq!(mock_budget.calls(), 0);

        // 4. Required policy rejects missing envelope, missing anchor, or missing verifier.
        let mut no_pqc = bundle.clone();
        no_pqc.pqc = None;
        let no_pqc_json = serde_json::to_vec(&no_pqc).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &no_pqc_json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock_budget),
            ),
            Err(HubTrustError::PqcSignatureRequired { .. })
        ));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                None,
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock_budget),
            ),
            Err(HubTrustError::PqcSignatureRequired { .. })
        ));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                None,
            ),
            Err(HubTrustError::PqcVerifierUnavailable { .. })
        ));

        // Optional without anchor emits a warning and leaves pqc_verified false.
        let opt = verify_release_trust_bundle_with_pqc(
            &json,
            &root,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions::default(),
            None,
            ReleasePqcPolicy::Optional,
            ReleasePqcBudget::default(),
            None,
        )
        .unwrap_or_else(|e| panic!("opt: {e}"));
        assert!(!opt.pqc_verified);
        assert!(!opt.warnings.is_empty());
    }

    #[test]
    fn hybrid_pqc_rejects_tamper_mismatch_cross_role_revocation_and_threshold() {
        let now = 1_800_000_000i64;
        let (root, mut bundle) = build_base_release_bundle(now, Vec::new());
        let anchor = make_hybrid_pqc_anchor(1);
        let mock = MockPqcCrypto::new();
        attach_pqc_envelope_to_release_bundle(
            &mut bundle,
            &[
                ("pqc-root-1", ReleasePqcAlgorithm::MlDsa65),
                ("pqc-root-2", ReleasePqcAlgorithm::SlhDsaShake192s),
            ],
            &[("pqc-tgt-1", ReleasePqcAlgorithm::MlDsa65)],
            &mock,
        )
        .unwrap_or_else(|e| panic!("attach: {e}"));
        let json = serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("ser: {e}"));

        // Anchor root_version mismatch.
        let bad_ver_anchor = make_hybrid_pqc_anchor(2);
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&bad_ver_anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::InvalidEncoding { .. })
        ));

        // Cross-role key reuse in anchor.
        let mut cross_anchor = anchor.clone();
        cross_anchor.targets_key_ids.push("pqc-root-1".to_owned());
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&cross_anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::CrossClassKeyViolation { .. })
        ));

        // Algorithm mismatch between anchor and envelope.
        let mut bad_alg = bundle.clone();
        if let Some(pqc) = bad_alg.pqc.as_mut() {
            pqc.targets_signatures[0].algorithm = ReleasePqcAlgorithm::SlhDsaShake192s;
        }
        let bad_alg_json = serde_json::to_vec(&bad_alg).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &bad_alg_json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::SignatureInvalid { .. })
        ));

        // Tampered PQC signature bytes.
        let mut tampered = bundle.clone();
        if let Some(pqc) = tampered.pqc.as_mut() {
            let mut raw = decode_base64_bounded(
                &pqc.targets_signatures[0].sig_b64,
                ReleasePqcAlgorithm::MlDsa65.signature_bytes(),
            )
            .unwrap_or_else(|e| panic!("decode: {e}"));
            raw[0] ^= 0xFF;
            pqc.targets_signatures[0].sig_b64 = encode_base64(&raw);
        }
        let tampered_json = serde_json::to_vec(&tampered).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &tampered_json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::SignatureInvalid { .. })
        ));

        // All-zero PQC signature rejected before invoking verifier.
        let mut zero_sig = bundle.clone();
        if let Some(pqc) = zero_sig.pqc.as_mut() {
            pqc.targets_signatures[0].sig_b64 =
                encode_base64(&vec![0u8; ReleasePqcAlgorithm::MlDsa65.signature_bytes()]);
        }
        let zero_json = serde_json::to_vec(&zero_sig).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &zero_json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::SignatureInvalid { .. })
        ));

        // Unmet root threshold.
        let mut one_sig = bundle.clone();
        if let Some(pqc) = one_sig.pqc.as_mut() {
            pqc.root_signatures.pop();
        }
        let one_json = serde_json::to_vec(&one_sig).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &one_json,
                &root,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::ThresholdNotMet { .. })
        ));

        // Revoked PQC key_id.
        let (root_rev_id, mut bundle_rev_id) =
            build_base_release_bundle(now, vec!["pqc-tgt-1".to_owned()]);
        attach_pqc_envelope_to_release_bundle(
            &mut bundle_rev_id,
            &[
                ("pqc-root-1", ReleasePqcAlgorithm::MlDsa65),
                ("pqc-root-2", ReleasePqcAlgorithm::SlhDsaShake192s),
            ],
            &[("pqc-tgt-1", ReleasePqcAlgorithm::MlDsa65)],
            &mock,
        )
        .unwrap_or_else(|e| panic!("attach: {e}"));
        let rev_id_json = serde_json::to_vec(&bundle_rev_id).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &rev_id_json,
                &root_rev_id,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::KeyRevoked { .. })
        ));

        // Revoked PQC pubkey SHA-256 digest.
        let tgt_pk_sha =
            sha256_hex_lower(&MockPqcCrypto::pk_for(ReleasePqcAlgorithm::MlDsa65, 0x33));
        let (root_rev_sha, mut bundle_rev_sha) = build_base_release_bundle(now, vec![tgt_pk_sha]);
        attach_pqc_envelope_to_release_bundle(
            &mut bundle_rev_sha,
            &[
                ("pqc-root-1", ReleasePqcAlgorithm::MlDsa65),
                ("pqc-root-2", ReleasePqcAlgorithm::SlhDsaShake192s),
            ],
            &[("pqc-tgt-1", ReleasePqcAlgorithm::MlDsa65)],
            &mock,
        )
        .unwrap_or_else(|e| panic!("attach: {e}"));
        let rev_sha_json =
            serde_json::to_vec(&bundle_rev_sha).unwrap_or_else(|e| panic!("ser: {e}"));
        assert!(matches!(
            verify_release_trust_bundle_with_pqc(
                &rev_sha_json,
                &root_rev_sha,
                None,
                &TufClientState::default(),
                now,
                ReleaseVerifyOptions::default(),
                Some(&anchor),
                ReleasePqcPolicy::Required,
                ReleasePqcBudget::default(),
                Some(&mock),
            ),
            Err(HubTrustError::KeyRevoked { .. })
        ));
    }

    #[test]
    fn verify_cli_catalog_bundle_enforces_expiry_ttl_revocation_and_state_pinning() {
        let now = 1_800_000_000i64;
        let cli_class = cli_catalog_artifact_class();
        let cli_sha = "c".repeat(64);
        let build_bundle = |targets_ver: u64,
                            targets_expires: i64,
                            revoked_manifests: Vec<String>|
         -> (TufRootMetadata, Vec<u8>) {
            let seeds = [[11u8; 32], [12u8; 32], [13u8; 32]];
            let role_seeds = [[14u8; 32], [15u8; 32], [16u8; 32], [17u8; 32]];
            let (mut root, root_sks, roles) =
                make_release_root(1, now + 86_400 * 30, &seeds, &role_seeds);
            let cli_sk = SigningKey::from_bytes(&[18u8; 32]);
            root.keys.insert(
                "cli-tgt".to_owned(),
                encode_hex_lower(cli_sk.verifying_key().as_bytes()),
            );
            root.targets.insert(
                cli_class.clone(),
                TufRoleDelegation {
                    threshold: 1,
                    key_ids: vec!["cli-tgt".to_owned()],
                },
            );
            let rev = TufRevocationMetadata {
                epoch: 1,
                expires_utc_secs: now + 86_400 * 7,
                revoked_key_ids: Vec::new(),
                revoked_manifest_sha256s: revoked_manifests,
            };
            let keys = HubSnapshotSigningKeys {
                root: vec![
                    ("release-root-1", &root_sks[0]),
                    ("release-root-2", &root_sks[1]),
                ],
                timestamp: vec![("release-ts", &roles[0])],
                snapshot: vec![("release-snap", &roles[1])],
                revocation: vec![("release-rev", &roles[2])],
                targets: BTreeMap::from([(
                    release_artifact_class(),
                    vec![("release-tgt", &roles[3])],
                )]),
            };
            let mut bundle = build_signed_release_trust_bundle(
                &root,
                Vec::new(),
                &rev,
                sample_release_targets("d".repeat(64)),
                now,
                now + 86_400,
                now + 86_400 * 7,
                now + 86_400 * 30,
                1,
                1,
                1,
                &keys,
            )
            .unwrap_or_else(|e| panic!("build bundle: {e}"));
            let cli_targets = TufTargetsMetadata {
                class: cli_class.clone(),
                version: targets_ver,
                expires_utc_secs: targets_expires,
                manifests: BTreeMap::from([(
                    "cli-catalog/claude-code/1.2.3".to_owned(),
                    HubTargetDigest {
                        sha256: cli_sha.clone(),
                        byte_size: 1024,
                        license_spdx: "Apache-2.0".to_owned(),
                        release: None,
                    },
                )]),
            };
            let cli_bytes = serde_json::to_vec(&cli_targets).unwrap_or_else(|e| panic!("ser: {e}"));
            let cli_env = sign_dsse_envelope(
                HUB_DSSE_TARGETS_PAYLOAD_TYPE,
                &cli_bytes,
                &[("cli-tgt", &cli_sk)],
            )
            .unwrap_or_else(|e| panic!("sign cli: {e}"));
            let mut targets_versions = BTreeMap::new();
            let rel_class = release_artifact_class();
            if let Some(rel_env) = bundle.snapshot.targets_envelopes.get(&rel_class) {
                let rel_bytes = decode_base64_bounded(&rel_env.payload, MAX_TUF_METADATA_BYTES)
                    .unwrap_or_else(|e| panic!("dec rel: {e}"));
                targets_versions.insert(
                    rel_class,
                    TufTargetFileMeta {
                        version: 1,
                        sha256: sha256_hex_lower(&rel_bytes),
                        bytes: rel_bytes.len() as u64,
                    },
                );
            }
            targets_versions.insert(
                cli_class.clone(),
                TufTargetFileMeta {
                    version: targets_ver,
                    sha256: sha256_hex_lower(&cli_bytes),
                    bytes: cli_bytes.len() as u64,
                },
            );
            let rev_bytes = serde_json::to_vec(&rev).unwrap_or_else(|e| panic!("ser rev: {e}"));
            let snapshot = TufSnapshotMetadata {
                version: 1,
                expires_utc_secs: now + 86_400 * 7,
                targets_versions,
                revocation_epoch: rev.epoch,
                revocation_sha256: sha256_hex_lower(&rev_bytes),
                display_shards: Vec::new(),
            };
            let snap_bytes =
                serde_json::to_vec(&snapshot).unwrap_or_else(|e| panic!("ser snap: {e}"));
            let timestamp = TufTimestampMetadata {
                version: 1,
                expires_utc_secs: now + 86_400,
                snapshot_version: snapshot.version,
                snapshot_sha256: sha256_hex_lower(&snap_bytes),
                revocation_epoch: rev.epoch,
            };
            let ts_bytes = serde_json::to_vec(&timestamp).unwrap_or_else(|e| panic!("ser ts: {e}"));
            bundle
                .snapshot
                .targets_envelopes
                .insert(cli_class.clone(), cli_env);
            bundle.snapshot.snapshot_envelope = sign_dsse_envelope(
                HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
                &snap_bytes,
                &[("release-snap", &roles[1])],
            )
            .unwrap_or_else(|e| panic!("sign snap: {e}"));
            bundle.snapshot.timestamp_envelope = sign_dsse_envelope(
                HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
                &ts_bytes,
                &[("release-ts", &roles[0])],
            )
            .unwrap_or_else(|e| panic!("sign ts: {e}"));
            let json = serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("ser bundle: {e}"));
            (root, json)
        };

        let opts = ReleaseVerifyOptions {
            mode: ReleaseVerifyMode::Online,
            last_verified_utc_secs: now,
            require_min_root_threshold: 2,
        };
        let state = TufClientState::default();

        // Valid bundle pins cli_catalog version in next_client_state.
        let (root_ok, json_ok) = build_bundle(2, now + 86_400 * 7, Vec::new());
        let (verified, parsed) =
            verify_cli_catalog_bundle(&json_ok, &root_ok, None, &state, now + 60, opts)
                .unwrap_or_else(|e| panic!("valid cli_catalog bundle: {e}"));
        assert_eq!(parsed.version, 2);
        assert_eq!(
            verified.next_client_state.targets_versions.get(&cli_class),
            Some(&2)
        );

        // Expired targets rejected in Online mode.
        let (root_exp, json_exp) = build_bundle(2, now + 30, Vec::new());
        assert!(matches!(
            verify_cli_catalog_bundle(&json_exp, &root_exp, None, &state, now + 60, opts),
            Err(HubTrustError::MetadataExpired { .. })
        ));

        // Over-TTL targets rejected in Online mode.
        let (root_ttl, json_ttl) =
            build_bundle(2, now + RELEASE_TARGETS_MAX_TTL_SECS + 1, Vec::new());
        assert!(matches!(
            verify_cli_catalog_bundle(&json_ttl, &root_ttl, None, &state, now + 60, opts),
            Err(HubTrustError::InvalidEncoding { .. })
        ));

        // Version 0 targets rejected.
        let (root_v0, json_v0) = build_bundle(0, now + 86_400 * 7, Vec::new());
        assert!(matches!(
            verify_cli_catalog_bundle(&json_v0, &root_v0, None, &state, now + 60, opts),
            Err(HubTrustError::InvalidEncoding { .. })
        ));

        // Revoked manifest digest rejected.
        let (root_rev, json_rev) = build_bundle(2, now + 86_400 * 7, vec![cli_sha.clone()]);
        assert!(matches!(
            verify_cli_catalog_bundle(&json_rev, &root_rev, None, &state, now + 60, opts),
            Err(HubTrustError::ManifestRevoked { .. })
        ));
    }
}
