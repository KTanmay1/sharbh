//! Origin-aware, explicit-only `srx update` with `ReleaseTrustBundle`, `SSHSIG` v1 Ed25519,
//! `UpdateRelease` Cedar policy gating, `hub_download` HTTPS transport, and `N-1` rollback (`ADR-0043`).

use crate::audit::{is_unsafe_path_char, sanitize_terminal_text};
use clap::{Args, Subcommand};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, BreakerConfig, FsMdmPolicyLoader, MdmPolicyLoader as _,
    OutboxSeq,
};
use srx_policy::sigstore::{
    MAX_SIGSTORE_BUNDLE_BYTES, OfflineSigstoreBundle, OfflineSigstoreTrustedRoot,
    verify_offline_sigstore_bundle,
};
#[cfg(test)]
use srx_policy::verify_release_trust_bundle;
use srx_policy::{
    CedarPolicyEngine, HubTrustError, PolicyContext, PolicyRequest, PolicyVerdict,
    ReleasePqcBudget, ReleasePqcPolicy, ReleasePqcSigner, ReleasePqcVerifier, ReleaseVerifyMode,
    ReleaseVerifyOptions, RolloutEligibility, UpdateReleasePolicyContext, VerifiedReleaseBundle,
    attach_pqc_envelope_to_release_bundle, default_release_tuf_root, encode_base64,
    evaluate_rollout_cohorts, is_valid_cohort_name, release_artifact_class,
    verify_release_trust_bundle_with_pqc,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS, EgressTier,
    HUB_MAX_SNAPSHOT_BYTES, MAX_RELEASE_PQC_VERIFY_OPS_PER_BUNDLE, MAX_ROLLOUT_COHORTS,
    RELEASE_PQC_SCHEMA_VERSION, ReleasePqcAlgorithm, ReleasePqcEnvelope, ReleasePqcPublicKey,
    ReleasePqcTrustAnchor, RolloutCohortRule, SandboxTier, SessionId, SurfaceKind, TrustRank,
    TufClientState, TufRootMetadata,
};
#[cfg(feature = "online-update")]
use srx_sandbox::{
    HubDownloadPolicy, HubFetchTarget, PinnedAllowRule, download_hub_artifact_blocking,
};
use srx_sandbox::{
    OcpatchBundleManifest, OcpatchFetchMode, UpdaterPolicy, ZstdDeltaDecompressor,
    apply_ocpatch_bundle_v1,
};
use srx_store::{
    AuditStore, KERNEL_SCHEMA_VERSION, migration_backup_path_for,
    rollback_kernel_db_with_security_replay,
};
use srx_sys::{
    PendingAuditReceipt, UPDATE_STATE_SCHEMA_VERSION, UpdatePhase, UpdateState,
    acquire_update_lock, compare_update_semver, load_update_state, rollback_standalone_slot,
    save_update_state, system_utc_secs,
};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const DEFAULT_ALLOWED_SIGNERS: &str = "\
sarvex@sharbh,sarvex.jatasra@gmail.com namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp\n\
sarvex@sharbh,sarvex@shulni,sarvex@prangri,sarvex@mandrh,sarvex@gateway,sarvex@hub,sarvex@cagebench namespaces=\"file\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO6oLQQzoAkKedvVeYW6dK36F9UdaPZOJvqZ/GTLkWwu\n\
sarvex@sharbh,sarvex.jatasra@gmail.com namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGcKMrbhsbiPIB+ldrxoVjnPuZPPqbSfPUMksLO7VSTk";
pub const DEFAULT_PRINCIPAL: &str = "sarvex@sharbh";
pub const DEFAULT_NAMESPACE: &str = "file";
pub const RELEASE_TRUST_BUNDLE_FILENAME: &str = "ReleaseTrustBundle.json";
pub const OCPATCH_BUNDLE_FILENAME: &str = "ocpatch-bundle.json";

const ALLOWED_DOWNLOAD_PREFIX: &str = "https://github.com/Tantrh/sharbh/releases/download/";
#[cfg(feature = "online-update")]
const RELEASES_API_URL: &str = "https://api.github.com/repos/Tantrh/sharbh/releases";
const MAX_SIGNERS_BYTES: u64 = 64 * 1024;
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_SIG_BYTES: u64 = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(test)]
use crate::archive::MAX_ARCHIVE_ENTRIES;
use crate::archive::{MAX_ARCHIVE_BYTES, MAX_EXTRACTED_TOTAL_BYTES, MAX_STAGED_DEPTH};
const MAX_RELEASE_ROOT_BYTES: u64 = 1024 * 1024;
const MAX_PQC_ANCHOR_BYTES: u64 = 256 * 1024;
const MAX_PQC_ENVELOPE_BYTES: u64 = 512 * 1024;
const MAX_PQC_CPU_COST_OVERRIDE: u32 = 64;
const MAX_DOWNLOAD_URL_BYTES: usize = 2_048;
const SMOKE_VERSION_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(feature = "online-update")]
const MAX_RELEASE_QUERY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SUBPROCESS_LOG_BYTES: usize = 64 * 1024;
const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(10);
const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";

struct BoundedCommandOutput {
    status: ExitStatus,
    _stdout: Vec<u8>,
    _stderr: Vec<u8>,
    _stdout_truncated: bool,
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle = std::thread::spawn(move || drain_bounded_stream(stdout_pipe, max_stdout));
    let stderr_handle = std::thread::spawn(move || drain_bounded_stream(stderr_pipe, max_stderr));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(SUBPROCESS_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedCommandOutput {
        status,
        _stdout: stdout,
        _stderr: stderr,
        _stdout_truncated: stdout_truncated,
    })
}
const SSHSIG_END: &str = "-----END SSH SIGNATURE-----";
const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Args)]
pub struct SignReleaseArgs {
    /// Directory holding `SHA256SUMS`, release feed JSON, and release archives.
    #[arg(long)]
    pub dist_dir: PathBuf,
    /// Output path for `ReleaseTrustBundle.json` (defaults to `<dist-dir>/ReleaseTrustBundle.json`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Path to `TufRootMetadata` JSON file.
    #[arg(long)]
    pub root: PathBuf,
    /// Repeatable `keyid=/path/to/ed25519-seed` root signing keys (`>= 2` for `2-of-3`).
    #[arg(long = "root-key")]
    pub root_keys: Vec<String>,
    /// `keyid=/path/to/ed25519-seed` timestamp role signing key.
    #[arg(long)]
    pub timestamp_key: String,
    /// `keyid=/path/to/ed25519-seed` snapshot role signing key.
    #[arg(long)]
    pub snapshot_key: String,
    /// `keyid=/path/to/ed25519-seed` revocation role signing key.
    #[arg(long)]
    pub revocation_key: String,
    /// `keyid=/path/to/ed25519-seed` `os_release` targets role signing key.
    #[arg(long)]
    pub targets_key: String,
    /// Optional repeatable `HubDsseEnvelope` JSON files for sequential root rotation.
    #[arg(long = "root-chain")]
    pub root_chain: Vec<PathBuf>,
    /// Override release channel (defaults to feed JSON `channel`).
    #[arg(long)]
    pub channel: Option<String>,
    /// Optional minimum allowed SemVer floor embedded in every `ReleaseTargetMetadata`.
    #[arg(long)]
    pub min_allowed_semver: Option<String>,
    /// Optional `allowed_signers` file used to derive SSH key digests when `--allowed-ssh-key-sha256` is empty.
    #[arg(long)]
    pub signers: Option<PathBuf>,
    /// Optional explicit 64-hex raw Ed25519 SSH public key SHA-256 allowlist entries.
    #[arg(long = "allowed-ssh-key-sha256")]
    pub allowed_ssh_key_sha256s: Vec<String>,
    /// Optional revoked key IDs or raw Ed25519 pubkey SHA-256 digests.
    #[arg(long = "revoked-key-id")]
    pub revoked_key_ids: Vec<String>,
    /// Optional revoked manifest SHA-256 digests.
    #[arg(long = "revoked-manifest-sha256")]
    pub revoked_manifest_sha256s: Vec<String>,
    /// Optional override for `native_sig_kind` (`apple_notarized`, `windows_authenticode`, or `linux_tuf_sigstore`).
    #[arg(long)]
    pub native_sig_kind: Option<String>,
    /// Monotonic `TUF` timestamp version.
    #[arg(long, default_value_t = 1)]
    pub timestamp_version: u64,
    /// Monotonic `TUF` snapshot version.
    #[arg(long, default_value_t = 1)]
    pub snapshot_version: u64,
    /// Monotonic `TUF` revocation epoch.
    #[arg(long, default_value_t = 1)]
    pub revocation_epoch: u64,
    /// Monotonic `TUF` targets version.
    #[arg(long, default_value_t = 1)]
    pub targets_version: u64,
    /// Timestamp role TTL in seconds (default `7 d`).
    #[arg(long, default_value_t = 7 * 24 * 3600)]
    pub timestamp_ttl_secs: i64,
    /// Snapshot role TTL in seconds (default `30 d`).
    #[arg(long, default_value_t = 30 * 24 * 3600)]
    pub snapshot_ttl_secs: i64,
    /// Targets role TTL in seconds (default `90 d`).
    #[arg(long, default_value_t = 90 * 24 * 3600)]
    pub targets_ttl_secs: i64,
    /// Repeatable staged fleet rollout cohort rule (`<cohort>=<0..100>[:<not_before_utc_secs>]`).
    #[arg(long = "rollout-cohort")]
    pub rollout_cohorts: Vec<String>,
    /// Repeatable `keyid=/path/to/mldsa65-seed-or-sk` PQC root signing keys (`32 B` seed or `4032 B` raw sk).
    #[arg(long = "pqc-root-key")]
    pub pqc_root_keys: Vec<String>,
    /// Repeatable `keyid=/path/to/mldsa65-seed-or-sk` PQC `os_release` targets signing keys.
    #[arg(long = "pqc-targets-key")]
    pub pqc_targets_keys: Vec<String>,
    /// Optional `ReleasePqcTrustAnchor` JSON used to self-verify attached PQC signatures.
    #[arg(long)]
    pub pqc_anchor: Option<PathBuf>,
    /// Optional output path to write a derived `ReleasePqcTrustAnchor` JSON when signing with PQC keys.
    #[arg(long)]
    pub pqc_anchor_out: Option<PathBuf>,
    /// Optional pre-signed `ReleasePqcEnvelope` JSON (for example from an offline `SLH-DSA-SHAKE-192s` HSM).
    #[arg(long)]
    pub pqc_envelope: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UpdateSubcommand {
    /// Roll back a standalone install to the retained `N-1` slot (`.prev`).
    Rollback {
        /// Override standalone installation prefix (rejected if symlink).
        #[arg(long)]
        install_prefix: Option<PathBuf>,
        /// Override daemon state directory holding `srx-kernel.db` and `srx-audit.db`.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Permit rollback below `min_allowed_semver` and emit an `OperatorOverride` audit event.
        #[arg(long)]
        force_below_floor: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Sign and self-verify `ReleaseTrustBundle.json` for a release `dist/` directory (`ADR-0043`).
    SignRelease(Box<SignReleaseArgs>),
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    #[command(subcommand)]
    pub subcommand: Option<UpdateSubcommand>,
    /// Check for updates and verify signatures without modifying installed files.
    #[arg(long)]
    pub check: bool,
    /// Release channel to query (stable, alpha, beta, or rc).
    #[arg(long)]
    pub channel: Option<String>,
    /// Offline airgapped directory containing ReleaseTrustBundle.json, SHA256SUMS, SHA256SUMS.sig, feed JSON, and archive.
    #[arg(long)]
    pub from_dir: Option<PathBuf>,
    /// Optional custom allowed_signers file (forbidden when OrgMdm is active).
    #[arg(long)]
    pub signers: Option<PathBuf>,
    /// Optional custom release TUF root JSON file (forbidden when OrgMdm is active).
    #[arg(long)]
    pub release_root: Option<PathBuf>,
    /// Optional explicit path to ReleaseTrustBundle.json.
    #[arg(long)]
    pub release_bundle: Option<PathBuf>,
    /// Override standalone installation prefix (rejected if symlink).
    #[arg(long)]
    pub install_prefix: Option<PathBuf>,
    /// Override daemon state directory holding `srx-kernel.db` and `srx-audit.db`.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Explicitly permit HTTPS egress to GitHub Releases during this update command.
    #[arg(long)]
    pub allow_update_egress: bool,
    /// Verify offline Sigstore/Rekor build provenance bundle (`<archive>.sigstore.json`).
    #[arg(long)]
    pub verify_provenance: bool,
    /// Opt in to applying signed `ocpatch-v1` per-binary deltas from `--from-dir`.
    #[arg(long)]
    pub delta: bool,
    /// Fleet rollout cohort name to evaluate against signed TUF rollout rules.
    #[arg(long)]
    pub cohort: Option<String>,
    /// Optional deterministic rollout cohort seed (forbidden when OrgMdm is active).
    #[arg(long)]
    pub cohort_seed: Option<String>,
    /// Optional pinned `ReleasePqcTrustAnchor` JSON file (forbidden when OrgMdm is active).
    #[arg(long)]
    pub pqc_anchor: Option<PathBuf>,
    /// Require hybrid post-quantum signature verification on `ReleaseTrustBundle.json`.
    #[arg(long)]
    pub require_pqc: bool,
    /// Maximum weighted PQC verification CPU cost units per bundle (`1..=64`).
    #[arg(long, default_value_t = DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS)]
    pub max_pqc_cpu_cost: u32,
    /// Apply the verified update on standalone installs (without --yes, runs check/plan only).
    #[arg(long)]
    pub yes: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallOrigin {
    HomebrewFormula { formula: String },
    MacOsAppBundle,
    Scoop,
    SystemPackage,
    Cargo,
    Standalone { prefix: PathBuf, unix_libexec: bool },
}

#[derive(Debug, Clone, Serialize)]
struct ArtifactRef {
    filename: String,
    target: String,
    bytes: u64,
    sha256: String,
    url: String,
}

#[derive(Debug, Clone, Serialize)]
struct UpdateReport {
    current_version: String,
    latest_version: String,
    channel: String,
    target: String,
    origin: InstallOrigin,
    update_available: bool,
    applied: bool,
    verified_signer: String,
    managed_hint: Option<String>,
    artifact: ArtifactRef,
    cohort: String,
    rollout_percent: u8,
    pqc_verified: bool,
    pqc_verify_ops: usize,
    pqc_cost_units: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RollbackReport {
    rolled_back_from: String,
    rolled_back_to: String,
    install_prefix: PathBuf,
    quarantine_dir: PathBuf,
    db_replayed: bool,
    forced_below_floor: bool,
    audit_queued: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SignReleaseReport {
    out_path: PathBuf,
    version: String,
    channel: String,
    root_version: u64,
    targets_signed: usize,
    bundle_sha256: String,
    bundle_bytes: usize,
    pqc_signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreKind {
    Checkpoint,
    Alpha,
    Beta,
    Rc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<(PreKind, u64)>,
}

impl SemVer {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let (core, pre_str) = match trimmed.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (trimmed, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(format!("invalid SemVer '{raw}'"));
        }
        let major = parse_num(parts[0], raw)?;
        let minor = parse_num(parts[1], raw)?;
        let patch = parse_num(parts[2], raw)?;
        let pre = match pre_str {
            None => None,
            Some(p) => {
                if let Some(r_num) = p.strip_prefix('r')
                    && !r_num.is_empty()
                    && !r_num.contains('.')
                {
                    let num = parse_num(r_num, raw)?;
                    if num == 0 {
                        return Err(format!("prerelease number must be >= 1 in '{raw}'"));
                    }
                    Some((PreKind::Checkpoint, num))
                } else {
                    let (kind_s, num_s) = p
                        .split_once('.')
                        .ok_or_else(|| format!("invalid prerelease in '{raw}'"))?;
                    let kind = match kind_s {
                        "alpha" => PreKind::Alpha,
                        "beta" => PreKind::Beta,
                        "rc" => PreKind::Rc,
                        _ => {
                            return Err(format!(
                                "unsupported prerelease tag '{kind_s}' in '{raw}'"
                            ));
                        }
                    };
                    let num = parse_num(num_s, raw)?;
                    if num == 0 {
                        return Err(format!("prerelease number must be >= 1 in '{raw}'"));
                    }
                    Some((kind, num))
                }
            }
        };
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    fn key(&self) -> (u64, u64, u64, u8, u64) {
        let (rank, num) = match self.pre {
            Some((PreKind::Checkpoint, n)) => (0, n),
            Some((PreKind::Alpha, n)) => (1, n),
            Some((PreKind::Beta, n)) => (2, n),
            Some((PreKind::Rc, n)) => (3, n),
            None => (4, 0),
        };
        (self.major, self.minor, self.patch, rank, num)
    }

    fn default_channel(&self) -> &'static str {
        match self.pre {
            Some((PreKind::Checkpoint | PreKind::Alpha, _)) => "alpha",
            Some((PreKind::Beta, _)) => "beta",
            Some((PreKind::Rc, _)) => "rc",
            None => "stable",
        }
    }
}

fn parse_num(part: &str, full: &str) -> Result<u64, String> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid numeric segment '{part}' in '{full}'"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("leading zero not allowed in '{full}'"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("numeric overflow in '{full}'"))
}

fn is_newer(candidate: &SemVer, current: &SemVer) -> bool {
    candidate.key() > current.key()
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(is_unsafe_path_char)
}

fn validate_update_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.to_string_lossy().chars().any(is_unsafe_path_char)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{label} path '{}' is empty, traverses '..', or contains control/BiDi characters",
            path.display()
        ));
    }
    Ok(())
}

fn read_regular_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    validate_update_path(path, "update file")?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds size limit ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("'{}' changed during open", path.display()));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "'{}' grew beyond size limit ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(buf)
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex_file(path: &Path) -> Result<String, String> {
    validate_update_path(path, "archive")?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(format!(
            "'{}' exceeds max archive size ({MAX_ARCHIVE_BYTES} bytes)",
            path.display()
        ));
    }
    let mut file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("'{}' changed during open", path.display()));
        }
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ARCHIVE_BYTES {
            return Err(format!(
                "'{}' grew beyond max archive size ({MAX_ARCHIVE_BYTES} bytes)",
                path.display()
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, String> {
    let compact: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    if !compact.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((compact.len() / 4) * 3);
    for (idx, chunk) in compact.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == compact.len() / 4;
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0F) != 0 {
                    return Err("invalid base64 padding or trailing bits".to_owned());
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_raw, b'=') => {
                if !is_last {
                    return Err("invalid base64 mid-stream padding".to_owned());
                }
                let c = b64_val(c_raw).ok_or_else(|| "invalid base64 character".to_owned())?;
                if (c & 0x03) != 0 {
                    return Err("invalid base64 trailing bits".to_owned());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (b'=', _) => {
                return Err("invalid base64 padding sequence".to_owned());
            }
            (c_raw, d_raw) => {
                let c = b64_val(c_raw).ok_or_else(|| "invalid base64 character".to_owned())?;
                let d = b64_val(d_raw).ok_or_else(|| "invalid base64 character".to_owned())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or_else(|| "SSH wire offset overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated SSH wire data".to_owned())?;
        self.pos = end;
        slice
            .try_into()
            .map_err(|_| "invalid SSH wire length".to_owned())
    }

    fn read_u32_be(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    fn read_string(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_u32_be()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "SSH string length overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated SSH string".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn ensure_eof(&self) -> Result<(), String> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err("unexpected trailing bytes in SSH wire data".to_owned())
        }
    }
}

fn push_ssh_string(dst: &mut Vec<u8>, data: &[u8]) -> Result<(), String> {
    let len = u32::try_from(data.len()).map_err(|_| "SSH string exceeds u32".to_owned())?;
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(data);
    Ok(())
}

fn split_signers_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_quotes {
        return Err("unclosed quote in allowed_signers line".to_owned());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn decode_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], String> {
    let mut reader = WireReader::new(blob);
    let key_type = reader.read_string()?;
    if key_type != b"ssh-ed25519" {
        return Err("unsupported SSH public key type (expected ssh-ed25519)".to_owned());
    }
    let key_bytes = reader.read_string()?;
    reader.ensure_eof()?;
    key_bytes
        .try_into()
        .map_err(|_| "invalid ssh-ed25519 public key length (expected 32 bytes)".to_owned())
}

fn parse_strict_ed25519_key(pk_bytes: &[u8; 32]) -> Result<VerifyingKey, String> {
    if *pk_bytes == [0u8; 32] {
        return Err("all-zero Ed25519 public key rejected".to_owned());
    }
    let vk = VerifyingKey::from_bytes(pk_bytes)
        .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
    if vk.is_weak() {
        return Err("weak small-order Ed25519 public key rejected".to_owned());
    }
    Ok(vk)
}

fn parse_allowed_signers(
    text: &str,
    principal: &str,
    namespace: &str,
) -> Result<Vec<[u8; 32]>, String> {
    if principal.is_empty() || namespace.is_empty() {
        return Err("allowed_signers principal and namespace must not be empty".to_owned());
    }
    let mut keys = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = split_signers_tokens(line)?;
        if tokens.len() < 3 {
            continue;
        }
        let principals = &tokens[0];
        if !principals.split(',').any(|p| p.trim() == principal) {
            continue;
        }
        let mut idx = 1usize;
        let mut namespace_allowed = true;
        if tokens[idx] != "ssh-ed25519" && !tokens[idx].starts_with("ssh-") {
            let opts = &tokens[idx];
            let mut saw_namespaces = false;
            for raw_opt in split_signer_options(opts)? {
                let opt = raw_opt.trim();
                if opt.is_empty() {
                    return Err("empty option in allowed_signers entry".to_owned());
                }
                let lower = opt.to_ascii_lowercase();
                if lower == "cert-authority" {
                    return Err(
                        "cert-authority entries are forbidden in allowed_signers".to_owned()
                    );
                }
                if lower.starts_with("namespaces=") {
                    if saw_namespaces {
                        return Err(
                            "duplicate namespaces option in allowed_signers entry".to_owned()
                        );
                    }
                    saw_namespaces = true;
                    let val = &opt["namespaces=".len()..];
                    let list = if let Some(after_q) = val.strip_prefix('"') {
                        let Some(end_q) = after_q.strip_suffix('"') else {
                            return Err(
                                "unclosed quote in allowed_signers namespaces option".to_owned()
                            );
                        };
                        end_q
                    } else {
                        val
                    };
                    namespace_allowed = list.split(',').any(|ns| ns.trim() == namespace);
                } else {
                    return Err(format!("unsupported allowed_signers option '{opt}'"));
                }
            }
            idx += 1;
        }
        if !namespace_allowed || idx + 1 >= tokens.len() {
            continue;
        }
        if tokens[idx] != "ssh-ed25519" {
            continue;
        }
        let blob = decode_base64_strict(&tokens[idx + 1])?;
        let pk_bytes = decode_ed25519_pubkey_blob(&blob)?;
        let _ = parse_strict_ed25519_key(&pk_bytes)?;
        keys.push(pk_bytes);
    }
    if keys.is_empty() {
        return Err(format!(
            "no authorized ssh-ed25519 key for principal '{principal}' in namespace '{namespace}'"
        ));
    }
    Ok(keys)
}

fn split_signer_options(opts: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (idx, ch) in opts.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(&opts[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err("unclosed quote in allowed_signers options".to_owned());
    }
    out.push(&opts[start..]);
    Ok(out)
}

fn ct_eq_hex(actual: &str, expected: &str) -> bool {
    let a = actual.trim().to_ascii_lowercase();
    let e = expected.trim().to_ascii_lowercase();
    a.len() == e.len() && a.as_bytes().ct_eq(e.as_bytes()).unwrap_u8() == 1
}

/// Verifies an OpenSSH `SSHSIG` v1 Ed25519 detached signature against `allowed_signers_text`.
/// Returns a short SHA-256 hex fingerprint of the matched signer SSH public key blob.
#[cfg(test)]
pub fn verify_sshsig_ed25519(
    message: &[u8],
    sig_pem: &str,
    allowed_signers_text: &str,
    principal: &str,
    namespace: &str,
) -> Result<String, String> {
    verify_sshsig_ed25519_with_digest(message, sig_pem, allowed_signers_text, principal, namespace)
        .map(|(fp, _)| fp)
}

/// Verifies an OpenSSH `SSHSIG` v1 Ed25519 detached signature against `allowed_signers_text`.
/// Returns `(short_blob_fingerprint, raw_ed25519_pubkey_sha256_hex)`.
pub fn verify_sshsig_ed25519_with_digest(
    message: &[u8],
    sig_pem: &str,
    allowed_signers_text: &str,
    principal: &str,
    namespace: &str,
) -> Result<(String, String), String> {
    let authorized = parse_allowed_signers(allowed_signers_text, principal, namespace)?;
    let begin_idx = sig_pem
        .find(SSHSIG_BEGIN)
        .ok_or_else(|| "missing SSH signature BEGIN armor".to_owned())?;
    if !sig_pem[..begin_idx].trim().is_empty() {
        return Err("unexpected data before SSH signature BEGIN armor".to_owned());
    }
    let body_start = begin_idx + SSHSIG_BEGIN.len();
    let end_rel = sig_pem[body_start..]
        .find(SSHSIG_END)
        .ok_or_else(|| "missing SSH signature END armor".to_owned())?;
    let body = &sig_pem[body_start..body_start + end_rel];
    if body.contains(SSHSIG_BEGIN) {
        return Err("multiple SSH signature BEGIN armor blocks rejected".to_owned());
    }
    let after_end = &sig_pem[body_start + end_rel + SSHSIG_END.len()..];
    if !after_end.trim().is_empty() {
        return Err("unexpected trailing data after SSH signature END armor".to_owned());
    }
    let sig_blob = decode_base64_strict(body)?;

    let mut reader = WireReader::new(&sig_blob);
    let magic = reader.read_fixed::<6>()?;
    if &magic != SSHSIG_MAGIC {
        return Err("invalid SSHSIG magic header".to_owned());
    }
    let version = reader.read_u32_be()?;
    if version != SSHSIG_VERSION {
        return Err(format!("unsupported SSHSIG version {version}"));
    }
    let pubkey_blob = reader.read_string()?;
    let sig_ns_bytes = reader.read_string()?;
    let reserved = reader.read_string()?;
    let hash_alg_bytes = reader.read_string()?;
    let sig_inner = reader.read_string()?;
    reader.ensure_eof()?;

    if sig_ns_bytes.is_empty() {
        return Err("SSHSIG namespace must not be empty".to_owned());
    }
    if !reserved.is_empty() {
        return Err("SSHSIG reserved field must be empty".to_owned());
    }

    let pubkey_bytes = decode_ed25519_pubkey_blob(pubkey_blob)?;
    if !authorized.iter().any(|k| k == &pubkey_bytes) {
        return Err(format!(
            "SSHSIG signer key is not authorized for principal '{principal}' in namespace '{namespace}'"
        ));
    }
    if sig_ns_bytes != namespace.as_bytes() {
        return Err(format!(
            "SSHSIG namespace mismatch (expected '{namespace}')"
        ));
    }

    let message_hash: Vec<u8> = match hash_alg_bytes {
        b"sha512" => Sha512::digest(message).to_vec(),
        b"sha256" => Sha256::digest(message).to_vec(),
        other => {
            return Err(format!(
                "unsupported SSHSIG hash algorithm '{}'",
                String::from_utf8_lossy(other)
            ));
        }
    };

    let mut sig_reader = WireReader::new(sig_inner);
    let sig_type = sig_reader.read_string()?;
    if sig_type != b"ssh-ed25519" {
        return Err("unsupported SSHSIG signature algorithm (expected ssh-ed25519)".to_owned());
    }
    let raw_sig_slice = sig_reader.read_string()?;
    sig_reader.ensure_eof()?;
    let raw_sig_bytes: [u8; 64] = raw_sig_slice
        .try_into()
        .map_err(|_| "invalid ssh-ed25519 signature length (expected 64 bytes)".to_owned())?;

    let mut signed_payload = Vec::with_capacity(
        SSHSIG_MAGIC.len()
            + sig_ns_bytes.len()
            + reserved.len()
            + hash_alg_bytes.len()
            + message_hash.len()
            + 16,
    );
    signed_payload.extend_from_slice(SSHSIG_MAGIC);
    push_ssh_string(&mut signed_payload, sig_ns_bytes)?;
    push_ssh_string(&mut signed_payload, reserved)?;
    push_ssh_string(&mut signed_payload, hash_alg_bytes)?;
    push_ssh_string(&mut signed_payload, &message_hash)?;

    let verifying_key = parse_strict_ed25519_key(&pubkey_bytes)?;
    let signature = Signature::from_bytes(&raw_sig_bytes);
    verifying_key
        .verify_strict(&signed_payload, &signature)
        .map_err(|e| format!("SSHSIG verification failed: {e}"))?;

    let fp = sha256_hex_bytes(pubkey_blob);
    let raw_pk_sha256 = sha256_hex_bytes(&pubkey_bytes);
    Ok((format!("sha256:{}", &fp[..16]), raw_pk_sha256))
}

pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", not(target_env = "musl")))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
}

pub fn detect_install_origin_from(exe_path: &Path) -> InstallOrigin {
    let resolved = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    let norm = resolved.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();

    if lower.contains("/cellar/sharbh-alpha/") {
        return InstallOrigin::HomebrewFormula {
            formula: "sharbh-alpha".to_owned(),
        };
    }
    if lower.contains("/cellar/sharbh/") {
        return InstallOrigin::HomebrewFormula {
            formula: "sharbh".to_owned(),
        };
    }
    if lower.contains(".app/contents/macos/") {
        return InstallOrigin::MacOsAppBundle;
    }
    if lower.contains("/scoop/apps/sharbh") {
        return InstallOrigin::Scoop;
    }
    if lower.contains("/.cargo/bin/") {
        return InstallOrigin::Cargo;
    }
    if let Some(parent) = resolved.parent() {
        let is_system_bin = norm.starts_with("/usr/bin/") || norm.starts_with("/usr/local/bin/");
        if is_system_bin
            && (parent
                .parent()
                .is_some_and(|p| p.join("libexec/sharbh/srxd").is_file())
                || Path::new("/usr/share/doc/sharbh").is_dir())
        {
            return InstallOrigin::SystemPackage;
        }
        if parent.file_name().is_some_and(|n| n == "bin")
            && let Some(prefix) = parent.parent()
            && prefix.join("libexec/sharbh").is_dir()
        {
            return InstallOrigin::Standalone {
                prefix: prefix.to_path_buf(),
                unix_libexec: true,
            };
        }
        return InstallOrigin::Standalone {
            prefix: parent.to_path_buf(),
            unix_libexec: false,
        };
    }
    InstallOrigin::Standalone {
        prefix: resolved,
        unix_libexec: false,
    }
}

pub fn managed_upgrade_hint(origin: &InstallOrigin) -> Option<String> {
    match origin {
        InstallOrigin::HomebrewFormula { formula } => {
            Some(format!("brew update && brew upgrade Tantrh/tap/{formula}"))
        }
        InstallOrigin::MacOsAppBundle => Some("brew upgrade --cask Tantrh/tap/sharbh".to_owned()),
        InstallOrigin::Scoop => Some("scoop update sharbh".to_owned()),
        InstallOrigin::SystemPackage => {
            Some("Use your OS package manager (apt, dnf, or pacman) to upgrade sharbh.".to_owned())
        }
        InstallOrigin::Cargo => Some("cargo binstall srx  # or: cargo install srx".to_owned()),
        InstallOrigin::Standalone { .. } => None,
    }
}

fn parse_sha256sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, [' ', '\t']);
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            return Err("malformed SHA256SUMS line".to_owned());
        };
        let name = rest.trim_start().trim_start_matches('*');
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid SHA-256 hash '{hash}' in SHA256SUMS"));
        }
        if name.is_empty()
            || (name.starts_with('.') && name != ".SRCINFO")
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || has_control_or_bidi(name)
        {
            return Err(format!("unsafe filename '{name}' in SHA256SUMS"));
        }
        if map
            .insert(name.to_owned(), hash.to_ascii_lowercase())
            .is_some()
        {
            return Err(format!("duplicate filename '{name}' in SHA256SUMS"));
        }
    }
    Ok(map)
}

fn parse_feed_and_select_artifact(
    feed_text: &str,
    sums: &BTreeMap<String, String>,
    target: &str,
) -> Result<(String, ArtifactRef), String> {
    let val: serde_json::Value =
        serde_json::from_str(feed_text).map_err(|e| format!("invalid release feed JSON: {e}"))?;
    let schema = val
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if schema != 1 {
        return Err(format!("unsupported release feed schema_version {schema}"));
    }
    let version = val
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "release feed missing version".to_owned())?;
    let tag = val
        .get("tag")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "release feed missing tag".to_owned())?;
    if !tag_matches_version(tag, version) {
        return Err(format!(
            "release feed tag '{tag}' does not match version '{version}'"
        ));
    }
    let _ = SemVer::parse(version)?;

    let artifacts = val
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "release feed missing artifacts array".to_owned())?;
    let preferred_ext = if target.contains("windows") {
        ".zip"
    } else {
        ".tar.gz"
    };

    let mut chosen: Option<ArtifactRef> = None;
    for entry in artifacts {
        let entry_target = entry
            .get("target")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let kind = entry
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let filename = entry
            .get("filename")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if entry_target != target || kind != "cli-archive" {
            continue;
        }
        if filename.is_empty()
            || filename.starts_with('.')
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
            || has_control_or_bidi(filename)
        {
            return Err(format!("unsafe artifact filename '{filename}' in feed"));
        }
        let sha256 = entry
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let bytes = entry
            .get("bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if bytes > MAX_ARCHIVE_BYTES {
            return Err(format!(
                "artifact '{filename}' exceeds max archive size ({MAX_ARCHIVE_BYTES} bytes)"
            ));
        }
        let url = entry
            .get("url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        validate_download_url(url)?;
        let expected_url = format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/{filename}");
        if url != expected_url {
            return Err(format!(
                "artifact URL '{url}' does not match expected release path '{expected_url}'"
            ));
        }
        let candidate = ArtifactRef {
            filename: filename.to_owned(),
            target: entry_target.to_owned(),
            bytes,
            sha256,
            url: url.to_owned(),
        };
        if filename.ends_with(preferred_ext) {
            chosen = Some(candidate);
            break;
        }
        if chosen.is_none() {
            chosen = Some(candidate);
        }
    }

    let artifact = chosen.ok_or_else(|| {
        format!("release feed v{version} has no cli-archive artifact for target '{target}'")
    })?;
    let expected_sum = sums
        .get(&artifact.filename)
        .ok_or_else(|| format!("'{}' missing from verified SHA256SUMS", artifact.filename))?;
    if !ct_eq_hex(expected_sum, &artifact.sha256) {
        return Err(format!(
            "SHA-256 mismatch between feed and SHA256SUMS for '{}'",
            artifact.filename
        ));
    }
    Ok((version.to_owned(), artifact))
}

fn find_feed_file_in_dir(dir: &Path, channel: &str) -> Result<PathBuf, String> {
    let channel_path = dir.join(format!("channel-{channel}.json"));
    if channel_path.is_file() {
        return Ok(channel_path);
    }
    let mut matches = Vec::new();
    for entry in fs::read_dir(dir)
        .map_err(|e| format!("cannot read '{}': {e}", dir.display()))?
        .flatten()
    {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.starts_with("release-v")
            && name.ends_with(".json")
            && p.is_file()
        {
            matches.push(p);
        }
    }
    matches.sort();
    matches.pop().ok_or_else(|| {
        format!(
            "no channel-{channel}.json or release-v*.json in '{}'",
            dir.display()
        )
    })
}

#[cfg(feature = "online-update")]
fn build_github_download_policy(allow_update_egress: bool) -> HubDownloadPolicy {
    let egress_tier = if allow_update_egress {
        EgressTier::InternetRelay
    } else {
        EgressTier::AirgapLocal
    };
    HubDownloadPolicy {
        egress_tier,
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        allowlist: vec![
            PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.github.com".to_owned(),
                path_prefix: "/repos/Tantrh/sharbh/releases".to_owned(),
                credential_slot: String::new(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 3,
            },
            PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "github.com".to_owned(),
                path_prefix: "/Tantrh/sharbh/releases/download/".to_owned(),
                credential_slot: String::new(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 5,
            },
        ],
        redirect_host_allowlist: vec![PinnedAllowRule {
            scheme: "https".to_owned(),
            host: "objects.githubusercontent.com".to_owned(),
            path_prefix: "/".to_owned(),
            credential_slot: String::new(),
            account_handle_header: None,
            require_cedar_permit: false,
            max_redirects: 3,
        }],
        max_redirects: 5,
        auth_bearer: None,
        tls_config: None,
        tls_addr_override: None,
    }
}

fn resolve_online_tag(
    channel: &str,
    work_dir: &Path,
    allow_update_egress: bool,
) -> Result<String, String> {
    if !allow_update_egress {
        return Err(
            "online update requires explicit --allow-update-egress (or use --from-dir for airgapped updates)"
                .to_owned(),
        );
    }
    #[cfg(not(feature = "online-update"))]
    {
        let _ = (channel, work_dir);
        Err(
            "online update fetch is disabled in this --no-default-features build (rebuild with default feature 'online-update' or use --from-dir for airgapped updates)"
                .to_owned(),
        )
    }
    #[cfg(feature = "online-update")]
    {
        let tmp = work_dir.join("releases-api.json");
        let target = HubFetchTarget {
            url: RELEASES_API_URL.to_owned(),
            max_bytes: MAX_RELEASE_QUERY_BYTES,
            expected_sha256: None,
        };
        let policy = build_github_download_policy(allow_update_egress);
        download_hub_artifact_blocking(&target, &tmp, &policy)
            .map_err(|e| format!("failed to query GitHub releases via hub_download: {e}"))?;
        let body = read_regular_capped(&tmp, MAX_RELEASE_QUERY_BYTES)?;
        let _ = fs::remove_file(&tmp);
        let items: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| format!("invalid GitHub releases JSON: {e}"))?;
        for item in items.as_array().into_iter().flatten() {
            if item
                .get("draft")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            let tag = item
                .get("tag_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if tag_matches_channel(tag, channel) {
                return Ok(tag.to_owned());
            }
        }
        Err(format!(
            "no published release found for channel '{channel}'"
        ))
    }
}

fn tag_matches_version(tag: &str, version: &str) -> bool {
    let base = format!("v{version}");
    if tag == base {
        return true;
    }
    let prefix = format!("{base}-r");
    tag.strip_prefix(&prefix)
        .is_some_and(|rest| parse_num(rest, tag).is_ok_and(|n| n >= 1))
}

#[cfg(any(test, feature = "online-update"))]
fn tag_matches_channel(tag: &str, channel: &str) -> bool {
    let Ok(ver) = SemVer::parse(tag) else {
        return false;
    };
    ver.default_channel() == channel
}

fn validate_download_url(url: &str) -> Result<(), String> {
    if !url.starts_with(ALLOWED_DOWNLOAD_PREFIX)
        || url.len() > MAX_DOWNLOAD_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || is_unsafe_path_char(c))
        || url.contains(['@', '?', '#', '\\', '%'])
        || url.contains("..")
    {
        return Err(format!("refusing download from untrusted URL '{url}'"));
    }
    Ok(())
}

fn download_https_file(
    url: &str,
    dst: &Path,
    max_bytes: u64,
    expected_sha256: Option<String>,
    allow_update_egress: bool,
) -> Result<(), String> {
    validate_download_url(url)?;
    #[cfg(not(feature = "online-update"))]
    {
        let _ = (dst, max_bytes, expected_sha256, allow_update_egress);
        Err(
            "online update fetch is disabled in this --no-default-features build (rebuild with default feature 'online-update' or use --from-dir for airgapped updates)"
                .to_owned(),
        )
    }
    #[cfg(feature = "online-update")]
    {
        let target = HubFetchTarget {
            url: url.to_owned(),
            max_bytes,
            expected_sha256,
        };
        let policy = build_github_download_policy(allow_update_egress);
        download_hub_artifact_blocking(&target, dst, &policy)
            .map(|_| ())
            .map_err(|e| format!("download failed for '{url}': {e}"))
    }
}

#[cfg(test)]
fn validate_tar_listing_safe(listing: &str) -> Result<(), String> {
    let mut count = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "archive listing exceeds maximum entry cap ({MAX_ARCHIVE_ENTRIES})"
            ));
        }
        let _ = crate::archive::validate_archive_entry_path(entry)?;
    }
    Ok(())
}

fn create_private_dir_exclusive(dir: &Path, label: &str) -> Result<(), String> {
    #[cfg(unix)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("cannot create {label} '{}': {e}", dir.display()))
}

fn verify_staged_tree_safe(root: &Path) -> Result<(), String> {
    let mut total_bytes = 0u64;
    verify_staged_dir_recursive(root, 0, &mut total_bytes)
}

fn verify_staged_dir_recursive(
    dir: &Path,
    depth: usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if depth > MAX_STAGED_DEPTH {
        return Err("staged archive exceeds maximum directory depth".to_owned());
    }
    for entry in
        fs::read_dir(dir).map_err(|e| format!("cannot scan staged dir '{}': {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("staged dir entry error: {e}"))?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            return Err("staged archive contains non-UTF-8 filename".to_owned());
        };
        if name_str.is_empty()
            || name_str == "."
            || name_str == ".."
            || name_str.contains(['/', '\\'])
            || has_control_or_bidi(name_str)
        {
            return Err(format!(
                "staged archive contains unsafe filename '{name_str}'"
            ));
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat staged entry '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "staged archive forbids symlink '{}'",
                path.display()
            ));
        }
        if meta.file_type().is_dir() {
            verify_staged_dir_recursive(&path, depth + 1, total_bytes)?;
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "staged archive forbids non-regular entry '{}'",
                path.display()
            ));
        }
        *total_bytes = total_bytes.saturating_add(meta.len());
        if *total_bytes > MAX_EXTRACTED_TOTAL_BYTES {
            return Err(format!(
                "staged archive exceeds MAX_EXTRACTED_TOTAL_BYTES ({MAX_EXTRACTED_TOTAL_BYTES} bytes)"
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() > 1 {
                return Err(format!(
                    "staged archive forbids hardlink '{}'",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn extract_archive(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    validate_update_path(archive, "archive")?;
    crate::archive::extract_archive(archive, dst_dir)
}

fn load_org_mdm_active() -> Result<bool, String> {
    FsMdmPolicyLoader::os_default()
        .load_org_policy()
        .map(|opt| opt.is_some())
        .map_err(|e| format!("OrgMdm loader failed closed: {e}"))
}

fn format_rollout_denial_detail(eval: &RolloutEligibility) -> String {
    match eval {
        RolloutEligibility::Eligible { .. } => String::new(),
        RolloutEligibility::HeldByPercentage {
            cohort,
            bucket,
            rollout_percent,
        } => format!(
            "cohort '{cohort}' bucket {bucket} is outside active rollout ({rollout_percent}%)"
        ),
        RolloutEligibility::HeldUntilUtc {
            cohort,
            not_before_utc_secs,
        } => format!("cohort '{cohort}' is held until UTC epoch {not_before_utc_secs}"),
        RolloutEligibility::CohortNotTargeted { requested_cohort } => {
            format!("cohort '{requested_cohort}' is not targeted by this release")
        }
    }
}

fn parse_rollout_cohort_specs(specs: &[String]) -> Result<Vec<RolloutCohortRule>, String> {
    if specs.len() > MAX_ROLLOUT_COHORTS {
        return Err(format!(
            "too many --rollout-cohort entries ({} > {MAX_ROLLOUT_COHORTS})",
            specs.len()
        ));
    }
    let mut rules = Vec::with_capacity(specs.len());
    let mut seen = std::collections::BTreeSet::new();
    for raw in specs {
        let Some((cohort_raw, rest)) = raw.split_once('=') else {
            return Err(format!(
                "invalid --rollout-cohort '{raw}' (expected <cohort>=<0..100>[:<not_before_utc_secs>])"
            ));
        };
        let cohort = cohort_raw.trim();
        if !is_valid_cohort_name(cohort) {
            return Err(format!("invalid rollout cohort name '{cohort}'"));
        }
        let folded = cohort.to_ascii_lowercase();
        if !seen.insert(folded) {
            return Err(format!("duplicate --rollout-cohort '{cohort}'"));
        }
        let (pct_str, not_before_utc_secs) = match rest.split_once(':') {
            Some((p, ts)) => {
                let parsed_ts = ts
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| format!("invalid not_before_utc_secs in '{raw}'"))?;
                if parsed_ts < 0 {
                    return Err(format!("negative not_before_utc_secs in '{raw}'"));
                }
                (p.trim(), parsed_ts)
            }
            None => (rest.trim(), 0i64),
        };
        let rollout_percent = pct_str
            .parse::<u8>()
            .map_err(|_| format!("invalid rollout percent in '{raw}' (expected 0..=100)"))?;
        if rollout_percent > 100 {
            return Err(format!("rollout percent exceeds 100 in '{raw}'"));
        }
        rules.push(RolloutCohortRule {
            cohort: cohort.to_owned(),
            rollout_percent,
            not_before_utc_secs,
        });
    }
    Ok(rules)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_update_release_policy(
    egress_tier: EgressTier,
    below_min_semver: bool,
    channel: &str,
    mirror_origin: &str,
    from_dir: bool,
    cohort: &str,
    rollout_held: bool,
    rollout_detail: Option<&str>,
    update_pqc_verified: bool,
    update_pqc_required: bool,
) -> Result<(), String> {
    let engine = CedarPolicyEngine::new([0u8; 32])
        .map_err(|e| format!("init CedarPolicyEngine failed: {e}"))?;
    let req = PolicyRequest {
        principal_type: "User".to_owned(),
        principal_id: "operator".to_owned(),
        action: "UpdateRelease".to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::SupervisedWave,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::ExternalMutation,
            target_is_pinned_llm_provider: false,
            has_verified_tier3_override: false,
            human_approved: true,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            declassification: None,
            expected_source_digest: None,
            pinned_allowlist_match: !from_dir,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Cli,
            peer_role: "Member".to_owned(),
            peer_verified: false,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
        },
    };
    let update_ctx = UpdateReleasePolicyContext {
        below_min_semver,
        update_channel: channel.to_owned(),
        update_mirror_origin: mirror_origin.to_owned(),
        update_from_dir: from_dir,
        update_cohort: cohort.to_owned(),
        update_rollout_held: rollout_held,
        update_pqc_verified,
        update_pqc_required,
    };
    let now_ns = system_utc_secs().saturating_mul(1_000_000_000);
    let decision = engine
        .evaluate_with_update_release(&req, &update_ctx, now_ns)
        .map_err(|e| format!("UpdateRelease policy evaluation failed: {e}"))?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        PolicyVerdict::Forbid { rule_id, .. } => {
            if rule_id == "inv-update-3-airgap-requires-from-dir" {
                Err(format!(
                    "UpdateRelease denied by Cedar policy: {rule_id}. The air-gap default blocks update egress. Pass --from-dir <dir> for an offline bundle, or --allow-update-egress to permit GitHub Releases egress."
                ))
            } else if rule_id == "inv-update-4-forbid-rollout-held" {
                let detail = rollout_detail.unwrap_or("held by staged fleet rollout rules");
                Err(format!(
                    "UpdateRelease denied by Cedar policy: {rule_id} ({detail})"
                ))
            } else if rule_id == "inv-update-5-forbid-unverified-pqc" {
                Err(format!(
                    "UpdateRelease denied by Cedar policy: {rule_id}. Hybrid PQC verification is required but did not complete."
                ))
            } else {
                Err(format!("UpdateRelease denied by Cedar policy: {rule_id}"))
            }
        }
        other => Err(format!("UpdateRelease denied by Cedar policy: {other:?}")),
    }
}

fn verify_native_binary_signature(staged_bin: &Path, native_sig_kind: &str) -> Result<(), String> {
    match native_sig_kind {
        "linux_tuf_sigstore" => Ok(()),
        "apple_notarized" => {
            #[cfg(target_os = "macos")]
            {
                let mut cmd = Command::new("codesign");
                cmd.args(["--verify", "--deep", "--strict"]).arg(staged_bin);
                let out = run_command_bounded(
                    &mut cmd,
                    SMOKE_VERSION_TIMEOUT,
                    MAX_SUBPROCESS_LOG_BYTES,
                    MAX_SUBPROCESS_LOG_BYTES,
                )
                .map_err(|e| format!("codesign verify failed: {e}"))?;
                if !out.status.success() {
                    return Err("macOS native code signature verification failed".to_owned());
                }
                Ok(())
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = staged_bin;
                Ok(())
            }
        }
        "windows_authenticode" => {
            #[cfg(windows)]
            {
                let path_esc = staged_bin.to_string_lossy().replace('\'', "''");
                let script = format!(
                    "$s = Get-AuthenticodeSignature -LiteralPath '{path_esc}'; if ($s.Status -ne 'Valid') {{ exit 1 }}"
                );
                let mut cmd = Command::new("powershell");
                cmd.args(["-NoProfile", "-Command", &script]);
                let out = run_command_bounded(
                    &mut cmd,
                    SMOKE_VERSION_TIMEOUT,
                    MAX_SUBPROCESS_LOG_BYTES,
                    MAX_SUBPROCESS_LOG_BYTES,
                )
                .map_err(|e| format!("Authenticode verify failed: {e}"))?;
                if !out.status.success() {
                    return Err("Windows Authenticode signature verification failed".to_owned());
                }
                Ok(())
            }
            #[cfg(not(windows))]
            {
                let _ = staged_bin;
                Ok(())
            }
        }
        other => Err(format!("unsupported native_sig_kind '{other}'")),
    }
}

fn verify_optional_sigstore_provenance(
    archive_path: &Path,
    expected_sha256: &str,
    required: bool,
) -> Result<(), String> {
    if !required {
        return Ok(());
    }
    let bundle_path = PathBuf::from(format!("{}.sigstore.json", archive_path.display()));
    let root_path = PathBuf::from(format!("{}.sigstore.root.json", archive_path.display()));
    if !bundle_path.is_file() || !root_path.is_file() {
        return Err(format!(
            "Sigstore provenance verification required but missing '{}' or '{}'",
            bundle_path.display(),
            root_path.display()
        ));
    }
    let bundle_bytes = read_regular_capped(&bundle_path, MAX_SIGSTORE_BUNDLE_BYTES as u64)?;
    let root_bytes = read_regular_capped(&root_path, MAX_SIGSTORE_BUNDLE_BYTES as u64)?;
    let bundle: OfflineSigstoreBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| format!("invalid OfflineSigstoreBundle JSON: {e}"))?;
    let root: OfflineSigstoreTrustedRoot = serde_json::from_slice(&root_bytes)
        .map_err(|e| format!("invalid OfflineSigstoreTrustedRoot JSON: {e}"))?;
    verify_offline_sigstore_bundle(&bundle, &root, Some(expected_sha256))
        .map(|_| ())
        .map_err(|e| format!("OfflineSigstoreBundle verification failed: {e}"))
}

fn tuf_state_from_update_state(state: Option<&UpdateState>) -> TufClientState {
    let Some(s) = state else {
        return TufClientState::default();
    };
    let mut targets_versions = BTreeMap::new();
    if s.tuf_targets_version > 0 {
        targets_versions.insert(release_artifact_class(), s.tuf_targets_version);
    }
    TufClientState {
        root_version: s.tuf_root_version,
        timestamp_version: s.tuf_timestamp_version,
        snapshot_version: s.tuf_snapshot_version,
        revocation_epoch: s.tuf_revocation_epoch,
        targets_versions,
    }
}

fn max_semver_opt(a: Option<&str>, b: Option<&str>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => match compare_update_semver(x, y) {
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal) => Some(x.to_owned()),
            Some(std::cmp::Ordering::Less) => Some(y.to_owned()),
            None => Some(x.to_owned()),
        },
        (Some(x), None) => Some(x.to_owned()),
        (None, Some(y)) => Some(y.to_owned()),
        (None, None) => None,
    }
}

fn default_state_dir_for_update() -> PathBuf {
    crate::default_state_dir()
}

fn append_update_audit_or_queue(
    state_dir: &Path,
    category: AuditCategory,
    actor: &str,
    payload_jcs: &str,
    now_utc_secs: i64,
) -> Option<PendingAuditReceipt> {
    let audit_path = state_dir.join("srx-audit.db");
    let ok = AuditStore::open(&audit_path, BreakerConfig::default())
        .and_then(|audit| {
            audit.append_event_with_ext(
                &AuditOutboxEntry {
                    outbox_seq: OutboxSeq(1),
                    event_id: uuid::Uuid::now_v7(),
                    category,
                    actor: actor.to_owned(),
                    payload_jcs: payload_jcs.to_owned(),
                    created_ns: now_utc_secs.saturating_mul(1_000_000_000),
                },
                "{}",
            )
        })
        .is_ok();
    if ok {
        None
    } else {
        let cat_str = match category {
            AuditCategory::OperatorOverride => "OperatorOverride",
            _ => "CheckpointEvent",
        };
        Some(PendingAuditReceipt {
            category: cat_str.to_owned(),
            actor: actor.to_owned(),
            payload_jcs: payload_jcs.to_owned(),
            created_utc_secs: now_utc_secs,
        })
    }
}

fn select_release_target<'a>(
    verified: &'a VerifiedReleaseBundle,
    channel: &str,
    target_triple: &str,
    semver: &str,
) -> Result<&'a srx_proto::HubTargetDigest, String> {
    let mut matched = None;
    for digest in verified.targets.manifests.values() {
        let Some(ref meta) = digest.release else {
            continue;
        };
        if meta.channel == channel && meta.target == target_triple && meta.semver == semver {
            matched = Some(digest);
            break;
        }
    }
    matched.ok_or_else(|| {
        format!(
            "ReleaseTrustBundle missing os_release target for channel='{channel}', target='{target_triple}', semver='{semver}'"
        )
    })
}

fn should_promote_prev_slot(existing: Option<&UpdateState>) -> bool {
    match existing {
        None => true,
        Some(s) => s.phase == UpdatePhase::Committed && s.boot_healthy,
    }
}

enum StageSource<'a> {
    FullArchive {
        archive: &'a Path,
        expected_sha256: &'a str,
    },
    OcpatchDelta {
        bundle: &'a OcpatchBundleManifest,
        patch_dir: &'a Path,
        policy: &'a UpdaterPolicy,
    },
}

fn extract_tuf_targets_ed25519_keys(active_root_json: &str) -> Result<Vec<[u8; 32]>, String> {
    let root: TufRootMetadata = serde_json::from_str(active_root_json)
        .map_err(|e| format!("invalid verified active_root_json: {e}"))?;
    let class = release_artifact_class();
    let role = root
        .targets
        .get(&class)
        .ok_or_else(|| "verified TUF root is missing os_release targets delegation".to_owned())?;
    if role.key_ids.is_empty() {
        return Err("verified TUF os_release targets role has no key_ids".to_owned());
    }
    let mut out = Vec::with_capacity(role.key_ids.len());
    for key_id in &role.key_ids {
        let hex = root
            .keys
            .get(key_id)
            .ok_or_else(|| format!("TUF targets key_id '{key_id}' missing from root.keys"))?;
        let pk = decode_hex_seed_32(hex)
            .map_err(|_| format!("invalid hex Ed25519 key for TUF key_id '{key_id}'"))?;
        out.push(pk);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn apply_standalone_archive(
    archive: &Path,
    expected_sha256: &str,
    native_sig_kind: &str,
    prefix: &Path,
    unix_libexec: bool,
    new_version: &str,
    verified_bundle: &VerifiedReleaseBundle,
    effective_floor: Option<String>,
) -> Result<(), String> {
    apply_standalone_stage(
        StageSource::FullArchive {
            archive,
            expected_sha256,
        },
        native_sig_kind,
        prefix,
        unix_libexec,
        new_version,
        verified_bundle,
        effective_floor,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_standalone_stage(
    source: StageSource<'_>,
    native_sig_kind: &str,
    prefix: &Path,
    unix_libexec: bool,
    new_version: &str,
    verified_bundle: &VerifiedReleaseBundle,
    effective_floor: Option<String>,
    cohort_seed: Option<String>,
) -> Result<(), String> {
    if let StageSource::FullArchive {
        archive,
        expected_sha256,
    } = source
    {
        let actual_sha = sha256_hex_file(archive)?;
        if !ct_eq_hex(&actual_sha, expected_sha256) {
            return Err(format!(
                "archive SHA-256 verification failed: expected {expected_sha256}, got {actual_sha}"
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(prefix)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "install prefix '{}' must be a regular non-symlink directory",
            prefix.display()
        ));
    }
    fs::create_dir_all(prefix)
        .map_err(|e| format!("cannot create prefix '{}': {e}", prefix.display()))?;

    let _lock = acquire_update_lock(prefix).map_err(|e| format!("update lock failed: {e}"))?;
    let existing = load_update_state(prefix).map_err(|e| format!("load update state: {e}"))?;
    let promote_prev = should_promote_prev_slot(existing.as_ref());

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let now_secs = system_utc_secs();
    let staging = prefix.join(format!(".sharbh-staging-{pid}-{nanos}"));
    create_private_dir_exclusive(&staging, "staging")?;

    let res = (|| -> Result<(), String> {
        match source {
            StageSource::FullArchive { archive, .. } => {
                extract_archive(archive, &staging)?;
            }
            StageSource::OcpatchDelta {
                bundle,
                patch_dir,
                policy,
            } => {
                let _ = apply_ocpatch_bundle_v1(
                    policy,
                    bundle,
                    OcpatchFetchMode::OfflineFromDir,
                    prefix,
                    patch_dir,
                    &staging,
                    &ZstdDeltaDecompressor,
                )
                .map_err(|e| format!("ocpatch-v1 delta apply failed: {e}"))?;
            }
        }
        verify_staged_tree_safe(&staging)?;
        let staged_srx = if unix_libexec || staging.join("bin/srx").is_file() {
            staging.join("bin/srx")
        } else {
            staging.join(srx_sys::platform_bin_name("srx"))
        };
        if !staged_srx.is_file() {
            return Err("staged archive is missing 'srx' executable".to_owned());
        }
        // Verify native signature BEFORE executing staged_srx --version.
        verify_native_binary_signature(&staged_srx, native_sig_kind)?;

        let mut smoke_cmd = Command::new(&staged_srx);
        smoke_cmd.arg("--version");
        let smoke = run_command_bounded(
            &mut smoke_cmd,
            SMOKE_VERSION_TIMEOUT,
            MAX_SUBPROCESS_LOG_BYTES,
            MAX_SUBPROCESS_LOG_BYTES,
        )
        .map_err(|e| format!("failed to run staged srx --version: {e}"))?;
        if !smoke.status.success() {
            return Err("staged srx --version exited non-zero".to_owned());
        }

        let prev_version = if promote_prev {
            existing
                .as_ref()
                .map(|s| s.active_version.clone())
                .or_else(|| Some(env!("CARGO_PKG_VERSION").to_owned()))
        } else {
            existing
                .as_ref()
                .and_then(|s| s.previous_version.clone())
                .or_else(|| Some(env!("CARGO_PKG_VERSION").to_owned()))
        };
        let prev_schema = if promote_prev {
            existing
                .as_ref()
                .map(|s| s.active_schema_version)
                .unwrap_or(KERNEL_SCHEMA_VERSION)
        } else {
            existing
                .as_ref()
                .map(|s| s.previous_schema_version)
                .unwrap_or(KERNEL_SCHEMA_VERSION)
        };
        let mut next_state = UpdateState {
            schema_version: UPDATE_STATE_SCHEMA_VERSION,
            phase: UpdatePhase::Swapping,
            active_version: new_version.to_owned(),
            previous_version: prev_version,
            active_schema_version: KERNEL_SCHEMA_VERSION,
            previous_schema_version: prev_schema,
            boot_attempts: 0,
            first_trial_start_utc_secs: 0,
            boot_healthy: false,
            last_backup_path: existing.as_ref().and_then(|s| s.last_backup_path.clone()),
            last_rollback_reason: None,
            pending_audit_receipt: existing
                .as_ref()
                .and_then(|s| s.pending_audit_receipt.clone()),
            last_verified_utc_secs: verified_bundle.next_verified_utc_secs,
            min_allowed_semver: effective_floor,
            active_root_json: Some(verified_bundle.active_root_json.clone()),
            tuf_root_version: verified_bundle.next_client_state.root_version,
            tuf_timestamp_version: verified_bundle.next_client_state.timestamp_version,
            tuf_snapshot_version: verified_bundle.next_client_state.snapshot_version,
            tuf_revocation_epoch: verified_bundle.next_client_state.revocation_epoch,
            tuf_targets_version: verified_bundle
                .next_client_state
                .targets_versions
                .get(&release_artifact_class())
                .copied()
                .unwrap_or(0),
            replaced_files: Vec::new(),
            cohort_seed: cohort_seed
                .or_else(|| existing.as_ref().and_then(|s| s.cohort_seed.clone())),
        };
        save_update_state(prefix, &next_state)
            .map_err(|e| format!("persist Swapping update state: {e}"))?;

        let mut replaced_files = Vec::new();
        if unix_libexec || staging.join("libexec/sharbh").is_dir() {
            let bin_dir = prefix.join("bin");
            let libexec_parent = prefix.join("libexec");
            let libexec_dst = libexec_parent.join("sharbh");
            let libexec_prev = libexec_parent.join("sharbh.prev");
            let srx_dst = bin_dir.join("srx");
            let srx_prev = bin_dir.join("srx.prev");
            for p in [
                &bin_dir,
                &libexec_parent,
                &libexec_dst,
                &libexec_prev,
                &srx_dst,
                &srx_prev,
            ] {
                if let Ok(m) = fs::symlink_metadata(p)
                    && m.file_type().is_symlink()
                {
                    return Err(format!("refusing to follow symlink '{}'", p.display()));
                }
            }
            fs::create_dir_all(&bin_dir)
                .map_err(|e| format!("cannot create '{}': {e}", bin_dir.display()))?;
            fs::create_dir_all(&libexec_parent)
                .map_err(|e| format!("cannot create '{}': {e}", libexec_parent.display()))?;

            let staged_libexec = staging.join("libexec/sharbh");
            if !staged_libexec.is_dir() {
                return Err("staged Unix archive is missing 'libexec/sharbh'".to_owned());
            }

            let quarantine_dir = prefix.join(format!(".srx-failed-{now_secs}-{pid}"));
            let libexec_bak = if promote_prev {
                libexec_prev.clone()
            } else {
                create_private_dir_exclusive(&quarantine_dir, "quarantine")?;
                quarantine_dir.join("sharbh")
            };
            let srx_bak = if promote_prev {
                srx_prev.clone()
            } else {
                let _ = create_private_dir_exclusive(&quarantine_dir, "quarantine");
                quarantine_dir.join("srx")
            };

            let had_old_lib = libexec_dst.exists();
            if had_old_lib {
                if promote_prev && libexec_prev.exists() {
                    let old_prev = libexec_parent.join(format!(".sharbh-prev-old-{pid}-{nanos}"));
                    srx_sys::rename_nofollow(&libexec_prev, &old_prev, "rotate libexec prev")
                        .map_err(|e| format!("cannot rotate '{}': {e}", libexec_prev.display()))?;
                    if let Err(e) =
                        srx_sys::rename_nofollow(&libexec_dst, &libexec_bak, "backup libexec")
                    {
                        let _ =
                            srx_sys::rename_nofollow(&old_prev, &libexec_prev, "restore libexec");
                        return Err(format!("cannot back up '{}': {e}", libexec_dst.display()));
                    }
                    let _ = srx_sys::remove_dir_all_nofollow(&old_prev, "old libexec prev");
                } else {
                    srx_sys::rename_nofollow(&libexec_dst, &libexec_bak, "backup libexec")
                        .map_err(|e| format!("cannot back up '{}': {e}", libexec_dst.display()))?;
                }
            }
            if let Err(e) = srx_sys::rename_nofollow(&staged_libexec, &libexec_dst, "swap libexec")
            {
                if had_old_lib {
                    let _ = srx_sys::rename_nofollow(&libexec_bak, &libexec_dst, "restore libexec");
                }
                return Err(format!("cannot swap '{}': {e}", libexec_dst.display()));
            }

            let had_old_srx = srx_dst.exists();
            if had_old_srx {
                if promote_prev && srx_prev.exists() {
                    let old_srx_prev = bin_dir.join(format!(".srx-prev-old-{pid}-{nanos}"));
                    srx_sys::rename_nofollow(&srx_prev, &old_srx_prev, "rotate srx prev")
                        .map_err(|e| format!("cannot rotate '{}': {e}", srx_prev.display()))?;
                    if let Err(e) = srx_sys::rename_nofollow(&srx_dst, &srx_bak, "backup srx") {
                        let _ = srx_sys::rename_nofollow(&old_srx_prev, &srx_prev, "restore srx");
                        let _ = srx_sys::remove_dir_all_nofollow(&libexec_dst, "new libexec");
                        if had_old_lib {
                            let _ = srx_sys::rename_nofollow(
                                &libexec_bak,
                                &libexec_dst,
                                "restore libexec",
                            );
                        }
                        return Err(format!("cannot back up '{}': {e}", srx_dst.display()));
                    }
                    let _ = srx_sys::remove_regular_file_nofollow(&old_srx_prev, "old srx prev");
                } else {
                    if let Err(e) = srx_sys::rename_nofollow(&srx_dst, &srx_bak, "backup srx") {
                        let _ = srx_sys::remove_dir_all_nofollow(&libexec_dst, "new libexec");
                        if had_old_lib {
                            let _ = srx_sys::rename_nofollow(
                                &libexec_bak,
                                &libexec_dst,
                                "restore libexec",
                            );
                        }
                        return Err(format!("cannot back up '{}': {e}", srx_dst.display()));
                    }
                }
            }
            if let Err(e) = srx_sys::rename_nofollow(&staged_srx, &srx_dst, "swap srx") {
                if had_old_srx {
                    let _ = srx_sys::rename_nofollow(&srx_bak, &srx_dst, "restore srx");
                }
                let _ = srx_sys::remove_dir_all_nofollow(&libexec_dst, "new libexec");
                if had_old_lib {
                    let _ = srx_sys::rename_nofollow(&libexec_bak, &libexec_dst, "restore libexec");
                }
                return Err(format!("cannot swap '{}': {e}", srx_dst.display()));
            }
            replaced_files.push("bin/srx".to_owned());
            replaced_files.push("libexec/sharbh".to_owned());
        } else {
            let quarantine_dir = prefix.join(format!(".srx-failed-{now_secs}-{pid}"));
            let mut moved: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
            for entry in fs::read_dir(&staging)
                .map_err(|e| format!("cannot read staging '{}': {e}", staging.display()))?
                .flatten()
            {
                let src = entry.path();
                let Ok(meta) = fs::symlink_metadata(&src) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy().into_owned();
                let dst = prefix.join(&name);
                if let Ok(m) = fs::symlink_metadata(&dst)
                    && m.file_type().is_symlink()
                {
                    return Err(format!("refusing to overwrite symlink '{}'", dst.display()));
                }
                let bak = if promote_prev {
                    prefix.join(format!("{name_str}.prev"))
                } else {
                    let _ = create_private_dir_exclusive(&quarantine_dir, "quarantine");
                    quarantine_dir.join(&name_str)
                };
                let had_old = dst.exists();
                if had_old {
                    if let Ok(bm) = fs::symlink_metadata(&bak) {
                        if bm.file_type().is_symlink() || !bm.file_type().is_file() {
                            return Err(format!(
                                "refusing to remove non-regular backup '{}'",
                                bak.display()
                            ));
                        }
                        if promote_prev {
                            let _ = srx_sys::remove_regular_file_nofollow(&bak, "old backup");
                        }
                    }
                    if let Err(e) = srx_sys::rename_nofollow(&dst, &bak, "backup file") {
                        for (m_dst, m_bak, m_had) in moved.into_iter().rev() {
                            let _ = srx_sys::remove_regular_file_nofollow(&m_dst, "new file");
                            if m_had {
                                let _ = srx_sys::rename_nofollow(&m_bak, &m_dst, "restore file");
                            }
                        }
                        return Err(format!("cannot move aside '{}': {e}", dst.display()));
                    }
                }
                if let Err(e) = srx_sys::rename_nofollow(&src, &dst, "install file") {
                    if had_old {
                        let _ = srx_sys::rename_nofollow(&bak, &dst, "restore file");
                    }
                    for (m_dst, m_bak, m_had) in moved.into_iter().rev() {
                        let _ = srx_sys::remove_regular_file_nofollow(&m_dst, "new file");
                        if m_had {
                            let _ = srx_sys::rename_nofollow(&m_bak, &m_dst, "restore file");
                        }
                    }
                    return Err(format!("cannot install '{}': {e}", dst.display()));
                }
                replaced_files.push(name_str);
                moved.push((dst, bak, had_old));
            }
        }

        next_state.phase = UpdatePhase::Trial;
        next_state.replaced_files = replaced_files;
        save_update_state(prefix, &next_state)
            .map_err(|e| format!("persist Trial update state: {e}"))?;
        Ok(())
    })();

    let _ = srx_sys::remove_dir_all_nofollow(&staging, "update staging");
    res
}

fn cmd_update_rollback(
    install_prefix: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    force_below_floor: bool,
    json: bool,
) -> Result<ExitCode, String> {
    let prefix = match install_prefix {
        Some(p) => {
            validate_update_path(&p, "--install-prefix")?;
            p
        }
        None => match std::env::current_exe()
            .ok()
            .map(|p| detect_install_origin_from(&p))
        {
            Some(InstallOrigin::Standalone { prefix, .. }) => prefix,
            _ => {
                return Err(
                    "rollback is only supported for standalone installs (pass --install-prefix)"
                        .to_owned(),
                );
            }
        },
    };
    let sd = state_dir.unwrap_or_else(default_state_dir_for_update);
    let _lock = acquire_update_lock(&prefix).map_err(|e| format!("acquire update lock: {e}"))?;
    let Some(mut state) =
        load_update_state(&prefix).map_err(|e| format!("load update state: {e}"))?
    else {
        return Err(format!(
            "no .srx-update-state.toml found under '{}'",
            prefix.display()
        ));
    };
    let Some(prev_ver) = state.previous_version.clone() else {
        return Err("cannot roll back: no previous_version recorded".to_owned());
    };
    if let Some(ref floor) = state.min_allowed_semver
        && matches!(
            compare_update_semver(&prev_ver, floor),
            None | Some(std::cmp::Ordering::Less)
        )
        && !force_below_floor
    {
        return Err(format!(
            "rollback to {prev_ver} blocked by min_allowed_semver {floor} (pass --force-below-floor to override)"
        ));
    }

    let now = system_utc_secs();
    let old_active = state.active_version.clone();
    state.phase = UpdatePhase::RollingBack;
    let _ = save_update_state(&prefix, &state);

    let unix_libexec = prefix.join("libexec/sharbh.prev").is_dir();
    let quarantine_dir =
        rollback_standalone_slot(&prefix, unix_libexec, &state.replaced_files, now as u64)
            .map_err(|e| {
                state.phase = UpdatePhase::RollbackFailed;
                state.last_rollback_reason = Some(format!("manual_slot_rollback_failed: {e}"));
                let _ = save_update_state(&prefix, &state);
                format!("rollback standalone slot failed: {e}")
            })?;

    let mut db_replayed = false;
    if state.active_schema_version > state.previous_schema_version {
        let db_path = sd.join("srx-kernel.db");
        let bak_path = match state.last_backup_path.as_deref() {
            Some(name) => sd.join(name),
            None => migration_backup_path_for(&db_path, state.active_schema_version),
        };
        rollback_kernel_db_with_security_replay(
            &db_path,
            &bak_path,
            state.previous_schema_version,
            now as u64,
        )
        .map_err(|e| {
            state.phase = UpdatePhase::RollbackFailed;
            state.last_rollback_reason = Some(format!("manual_db_rollback_failed: {e}"));
            let _ = save_update_state(&prefix, &state);
            format!("db rollback failed: {e}")
        })?;
        db_replayed = true;
    }

    let category = if force_below_floor {
        AuditCategory::OperatorOverride
    } else {
        AuditCategory::CheckpointEvent
    };
    let payload_jcs = serde_json::json!({
        "event": "manual_update_rollback",
        "from": old_active,
        "to": prev_ver,
        "force_below_floor": force_below_floor,
    })
    .to_string();
    let pending =
        append_update_audit_or_queue(&sd, category, "srx_update_rollback", &payload_jcs, now);
    let audit_queued = pending.is_some();

    state.phase = UpdatePhase::RolledBack;
    state.active_version = prev_ver.clone();
    state.active_schema_version = state.previous_schema_version;
    state.boot_attempts = 0;
    state.boot_healthy = true;
    state.pending_audit_receipt = pending;
    state.last_rollback_reason = Some(if force_below_floor {
        "manual_rollback_force_below_floor".to_owned()
    } else {
        "manual_rollback".to_owned()
    });
    save_update_state(&prefix, &state).map_err(|e| format!("save rolled-back state: {e}"))?;

    let report = RollbackReport {
        rolled_back_from: old_active,
        rolled_back_to: prev_ver,
        install_prefix: prefix,
        quarantine_dir,
        db_replayed,
        forced_below_floor: force_below_floor,
        audit_queued,
    };
    if json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("cannot serialize rollback report: {e}"))?;
        println!("{rendered}");
    } else {
        println!(
            "Rolled back Sharbh: {} -> {} (quarantine {}).",
            sanitize_terminal_text(&report.rolled_back_from),
            sanitize_terminal_text(&report.rolled_back_to),
            sanitize_terminal_text(&report.quarantine_dir.display().to_string())
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn decode_hex_seed_32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Ed25519 seed must be 32 raw bytes or 64 hexadecimal characters".to_owned());
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return Err("invalid hex digit in Ed25519 seed".to_owned()),
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return Err("invalid hex digit in Ed25519 seed".to_owned()),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_signing_key_spec(
    spec: &str,
    label: &str,
) -> Result<(String, ed25519_dalek::SigningKey), String> {
    let Some((key_id_raw, path_raw)) = spec.split_once('=') else {
        return Err(format!("{label} must use format '<keyid>=<seed-path>'"));
    };
    let key_id = key_id_raw.trim();
    if key_id.is_empty() || key_id.len() > 128 || has_control_or_bidi(key_id) {
        return Err(format!("{label} has empty, oversized, or unsafe keyid"));
    }
    let seed_path = Path::new(path_raw.trim());
    validate_update_path(seed_path, label)?;
    let raw = zeroize::Zeroizing::new(read_regular_capped(seed_path, 4096)?);
    let seed: zeroize::Zeroizing<[u8; 32]> = if raw.len() == 32 {
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&raw);
        zeroize::Zeroizing::new(buf)
    } else {
        let text = std::str::from_utf8(&raw)
            .map_err(|_| format!("{label} seed file must be 32 raw bytes or UTF-8 hex"))?;
        zeroize::Zeroizing::new(decode_hex_seed_32(text.trim())?)
    };
    if *seed == [0u8; 32] {
        return Err(format!("{label} rejects all-zero Ed25519 seed"));
    }
    Ok((
        key_id.to_owned(),
        ed25519_dalek::SigningKey::from_bytes(&seed),
    ))
}

fn infer_native_sig_kind_for_target(target: &str) -> &'static str {
    if target.contains("-apple-darwin") {
        "apple_notarized"
    } else if target.contains("-windows-msvc") {
        "windows_authenticode"
    } else {
        "linux_tuf_sigstore"
    }
}

struct SandboxSysReleasePqcVerifier;

impl ReleasePqcVerifier for SandboxSysReleasePqcVerifier {
    fn verify_pqc(
        &self,
        algorithm: ReleasePqcAlgorithm,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, HubTrustError> {
        if !srx_sandbox_sys::pqc::is_pqc_archive_linked() {
            return Err(HubTrustError::PqcVerifierUnavailable {
                detail: "srx-pqc-sys archive absent; build libsrx_pqc_sys.a via `cargo xtask pqc verify-archive` and set SRX_PQC_SYS_LIB_DIR".to_owned(),
            });
        }
        let res = match algorithm {
            ReleasePqcAlgorithm::MlDsa65 => {
                srx_sandbox_sys::pqc::mldsa65_verify(public_key, message, context, signature)
            }
            ReleasePqcAlgorithm::SlhDsaShake192s => srx_sandbox_sys::pqc::slhdsa_shake_192s_verify(
                public_key, message, context, signature,
            ),
        };
        res.map_err(|e| HubTrustError::PqcVerifierUnavailable {
            detail: e.to_string(),
        })
    }
}

struct ArchiveMlDsaReleasePqcSigner {
    keys: BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>,
}

impl ReleasePqcSigner for ArchiveMlDsaReleasePqcSigner {
    fn sign_pqc(
        &self,
        algorithm: ReleasePqcAlgorithm,
        key_id: &str,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, HubTrustError> {
        if algorithm != ReleasePqcAlgorithm::MlDsa65 {
            return Err(HubTrustError::PqcVerifierUnavailable {
                detail: format!(
                    "local signing supports ml_dsa65 only; pass --pqc-envelope for {}",
                    algorithm.as_str()
                ),
            });
        }
        let Some(sk) = self.keys.get(key_id) else {
            return Err(HubTrustError::SignatureInvalid {
                detail: format!("missing PQC signing key '{key_id}'"),
            });
        };
        let mut rand32 =
            zeroize::Zeroizing::new([0u8; srx_sandbox_sys::pqc::PQC_MLDSA65_SIGN_RAND_BYTES]);
        getrandom::fill(&mut rand32[..]).map_err(|e| HubTrustError::SignatureInvalid {
            detail: format!("CSPRNG failed for ML-DSA-65 signing randomness: {e}"),
        })?;
        srx_sandbox_sys::pqc::mldsa65_sign(sk, message, context, &rand32).map_err(|e| {
            HubTrustError::PqcVerifierUnavailable {
                detail: e.to_string(),
            }
        })
    }
}

type ParsedPqcMlDsaKey = (String, zeroize::Zeroizing<Vec<u8>>, Option<Vec<u8>>);

fn parse_pqc_mldsa65_key_spec(spec: &str, label: &str) -> Result<ParsedPqcMlDsaKey, String> {
    let Some((key_id_raw, path_raw)) = spec.split_once('=') else {
        return Err(format!("{label} must use format '<keyid>=<key-path>'"));
    };
    let key_id = key_id_raw.trim();
    if key_id.is_empty() || key_id.len() > 128 || has_control_or_bidi(key_id) {
        return Err(format!("{label} has empty, oversized, or unsafe keyid"));
    }
    let key_path = Path::new(path_raw.trim());
    validate_update_path(key_path, label)?;
    let raw = zeroize::Zeroizing::new(read_regular_capped(
        key_path,
        srx_sandbox_sys::pqc::PQC_MLDSA65_SK_BYTES as u64,
    )?);
    if raw.len() == srx_sandbox_sys::pqc::PQC_MLDSA65_KEYGEN_SEED_BYTES {
        let mut seed32 =
            zeroize::Zeroizing::new([0u8; srx_sandbox_sys::pqc::PQC_MLDSA65_KEYGEN_SEED_BYTES]);
        seed32.copy_from_slice(&raw);
        let (vk, sk) = srx_sandbox_sys::pqc::mldsa65_keypair(&seed32)
            .map_err(|e| format!("{label} ML-DSA-65 keypair derivation failed: {e}"))?;
        Ok((key_id.to_owned(), zeroize::Zeroizing::new(sk), Some(vk)))
    } else if raw.len() == srx_sandbox_sys::pqc::PQC_MLDSA65_SK_BYTES {
        Ok((key_id.to_owned(), raw, None))
    } else {
        Err(format!(
            "{label} file must be {} B seed or {} B raw ML-DSA-65 secret key (got {} B)",
            srx_sandbox_sys::pqc::PQC_MLDSA65_KEYGEN_SEED_BYTES,
            srx_sandbox_sys::pqc::PQC_MLDSA65_SK_BYTES,
            raw.len()
        ))
    }
}

fn load_pqc_anchor(path: &Path, label: &str) -> Result<ReleasePqcTrustAnchor, String> {
    validate_update_path(path, label)?;
    let bytes = read_regular_capped(path, MAX_PQC_ANCHOR_BYTES)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid ReleasePqcTrustAnchor '{}': {e}", path.display()))
}

fn load_pqc_envelope(path: &Path, label: &str) -> Result<ReleasePqcEnvelope, String> {
    validate_update_path(path, label)?;
    let bytes = read_regular_capped(path, MAX_PQC_ENVELOPE_BYTES)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid ReleasePqcEnvelope '{}': {e}", path.display()))
}

fn validate_sha256_digest_list(values: &[String], label: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.len() != 64 || !norm.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!("{label} entry must be 64 hexadecimal characters"));
        }
        out.push(norm);
    }
    Ok(out)
}

fn write_public_release_bundle_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    validate_update_path(path, "--out")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat output dir '{}': {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "output dir '{}' must be a regular non-symlink directory",
            parent.display()
        ));
    }
    if let Ok(existing) = fs::symlink_metadata(path)
        && (existing.file_type().is_symlink() || !existing.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid --out filename".to_owned())?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow())
            .mode(0o644);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("cannot create temp bundle '{}': {e}", tmp.display()))?;
    if let Err(e) = std::io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write '{}': {e}", path.display()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot install '{}': {e}", path.display()));
    }
    Ok(())
}

fn find_feed_for_sign_release(
    dist_dir: &Path,
    channel_override: Option<&str>,
) -> Result<PathBuf, String> {
    if let Some(ch) = channel_override {
        let ch_norm = ch.trim().to_ascii_lowercase();
        if !matches!(ch_norm.as_str(), "stable" | "alpha" | "beta" | "rc") {
            return Err(format!(
                "unsupported channel '{ch_norm}' (use stable, alpha, beta, or rc)"
            ));
        }
        return find_feed_file_in_dir(dist_dir, &ch_norm);
    }
    for ch in ["stable", "rc", "beta", "alpha"] {
        let candidate = dist_dir.join(format!("channel-{ch}.json"));
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    find_feed_file_in_dir(dist_dir, "stable")
}

fn cmd_update_sign_release(args: SignReleaseArgs) -> Result<ExitCode, String> {
    validate_update_path(&args.dist_dir, "--dist-dir")?;
    let dist_meta = fs::symlink_metadata(&args.dist_dir)
        .map_err(|e| format!("cannot stat --dist-dir '{}': {e}", args.dist_dir.display()))?;
    if dist_meta.file_type().is_symlink() || !dist_meta.file_type().is_dir() {
        return Err(format!(
            "--dist-dir '{}' must be a regular non-symlink directory",
            args.dist_dir.display()
        ));
    }
    if args.root_keys.is_empty() {
        return Err("at least one --root-key <keyid>=<seed-path> is required".to_owned());
    }
    if let Some(ref floor) = args.min_allowed_semver {
        let _ = SemVer::parse(floor)?;
    }
    if let Some(ref override_kind) = args.native_sig_kind
        && !matches!(
            override_kind.as_str(),
            "apple_notarized" | "windows_authenticode" | "linux_tuf_sigstore"
        )
    {
        return Err(format!("unsupported --native-sig-kind '{override_kind}'"));
    }

    let root_bytes = read_regular_capped(&args.root, MAX_RELEASE_ROOT_BYTES)?;
    let root: TufRootMetadata = serde_json::from_slice(&root_bytes)
        .map_err(|e| format!("invalid root JSON '{}': {e}", args.root.display()))?;

    let mut root_chain = Vec::with_capacity(args.root_chain.len());
    for link_path in &args.root_chain {
        validate_update_path(link_path, "--root-chain")?;
        let link_bytes = read_regular_capped(link_path, MAX_RELEASE_ROOT_BYTES)?;
        let env: srx_proto::HubDsseEnvelope = serde_json::from_slice(&link_bytes)
            .map_err(|e| format!("invalid root-chain envelope '{}': {e}", link_path.display()))?;
        root_chain.push(env);
    }

    let mut root_pairs = Vec::with_capacity(args.root_keys.len());
    for spec in &args.root_keys {
        root_pairs.push(parse_signing_key_spec(spec, "--root-key")?);
    }
    let ts_pair = parse_signing_key_spec(&args.timestamp_key, "--timestamp-key")?;
    let sn_pair = parse_signing_key_spec(&args.snapshot_key, "--snapshot-key")?;
    let rv_pair = parse_signing_key_spec(&args.revocation_key, "--revocation-key")?;
    let tg_pair = parse_signing_key_spec(&args.targets_key, "--targets-key")?;

    let allowed_ssh_key_sha256s = if !args.allowed_ssh_key_sha256s.is_empty() {
        validate_sha256_digest_list(&args.allowed_ssh_key_sha256s, "--allowed-ssh-key-sha256")?
    } else {
        let signers_text = match args.signers.as_ref() {
            Some(path) => {
                validate_update_path(path, "--signers")?;
                let bytes = read_regular_capped(path, MAX_SIGNERS_BYTES)?;
                String::from_utf8(bytes).map_err(|e| {
                    format!("allowed_signers '{}' is not UTF-8: {e}", path.display())
                })?
            }
            None => DEFAULT_ALLOWED_SIGNERS.to_owned(),
        };
        let pks = parse_allowed_signers(&signers_text, DEFAULT_PRINCIPAL, DEFAULT_NAMESPACE)?;
        pks.iter().map(|pk| sha256_hex_bytes(pk)).collect()
    };
    if allowed_ssh_key_sha256s.is_empty() {
        return Err("no authorized SSH release key digests resolved".to_owned());
    }
    let revoked_manifest_sha256s =
        validate_sha256_digest_list(&args.revoked_manifest_sha256s, "--revoked-manifest-sha256")?;

    let sums_bytes = read_regular_capped(&args.dist_dir.join("SHA256SUMS"), MAX_SUMS_BYTES)?;
    let sums_text =
        String::from_utf8(sums_bytes).map_err(|e| format!("SHA256SUMS is not UTF-8: {e}"))?;
    let sums = parse_sha256sums(&sums_text)?;
    let feed_path = find_feed_for_sign_release(&args.dist_dir, args.channel.as_deref())?;
    let feed_bytes = read_regular_capped(&feed_path, MAX_MANIFEST_BYTES)?;
    let feed_val: serde_json::Value =
        serde_json::from_slice(&feed_bytes).map_err(|e| format!("invalid feed JSON: {e}"))?;
    let version = feed_val
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "release feed missing version".to_owned())?;
    let _ = SemVer::parse(version)?;
    let feed_channel = feed_val
        .get("channel")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("stable");
    let channel = args
        .channel
        .as_deref()
        .map(|c| c.trim().to_ascii_lowercase())
        .unwrap_or_else(|| feed_channel.to_ascii_lowercase());
    if !matches!(channel.as_str(), "stable" | "alpha" | "beta" | "rc") {
        return Err(format!("unsupported release channel '{channel}'"));
    }

    let artifacts = feed_val
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "release feed missing artifacts array".to_owned())?;
    let mut release_targets = BTreeMap::new();
    for entry in artifacts {
        if entry.get("kind").and_then(serde_json::Value::as_str) != Some("cli-archive") {
            continue;
        }
        let target = entry
            .get("target")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "cli-archive entry missing target".to_owned())?;
        let filename = entry
            .get("filename")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "cli-archive entry missing filename".to_owned())?;
        if filename.contains(['/', '\\'])
            || filename.contains("..")
            || has_control_or_bidi(filename)
        {
            return Err(format!("unsafe archive filename '{filename}' in feed"));
        }
        let feed_sha = entry
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("cli-archive '{filename}' missing sha256"))?
            .to_ascii_lowercase();
        let sum_sha = sums
            .get(filename)
            .ok_or_else(|| format!("'{filename}' missing from SHA256SUMS"))?;
        if !ct_eq_hex(&feed_sha, sum_sha) {
            return Err(format!(
                "SHA-256 mismatch between feed and SHA256SUMS for '{filename}'"
            ));
        }
        let byte_size = entry
            .get("bytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("cli-archive '{filename}' missing bytes"))?;
        let local_archive = args.dist_dir.join(filename);
        if local_archive.is_file() {
            let meta = fs::symlink_metadata(&local_archive)
                .map_err(|e| format!("cannot stat '{}': {e}", local_archive.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "archive '{}' must be a regular non-symlink file",
                    local_archive.display()
                ));
            }
            if meta.len() != byte_size {
                return Err(format!(
                    "archive '{}' byte size {} does not match feed byte_size {byte_size}",
                    filename,
                    meta.len()
                ));
            }
        }
        let rollout_cohorts = parse_rollout_cohort_specs(&args.rollout_cohorts)?;
        let sig_kind = args
            .native_sig_kind
            .as_deref()
            .unwrap_or_else(|| infer_native_sig_kind_for_target(target))
            .to_owned();
        let target_key = format!("os_release/{channel}-{target}-{version}");
        release_targets.insert(
            target_key,
            srx_proto::HubTargetDigest {
                sha256: feed_sha,
                byte_size,
                license_spdx: "Apache-2.0".to_owned(),
                release: Some(srx_proto::ReleaseTargetMetadata {
                    schema_version: srx_proto::RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                    channel: channel.clone(),
                    semver: version.to_owned(),
                    target: target.to_owned(),
                    min_allowed_semver: args.min_allowed_semver.clone(),
                    native_sig_kind: sig_kind,
                    allowed_ssh_key_sha256s: allowed_ssh_key_sha256s.clone(),
                    rollout_cohorts,
                }),
            },
        );
    }
    if release_targets.is_empty() {
        return Err("no cli-archive entries found in release feed".to_owned());
    }
    let targets_count = release_targets.len();

    let now = system_utc_secs();
    let root_refs: Vec<(&str, &ed25519_dalek::SigningKey)> =
        root_pairs.iter().map(|(id, k)| (id.as_str(), k)).collect();
    let mut targets_signers = BTreeMap::new();
    targets_signers.insert(
        release_artifact_class(),
        vec![(tg_pair.0.as_str(), &tg_pair.1)],
    );
    let signing_keys = srx_policy::HubSnapshotSigningKeys {
        root: root_refs,
        timestamp: vec![(ts_pair.0.as_str(), &ts_pair.1)],
        snapshot: vec![(sn_pair.0.as_str(), &sn_pair.1)],
        revocation: vec![(rv_pair.0.as_str(), &rv_pair.1)],
        targets: targets_signers,
    };
    let revocation = srx_proto::TufRevocationMetadata {
        epoch: args.revocation_epoch,
        expires_utc_secs: now.saturating_add(args.snapshot_ttl_secs),
        revoked_key_ids: args.revoked_key_ids,
        revoked_manifest_sha256s,
    };
    let mut bundle = srx_policy::build_signed_release_trust_bundle(
        &root,
        root_chain,
        &revocation,
        release_targets,
        now,
        now.saturating_add(args.timestamp_ttl_secs),
        now.saturating_add(args.snapshot_ttl_secs),
        now.saturating_add(args.targets_ttl_secs),
        args.timestamp_version,
        args.snapshot_version,
        args.targets_version,
        &signing_keys,
    )
    .map_err(|e| format!("build ReleaseTrustBundle failed: {e}"))?;

    let has_pqc_keys = !args.pqc_root_keys.is_empty() || !args.pqc_targets_keys.is_empty();
    if has_pqc_keys && args.pqc_envelope.is_some() {
        return Err(
            "--pqc-envelope cannot be combined with --pqc-root-key or --pqc-targets-key".to_owned(),
        );
    }
    let mut pqc_signed = false;
    let mut self_verify_anchor: Option<ReleasePqcTrustAnchor> = match args.pqc_anchor.as_ref() {
        Some(path) => Some(load_pqc_anchor(path, "--pqc-anchor")?),
        None => None,
    };
    if has_pqc_keys {
        if args.pqc_root_keys.is_empty() || args.pqc_targets_keys.is_empty() {
            return Err(
                "local PQC signing requires both --pqc-root-key and --pqc-targets-key".to_owned(),
            );
        }
        let mut sk_map = BTreeMap::new();
        let mut root_signers = Vec::new();
        let mut targets_signers = Vec::new();
        let mut derived_keys = Vec::new();
        let mut root_key_ids = Vec::new();
        let mut targets_key_ids = Vec::new();
        for spec in &args.pqc_root_keys {
            let (id, sk, vk_opt) = parse_pqc_mldsa65_key_spec(spec, "--pqc-root-key")?;
            if let Some(vk) = vk_opt {
                derived_keys.push(ReleasePqcPublicKey {
                    key_id: id.clone(),
                    algorithm: ReleasePqcAlgorithm::MlDsa65,
                    public_key_b64: encode_base64(&vk),
                });
            }
            if sk_map.insert(id.clone(), sk).is_some() {
                return Err(format!("duplicate PQC signing key_id '{id}'"));
            }
            root_key_ids.push(id);
        }
        for spec in &args.pqc_targets_keys {
            let (id, sk, vk_opt) = parse_pqc_mldsa65_key_spec(spec, "--pqc-targets-key")?;
            if let Some(vk) = vk_opt {
                derived_keys.push(ReleasePqcPublicKey {
                    key_id: id.clone(),
                    algorithm: ReleasePqcAlgorithm::MlDsa65,
                    public_key_b64: encode_base64(&vk),
                });
            }
            if sk_map.insert(id.clone(), sk).is_some() {
                return Err(format!("duplicate or cross-role PQC signing key_id '{id}'"));
            }
            targets_key_ids.push(id);
        }
        for id in &root_key_ids {
            root_signers.push((id.as_str(), ReleasePqcAlgorithm::MlDsa65));
        }
        for id in &targets_key_ids {
            targets_signers.push((id.as_str(), ReleasePqcAlgorithm::MlDsa65));
        }
        let signer = ArchiveMlDsaReleasePqcSigner { keys: sk_map };
        attach_pqc_envelope_to_release_bundle(
            &mut bundle,
            &root_signers,
            &targets_signers,
            &signer,
        )
        .map_err(|e| format!("attach PQC envelope failed: {e}"))?;
        if let Some(anchor_out) = args.pqc_anchor_out.as_ref() {
            if derived_keys.len() != root_key_ids.len() + targets_key_ids.len() {
                return Err(
                    "--pqc-anchor-out requires 32-byte ML-DSA-65 seed files (not raw secret keys)"
                        .to_owned(),
                );
            }
            let derived = ReleasePqcTrustAnchor {
                schema_version: RELEASE_PQC_SCHEMA_VERSION,
                root_version: root.version,
                root_threshold: u8::try_from(root_key_ids.len())
                    .map_err(|_| "too many PQC root keys".to_owned())?,
                root_key_ids,
                targets_threshold: u8::try_from(targets_key_ids.len())
                    .map_err(|_| "too many PQC targets keys".to_owned())?,
                targets_key_ids,
                keys: derived_keys,
            };
            let mut anchor_bytes = serde_json::to_vec_pretty(&derived)
                .map_err(|e| format!("serialize ReleasePqcTrustAnchor failed: {e}"))?;
            anchor_bytes.push(b'\n');
            write_public_release_bundle_atomic(anchor_out, &anchor_bytes)?;
            if self_verify_anchor.is_none() {
                self_verify_anchor = Some(derived);
            }
        }
        pqc_signed = true;
    } else if let Some(env_path) = args.pqc_envelope.as_ref() {
        bundle.pqc = Some(load_pqc_envelope(env_path, "--pqc-envelope")?);
        pqc_signed = true;
    } else if args.pqc_anchor_out.is_some() {
        return Err("--pqc-anchor-out requires --pqc-root-key and --pqc-targets-key".to_owned());
    }

    let mut bundle_bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|e| format!("serialize ReleaseTrustBundle failed: {e}"))?;
    bundle_bytes.push(b'\n');

    // Self-verify online before writing to disk.
    let (self_pqc_policy, self_pqc_verifier): (ReleasePqcPolicy, Option<&dyn ReleasePqcVerifier>) =
        if pqc_signed && self_verify_anchor.is_some() {
            (
                ReleasePqcPolicy::Required,
                Some(&SandboxSysReleasePqcVerifier),
            )
        } else {
            (ReleasePqcPolicy::Optional, None)
        };
    let _verified = verify_release_trust_bundle_with_pqc(
        &bundle_bytes,
        &root,
        None,
        &TufClientState::default(),
        now,
        ReleaseVerifyOptions {
            mode: ReleaseVerifyMode::Online,
            last_verified_utc_secs: 0,
            require_min_root_threshold: root.root.threshold.max(2),
        },
        self_verify_anchor.as_ref(),
        self_pqc_policy,
        ReleasePqcBudget::default(),
        self_pqc_verifier,
    )
    .map_err(|e| format!("self-verification of ReleaseTrustBundle failed: {e}"))?;

    let out_path = args
        .out
        .unwrap_or_else(|| args.dist_dir.join(RELEASE_TRUST_BUNDLE_FILENAME));
    write_public_release_bundle_atomic(&out_path, &bundle_bytes)?;

    let report = SignReleaseReport {
        out_path,
        version: version.to_owned(),
        channel,
        root_version: root.version,
        targets_signed: targets_count,
        bundle_sha256: sha256_hex_bytes(&bundle_bytes),
        bundle_bytes: bundle_bytes.len(),
        pqc_signed,
    };
    if args.json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serialize SignReleaseReport failed: {e}"))?;
        println!("{rendered}");
    } else {
        println!(
            "Signed {} (v{}, channel '{}', {} targets, sha256 {}).",
            sanitize_terminal_text(&report.out_path.display().to_string()),
            sanitize_terminal_text(&report.version),
            sanitize_terminal_text(&report.channel),
            report.targets_signed,
            sanitize_terminal_text(&report.bundle_sha256)
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_update(args: UpdateArgs) -> Result<ExitCode, String> {
    match args.subcommand {
        Some(UpdateSubcommand::Rollback {
            install_prefix,
            state_dir,
            force_below_floor,
            json,
        }) => {
            return cmd_update_rollback(install_prefix, state_dir, force_below_floor, json);
        }
        Some(UpdateSubcommand::SignRelease(sign_args)) => {
            return cmd_update_sign_release(*sign_args);
        }
        None => {}
    }

    let org_mdm_active = load_org_mdm_active()?;
    if org_mdm_active && args.signers.is_some() {
        return Err("--signers override is forbidden when OrgMdm policy is active".to_owned());
    }
    if org_mdm_active && args.release_root.is_some() {
        return Err("--release-root override is forbidden when OrgMdm policy is active".to_owned());
    }
    if org_mdm_active && args.cohort_seed.is_some() {
        return Err("--cohort-seed override is forbidden when OrgMdm policy is active".to_owned());
    }
    if org_mdm_active && args.pqc_anchor.is_some() {
        return Err("--pqc-anchor override is forbidden when OrgMdm policy is active".to_owned());
    }
    if args.max_pqc_cpu_cost == 0 || args.max_pqc_cpu_cost > MAX_PQC_CPU_COST_OVERRIDE {
        return Err(format!(
            "--max-pqc-cpu-cost must be within 1..={MAX_PQC_CPU_COST_OVERRIDE}"
        ));
    }
    if org_mdm_active && args.max_pqc_cpu_cost > DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS {
        return Err(format!(
            "--max-pqc-cpu-cost above {DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS} is forbidden when OrgMdm policy is active"
        ));
    }
    let pqc_anchor = match args.pqc_anchor.as_ref() {
        Some(path) => Some(load_pqc_anchor(path, "--pqc-anchor")?),
        None => None,
    };
    let cohort = match args.cohort.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_cohort_name(trimmed) {
                return Err(format!("invalid --cohort '{raw}'"));
            }
            trimmed.to_owned()
        }
        None => "default".to_owned(),
    };
    if let Some(ref seed) = args.cohort_seed
        && (seed.is_empty()
            || seed.len() > 128
            || has_control_or_bidi(seed)
            || seed.chars().any(char::is_whitespace))
    {
        return Err("--cohort-seed must be 1..=128 printable non-whitespace bytes".to_owned());
    }
    if args.delta && args.from_dir.is_none() {
        return Err(format!(
            "--delta requires --from-dir <dir> with signed {OCPATCH_BUNDLE_FILENAME}"
        ));
    }

    let current_raw = env!("CARGO_PKG_VERSION");
    let current_ver = SemVer::parse(current_raw)?;
    let channel = match args.channel.as_deref() {
        Some(c) => match c.trim().to_ascii_lowercase().as_str() {
            "stable" => "stable".to_owned(),
            "alpha" => "alpha".to_owned(),
            "beta" => "beta".to_owned(),
            "rc" => "rc".to_owned(),
            other => {
                return Err(format!(
                    "unsupported channel '{other}' (use stable, alpha, beta, or rc)"
                ));
            }
        },
        None => current_ver.default_channel().to_owned(),
    };
    let target = current_target_triple().to_owned();
    let origin = match args.install_prefix.as_ref() {
        Some(prefix) => {
            validate_update_path(prefix, "--install-prefix")?;
            InstallOrigin::Standalone {
                prefix: prefix.clone(),
                unix_libexec: !cfg!(windows),
            }
        }
        None => std::env::current_exe()
            .ok()
            .map(|p| detect_install_origin_from(&p))
            .unwrap_or_else(|| InstallOrigin::Standalone {
                prefix: PathBuf::from("."),
                unix_libexec: !cfg!(windows),
            }),
    };
    let managed_hint = managed_upgrade_hint(&origin);
    let from_dir_mode = args.from_dir.is_some();
    let egress_tier = if from_dir_mode {
        EgressTier::AirgapLocal
    } else if args.allow_update_egress {
        EgressTier::InternetRelay
    } else {
        EgressTier::AirgapLocal
    };
    let mirror_origin = if from_dir_mode {
        String::new()
    } else {
        ALLOWED_DOWNLOAD_PREFIX.to_owned()
    };

    // Pre-flight Cedar UpdateRelease gate before touching the network.
    evaluate_update_release_policy(
        egress_tier,
        false,
        &channel,
        &mirror_origin,
        from_dir_mode,
        &cohort,
        false,
        None,
        false,
        false,
    )?;

    let allowed_signers = match args.signers.as_ref() {
        Some(path) => {
            validate_update_path(path, "--signers")?;
            let bytes = read_regular_capped(path, MAX_SIGNERS_BYTES)?;
            String::from_utf8(bytes)
                .map_err(|e| format!("allowed_signers '{}' is not UTF-8: {e}", path.display()))?
        }
        None => DEFAULT_ALLOWED_SIGNERS.to_owned(),
    };
    let compiled_root: TufRootMetadata = match args.release_root.as_ref() {
        Some(path) => {
            validate_update_path(path, "--release-root")?;
            let bytes = read_regular_capped(path, MAX_RELEASE_ROOT_BYTES)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid release root JSON '{}': {e}", path.display()))?
        }
        None => default_release_tuf_root()
            .map_err(|e| format!("invalid compiled-in release root: {e}"))?,
    };
    let existing_state = match origin {
        InstallOrigin::Standalone { ref prefix, .. } => {
            load_update_state(prefix).map_err(|e| format!("load update state: {e}"))?
        }
        _ => None,
    };
    let persisted_root: Option<TufRootMetadata> = existing_state
        .as_ref()
        .and_then(|s| s.active_root_json.as_deref())
        .map(|raw| {
            serde_json::from_str(raw)
                .map_err(|e| format!("invalid persisted active_root_json: {e}"))
        })
        .transpose()?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut temp_dl_dir: Option<PathBuf> = None;

    let (work_dir, feed_path, bundle_path) = match args.from_dir.as_ref() {
        Some(dir) => {
            validate_update_path(dir, "--from-dir")?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|e| format!("cannot stat --from-dir '{}': {e}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "--from-dir '{}' must be a regular non-symlink directory",
                    dir.display()
                ));
            }
            let feed = find_feed_file_in_dir(dir, &channel)?;
            let bundle = args
                .release_bundle
                .clone()
                .unwrap_or_else(|| dir.join(RELEASE_TRUST_BUNDLE_FILENAME));
            (dir.clone(), feed, bundle)
        }
        None => {
            let dir = std::env::temp_dir().join(format!("srx-update-{pid}-{nanos}"));
            create_private_dir_exclusive(&dir, "temp download dir")?;
            temp_dl_dir = Some(dir.clone());
            let tag = resolve_online_tag(&channel, &dir, args.allow_update_egress)?;
            let sums_dst = dir.join("SHA256SUMS");
            let sig_dst = dir.join("SHA256SUMS.sig");
            let feed_name = format!("channel-{channel}.json");
            let feed_dst = dir.join(&feed_name);
            let bundle_dst = args
                .release_bundle
                .clone()
                .unwrap_or_else(|| dir.join(RELEASE_TRUST_BUNDLE_FILENAME));
            download_https_file(
                &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/SHA256SUMS"),
                &sums_dst,
                MAX_SUMS_BYTES,
                None,
                args.allow_update_egress,
            )?;
            download_https_file(
                &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/SHA256SUMS.sig"),
                &sig_dst,
                MAX_SIG_BYTES,
                None,
                args.allow_update_egress,
            )?;
            download_https_file(
                &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/{feed_name}"),
                &feed_dst,
                MAX_MANIFEST_BYTES,
                None,
                args.allow_update_egress,
            )?;
            if args.release_bundle.is_none() {
                download_https_file(
                    &format!("{ALLOWED_DOWNLOAD_PREFIX}{tag}/{RELEASE_TRUST_BUNDLE_FILENAME}"),
                    &bundle_dst,
                    HUB_MAX_SNAPSHOT_BYTES as u64,
                    None,
                    args.allow_update_egress,
                )?;
            }
            (dir, feed_dst, bundle_dst)
        }
    };

    let result = (|| -> Result<UpdateReport, String> {
        let bundle_bytes = read_regular_capped(&bundle_path, HUB_MAX_SNAPSHOT_BYTES as u64)?;
        let verify_mode = if from_dir_mode {
            ReleaseVerifyMode::OfflineFromDir
        } else {
            ReleaseVerifyMode::Online
        };
        let pqc_policy = if args.require_pqc {
            ReleasePqcPolicy::Required
        } else {
            ReleasePqcPolicy::Optional
        };
        let pqc_verifier: Option<&dyn ReleasePqcVerifier> =
            if args.require_pqc || pqc_anchor.is_some() {
                Some(&SandboxSysReleasePqcVerifier)
            } else {
                None
            };
        let verified_bundle = verify_release_trust_bundle_with_pqc(
            &bundle_bytes,
            &compiled_root,
            persisted_root.as_ref(),
            &tuf_state_from_update_state(existing_state.as_ref()),
            system_utc_secs(),
            ReleaseVerifyOptions {
                mode: verify_mode,
                last_verified_utc_secs: existing_state
                    .as_ref()
                    .map(|s| s.last_verified_utc_secs)
                    .unwrap_or(0),
                require_min_root_threshold: compiled_root.root.threshold.max(2),
            },
            pqc_anchor.as_ref(),
            pqc_policy,
            ReleasePqcBudget {
                max_verify_ops: MAX_RELEASE_PQC_VERIFY_OPS_PER_BUNDLE,
                max_cost_units: args.max_pqc_cpu_cost,
            },
            pqc_verifier,
        )
        .map_err(|e| format!("ReleaseTrustBundle verification failed: {e}"))?;

        let sums_bytes = read_regular_capped(&work_dir.join("SHA256SUMS"), MAX_SUMS_BYTES)?;
        let sig_bytes = read_regular_capped(&work_dir.join("SHA256SUMS.sig"), MAX_SIG_BYTES)?;
        let sig_pem = String::from_utf8(sig_bytes)
            .map_err(|e| format!("SHA256SUMS.sig is not UTF-8: {e}"))?;
        let (verified_signer, ssh_raw_pk_sha256) = verify_sshsig_ed25519_with_digest(
            &sums_bytes,
            &sig_pem,
            &allowed_signers,
            DEFAULT_PRINCIPAL,
            DEFAULT_NAMESPACE,
        )?;
        let sums_text =
            String::from_utf8(sums_bytes).map_err(|e| format!("SHA256SUMS is not UTF-8: {e}"))?;
        let sums = parse_sha256sums(&sums_text)?;

        let feed_name = feed_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "invalid feed filename".to_owned())?;
        let feed_bytes = read_regular_capped(&feed_path, MAX_MANIFEST_BYTES)?;
        let expected_feed_sha = sums
            .get(feed_name)
            .ok_or_else(|| format!("'{feed_name}' missing from verified SHA256SUMS"))?;
        let actual_feed_sha = sha256_hex_bytes(&feed_bytes);
        if !ct_eq_hex(&actual_feed_sha, expected_feed_sha) {
            return Err(format!("SHA-256 mismatch for '{feed_name}'"));
        }
        let feed_text =
            String::from_utf8(feed_bytes).map_err(|e| format!("feed JSON is not UTF-8: {e}"))?;
        let (latest_raw, artifact) = parse_feed_and_select_artifact(&feed_text, &sums, &target)?;

        // Cross-envelope equality between ReleaseTrustBundle, SHA256SUMS, and feed JSON.
        let bundle_target =
            select_release_target(&verified_bundle, &channel, &target, &latest_raw)?;
        let bundle_meta = bundle_target
            .release
            .as_ref()
            .ok_or_else(|| "missing ReleaseTargetMetadata".to_owned())?;
        if !ct_eq_hex(&bundle_target.sha256, &artifact.sha256) {
            return Err(
                "cross-envelope SHA-256 mismatch between ReleaseTrustBundle and release feed"
                    .to_owned(),
            );
        }
        if bundle_target.byte_size != artifact.bytes {
            return Err(
                "cross-envelope byte_size mismatch between ReleaseTrustBundle and release feed"
                    .to_owned(),
            );
        }
        if verified_bundle
            .revocation
            .revoked_key_ids
            .iter()
            .any(|k| ct_eq_hex(k, &ssh_raw_pk_sha256))
        {
            return Err("SSHSIG release signing key is revoked by ReleaseTrustBundle".to_owned());
        }
        if !bundle_meta
            .allowed_ssh_key_sha256s
            .iter()
            .any(|k| ct_eq_hex(k, &ssh_raw_pk_sha256))
        {
            return Err(
                "SSHSIG release signing key is not listed in ReleaseTargetMetadata.allowed_ssh_key_sha256s"
                    .to_owned(),
            );
        }

        let cohort_seed = if let Some(ref explicit) = args.cohort_seed {
            explicit.clone()
        } else if let Some(existing_seed) =
            existing_state.as_ref().and_then(|s| s.cohort_seed.clone())
        {
            existing_seed
        } else {
            match origin {
                InstallOrigin::Standalone { ref prefix, .. } => {
                    let digest = sha256_hex_bytes(
                        format!("srx.cohort.seed.v1:{}", prefix.display()).as_bytes(),
                    );
                    digest[..32].to_owned()
                }
                _ => "default-host".to_owned(),
            }
        };
        let rollout_eval = evaluate_rollout_cohorts(
            &bundle_meta.rollout_cohorts,
            &cohort,
            &cohort_seed,
            &channel,
            &latest_raw,
            system_utc_secs(),
        );
        let (rollout_held, rollout_percent, rollout_detail) = match &rollout_eval {
            RolloutEligibility::Eligible {
                rollout_percent, ..
            } => (false, *rollout_percent, None),
            other => (true, 0u8, Some(format_rollout_denial_detail(other))),
        };
        let effective_floor = max_semver_opt(
            existing_state
                .as_ref()
                .and_then(|s| s.min_allowed_semver.as_deref()),
            bundle_meta.min_allowed_semver.as_deref(),
        );
        let below_min_semver = effective_floor.as_deref().is_some_and(|floor| {
            matches!(
                compare_update_semver(&latest_raw, floor),
                None | Some(std::cmp::Ordering::Less)
            )
        });
        evaluate_update_release_policy(
            egress_tier,
            below_min_semver,
            &channel,
            &mirror_origin,
            from_dir_mode,
            &cohort,
            rollout_held,
            rollout_detail.as_deref(),
            verified_bundle.pqc_verified,
            args.require_pqc,
        )?;

        let latest_ver = SemVer::parse(&latest_raw)?;
        let update_available = is_newer(&latest_ver, &current_ver);

        let mut applied = false;
        if update_available
            && !args.check
            && args.yes
            && let InstallOrigin::Standalone {
                ref prefix,
                unix_libexec,
            } = origin
        {
            if args.delta {
                let delta_manifest_path = work_dir.join(OCPATCH_BUNDLE_FILENAME);
                if !delta_manifest_path.is_file() {
                    return Err(format!(
                        "--delta requires '{}' inside --from-dir '{}'",
                        OCPATCH_BUNDLE_FILENAME,
                        work_dir.display()
                    ));
                }
                let raw_bundle = read_regular_capped(&delta_manifest_path, MAX_MANIFEST_BYTES)?;
                let delta_bundle: OcpatchBundleManifest = serde_json::from_slice(&raw_bundle)
                    .map_err(|e| format!("invalid {OCPATCH_BUNDLE_FILENAME}: {e}"))?;
                if delta_bundle.version != latest_raw {
                    return Err(format!(
                        "{OCPATCH_BUNDLE_FILENAME} version '{}' does not match release '{latest_raw}'",
                        delta_bundle.version
                    ));
                }
                if delta_bundle.target != target {
                    return Err(format!(
                        "{OCPATCH_BUNDLE_FILENAME} target '{}' does not match host '{target}'",
                        delta_bundle.target
                    ));
                }
                let tuf_keys = extract_tuf_targets_ed25519_keys(&verified_bundle.active_root_json)?;
                let delta_policy =
                    UpdaterPolicy::from_verified_tuf_keys(true, "http://127.0.0.1:1", &tuf_keys)
                        .map_err(|e| format!("invalid TUF targets key set for ocpatch-v1: {e}"))?;
                apply_standalone_stage(
                    StageSource::OcpatchDelta {
                        bundle: &delta_bundle,
                        patch_dir: &work_dir,
                        policy: &delta_policy,
                    },
                    &bundle_meta.native_sig_kind,
                    prefix,
                    unix_libexec,
                    &latest_raw,
                    &verified_bundle,
                    effective_floor,
                    Some(cohort_seed.clone()),
                )?;
            } else {
                let archive_path = if args.from_dir.is_some() {
                    work_dir.join(&artifact.filename)
                } else {
                    let dst = work_dir.join(&artifact.filename);
                    download_https_file(
                        &artifact.url,
                        &dst,
                        MAX_ARCHIVE_BYTES,
                        Some(artifact.sha256.clone()),
                        args.allow_update_egress,
                    )?;
                    dst
                };
                verify_optional_sigstore_provenance(
                    &archive_path,
                    &artifact.sha256,
                    args.verify_provenance || org_mdm_active,
                )?;
                apply_standalone_stage(
                    StageSource::FullArchive {
                        archive: &archive_path,
                        expected_sha256: &artifact.sha256,
                    },
                    &bundle_meta.native_sig_kind,
                    prefix,
                    unix_libexec,
                    &latest_raw,
                    &verified_bundle,
                    effective_floor,
                    Some(cohort_seed.clone()),
                )?;
            }
            applied = true;
        }

        Ok(UpdateReport {
            current_version: current_raw.to_owned(),
            latest_version: latest_raw,
            channel: channel.clone(),
            target: target.clone(),
            origin: origin.clone(),
            update_available,
            applied,
            verified_signer,
            managed_hint: managed_hint.clone(),
            artifact,
            cohort,
            rollout_percent,
            pqc_verified: verified_bundle.pqc_verified,
            pqc_verify_ops: verified_bundle.pqc_verify_ops,
            pqc_cost_units: verified_bundle.pqc_cost_units,
            warnings: verified_bundle.warnings,
        })
    })();

    if let Some(dir) = temp_dl_dir {
        let _ = fs::remove_dir_all(&dir);
    }

    let report = result?;
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("cannot serialize update report: {e}"))?;
        println!("{json}");
    } else {
        for warning in &report.warnings {
            eprintln!("WARN: {}", sanitize_terminal_text(warning));
        }
        if report.applied {
            println!(
                "Updated Sharbh: {} -> {} (signer {}).",
                sanitize_terminal_text(&report.current_version),
                sanitize_terminal_text(&report.latest_version),
                sanitize_terminal_text(&report.verified_signer)
            );
            println!("If srxd is running, restart it with: srx daemon stop && srx daemon start");
        } else if report.update_available {
            println!(
                "Update available ({} channel): {} -> {} (verified signer {}).",
                sanitize_terminal_text(&report.channel),
                sanitize_terminal_text(&report.current_version),
                sanitize_terminal_text(&report.latest_version),
                sanitize_terminal_text(&report.verified_signer)
            );
            if let Some(hint) = report.managed_hint {
                println!(
                    "Install is managed externally. Upgrade with: {}",
                    sanitize_terminal_text(&hint)
                );
            } else if args.check || !args.yes {
                println!("Run `srx update --yes` to apply the verified standalone update.");
            }
        } else {
            println!(
                "Sharbh {} is up to date on channel '{}' (verified signer {}).",
                sanitize_terminal_text(&report.current_version),
                sanitize_terminal_text(&report.channel),
                sanitize_terminal_text(&report.verified_signer)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-update-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    #[test]
    fn semver_ordering_handles_prereleases_and_stable() {
        let ordered = [
            "0.0.1-r1",
            "0.0.1-r2",
            "0.0.1-alpha.1",
            "0.0.1",
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
        ];
        for pair in ordered.windows(2) {
            let a = SemVer::parse(pair[0]).unwrap_or_else(|e| panic!("parse {}: {e}", pair[0]));
            let b = SemVer::parse(pair[1]).unwrap_or_else(|e| panic!("parse {}: {e}", pair[1]));
            assert!(is_newer(&b, &a), "expected {} > {}", pair[1], pair[0]);
            assert!(!is_newer(&a, &b));
        }
    }

    #[test]
    fn checkpoint_tags_parse_order_and_match_alpha_channel() {
        assert!(tag_matches_channel("v0.0.1-r2", "alpha"));
        assert!(!tag_matches_channel("v0.0.1-r2", "stable"));
        assert!(SemVer::parse("v0.0.1-r0").is_err());
        assert!(SemVer::parse("v0.0.1-r01").is_err());
        assert!(tag_matches_version("v0.0.1-r2", "0.0.1"));
        assert!(tag_matches_version("v0.0.1", "0.0.1"));
        assert!(!tag_matches_version("v0.0.2-r1", "0.0.1"));
        assert!(!tag_matches_version("v0.0.1-r0", "0.0.1"));

        let ok_sums = format!("{}  .SRCINFO\n", "a".repeat(64));
        assert!(parse_sha256sums(&ok_sums).is_ok());
        for bad in [".env", ".evil", ".."] {
            let bad_sums = format!("{}  {bad}\n", "a".repeat(64));
            assert!(parse_sha256sums(&bad_sums).is_err());
        }
    }

    #[test]
    fn detect_install_origin_covers_all_managers_and_layouts() {
        assert_eq!(
            detect_install_origin_from(Path::new("/opt/homebrew/Cellar/sharbh/0.1.0/bin/srx")),
            InstallOrigin::HomebrewFormula {
                formula: "sharbh".to_owned()
            }
        );
        assert_eq!(
            detect_install_origin_from(Path::new(
                "/opt/homebrew/Cellar/sharbh-alpha/0.1.0-alpha.1/bin/srx"
            )),
            InstallOrigin::HomebrewFormula {
                formula: "sharbh-alpha".to_owned()
            }
        );
        assert_eq!(
            detect_install_origin_from(Path::new("/Applications/Sharbh.app/Contents/MacOS/srx")),
            InstallOrigin::MacOsAppBundle
        );
        assert_eq!(
            detect_install_origin_from(Path::new(
                "C:\\Users\\dev\\scoop\\apps\\sharbh\\current\\srx.exe"
            )),
            InstallOrigin::Scoop
        );
        assert_eq!(
            detect_install_origin_from(Path::new("/home/dev/.cargo/bin/srx")),
            InstallOrigin::Cargo
        );
        let dir = tmp_dir("origin-split");
        fs::create_dir_all(dir.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
        fs::create_dir_all(dir.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
        let exe = dir.join("bin/srx");
        fs::write(&exe, b"bin").unwrap_or_else(|e| panic!("write exe: {e}"));
        let origin = detect_install_origin_from(&exe);
        assert!(matches!(
            origin,
            InstallOrigin::Standalone {
                unix_libexec: true,
                ..
            }
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn pure_rust_sshsig_verifier_matches_openssh_and_fails_closed() {
        let dir = tmp_dir("sshsig");
        let key_path = dir.join("id_ed25519");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen keygen: {e}"));
        assert!(status.success());

        let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
            .unwrap_or_else(|e| panic!("read pub: {e}"))
            .trim()
            .to_owned();
        let allowed = format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n");

        let msg_path = dir.join("SHA256SUMS");
        let msg =
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  sharbh.tar.gz\n";
        fs::write(&msg_path, msg).unwrap_or_else(|e| panic!("write msg: {e}"));
        let sign = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "file"])
            .arg(&msg_path)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen sign: {e}"));
        assert!(sign.success());
        let sig_pem = fs::read_to_string(dir.join("SHA256SUMS.sig"))
            .unwrap_or_else(|e| panic!("read sig: {e}"));

        let fp = verify_sshsig_ed25519(msg, &sig_pem, &allowed, "sarvex@sharbh", "file")
            .unwrap_or_else(|e| panic!("verify_sshsig_ed25519 ok: {e}"));
        assert!(fp.starts_with("sha256:"));

        assert!(
            verify_sshsig_ed25519(b"tampered", &sig_pem, &allowed, "sarvex@sharbh", "file")
                .is_err()
        );
        assert!(verify_sshsig_ed25519(msg, &sig_pem, &allowed, "sarvex@sharbh", "git").is_err());
        assert!(verify_sshsig_ed25519(msg, &sig_pem, &allowed, "other@sharbh", "file").is_err());
        assert!(
            verify_sshsig_ed25519(msg, "not a pem", &allowed, "sarvex@sharbh", "file").is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn offline_update_verifies_sshsig_and_swaps_standalone_atomically() {
        use ed25519_dalek::SigningKey;
        use srx_policy::{HubSnapshotSigningKeys, build_signed_release_trust_bundle};
        use srx_proto::{
            HubTargetDigest, RELEASE_TARGET_METADATA_SCHEMA_VERSION, ReleaseTargetMetadata,
            TufRevocationMetadata, TufRoleDelegation,
        };
        use std::os::unix::fs::PermissionsExt;

        fn hex_pk(key: &SigningKey) -> String {
            let bytes = key.verifying_key().to_bytes();
            let mut out = String::with_capacity(64);
            for b in bytes {
                out.push_str(&format!("{b:02x}"));
            }
            out
        }

        let dir = tmp_dir("offline-swap");
        let rel_dir = dir.join("rel");
        let stage = dir.join("stage");
        let prefix = dir.join("install");
        let state_dir = dir.join("state");
        fs::create_dir_all(&rel_dir).unwrap_or_else(|e| panic!("mkdir rel: {e}"));
        fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        fs::create_dir_all(stage.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
        fs::create_dir_all(stage.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
        fs::create_dir_all(prefix.join("bin")).unwrap_or_else(|e| panic!("mkdir prefix bin: {e}"));
        fs::create_dir_all(prefix.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir prefix libexec: {e}"));

        fs::write(prefix.join("bin/srx"), b"#!/bin/sh\necho old\n")
            .unwrap_or_else(|e| panic!("write old srx: {e}"));
        fs::write(
            prefix.join("libexec/sharbh/srxd"),
            b"#!/bin/sh\necho old-d\n",
        )
        .unwrap_or_else(|e| panic!("write old srxd: {e}"));

        let new_srx = stage.join("bin/srx");
        let new_srxd = stage.join("libexec/sharbh/srxd");
        fs::write(&new_srx, b"#!/bin/sh\necho 'srx 9.9.9'\n")
            .unwrap_or_else(|e| panic!("write new srx: {e}"));
        fs::write(&new_srxd, b"#!/bin/sh\necho 'srxd 9.9.9'\n")
            .unwrap_or_else(|e| panic!("write new srxd: {e}"));
        fs::set_permissions(&new_srx, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod new srx: {e}"));
        fs::set_permissions(&new_srxd, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod new srxd: {e}"));

        let target = current_target_triple();
        let archive_name = format!("sharbh-cli-v9.9.9-{target}.tar.gz");
        let archive_path = rel_dir.join(&archive_name);
        let tar_status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive_path)
            .args(["-C"])
            .arg(&stage)
            .args(["bin", "libexec"])
            .status()
            .unwrap_or_else(|e| panic!("tar -czf: {e}"));
        assert!(tar_status.success());

        let archive_bytes = fs::metadata(&archive_path)
            .unwrap_or_else(|e| panic!("stat archive: {e}"))
            .len();
        let archive_sha = sha256_hex_file(&archive_path).unwrap_or_else(|e| panic!("sha256: {e}"));
        let feed_name = "channel-stable.json";
        let feed_body = format!(
            "{{\"schema_version\":1,\"version\":\"9.9.9\",\"tag\":\"v9.9.9\",\"channel\":\"stable\",\"published_at\":\"2026-12-23\",\"artifacts\":[{{\"os\":\"macOS\",\"arch\":\"aarch64\",\"kind\":\"cli-archive\",\"target\":\"{target}\",\"filename\":\"{archive_name}\",\"bytes\":{archive_bytes},\"sha256\":\"{archive_sha}\",\"url\":\"{ALLOWED_DOWNLOAD_PREFIX}v9.9.9/{archive_name}\"}}]}}\n"
        );
        let feed_path = rel_dir.join(feed_name);
        fs::write(&feed_path, &feed_body).unwrap_or_else(|e| panic!("write feed: {e}"));
        let feed_sha = sha256_hex_bytes(feed_body.as_bytes());
        let sums_body = format!("{archive_sha}  {archive_name}\n{feed_sha}  {feed_name}\n");
        let sums_path = rel_dir.join("SHA256SUMS");
        fs::write(&sums_path, &sums_body).unwrap_or_else(|e| panic!("write sums: {e}"));

        let key_path = dir.join("id_ed25519");
        let keygen = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap_or_else(|e| panic!("keygen: {e}"));
        assert!(keygen.success());
        let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
            .unwrap_or_else(|e| panic!("read pub: {e}"))
            .trim()
            .to_owned();
        let signers_text = format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n");
        let signers_path = dir.join("allowed_signers");
        fs::write(&signers_path, &signers_text).unwrap_or_else(|e| panic!("write signers: {e}"));
        let sign = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "file"])
            .arg(&sums_path)
            .status()
            .unwrap_or_else(|e| panic!("sign: {e}"));
        assert!(sign.success());
        let sig_pem = fs::read_to_string(rel_dir.join("SHA256SUMS.sig"))
            .unwrap_or_else(|e| panic!("read sig: {e}"));
        let (_, ssh_raw_pk_sha) = verify_sshsig_ed25519_with_digest(
            sums_body.as_bytes(),
            &sig_pem,
            &signers_text,
            DEFAULT_PRINCIPAL,
            DEFAULT_NAMESPACE,
        )
        .unwrap_or_else(|e| panic!("sshsig digest: {e}"));

        // Build test ReleaseTrustBundle (2-of-3 root) + matching test root JSON.
        let r1 = SigningKey::from_bytes(&[1u8; 32]);
        let r2 = SigningKey::from_bytes(&[2u8; 32]);
        let r3 = SigningKey::from_bytes(&[3u8; 32]);
        let ts_k = SigningKey::from_bytes(&[4u8; 32]);
        let sn_k = SigningKey::from_bytes(&[5u8; 32]);
        let rv_k = SigningKey::from_bytes(&[6u8; 32]);
        let tg_k = SigningKey::from_bytes(&[7u8; 32]);
        let now = system_utc_secs();
        let mut keys = BTreeMap::new();
        keys.insert("r1".to_owned(), hex_pk(&r1));
        keys.insert("r2".to_owned(), hex_pk(&r2));
        keys.insert("r3".to_owned(), hex_pk(&r3));
        keys.insert("ts".to_owned(), hex_pk(&ts_k));
        keys.insert("sn".to_owned(), hex_pk(&sn_k));
        keys.insert("rv".to_owned(), hex_pk(&rv_k));
        keys.insert("tg".to_owned(), hex_pk(&tg_k));
        let mut targets_roles = BTreeMap::new();
        targets_roles.insert(
            release_artifact_class(),
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["tg".to_owned()],
            },
        );
        let root = TufRootMetadata {
            schema_version: 1,
            version: 1,
            expires_utc_secs: now + 30 * 24 * 3600,
            keys,
            root: TufRoleDelegation {
                threshold: 2,
                key_ids: vec!["r1".to_owned(), "r2".to_owned(), "r3".to_owned()],
            },
            timestamp: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["ts".to_owned()],
            },
            snapshot: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["sn".to_owned()],
            },
            revocation: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["rv".to_owned()],
            },
            targets: targets_roles,
        };
        let root_path = dir.join("release-root.json");
        fs::write(
            &root_path,
            serde_json::to_vec(&root).unwrap_or_else(|e| panic!("ser root: {e}")),
        )
        .unwrap_or_else(|e| panic!("write root: {e}"));
        let mut release_targets = BTreeMap::new();
        release_targets.insert(
            format!("os_release/stable-{target}-9.9.9"),
            HubTargetDigest {
                sha256: archive_sha.clone(),
                byte_size: archive_bytes,
                license_spdx: "Apache-2.0".to_owned(),
                release: Some(ReleaseTargetMetadata {
                    schema_version: RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                    channel: "stable".to_owned(),
                    semver: "9.9.9".to_owned(),
                    target: target.to_owned(),
                    min_allowed_semver: Some("0.0.1".to_owned()),
                    native_sig_kind: "linux_tuf_sigstore".to_owned(),
                    allowed_ssh_key_sha256s: vec![ssh_raw_pk_sha],
                    rollout_cohorts: Vec::new(),
                }),
            },
        );
        let mut tg_map = BTreeMap::new();
        tg_map.insert(release_artifact_class(), vec![("tg", &tg_k)]);
        let signing_keys = HubSnapshotSigningKeys {
            root: vec![("r1", &r1), ("r2", &r2)],
            timestamp: vec![("ts", &ts_k)],
            snapshot: vec![("sn", &sn_k)],
            revocation: vec![("rv", &rv_k)],
            targets: tg_map,
        };
        let revocation = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: now + 30 * 24 * 3600,
            revoked_key_ids: Vec::new(),
            revoked_manifest_sha256s: Vec::new(),
        };
        let bundle = build_signed_release_trust_bundle(
            &root,
            Vec::new(),
            &revocation,
            release_targets,
            now,
            now + 24 * 3600,
            now + 7 * 24 * 3600,
            now + 30 * 24 * 3600,
            1,
            1,
            1,
            &signing_keys,
        )
        .unwrap_or_else(|e| panic!("build bundle: {e}"));
        let bundle_bytes =
            serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("ser bundle: {e}"));
        fs::write(rel_dir.join(RELEASE_TRUST_BUNDLE_FILENAME), &bundle_bytes)
            .unwrap_or_else(|e| panic!("write bundle: {e}"));
        let verified_for_tamper = verify_release_trust_bundle(
            &bundle_bytes,
            &root,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("verify bundle: {e}"));

        // Tampered archive SHA-256 must fail before extraction.
        let err = apply_standalone_archive(
            &archive_path,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "linux_tuf_sigstore",
            &prefix,
            true,
            "9.9.9",
            &verified_for_tamper,
            Some("0.0.1".to_owned()),
        )
        .err()
        .unwrap_or_else(|| panic!("expected sha mismatch"));
        assert!(err.contains("SHA-256 verification failed"));

        let code = cmd_update(UpdateArgs {
            subcommand: None,
            check: false,
            channel: Some("stable".to_owned()),
            from_dir: Some(rel_dir),
            signers: Some(signers_path),
            release_root: Some(root_path),
            release_bundle: None,
            install_prefix: Some(prefix.clone()),
            state_dir: Some(state_dir.clone()),
            allow_update_egress: false,
            verify_provenance: false,
            delta: false,
            cohort: None,
            cohort_seed: None,
            pqc_anchor: None,
            require_pqc: false,
            max_pqc_cpu_cost: DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS,
            yes: true,
            json: false,
        })
        .unwrap_or_else(|e| panic!("cmd_update apply: {e}"));
        assert_eq!(code, ExitCode::SUCCESS);

        let updated_srx = fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_else(|e| panic!("read updated srx: {e}"));
        let updated_srxd = fs::read_to_string(prefix.join("libexec/sharbh/srxd"))
            .unwrap_or_else(|e| panic!("read updated srxd: {e}"));
        assert!(updated_srx.contains("srx 9.9.9"));
        assert!(updated_srxd.contains("srxd 9.9.9"));
        assert!(
            fs::read_to_string(prefix.join("bin/srx.prev"))
                .unwrap_or_else(|e| panic!("read prev srx: {e}"))
                .contains("old")
        );
        assert!(prefix.join("libexec/sharbh.prev/srxd").is_file());
        let mode = fs::symlink_metadata(srx_sys::update_state_path(&prefix))
            .unwrap_or_else(|e| panic!("stat update state: {e}"))
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let st = load_update_state(&prefix)
            .unwrap_or_else(|e| panic!("load update state: {e}"))
            .unwrap_or_else(|| panic!("expected Some(UpdateState)"));
        assert_eq!(st.phase, UpdatePhase::Trial);

        let rb_code = cmd_update(UpdateArgs {
            subcommand: Some(UpdateSubcommand::Rollback {
                install_prefix: Some(prefix.clone()),
                state_dir: Some(state_dir),
                force_below_floor: true,
                json: false,
            }),
            check: false,
            channel: None,
            from_dir: None,
            signers: None,
            release_root: None,
            release_bundle: None,
            install_prefix: None,
            state_dir: None,
            allow_update_egress: false,
            verify_provenance: false,
            delta: false,
            cohort: None,
            cohort_seed: None,
            pqc_anchor: None,
            require_pqc: false,
            max_pqc_cpu_cost: DEFAULT_MAX_RELEASE_PQC_CPU_COST_UNITS,
            yes: false,
            json: false,
        })
        .unwrap_or_else(|e| panic!("cmd_update rollback: {e}"));
        assert_eq!(rb_code, ExitCode::SUCCESS);
        assert!(
            fs::read_to_string(prefix.join("bin/srx"))
                .unwrap_or_else(|e| panic!("read rolled-back srx: {e}"))
                .contains("old")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardens_sshsig_signers_sums_urls_and_staged_symlinks() {
        // 1. Weak/zero Ed25519 key rejected.
        let mut zero_blob = Vec::new();
        let _ = push_ssh_string(&mut zero_blob, b"ssh-ed25519");
        let _ = push_ssh_string(&mut zero_blob, &[0u8; 32]);
        assert!(parse_strict_ed25519_key(&[0u8; 32]).is_err());
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        assert!(parse_strict_ed25519_key(&small_order).is_err());

        // 2. cert-authority option rejected.
        let ca_line = "sarvex@sharbh cert-authority,namespaces=\"file\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp";
        assert!(parse_allowed_signers(ca_line, "sarvex@sharbh", "file").is_err());

        // 3. Trailing junk after END SSH SIGNATURE rejected.
        let junk = format!("{SSHSIG_BEGIN}\nAAAA\n{SSHSIG_END}\nevil");
        assert!(
            verify_sshsig_ed25519(
                b"msg",
                &junk,
                DEFAULT_ALLOWED_SIGNERS,
                DEFAULT_PRINCIPAL,
                DEFAULT_NAMESPACE
            )
            .is_err()
        );

        // 4. Duplicate filename in SHA256SUMS rejected.
        let dup_sums = format!("{0}  a.tar.gz\n{0}  a.tar.gz\n", "a".repeat(64));
        assert!(parse_sha256sums(&dup_sums).is_err());

        // 5. Untrusted download URLs rejected.
        for bad_url in [
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/a.tar.gz?x=1"),
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/a.tar.gz#frag"),
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/a b.tar.gz"),
            format!("{ALLOWED_DOWNLOAD_PREFIX}v1/user@host.tar.gz"),
        ] {
            assert!(validate_download_url(&bad_url).is_err());
        }

        // 6. Symlink inside staged tree and symlinked --signers rejected on Unix.
        #[cfg(unix)]
        {
            let dir = tmp_dir("stage-sym");
            let target = dir.join("real");
            let _ = fs::write(&target, b"ok");
            let sym = dir.join("link");
            let _ = std::os::unix::fs::symlink(&target, &sym);
            assert!(verify_staged_tree_safe(&dir).is_err());
            assert!(read_regular_capped(&sym, MAX_SIGNERS_BYTES).is_err());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"v0.1.0\n"), 7);
        assert_eq!(exact, b"v0.1.0\n");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"v0.1.0-extra"), 6);
        assert_eq!(capped, b"v0.1.0");
        assert!(trunc_over);
    }

    #[test]
    fn hardens_signer_options_percent_urls_drive_entries_and_exclusive_staging() {
        let key_part =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp";
        // Case-insensitive cert-authority, unsupported valid-before, duplicate namespaces, unclosed quotes.
        for bad_line in [
            format!("sarvex@sharbh CERT-AUTHORITY,namespaces=\"file\" {key_part}"),
            format!("sarvex@sharbh valid-before=\"20200101\",namespaces=\"file\" {key_part}"),
            format!("sarvex@sharbh namespaces=\"git\",namespaces=\"file\" {key_part}"),
            format!("sarvex@sharbh namespaces=\"file {key_part}"),
        ] {
            assert!(parse_allowed_signers(&bad_line, "sarvex@sharbh", "file").is_err());
        }

        // Percent-encoded traversal rejected in download URLs.
        assert!(
            validate_download_url(&format!(
                "{ALLOWED_DOWNLOAD_PREFIX}v1.0.0/%2e%2e/evil.tar.gz"
            ))
            .is_err()
        );

        // Windows drive-letter entries and excessive entry count rejected in archive listing.
        assert!(validate_tar_listing_safe("C:evil.exe\n").is_err());
        assert!(validate_tar_listing_safe("d:/evil.exe\n").is_err());
        let huge = (0..=MAX_ARCHIVE_ENTRIES)
            .map(|i| format!("f{i}.txt\n"))
            .collect::<String>();
        assert!(validate_tar_listing_safe(&huge).is_err());

        // Exclusive staging directory fails if pre-created.
        let dir = tmp_dir("exclusive-stage");
        let existing = dir.join("already-here");
        assert!(create_private_dir_exclusive(&existing, "test").is_ok());
        assert!(create_private_dir_exclusive(&existing, "test").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
