//! Declarative `FF-037` managed CLI catalog and `72 h` witness age-gated installer (`ADR-0046`).
//!
//! All `31` entries are clean-room declarative `Interop` descriptors with
//! `enabled_by_opt_in = false` by default. Zero rival source code, prompts, or installer scripts
//! are bundled.

use crate::acp_client::AcpClientConfig;
use crate::types::ByoExecutionTier;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use srx_policy::{
    ReleaseVerifyOptions, VerifiedReleaseBundle, verify_cli_catalog_bundle, verify_dsse_threshold,
    verify_single_dsse_ed25519,
};
use srx_proto::{
    CliCatalogEntryDto, CliCatalogStatusReq, EgressTier, HubDsseEnvelope, PluginCrlState,
    SandboxTier, TufClientState, TufRootMetadata, TufTargetsMetadata,
};
use srx_sandbox::{BinLockEntry, BinLockStore, verify_canonical_binary_nofollow};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Exact count of declarative external `Interop` entries in `FF-037`.
pub const MANAGED_CLI_CATALOG_COUNT: usize = 31;
/// Minimum witness-anchored release age required before installation (`7 days = 168 h`, single clock with `DEFAULT_MIN_RELEASE_AGE_SECS`).
pub const WITNESS_MIN_RELEASE_AGE_HOURS: u64 = 168;
/// Minimum witness-anchored release age in seconds (`7 * 86_400`).
pub const WITNESS_MIN_RELEASE_AGE_SECS: u64 = crate::providers::DEFAULT_MIN_RELEASE_AGE_SECS;
/// Maximum file count allowed inside one bundled managed CLI directory (`ADR-0046`).
pub const MAX_CLI_BUNDLE_FILES: usize = 16_384;
/// Maximum unpacked byte size allowed inside one bundled managed CLI directory (`512 MiB`).
pub const MAX_CLI_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;
/// Canonical DSSE payload type for signed managed CLI release metadata.
pub const MANAGED_CLI_DSSE_PAYLOAD_TYPE: &str = "application/vnd.srx.cli-catalog.v1+json";
/// Canonical DSSE payload type for dual-track CVE expedited `0 h` advisories (`ADR-0046`).
pub const MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE: &str = "application/vnd.srx.cli-cve-advisory.v1+json";
/// Maximum decoded size of a signed managed CLI release payload (`16 KiB`).
pub const MAX_MANAGED_CLI_DSSE_PAYLOAD_BYTES: usize = 16 * 1024;

/// Expedited `0 h` CVE advisory signed under the `>= 2-of-3` Release Root delegation (`ADR-0046`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedCliCveAdvisory {
    pub schema_ver: u16,
    pub tool_id: String,
    pub patched_version: String,
    pub cve_ids: Vec<String>,
    pub min_release_age_secs: u64,
}

fn sanitize_catalog_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek().copied() == Some('\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control() || srx_proto::is_invisible_or_control(c) {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

const MAX_CLI_BUNDLE_REL_PATH_BYTES: usize = 1024;

fn validate_cli_bundle_rel_path(rel_path: &str) -> Result<(), CliCatalogError> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_CLI_BUNDLE_REL_PATH_BYTES
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
        || rel_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(CliCatalogError::InvalidInput(
            "CLI bundle contains unsafe relative path".to_owned(),
        ));
    }
    Ok(())
}

/// Computes a deterministic BLAKE3 Merkle root over sorted `(rel_path, bytes)` entries
/// using `srx_kernel::plugin::manifest` domain prefixes with CLI-specific size caps.
pub fn compute_cli_bundle_merkle(entries: &[(&str, &[u8])]) -> Result<String, CliCatalogError> {
    if entries.len() > MAX_CLI_BUNDLE_FILES {
        return Err(CliCatalogError::InvalidInput(format!(
            "CLI bundle exceeds MAX_CLI_BUNDLE_FILES ({MAX_CLI_BUNDLE_FILES})"
        )));
    }
    let mut total_bytes = 0u64;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut leaves: Vec<(&str, [u8; 32])> = Vec::with_capacity(entries.len());
    for &(rel_path, bytes) in entries {
        validate_cli_bundle_rel_path(rel_path)?;
        if !seen.insert(rel_path) {
            return Err(CliCatalogError::InvalidInput(
                "CLI bundle contains duplicate relative path".to_owned(),
            ));
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_CLI_BUNDLE_BYTES {
            return Err(CliCatalogError::InvalidInput(format!(
                "CLI bundle exceeds MAX_CLI_BUNDLE_BYTES ({MAX_CLI_BUNDLE_BYTES})"
            )));
        }
        let mut h = blake3::Hasher::new();
        h.update(srx_kernel::plugin::manifest::MERKLE_FILE_DOMAIN);
        h.update(rel_path.as_bytes());
        h.update(&[0u8]);
        h.update(bytes);
        leaves.push((rel_path, *h.finalize().as_bytes()));
    }
    leaves.sort_by_key(|(p, _)| *p);
    let mut root = blake3::Hasher::new();
    root.update(srx_kernel::plugin::manifest::MERKLE_ROOT_DOMAIN);
    for (p, digest) in leaves {
        root.update(p.as_bytes());
        root.update(&digest);
    }
    Ok(hex_lower(root.finalize().as_bytes()))
}

/// Supported package installation backends (all invoked without shell interpolation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ManagedCliInstallKind {
    Npm,
    Pypi,
    Cargo,
    GithubRelease,
    Brew,
}

/// Ordered witness assurance tiers (`TransparencyLog` > `SignedTufTimestamp` > `RegistryReleaseTime`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WitnessClass {
    RegistryReleaseTime = 1,
    SignedTufTimestamp = 2,
    TransparencyLog = 3,
}

/// Single release observation emitted by a timestamp witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessTimestamp {
    pub class: WitnessClass,
    pub observed_unix_secs: u64,
}

/// Declarative descriptor for one external BYO-subscription ACP or CLI `Interop` tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedCliCatalogEntry {
    pub slug: &'static str,
    pub display_name: &'static str,
    pub interop_kind: &'static str,
    pub binary_name: &'static str,
    pub install_kind: ManagedCliInstallKind,
    pub package_spec: &'static str,
    pub enabled_by_opt_in: bool,
}

const fn entry(
    slug: &'static str,
    display_name: &'static str,
    interop_kind: &'static str,
    binary_name: &'static str,
    install_kind: ManagedCliInstallKind,
    package_spec: &'static str,
) -> ManagedCliCatalogEntry {
    ManagedCliCatalogEntry {
        slug,
        display_name,
        interop_kind,
        binary_name,
        install_kind,
        package_spec,
        enabled_by_opt_in: false,
    }
}

/// Built-in `31`-entry declarative catalog of opt-in external BYO ACP/CLI `Interop` targets.
static MANAGED_CLI_CATALOG: [ManagedCliCatalogEntry; MANAGED_CLI_CATALOG_COUNT] = [
    entry(
        "claude-code",
        "Claude Code",
        "acp",
        "claude",
        ManagedCliInstallKind::Npm,
        "@anthropic-ai/claude-code",
    ),
    entry(
        "codex-cli",
        "Codex CLI",
        "acp",
        "codex",
        ManagedCliInstallKind::Npm,
        "@openai/codex",
    ),
    entry(
        "gemini-cli",
        "Gemini CLI",
        "acp",
        "gemini",
        ManagedCliInstallKind::Npm,
        "@google/gemini-cli",
    ),
    entry(
        "opencode",
        "OpenCode",
        "acp",
        "opencode",
        ManagedCliInstallKind::Npm,
        "opencode-ai",
    ),
    entry(
        "aider",
        "Aider",
        "cli",
        "aider",
        ManagedCliInstallKind::Pypi,
        "aider-chat",
    ),
    entry(
        "goose",
        "Goose",
        "acp",
        "goose",
        ManagedCliInstallKind::GithubRelease,
        "block/goose",
    ),
    entry(
        "amp-cli",
        "Amp CLI",
        "acp",
        "amp",
        ManagedCliInstallKind::Npm,
        "@sourcegraph/amp",
    ),
    entry(
        "qwen-code",
        "Qwen Code",
        "acp",
        "qwen",
        ManagedCliInstallKind::Npm,
        "@qwen-code/qwen-code",
    ),
    entry(
        "cline-cli",
        "Cline CLI",
        "cli",
        "cline",
        ManagedCliInstallKind::Npm,
        "cline",
    ),
    entry(
        "roo-cli",
        "Roo CLI",
        "cli",
        "roo",
        ManagedCliInstallKind::Npm,
        "roo-code-cli",
    ),
    entry(
        "copilot-cli",
        "GitHub Copilot CLI",
        "acp",
        "copilot",
        ManagedCliInstallKind::Npm,
        "@github/copilot",
    ),
    entry(
        "amazon-q",
        "Amazon Q Developer CLI",
        "cli",
        "q",
        ManagedCliInstallKind::Brew,
        "amazon-q",
    ),
    entry(
        "kiro-cli",
        "Kiro CLI",
        "acp",
        "kiro",
        ManagedCliInstallKind::GithubRelease,
        "kiro-dev/kiro-cli",
    ),
    entry(
        "cursor-agent",
        "Cursor Agent CLI",
        "acp",
        "cursor-agent",
        ManagedCliInstallKind::GithubRelease,
        "cursor/agent-cli",
    ),
    entry(
        "augments-cli",
        "Augment CLI",
        "cli",
        "auggie",
        ManagedCliInstallKind::Npm,
        "@augmentcode/auggie",
    ),
    entry(
        "factory-droid",
        "Factory Droid",
        "acp",
        "droid",
        ManagedCliInstallKind::GithubRelease,
        "factory-ai/droid",
    ),
    entry(
        "crush-cli",
        "Crush CLI",
        "cli",
        "crush",
        ManagedCliInstallKind::Cargo,
        "crush-cli",
    ),
    entry(
        "plandex",
        "Plandex",
        "cli",
        "plandex",
        ManagedCliInstallKind::GithubRelease,
        "plandex-ai/plandex",
    ),
    entry(
        "swe-agent",
        "SWE-agent",
        "cli",
        "sweagent",
        ManagedCliInstallKind::Pypi,
        "sweagent",
    ),
    entry(
        "openhands",
        "OpenHands CLI",
        "cli",
        "openhands",
        ManagedCliInstallKind::Pypi,
        "openhands-ai",
    ),
    entry(
        "mentat",
        "Mentat",
        "cli",
        "mentat",
        ManagedCliInstallKind::Pypi,
        "mentat",
    ),
    entry(
        "gpt-engineer",
        "GPT Engineer",
        "cli",
        "gpte",
        ManagedCliInstallKind::Pypi,
        "gpt-engineer",
    ),
    entry(
        "devin-cli",
        "Devin CLI",
        "acp",
        "devin",
        ManagedCliInstallKind::GithubRelease,
        "cognition-ai/devin-cli",
    ),
    entry(
        "jules-cli",
        "Jules CLI",
        "cli",
        "jules",
        ManagedCliInstallKind::GithubRelease,
        "google/jules-cli",
    ),
    entry(
        "warp-oz",
        "Warp Agent CLI",
        "cli",
        "oz",
        ManagedCliInstallKind::Brew,
        "warp-oz",
    ),
    entry(
        "zed-acp",
        "Zed ACP Bridge",
        "acp",
        "zed-acp",
        ManagedCliInstallKind::Cargo,
        "zed-acp",
    ),
    entry(
        "goose-mcp",
        "Goose MCP Helper",
        "cli",
        "goose-mcp",
        ManagedCliInstallKind::Cargo,
        "goose-mcp",
    ),
    entry(
        "continue-cli",
        "Continue CLI",
        "acp",
        "cn",
        ManagedCliInstallKind::Npm,
        "@continuedev/cli",
    ),
    entry(
        "cody-cli",
        "Cody CLI",
        "cli",
        "cody",
        ManagedCliInstallKind::Npm,
        "@sourcegraph/cody",
    ),
    entry(
        "tabby-cli",
        "Tabby CLI",
        "cli",
        "tabby",
        ManagedCliInstallKind::Cargo,
        "tabby-cli",
    ),
    entry(
        "kilo-cli",
        "Kilo Code CLI",
        "cli",
        "kilo",
        ManagedCliInstallKind::Npm,
        "@kilocode/cli",
    ),
];

/// Returns the static `31`-entry declarative managed CLI catalog (`FF-037`).
#[must_use]
pub fn builtin_managed_cli_catalog() -> &'static [ManagedCliCatalogEntry] {
    &MANAGED_CLI_CATALOG
}

/// Looks up one declarative catalog entry by exact slug.
#[must_use]
pub fn find_managed_cli(slug: &str) -> Option<&'static ManagedCliCatalogEntry> {
    MANAGED_CLI_CATALOG.iter().find(|item| item.slug == slug)
}

/// Typed errors emitted by the `FF-037` managed CLI catalog and age-gate.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CliCatalogError {
    #[error("unknown managed CLI slug '{0}'")]
    UnknownTool(String),
    #[error("managed CLI '{0}' requires explicit operator opt-in")]
    OptInRequired(String),
    #[error("managed CLI installation is blocked in AirgapLocal")]
    AirgapBlocked,
    #[error("witness release age {age_hours}h is below required {required_hours}h hold")]
    WitnessAgeHold { age_hours: u64, required_hours: u64 },
    #[error("CRL state {state:?} does not permit installation (requires Fresh)")]
    CrlNotGood { state: PluginCrlState },
    #[error("DSSE signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("signed release payload mismatch: {0}")]
    PayloadMismatch(String),
    #[error("bin-locks verification failed: {0}")]
    BinLock(String),
    #[error("invalid catalog input: {0}")]
    InvalidInput(String),
}

impl CliCatalogError {
    /// Maps errors to canonical wire error codes for `CMD_CLI_CATALOG_STATUS` (`0x014F`).
    #[must_use]
    pub const fn wire_error_code(&self) -> &'static str {
        match self {
            Self::AirgapBlocked => "AIRGAP_BLOCKED",
            Self::WitnessAgeHold { .. } => "WITNESS_AGE_HOLD",
            Self::UnknownTool(_) => "NOT_FOUND",
            Self::OptInRequired(_)
            | Self::CrlNotGood { .. }
            | Self::SignatureInvalid(_)
            | Self::PayloadMismatch(_)
            | Self::BinLock(_)
            | Self::InvalidInput(_) => "INVALID_RULE",
        }
    }
}

/// Signed DSSE payload binding one catalog release candidate to its exact SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedCliReleasePayload {
    pub slug: String,
    pub version: String,
    pub artifact_sha256_hex: String,
}

/// Release candidate submitted to the `72 h` witness age-gate and DSSE verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedCliReleaseCandidate {
    pub slug: String,
    pub version: String,
    pub artifact_sha256_hex: String,
    pub dsse_envelope: HubDsseEnvelope,
    pub witnesses: Vec<WitnessTimestamp>,
    pub crl_state: PluginCrlState,
}

/// Verified, non-shell install invocation plan emitted after all gates pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedCliInstallPlan {
    pub slug: String,
    pub version: String,
    pub artifact_sha256_hex: String,
    pub program: String,
    pub args: Vec<String>,
    pub selected_witness: WitnessTimestamp,
    pub age_hours: u64,
}

/// Selects the highest-assurance witness timestamp; ties choose the most recent observation
/// so an attacker cannot backdate a release with an older duplicate record.
#[must_use]
pub fn select_authoritative_witness(witnesses: &[WitnessTimestamp]) -> Option<WitnessTimestamp> {
    let best_class = witnesses.iter().map(|w| w.class).max()?;
    witnesses
        .iter()
        .copied()
        .filter(|w| w.class == best_class)
        .max_by_key(|w| w.observed_unix_secs)
}

const MAX_WITNESSES: usize = 64;
const MAX_KEY_ID_BYTES: usize = 128;
const MAX_ACP_ARGS: usize = 64;
const MAX_ACP_ARG_BYTES: usize = 4_096;

fn validate_safe_version(version: &str) -> Result<(), CliCatalogError> {
    if version.is_empty()
        || version.len() > 64
        || version.starts_with('-')
        || version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(CliCatalogError::InvalidInput(
            "version must be 1..=64 ASCII [A-Za-z0-9.+-_] chars without '..', leading '-', or edge '.'".to_owned(),
        ));
    }
    Ok(())
}

fn validate_sha256_hex(hex: &str) -> Result<(), CliCatalogError> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || hex.bytes().all(|b| b == b'0')
    {
        return Err(CliCatalogError::InvalidInput(
            "artifact_sha256_hex must be 64 non-zero lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Verifies a dual-track `>= 2-of-3` Release Root CVE advisory DSSE envelope (`ADR-0046`).
pub fn verify_managed_cli_cve_advisory(
    dsse_envelope: &HubDsseEnvelope,
    root: &TufRootMetadata,
    revoked_key_ids: &BTreeSet<String>,
    expected_slug: &str,
    expected_version: &str,
) -> Result<ManagedCliCveAdvisory, CliCatalogError> {
    if find_managed_cli(expected_slug).is_none() {
        return Err(CliCatalogError::UnknownTool(expected_slug.to_owned()));
    }
    validate_safe_version(expected_version)?;
    if root.root.threshold < 2 {
        return Err(CliCatalogError::SignatureInvalid(
            "CVE advisory requires >= 2-of-3 Release Root threshold".to_owned(),
        ));
    }
    let (payload_bytes, _signers) = verify_dsse_threshold(
        "cli_cve_advisory",
        MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE,
        dsse_envelope,
        &root.keys,
        &root.root,
        revoked_key_ids,
        MAX_MANAGED_CLI_DSSE_PAYLOAD_BYTES,
    )
    .map_err(|e| CliCatalogError::SignatureInvalid(e.to_string()))?;
    let advisory: ManagedCliCveAdvisory = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CliCatalogError::PayloadMismatch(format!("invalid CVE advisory JSON: {e}")))?;
    if advisory.schema_ver != 1 {
        return Err(CliCatalogError::PayloadMismatch(format!(
            "unsupported CVE advisory schema_ver {}",
            advisory.schema_ver
        )));
    }
    if advisory.tool_id != expected_slug || advisory.patched_version != expected_version {
        return Err(CliCatalogError::PayloadMismatch(
            "CVE advisory tool_id or patched_version mismatch".to_owned(),
        ));
    }
    if advisory.cve_ids.is_empty() || advisory.cve_ids.len() > 16 {
        return Err(CliCatalogError::PayloadMismatch(
            "CVE advisory cve_ids must contain 1..=16 entries".to_owned(),
        ));
    }
    for cve in &advisory.cve_ids {
        if !cve.starts_with("CVE-")
            || cve.len() > 32
            || !cve
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase() || b == b'-')
        {
            return Err(CliCatalogError::PayloadMismatch(format!(
                "invalid CVE identifier '{cve}'"
            )));
        }
    }
    if advisory.min_release_age_secs > WITNESS_MIN_RELEASE_AGE_SECS {
        return Err(CliCatalogError::PayloadMismatch(
            "CVE advisory min_release_age_secs exceeds default cooldown".to_owned(),
        ));
    }
    Ok(advisory)
}

/// Verifies opt-in, `AirgapLocal`, `crlState`, `7 d` witness hold, and Ed25519 DSSE signature.
pub fn evaluate_managed_cli_install(
    candidate: &ManagedCliReleaseCandidate,
    opt_in_enabled: bool,
    egress_tier: EgressTier,
    key_id: &str,
    trusted_verifying_key: &[u8; 32],
    now_unix_secs: u64,
) -> Result<ManagedCliInstallPlan, CliCatalogError> {
    evaluate_managed_cli_install_inner(
        candidate,
        opt_in_enabled,
        egress_tier,
        key_id,
        trusted_verifying_key,
        now_unix_secs,
        WITNESS_MIN_RELEASE_AGE_SECS,
    )
}

/// Verifies a managed CLI install candidate, optionally applying a `>= 2-of-3` Release Root CVE
/// advisory to expedite the witness age-gate (`ADR-0046`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_managed_cli_install_with_advisory(
    candidate: &ManagedCliReleaseCandidate,
    opt_in_enabled: bool,
    egress_tier: EgressTier,
    key_id: &str,
    trusted_verifying_key: &[u8; 32],
    now_unix_secs: u64,
    cve_advisory: Option<(&HubDsseEnvelope, &TufRootMetadata, &BTreeSet<String>)>,
) -> Result<ManagedCliInstallPlan, CliCatalogError> {
    let min_age_secs = match cve_advisory {
        Some((env, root, revoked)) => {
            let advisory = verify_managed_cli_cve_advisory(
                env,
                root,
                revoked,
                &candidate.slug,
                &candidate.version,
            )?;
            advisory.min_release_age_secs
        }
        None => WITNESS_MIN_RELEASE_AGE_SECS,
    };
    evaluate_managed_cli_install_inner(
        candidate,
        opt_in_enabled,
        egress_tier,
        key_id,
        trusted_verifying_key,
        now_unix_secs,
        min_age_secs,
    )
}

fn evaluate_managed_cli_install_inner(
    candidate: &ManagedCliReleaseCandidate,
    opt_in_enabled: bool,
    egress_tier: EgressTier,
    key_id: &str,
    trusted_verifying_key: &[u8; 32],
    now_unix_secs: u64,
    min_age_secs: u64,
) -> Result<ManagedCliInstallPlan, CliCatalogError> {
    let required_hours = if min_age_secs == WITNESS_MIN_RELEASE_AGE_SECS {
        WITNESS_MIN_RELEASE_AGE_HOURS
    } else {
        min_age_secs.div_ceil(3_600)
    };
    let entry = find_managed_cli(&candidate.slug)
        .ok_or_else(|| CliCatalogError::UnknownTool(sanitize_catalog_text(&candidate.slug, 128)))?;
    if !opt_in_enabled {
        return Err(CliCatalogError::OptInRequired(sanitize_catalog_text(
            &candidate.slug,
            128,
        )));
    }
    if egress_tier == EgressTier::AirgapLocal {
        return Err(CliCatalogError::AirgapBlocked);
    }
    validate_safe_version(&candidate.version)?;
    validate_sha256_hex(&candidate.artifact_sha256_hex)?;
    if key_id.is_empty()
        || key_id.len() > MAX_KEY_ID_BYTES
        || key_id
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err(CliCatalogError::InvalidInput(
            "key_id must be 1..=128 non-whitespace printable characters".to_owned(),
        ));
    }
    if candidate.witnesses.len() > MAX_WITNESSES {
        return Err(CliCatalogError::InvalidInput(format!(
            "witnesses count exceeds maximum of {MAX_WITNESSES}"
        )));
    }
    if candidate
        .witnesses
        .iter()
        .any(|w| w.observed_unix_secs == 0)
    {
        return Err(CliCatalogError::InvalidInput(
            "witness observed_unix_secs must be non-zero".to_owned(),
        ));
    }
    if candidate.crl_state != PluginCrlState::Fresh {
        return Err(CliCatalogError::CrlNotGood {
            state: candidate.crl_state,
        });
    }
    let Some(selected_witness) = select_authoritative_witness(&candidate.witnesses) else {
        return Err(CliCatalogError::WitnessAgeHold {
            age_hours: 0,
            required_hours,
        });
    };
    if selected_witness.observed_unix_secs == 0 {
        return Err(CliCatalogError::InvalidInput(
            "selected witness observed_unix_secs must be non-zero".to_owned(),
        ));
    }
    let age_secs = now_unix_secs.saturating_sub(selected_witness.observed_unix_secs);
    let age_hours = age_secs / 3_600;
    if now_unix_secs < selected_witness.observed_unix_secs || age_secs < min_age_secs {
        return Err(CliCatalogError::WitnessAgeHold {
            age_hours,
            required_hours,
        });
    }
    if bool::from(trusted_verifying_key.ct_eq(&[0u8; 32])) {
        return Err(CliCatalogError::SignatureInvalid(
            "trusted verifying key must not be all-zero".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(trusted_verifying_key)
        .map_err(|_| CliCatalogError::SignatureInvalid("invalid Ed25519 key".to_owned()))?;
    if vk.is_weak() {
        return Err(CliCatalogError::SignatureInvalid(
            "weak small-order Ed25519 key rejected".to_owned(),
        ));
    }
    let vk_hex = hex_lower(trusted_verifying_key);
    let payload_bytes = verify_single_dsse_ed25519(
        MANAGED_CLI_DSSE_PAYLOAD_TYPE,
        &candidate.dsse_envelope,
        key_id,
        &vk_hex,
        MAX_MANAGED_CLI_DSSE_PAYLOAD_BYTES,
    )
    .map_err(|e| CliCatalogError::SignatureInvalid(sanitize_catalog_text(&e.to_string(), 256)))?;
    let payload: ManagedCliReleasePayload =
        serde_json::from_slice(&payload_bytes).map_err(|e| {
            CliCatalogError::PayloadMismatch(format!(
                "invalid payload JSON: {}",
                sanitize_catalog_text(&e.to_string(), 256)
            ))
        })?;
    if payload.slug != candidate.slug
        || payload.version != candidate.version
        || !bool::from(
            payload
                .artifact_sha256_hex
                .as_bytes()
                .ct_eq(candidate.artifact_sha256_hex.as_bytes()),
        )
    {
        return Err(CliCatalogError::PayloadMismatch(
            "DSSE payload fields do not match release candidate".to_owned(),
        ));
    }
    let (program, args) = match entry.install_kind {
        ManagedCliInstallKind::Npm => (
            "npm".to_owned(),
            vec![
                "install".to_owned(),
                "--ignore-scripts".to_owned(),
                "--no-audit".to_owned(),
                "--no-fund".to_owned(),
                format!("{}@{}", entry.package_spec, candidate.version),
            ],
        ),
        ManagedCliInstallKind::Pypi => (
            "pip".to_owned(),
            vec![
                "install".to_owned(),
                "--no-build-isolation".to_owned(),
                "--only-binary=:all:".to_owned(),
                format!("{}=={}", entry.package_spec, candidate.version),
            ],
        ),
        ManagedCliInstallKind::Cargo => (
            "cargo".to_owned(),
            vec![
                "install".to_owned(),
                "--locked".to_owned(),
                "--version".to_owned(),
                candidate.version.clone(),
                entry.package_spec.to_owned(),
            ],
        ),
        ManagedCliInstallKind::GithubRelease => (
            "srx-fetch".to_owned(),
            vec![
                "--verify-sha256".to_owned(),
                candidate.artifact_sha256_hex.clone(),
                "--ignore-scripts".to_owned(),
                format!("{}@{}", entry.package_spec, candidate.version),
            ],
        ),
        ManagedCliInstallKind::Brew => (
            "brew".to_owned(),
            vec![
                "install".to_owned(),
                "--ignore-dependencies".to_owned(),
                entry.package_spec.to_owned(),
            ],
        ),
    };
    Ok(ManagedCliInstallPlan {
        slug: candidate.slug.clone(),
        version: candidate.version.clone(),
        artifact_sha256_hex: candidate.artifact_sha256_hex.clone(),
        program,
        args,
        selected_witness,
        age_hours,
    })
}

/// Pins an installed managed CLI binary into `bin-locks.toml` with explicit SHA-256 verification.
pub fn pin_managed_cli_binary(
    store: &mut BinLockStore,
    lock_path: &Path,
    slug: &str,
    binary_path: &Path,
    now_secs: u64,
) -> Result<BinLockEntry, CliCatalogError> {
    if find_managed_cli(slug).is_none() {
        return Err(CliCatalogError::UnknownTool(sanitize_catalog_text(
            slug, 128,
        )));
    }
    let pinned = store
        .pin_explicit(slug, binary_path, false, now_secs)
        .map_err(|e| CliCatalogError::BinLock(sanitize_catalog_text(&e.to_string(), 256)))?;
    store
        .save(lock_path)
        .map_err(|e| CliCatalogError::BinLock(sanitize_catalog_text(&e.to_string(), 256)))?;
    Ok(pinned)
}

/// Builds a `Tier2OsSandbox` [`AcpClientConfig`] after re-verifying the pinned binary on disk.
pub fn build_sandboxed_acp_config(
    store: &BinLockStore,
    slug: &str,
    cwd: PathBuf,
    egress_tier: EgressTier,
    args: Vec<String>,
) -> Result<AcpClientConfig, CliCatalogError> {
    if find_managed_cli(slug).is_none() {
        return Err(CliCatalogError::UnknownTool(sanitize_catalog_text(
            slug, 128,
        )));
    }
    if cwd.as_os_str().is_empty()
        || cwd
            .to_string_lossy()
            .chars()
            .any(srx_proto::is_invisible_or_control)
    {
        return Err(CliCatalogError::InvalidInput(
            "cwd must be non-empty and free of control or invisible characters".to_owned(),
        ));
    }
    if args.len() > MAX_ACP_ARGS {
        return Err(CliCatalogError::InvalidInput(format!(
            "ACP args count exceeds maximum of {MAX_ACP_ARGS}"
        )));
    }
    for arg in &args {
        if arg.len() > MAX_ACP_ARG_BYTES || arg.chars().any(srx_proto::is_invisible_or_control) {
            return Err(CliCatalogError::InvalidInput(
                "ACP arg exceeds length bound or contains control/invisible characters".to_owned(),
            ));
        }
    }
    let Some(entry) = store.entries().get(slug) else {
        return Err(CliCatalogError::BinLock(format!(
            "managed CLI '{slug}' is not pinned in bin-locks.toml"
        )));
    };
    verify_canonical_binary_nofollow(&entry.canonical_path, &entry.sha256)
        .map_err(|e| CliCatalogError::BinLock(sanitize_catalog_text(&e.to_string(), 256)))?;
    let tier = if egress_tier == EgressTier::AirgapLocal {
        ByoExecutionTier::ByoProxyInjected
    } else {
        ByoExecutionTier::ByoOAuthEscrow
    };
    Ok(AcpClientConfig {
        binary_path: entry.canonical_path.clone(),
        args,
        cwd,
        env_allowlist: Vec::new(),
        tier,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier,
        strict_airgap_required: egress_tier == EgressTier::AirgapLocal,
        request_timeout: Duration::from_secs(60),
    })
}

/// Builds status DTOs for `CMD_CLI_CATALOG_STATUS` (`0x014F`).
#[must_use]
pub fn build_cli_catalog_status(
    store: Option<&BinLockStore>,
    opt_in_slugs: &BTreeSet<String>,
    egress_tier: EgressTier,
    req: &CliCatalogStatusReq,
) -> Vec<CliCatalogEntryDto> {
    let airgap_blocked = egress_tier == EgressTier::AirgapLocal;
    MANAGED_CLI_CATALOG
        .iter()
        .filter(|entry| {
            if let Some(ref filter) = req.tool_slug
                && entry.slug != filter.as_str()
            {
                return false;
            }
            let enabled = opt_in_slugs.contains(entry.slug);
            req.include_disabled || enabled
        })
        .map(|entry| {
            let pinned_sha256_hex = store
                .and_then(|s| s.entries().get(entry.slug))
                .map(|b| b.sha256.clone());
            CliCatalogEntryDto {
                slug: entry.slug.to_owned(),
                display_name: entry.display_name.to_owned(),
                interop_kind: entry.interop_kind.to_owned(),
                enabled_by_opt_in: opt_in_slugs.contains(entry.slug),
                installed_version: None,
                pinned_sha256_hex,
                witness_age_hours: None,
                witness_age_ok: false,
                crl_state: "UnboundLocal".to_owned(),
                airgap_blocked,
            }
        })
        .collect()
}

/// Verifies a signed TUF v2 `cli_catalog` bundle and matches `(slug, version, expected_sha256_hex)`.
///
/// Delegates root-chain, snapshot, revocation, and rollback checks to
/// [`srx_policy::verify_cli_catalog_bundle`], then checks the manifest key
/// `cli-catalog/<slug>/<version>` in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_managed_cli_tuf_bundle(
    bundle_json: &[u8],
    slug: &str,
    version: &str,
    expected_sha256_hex: &str,
    compiled_root: &TufRootMetadata,
    persisted_root: Option<&TufRootMetadata>,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: ReleaseVerifyOptions,
) -> Result<(VerifiedReleaseBundle, TufTargetsMetadata), CliCatalogError> {
    if find_managed_cli(slug).is_none() {
        return Err(CliCatalogError::UnknownTool(sanitize_catalog_text(
            slug, 128,
        )));
    }
    validate_safe_version(version)?;
    validate_sha256_hex(expected_sha256_hex)?;
    if bundle_json.is_empty() {
        return Err(CliCatalogError::InvalidInput(
            "cli_catalog bundle_json must not be empty".to_owned(),
        ));
    }
    if now_utc_secs <= 0 {
        return Err(CliCatalogError::InvalidInput(
            "now_utc_secs must be positive".to_owned(),
        ));
    }
    let (verified, targets) = verify_cli_catalog_bundle(
        bundle_json,
        compiled_root,
        persisted_root,
        local_state,
        now_utc_secs,
        opts,
    )
    .map_err(|e| CliCatalogError::SignatureInvalid(sanitize_catalog_text(&e.to_string(), 256)))?;
    let manifest_key = format!("cli-catalog/{slug}/{version}");
    let Some(digest) = targets.manifests.get(&manifest_key) else {
        return Err(CliCatalogError::PayloadMismatch(format!(
            "missing manifest '{manifest_key}' in cli_catalog targets"
        )));
    };
    if !bool::from(
        digest
            .sha256
            .as_bytes()
            .ct_eq(expected_sha256_hex.as_bytes()),
    ) {
        return Err(CliCatalogError::PayloadMismatch(format!(
            "cli_catalog sha256 mismatch for '{manifest_key}'"
        )));
    }
    Ok((verified, targets))
}
