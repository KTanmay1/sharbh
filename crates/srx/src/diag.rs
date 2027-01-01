//! Strict-allowlist air-gap diagnostic bundle generator (`srx diag bundle`).

use crate::audit::{
    baseline_policy_bundle_sha256, check_optional_state_dir, is_unsafe_path_char,
    probe_advisory_db_sha256, validate_state_dir,
};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use srx_kernel::{ConfigResolver, DefaultConfigResolver, FsMdmPolicyLoader, MdmPolicyLoader};
use srx_policy::sha256_hex_lower;
use srx_proto::{AutonomyMode, EgressTier, SandboxTier};
use srx_sandbox::{EgressEnforcement, run_doctor_probes};
use srx_store::{AuditStore, AuditTable};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Current schema version for [`DiagBundleV1`].
pub const DIAG_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Subcommands under `srx diag`.
#[derive(Debug, Subcommand)]
pub enum DiagAction {
    /// Emit a strict-allowlist diagnostic bundle without paths, prompts, or secrets.
    Bundle {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        inspect: bool,
        /// Query the live srxd daemon over IPC instead of reading files directly.
        #[arg(long)]
        via_daemon: bool,
    },
    /// Print bot profile count, DLQ depth, and ambiguous-intent counters.
    Bots {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Export a redacted offline forensic bundle for one review item.
    Incident {
        review_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show live daemon diagnostic counters including speculative draft metrics.
    Top {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

impl DiagAction {
    /// Applies a top-level `--state-dir` fallback when the subcommand leaves `state_dir` unset.
    pub fn with_default_state_dir(mut self, fallback: Option<PathBuf>) -> Self {
        let target = match &mut self {
            Self::Bundle { state_dir, .. }
            | Self::Bots { state_dir, .. }
            | Self::Incident { state_dir, .. }
            | Self::Top { state_dir, .. } => state_dir,
        };
        if target.is_none() {
            *target = fallback;
        }
        self
    }
}

/// Strict-allowlist diagnostic payload safe for operator review before air-gap transfer.
///
/// Contains only version strings, fixed platform/backend identifiers, enum values, booleans,
/// numeric counters, and SHA-256 hex digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagBundleV1 {
    pub schema_version: u32,
    pub srx_version: String,
    pub os: String,
    pub arch: String,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub org_mdm_active: bool,
    pub org_mdm_sha256: Option<String>,
    pub policy_bundle_sha256: String,
    pub advisory_db_sha256: Option<String>,
    pub audit_db_present: bool,
    pub audit_chain_ok: bool,
    pub audit_table_counts: BTreeMap<AuditTable, u64>,
    pub audit_head_hashes: BTreeMap<AuditTable, String>,
    pub sandbox_backend: String,
    pub recommended_tier: SandboxTier,
    pub egress_enforcement: EgressEnforcement,
    pub can_enforce_airgap_alone: bool,
    pub same_uid_ptrace_isolated: bool,
    pub has_kvm: bool,
    pub landlock_abi: Option<u32>,
    pub has_bwrap: bool,
    pub has_seatbelt: bool,
    pub has_apple_container: bool,
    pub windows_job_objects: bool,
    pub cedar_schema_valid: bool,
    pub kdf_min_memory_kib: u32,
}

/// Scrubbed Track A `Gfx-M1` graphics summary emitted by `srx doctor --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphicsDoctorSummary {
    pub requested_chrome_opacity_pct: Option<u8>,
    pub effective_chrome_opacity_pct: u8,
    pub clamp_reason: Option<String>,
    pub safe_graphics: bool,
    pub morph_clamp: Option<String>,
}

const MAX_DIAG_LINE_BYTES: usize = 4_096;

fn strip_ansi_control_and_invisible(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_DIAG_LINE_BYTES));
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
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c.is_control() || srx_proto::is_invisible_format(c) {
            continue;
        }
        if out.len() + c.len_utf8() > MAX_DIAG_LINE_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

fn normalize_home_prefix(raw: &str) -> Option<String> {
    let clean = strip_ansi_control_and_invisible(raw);
    let trimmed = clean.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return None;
    }
    // Skip drive roots such as "C:" after trimming trailing separators.
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    Some(trimmed.to_owned())
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_owned();
    }
    let hay_bytes = haystack.as_bytes();
    let needle_bytes = needle.as_bytes();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < hay_bytes.len() {
        if i + needle_bytes.len() <= hay_bytes.len()
            && hay_bytes[i..i + needle_bytes.len()].eq_ignore_ascii_case(needle_bytes)
        {
            out.push_str(replacement);
            i += needle_bytes.len();
        } else {
            let ch = haystack[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_and_redact_diag_line(raw: &str) -> String {
    use srx_policy::SecretMatcher as _;
    let stripped = strip_ansi_control_and_invisible(raw);
    let matcher = srx_policy::LinearSecretMatcher::new();
    let (mut out, _) = matcher.redact(&stripped);
    if let Some(home) = std::env::var_os("HOME")
        .and_then(|h| h.into_string().ok())
        .and_then(|h| normalize_home_prefix(&h))
    {
        out = out.replace(&home, "<HOME>");
    }
    if let Some(profile) = std::env::var_os("USERPROFILE")
        .and_then(|h| h.into_string().ok())
        .and_then(|h| normalize_home_prefix(&h))
    {
        out = replace_ascii_case_insensitive(&out, &profile, "<HOME>");
    }
    out
}

/// Builds a `K-INV-12`-scrubbed, `<HOME>`-redacted (`INV-SURF-25`) graphics summary for `srx doctor --json`.
#[must_use]
pub fn collect_graphics_doctor_summary(
    requested_chrome_opacity_pct: Option<u8>,
    effective_chrome_opacity_pct: u8,
    clamp_reason: Option<&str>,
    safe_graphics: bool,
    raw_morph_clamp: Option<&str>,
) -> GraphicsDoctorSummary {
    GraphicsDoctorSummary {
        requested_chrome_opacity_pct,
        effective_chrome_opacity_pct: effective_chrome_opacity_pct.min(100),
        clamp_reason: clamp_reason.map(scrub_and_redact_diag_line),
        safe_graphics,
        morph_clamp: raw_morph_clamp.map(scrub_and_redact_diag_line),
    }
}

/// Non-secret diagnostic summary printed by `srx doctor --identity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorIdentitySummary {
    pub active: bool,
    pub srx_id_present: bool,
    pub id_log_entries: usize,
    pub vault_0_epoch: Option<u64>,
    pub vault_1_epoch: Option<u64>,
    #[serde(default)]
    pub vault_2_epoch: Option<u64>,
    #[serde(default)]
    pub vault_3_epoch: Option<u64>,
    #[serde(default)]
    pub vault_4_epoch: Option<u64>,
    #[serde(default)]
    pub max_envelope_ver: u16,
    #[serde(default)]
    pub pqc_xwing_active: bool,
    #[serde(default)]
    pub federation_active: usize,
    #[serde(default)]
    pub federation_revoked: usize,
    #[serde(default)]
    pub profile_count: usize,
    pub revoked_devices: usize,
    pub db_mode_0600: Option<bool>,
}

fn is_extra_invisible_path_char(c: char) -> bool {
    matches!(
        c,
        '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{2065}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_windows_reserved_filename(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn empty_identity_doctor_summary(
    db_mode_0600: Option<bool>,
    profile_count: usize,
) -> DoctorIdentitySummary {
    DoctorIdentitySummary {
        active: false,
        srx_id_present: false,
        id_log_entries: 0,
        vault_0_epoch: None,
        vault_1_epoch: None,
        vault_2_epoch: None,
        vault_3_epoch: None,
        vault_4_epoch: None,
        max_envelope_ver: 0,
        pqc_xwing_active: false,
        federation_active: 0,
        federation_revoked: 0,
        profile_count,
        revoked_devices: 0,
        db_mode_0600,
    }
}

fn count_valid_isolated_profiles(state_dir: &Path, has_default_root: bool) -> usize {
    let mut count = usize::from(has_default_root);
    let profiles_dir = state_dir.join("profiles");
    let Ok(dir_meta) = fs::symlink_metadata(&profiles_dir) else {
        return count;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return count;
    }
    let Ok(entries) = fs::read_dir(&profiles_dir) else {
        return count;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name != "default" && srx_store::validate_profile_slug(&name).is_ok() {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Collects secret-free Sharbh Identity health metadata for `srx doctor --identity`.
pub fn collect_identity_doctor_summary(state_dir: &Path) -> DoctorIdentitySummary {
    let Ok(dir_meta) = fs::symlink_metadata(state_dir) else {
        return empty_identity_doctor_summary(None, 0);
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return empty_identity_doctor_summary(None, 0);
    }
    let db_path = state_dir.join("srx-identity.db");
    let Ok(db_meta) = fs::symlink_metadata(&db_path) else {
        return empty_identity_doctor_summary(
            None,
            count_valid_isolated_profiles(state_dir, false),
        );
    };
    if db_meta.file_type().is_symlink() || !db_meta.file_type().is_file() {
        return empty_identity_doctor_summary(
            Some(false),
            count_valid_isolated_profiles(state_dir, false),
        );
    }
    #[cfg(unix)]
    let db_mode_0600 = {
        use std::os::unix::fs::PermissionsExt;
        Some((db_meta.permissions().mode() & 0o777) == 0o600)
    };
    #[cfg(not(unix))]
    let db_mode_0600 = None;
    let Ok(store) = srx_store::IdentityStore::open(&db_path) else {
        return empty_identity_doctor_summary(
            db_mode_0600,
            count_valid_isolated_profiles(state_dir, false),
        );
    };
    let srx_id_present = store.root().ok().flatten().is_some();
    let profile_count = count_valid_isolated_profiles(state_dir, srx_id_present);
    let Ok(entries) = store.list_id_log() else {
        return empty_identity_doctor_summary(db_mode_0600, profile_count);
    };
    let Ok(dag) = srx_kernel::collab::merge_id_log_dag(&entries) else {
        return DoctorIdentitySummary {
            active: false,
            srx_id_present,
            id_log_entries: entries.len(),
            vault_0_epoch: None,
            vault_1_epoch: None,
            vault_2_epoch: None,
            vault_3_epoch: None,
            vault_4_epoch: None,
            max_envelope_ver: 0,
            pqc_xwing_active: false,
            federation_active: 0,
            federation_revoked: 0,
            profile_count,
            revoked_devices: 0,
            db_mode_0600,
        };
    };
    let revoked_devices = dag.revoked_nodes.len();
    let mut max_envelope_ver: u16 = 0;
    let mut read_vault = |vault: srx_proto::VaultId| -> Option<u64> {
        let row = store.vault_epoch(vault).ok().flatten()?;
        max_envelope_ver = max_envelope_ver.max(row.envelope_ver);
        Some(row.current_epoch)
    };
    let vault_0_epoch = read_vault(srx_proto::VaultId::AppearanceWallboard);
    let vault_1_epoch = read_vault(srx_proto::VaultId::Workspace);
    let vault_2_epoch = read_vault(srx_proto::VaultId::SecurityPolicy);
    let vault_3_epoch = read_vault(srx_proto::VaultId::Secrets);
    let vault_4_epoch = read_vault(srx_proto::VaultId::HistoryMemory);
    let pqc_xwing_active =
        srx_id_present && max_envelope_ver >= srx_proto::IDENTITY_ENVELOPE_VER_V2_XWING;
    let bindings = store.list_federated_bindings().unwrap_or_default();
    let federation_active = bindings.iter().filter(|b| !b.revoked).count();
    let federation_revoked = bindings.iter().filter(|b| b.revoked).count();
    DoctorIdentitySummary {
        active: srx_id_present,
        srx_id_present,
        id_log_entries: entries.len(),
        vault_0_epoch,
        vault_1_epoch,
        vault_2_epoch,
        vault_3_epoch,
        vault_4_epoch,
        max_envelope_ver,
        pqc_xwing_active,
        federation_active,
        federation_revoked,
        profile_count,
        revoked_devices,
        db_mode_0600,
    }
}

/// Agent execution posture reported by `srx doctor --assurance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AssuranceExecutionMode {
    NativeCedar,
    ByoProxyInjected,
    ByoOAuthEscrow,
    OsSandboxOnly,
}

/// Non-secret assurance posture summary printed by `srx doctor --assurance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorAssuranceSummary {
    pub execution_mode: AssuranceExecutionMode,
    pub active_control_mask: u8,
    pub liveness_cache_ok: bool,
    pub sandbox_backend: String,
    pub egress_enforcement: EgressEnforcement,
    pub can_enforce_airgap_alone: bool,
    pub landlock_abi: Option<u32>,
    pub landlock_degraded: bool,
    pub warnings: Vec<String>,
}

/// Collects preventive assurance posture metadata for `srx doctor --assurance`.
pub fn collect_assurance_doctor_summary(state_dir: &Path) -> DoctorAssuranceSummary {
    let report = run_doctor_probes();
    let execution_mode = if report.cedar_schema_valid {
        AssuranceExecutionMode::NativeCedar
    } else {
        AssuranceExecutionMode::OsSandboxOnly
    };
    let dup_ok =
        srx_policy::parse_json_no_duplicate_keys(br#"{"a":1,"a":2}"#, srx_policy::MAX_JSON_DEPTH)
            .is_err();
    let matcher = srx_policy::LinearSecretMatcher::default();
    let planted = format!("{}{}", "ghp_", "0123456789abcdef012345");
    let secret_ok = !matcher.find_matches(planted.as_bytes()).is_empty();
    let liveness_cache_ok = report.cedar_schema_valid && dup_ok && secret_ok;
    let landlock_degraded = report.landlock_abi.is_some_and(|abi| abi < 4);
    let mut warnings = Vec::new();
    if execution_mode != AssuranceExecutionMode::NativeCedar {
        warnings.push("execution mode degraded: run srx verify gate before merge".to_owned());
    }
    if landlock_degraded {
        warnings.push("Linux Landlock ABI < 4: network mediation degraded".to_owned());
    }
    if !liveness_cache_ok {
        warnings.push("detector liveness check failed: inspect runtime posture".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(state_dir)
        && meta.file_type().is_symlink()
    {
        warnings.push("state directory must not be a symlink".to_owned());
    }
    DoctorAssuranceSummary {
        execution_mode,
        active_control_mask: 0b1111_1111,
        liveness_cache_ok,
        sandbox_backend: report.backend_id,
        egress_enforcement: report.egress_enforcement,
        can_enforce_airgap_alone: report.can_enforce_airgap_alone,
        landlock_abi: report.landlock_abi,
        landlock_degraded,
        warnings,
    }
}

pub(crate) fn validate_out_path(path: &Path) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| "output path must be valid UTF-8".to_owned())?;
    if text.is_empty()
        || text.ends_with('/')
        || text.ends_with('\\')
        || text
            .chars()
            .any(|c| is_unsafe_path_char(c) || is_extra_invisible_path_char(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(
            "output path is empty, contains control or BiDi characters, or traverses '..'"
                .to_owned(),
        );
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("output path must name a regular file".to_owned());
    };
    if file_name.is_empty()
        || file_name.ends_with('.')
        || file_name.ends_with(' ')
        || is_windows_reserved_filename(file_name)
    {
        return Err("output path filename is invalid or reserved".to_owned());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("output parent directory unavailable: {e}"))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(
                "output parent directory must be a regular non-symlink directory".to_owned(),
            );
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("output path must not be a symlink or non-regular file".to_owned());
    }
    Ok(())
}

pub(crate) fn preflight_out_path(path: &Path, force: bool, label: &str) -> Result<(), String> {
    validate_out_path(path)?;
    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{label} already exists (pass --force to overwrite): {}",
            path.display()
        ));
    }
    Ok(())
}

fn write_file_nofollow(
    path: &Path,
    content: &[u8],
    force: bool,
    unix_mode: u32,
    label: &str,
) -> Result<(), String> {
    validate_out_path(path)?;
    let mut opts = OpenOptions::new();
    if force {
        opts.write(true).create(true).truncate(true);
    } else {
        opts.write(true).create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(unix_mode)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{label} already exists (pass --force to overwrite): {}",
                path.display()
            )
        } else {
            format!("failed to open {label}: {e}")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {label}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(unix_mode))
            .map_err(|e| format!("failed to set permissions on {label}: {e}"))?;
    }
    file.write_all(content)
        .map_err(|e| format!("failed to write {label}: {e}"))?;
    file.flush()
        .map_err(|e| format!("failed to flush {label}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync {label}: {e}"))?;
    Ok(())
}

pub(crate) fn write_bundle_nofollow(path: &Path, content: &[u8]) -> Result<(), String> {
    write_file_nofollow(path, content, true, 0o600, "diagnostic bundle")
}

pub(crate) fn write_secret_nofollow(
    path: &Path,
    content: &[u8],
    force: bool,
) -> Result<(), String> {
    write_file_nofollow(path, content, force, 0o600, "output key file")
}

pub(crate) fn write_public_nofollow(
    path: &Path,
    content: &[u8],
    force: bool,
) -> Result<(), String> {
    write_file_nofollow(path, content, force, 0o644, "output verifying key file")
}

/// Builds a redacted offline forensic JSON bundle for `srx diag incident <review_id>`.
pub fn collect_incident_bundle(
    state_dir: &Path,
    review_id: [u8; 16],
) -> Result<serde_json::Value, String> {
    use srx_policy::{LinearSecretMatcher, SecretMatcher};
    let dir_meta =
        fs::symlink_metadata(state_dir).map_err(|e| format!("stat state_dir failed: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err("state_dir must be a regular non-symlink directory".to_owned());
    }
    let kernel_path = state_dir.join("srx-kernel.db");
    // A read-only open needs no custody lock, which a running srxd holds (#2164).
    let kernel = srx_store::KernelStore::open_read_only(&kernel_path).map_err(|e| e.to_string())?;
    let row = kernel
        .get_review_unit_proof(&review_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "review_unit_proof not found".to_owned())?;
    let snap = kernel
        .get_effective_autoclear_state(&row.repo_id)
        .map_err(|e| e.to_string())?;
    let repro_rows: Vec<serde_json::Value> = kernel
        .list_incident_reproducers(Some(&row.repo_id), 20)
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "repro_id": uuid::Uuid::from_bytes(r.repro_id).to_string(),
                "trace_id": r.trace_id,
                "outcome": r.outcome.as_str(),
                "scrub_mode": r.scrub_mode.as_str(),
                "proof_decayed": r.proof_decayed,
                "divergence_span_key": r.divergence_span_key,
            })
        })
        .collect();
    drop(kernel);

    let review_uuid = uuid::Uuid::from_bytes(row.review_id);
    let review_uuid_str = review_uuid.to_string();
    let audit_path = state_dir.join("srx-audit.db");
    let (escape_faults, audit_chain_ok, audit_event, twin_audit_events) =
        match fs::symlink_metadata(&audit_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                let audit = AuditStore::open_read_only(&audit_path).map_err(|e| e.to_string())?;
                let faults = audit
                    .count_review_escape_faults(&format!("autoclear:{}", row.repo_id))
                    .map_err(|e| e.to_string())?;
                let chain_ok = audit.verify_all_chains().is_ok();
                let target_event_id = row.audit_event_id.map(uuid::Uuid::from_bytes);
                let recent = audit
                    .recent_events(srx_store::MAX_RECENT_AUDIT_EVENTS, None)
                    .unwrap_or_default();
                let matched = recent
                    .iter()
                    .rev()
                    .find(|ev| {
                        target_event_id.is_some_and(|id| ev.event_id == id)
                            || ev.payload_jcs.contains(&review_uuid_str)
                    })
                    .map(|ev| {
                        let mut hash_hex = String::with_capacity(64);
                        for b in &ev.row_hash.0 {
                            use std::fmt::Write as _;
                            let _ = write!(hash_hex, "{b:02x}");
                        }
                        serde_json::json!({
                            "seq": ev.seq,
                            "event_id": ev.event_id.to_string(),
                            "category": format!("{:?}", ev.category),
                            "actor": ev.actor,
                            "created_ns": ev.created_ns,
                            "row_hash_hex": hash_hex,
                            "payload_jcs": ev.payload_jcs,
                        })
                    });
                let twin_events: Vec<serde_json::Value> = recent
                    .into_iter()
                    .filter(|ev| ev.payload_jcs.contains(srx_kernel::TWIN_EXT_JCS_KEY))
                    .take(20)
                    .map(|ev| {
                        serde_json::json!({
                            "seq": ev.seq,
                            "event_id": ev.event_id.to_string(),
                            "created_ns": ev.created_ns,
                            "payload_jcs": ev.payload_jcs,
                        })
                    })
                    .collect();
                (
                    faults,
                    chain_ok,
                    matched.unwrap_or(serde_json::Value::Null),
                    twin_events,
                )
            }
            _ => (0, false, serde_json::Value::Null, Vec::new()),
        };

    let read_cas_or_evicted = |digest: &[u8; 32]| -> serde_json::Value {
        let mut digest_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(digest_hex, "{b:02x}");
        }
        let path = state_dir
            .join("review-cas")
            .join(format!("{digest_hex}.json"));
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return serde_json::json!({ "status": "CasEvicted", "digest": digest_hex });
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return serde_json::json!({ "status": "CasEvicted", "digest": digest_hex });
        }
        let Ok(bytes) = srx_sys::read_regular_file_capped(&path, 16 * 1024 * 1024, "review CAS")
        else {
            return serde_json::json!({ "status": "CasEvicted", "digest": digest_hex });
        };
        if *blake3::hash(&bytes).as_bytes() != *digest {
            return serde_json::json!({ "status": "IntegrityMismatch", "digest": digest_hex });
        }
        serde_json::from_slice(&bytes).unwrap_or_else(
            |_| serde_json::json!({ "status": "DecodeError", "digest": digest_hex }),
        )
    };

    let proof_bundle = read_cas_or_evicted(&row.proof_bundle_cas_blake3);
    let walkthrough = row
        .walkthrough_cas_blake3
        .as_ref()
        .map(read_cas_or_evicted)
        .unwrap_or(serde_json::Value::Null);
    let mut bundle_hex = String::with_capacity(64);
    for b in &row.proof_bundle_cas_blake3 {
        use std::fmt::Write as _;
        let _ = write!(bundle_hex, "{b:02x}");
    }
    let raw = serde_json::json!({
        "schema": "srx.diag.incident/v1",
        "review_id": uuid::Uuid::from_bytes(row.review_id).to_string(),
        "repo_id": row.repo_id,
        "obligation_kind": row.obligation_kind.as_str(),
        "tier": row.tier.as_str(),
        "trigger_sentence": row.trigger_sentence,
        "graph_completeness": row.graph_completeness.as_str(),
        "disposition": row.disposition,
        "disposition_reason": row.disposition_reason,
        "proof_bundle_blake3": bundle_hex,
        "proof_bundle": proof_bundle,
        "walkthrough": walkthrough,
        "autoclear": {
            "global_epoch": snap.global_epoch,
            "repo_epoch": snap.repo_epoch,
            "freeze_epoch": snap.freeze_epoch,
            "effective_frozen": snap.effective_frozen,
        },
        "systemic_fault_streak_open": escape_faults,
        "audit_chain_ok": audit_chain_ok,
        "audit_event": audit_event,
        "incident_reproducers": repro_rows,
        "srx_twin_v1_events": twin_audit_events,
    });
    let redacted = LinearSecretMatcher::default()
        .redact(&serde_json::to_string(&raw).map_err(|e| e.to_string())?)
        .0;
    serde_json::from_str(&redacted).map_err(|e| e.to_string())
}

/// Executes `srx diag bundle`.
pub fn cmd_diag(action: DiagAction) -> Result<(), String> {
    match action {
        DiagAction::Top { state_dir, json } => {
            #[cfg(unix)]
            let sd = validate_state_dir(state_dir)?;
            #[cfg(unix)]
            let (frozen, evictions, power_skips) = {
                let req = srx_proto::SpeculateDraftListReqV1 {
                    workspace_id: None,
                    current_head_oid: None,
                    limit: 1,
                };
                match crate::client::rpc_call_structured_with_ext_caps::<
                    _,
                    srx_proto::SpeculateDraftListRespV1,
                >(
                    &sd,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::CMD_SPECULATE_DRAFT_LIST,
                    &req,
                    &[srx_proto::EXT_CAP_SPECULATE_V1],
                ) {
                    Ok(resp) => (
                        resp.frozen,
                        resp.speculative_evictions_total,
                        resp.ac_power_skips_total,
                    ),
                    Err(_) => (false, 0, 0),
                }
            };
            #[cfg(not(unix))]
            let (frozen, evictions, power_skips) = {
                let _ = state_dir;
                (false, 0u64, 0u64)
            };
            #[cfg(unix)]
            let (checker_pruned, checker_quarantined) = {
                match crate::client::rpc_call_structured_with_ext_caps::<
                    _,
                    srx_proto::CheckerLibListRespV1,
                >(
                    &sd,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::CMD_CHECKER_LIB_LIST,
                    &srx_proto::CheckerLibListReqV1::default(),
                    &[srx_proto::EXT_CAP_CHECKER_LIB_V1],
                ) {
                    Ok(resp) => (resp.pruned_total, resp.quarantined_count),
                    Err(_) => (0, 0),
                }
            };
            #[cfg(not(unix))]
            let (checker_pruned, checker_quarantined) = (0u64, 0u64);
            #[cfg(unix)]
            let (delegated_frozen, delegated_envelope_denials_total) = {
                match crate::client::rpc_call_structured_with_ext_caps::<
                    _,
                    srx_proto::EnvelopeListRespV1,
                >(
                    &sd,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::CMD_DELEGATED_ENVELOPE_LIST,
                    &srx_proto::EnvelopeListReqV1::default(),
                    &[srx_proto::EXT_CAP_DELEGATED_POLICY_V1],
                ) {
                    Ok(resp) => (resp.frozen, resp.denials_total),
                    Err(_) => (false, 0),
                }
            };
            #[cfg(not(unix))]
            let (delegated_frozen, delegated_envelope_denials_total) = (false, 0u64);
            #[cfg(unix)]
            let (evolution_frozen, lora_adapters_total) = {
                match crate::client::rpc_call_structured_with_ext_caps::<
                    _,
                    srx_proto::LoraAdapterListRespV1,
                >(
                    &sd,
                    srx_proto::SocketPlane::Client,
                    srx_proto::rpc_kind::CMD_LORA_ADAPTER_LIST,
                    &srx_proto::LoraAdapterListReqV1::default(),
                    &[srx_proto::EXT_CAP_EVOLUTION_V1],
                ) {
                    Ok(resp) => (resp.frozen, resp.total_count),
                    Err(_) => (false, 0),
                }
            };
            #[cfg(not(unix))]
            let (evolution_frozen, lora_adapters_total) = (false, 0u64);
            let payload = serde_json::json!({
                "speculate_frozen": frozen,
                "speculative_evictions_total": evictions,
                "ac_power_skips_total": power_skips,
                "checker_pruned_total": checker_pruned,
                "checker_quarantined_count": checker_quarantined,
                "delegated_frozen": delegated_frozen,
                "delegated_envelope_denials_total": delegated_envelope_denials_total,
                "evolution_frozen": evolution_frozen,
                "lora_adapters_total": lora_adapters_total,
            });
            let human = format!(
                "speculate_frozen={frozen} speculative_evictions_total={evictions} ac_power_skips_total={power_skips} checker_pruned_total={checker_pruned} checker_quarantined_count={checker_quarantined} delegated_frozen={delegated_frozen} delegated_envelope_denials_total={delegated_envelope_denials_total} evolution_frozen={evolution_frozen} lora_adapters_total={lora_adapters_total}"
            );
            crate::print_or_json(&payload, json, &human)
        }
        DiagAction::Incident {
            review_id,
            state_dir,
            out,
        } => {
            let dir = validate_state_dir(state_dir)?;
            let id = crate::review::parse_hex_or_uuid_16(&review_id, "review_id")?;
            let bundle = collect_incident_bundle(&dir, id)?;
            let serialized = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                write_bundle_nofollow(&out_path, serialized.as_bytes())?;
            } else {
                println!("{serialized}");
            }
            Ok(())
        }
        DiagAction::Bundle {
            state_dir,
            out,
            inspect,
            via_daemon,
        } => {
            let dir = validate_state_dir(state_dir)?;
            let serialized = if via_daemon {
                let dto: srx_proto::DiagBundleDto = crate::client::rpc_call_empty(
                    &dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::CMD_DIAG_BUNDLE,
                )?;
                serde_json::to_string_pretty(&dto).map_err(|e| e.to_string())?
            } else {
                let doctor = run_doctor_probes();
                let mdm_jcs = FsMdmPolicyLoader::os_default()
                    .load_org_policy()
                    .map_err(|e| e.to_string())?;
                let org_mdm_active = mdm_jcs.is_some();
                let org_mdm_sha256 = mdm_jcs.as_deref().map(|s| sha256_hex_lower(s.as_bytes()));
                let axes = DefaultConfigResolver
                    .resolve(mdm_jcs.as_deref(), None, None, None, false)
                    .map_err(|e| e.to_string())?;
                let policy_bundle_sha256 = baseline_policy_bundle_sha256();
                let dir_present = check_optional_state_dir(&dir)?;
                let advisory_db_sha256 = if dir_present {
                    probe_advisory_db_sha256(&dir)?
                } else {
                    None
                };

                let mut audit_table_counts = BTreeMap::new();
                let mut audit_head_hashes = BTreeMap::new();
                let audit_db_path = dir.join("srx-audit.db");
                let (audit_db_present, audit_chain_ok) = match fs::symlink_metadata(&audit_db_path)
                {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                        let store = AuditStore::open_read_only(&audit_db_path)
                            .map_err(|e| e.to_string())?;
                        match store.verify_all_chains() {
                            Ok(chains) => {
                                for s in chains {
                                    audit_table_counts.insert(s.table, s.row_count);
                                    audit_head_hashes.insert(s.table, s.head_hash_hex);
                                }
                                (true, true)
                            }
                            Err(_) => (true, false),
                        }
                    }
                    Ok(_) => {
                        return Err("srx-audit.db must be a regular non-symlink file".to_owned());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => (false, false),
                    Err(err) => return Err(format!("audit database check failed: {err}")),
                };

                let bundle = DiagBundleV1 {
                    schema_version: DIAG_BUNDLE_SCHEMA_VERSION,
                    srx_version: env!("CARGO_PKG_VERSION").to_owned(),
                    os: std::env::consts::OS.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    autonomy_mode: axes.autonomy,
                    sandbox_tier: axes.sandbox,
                    egress_tier: axes.egress,
                    org_mdm_active,
                    org_mdm_sha256,
                    policy_bundle_sha256,
                    advisory_db_sha256,
                    audit_db_present,
                    audit_chain_ok,
                    audit_table_counts,
                    audit_head_hashes,
                    sandbox_backend: doctor.backend_id,
                    recommended_tier: doctor.recommended_tier,
                    egress_enforcement: doctor.egress_enforcement,
                    can_enforce_airgap_alone: doctor.can_enforce_airgap_alone,
                    same_uid_ptrace_isolated: doctor.same_uid_ptrace_isolated,
                    has_kvm: doctor.has_kvm,
                    landlock_abi: doctor.landlock_abi,
                    has_bwrap: doctor.has_bwrap,
                    has_seatbelt: doctor.has_seatbelt,
                    has_apple_container: doctor.has_apple_container,
                    windows_job_objects: doctor.windows_job_objects,
                    cedar_schema_valid: doctor.cedar_schema_valid,
                    kdf_min_memory_kib: doctor.kdf_min_memory_kib,
                };
                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
            };
            if let Some(ref out_path) = out {
                write_bundle_nofollow(out_path, serialized.as_bytes())?;
                if inspect {
                    println!("{serialized}");
                }
            } else {
                println!("{serialized}");
            }
            Ok(())
        }
        DiagAction::Bots { state_dir, json } => {
            let code = crate::bots::handle_bots_subcommand("diag", state_dir, json);
            if code == std::process::ExitCode::SUCCESS {
                Ok(())
            } else {
                Err("srx-bots diag failed".to_owned())
            }
        }
    }
}

#[cfg(test)]
mod assurance_tests {
    use super::*;

    #[test]
    fn doctor_assurance_json_reports_probe_fields() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("srx-doc-assure-{}", std::process::id()));
        let summary = collect_assurance_doctor_summary(&dir);
        let val = serde_json::to_value(&summary)?;
        assert_eq!(val["active_control_mask"], 0xff);
        assert_eq!(val["liveness_cache_ok"], true);
        assert!(val.get("execution_mode").is_some());
        assert!(val.get("sandbox_backend").is_some());
        assert!(val.get("egress_enforcement").is_some());
        assert!(val.get("can_enforce_airgap_alone").is_some());
        assert!(val.get("landlock_abi").is_some());
        Ok(())
    }
}

#[cfg(test)]
mod diag_hardening_tests {
    use super::*;

    #[test]
    fn graphics_doctor_summary_strips_ansi_invisible_and_redacts_home_safely() {
        assert_eq!(normalize_home_prefix("/"), None);
        assert_eq!(normalize_home_prefix("\\\\"), None);
        assert_eq!(normalize_home_prefix("C:\\"), None);
        assert_eq!(
            normalize_home_prefix("/Users/alice///"),
            Some("/Users/alice".to_owned())
        );
        assert_eq!(
            replace_ascii_case_insensitive("c:\\users\\alice\\repo", "C:\\Users\\Alice", "<HOME>"),
            "<HOME>\\repo"
        );
        let dirty = "\x1b[31merr\x1b[0m\u{202E} ghp_1234567890abcdef".to_owned()
            + &"x".repeat(MAX_DIAG_LINE_BYTES);
        let summary =
            collect_graphics_doctor_summary(Some(80), 90, Some("org_mdm"), false, Some(&dirty));
        let line = summary.morph_clamp.unwrap_or_default();
        assert!(!line.contains('\x1b'));
        assert!(!line.contains('\u{202E}'));
        assert!(!line.contains("ghp_1234567890abcdef"));
        assert!(line.len() <= MAX_DIAG_LINE_BYTES + 64);
        assert_eq!(summary.effective_chrome_opacity_pct, 90);
    }

    #[test]
    fn validate_out_path_rejects_trailing_sep_reserved_names_and_unicode_tags() {
        assert!(validate_out_path(Path::new("/tmp/out/")).is_err());
        assert!(validate_out_path(Path::new("/tmp/CON.json")).is_err());
        assert!(validate_out_path(Path::new("/tmp/NUL")).is_err());
        assert!(validate_out_path(Path::new("/tmp/out.")).is_err());
        assert!(validate_out_path(Path::new("/tmp/out ")).is_err());
        assert!(validate_out_path(Path::new("/tmp/a\u{E0001}b.json")).is_err());
        assert!(validate_out_path(Path::new("/tmp/a\u{2060}b.json")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn collect_identity_doctor_summary_refuses_symlinked_dir_and_db() {
        let base = std::env::temp_dir().join(format!("srx_diag_id_sym_{}", std::process::id()));
        let real_dir = base.join("real");
        let sym_dir = base.join("sym_dir");
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&real_dir);
        let target_file = real_dir.join("target.db");
        let _ = fs::write(&target_file, b"not-a-db");
        let _ = std::os::unix::fs::symlink(&real_dir, &sym_dir);
        let _ = std::os::unix::fs::symlink(&target_file, real_dir.join("srx-identity.db"));

        let sym_dir_res = collect_identity_doctor_summary(&sym_dir);
        assert!(!sym_dir_res.active);
        assert!(!sym_dir_res.srx_id_present);

        let sym_db_res = collect_identity_doctor_summary(&real_dir);
        assert!(!sym_db_res.active);
        assert_eq!(sym_db_res.db_mode_0600, Some(false));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_incident_bundle_redacts_secrets_and_marks_evicted_cas() {
        let dir = std::env::temp_dir().join(format!(
            "srx_diag_incident_{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        let kernel = srx_store::KernelStore::open(&dir.join("srx-kernel.db"))
            .unwrap_or_else(|e| panic!("open kernel: {e}"));
        let review_id = [0x44; 16];
        let unit = srx_proto::ReviewUnitSummary {
            review_id,
            task_id: [0x11; 16],
            change_id: "chg-inc".to_owned(),
            base_commit: [0x22; 32],
            intent_groups_cas_blake3: [0x33; 32],
            latest_receipt_blake3: None,
            conflict_state: srx_proto::ConflictState::Clean,
            graph_completeness: srx_proto::GraphCompleteness::Exact,
            updated_ns: 1_000,
        };
        assert!(kernel.upsert_review_unit(&unit, None).is_ok());
        let row = srx_store::ReviewUnitProofRow {
            review_id,
            repo_id: "sharbh".to_owned(),
            obligation_kind: srx_proto::ObligationKind::FormatOnly,
            tier: srx_proto::ReviewTier::AutoVerified,
            trigger_sentence: "token ghp_0123456789abcdefghijklmnopqrstuvwxyz".to_owned(),
            touches_protected_root: false,
            graph_completeness: srx_proto::GraphCompleteness::Exact,
            assertions_dropped: false,
            proof_bundle_cas_blake3: [0x55; 32],
            walkthrough_cas_blake3: None,
            policy_epoch: 1,
            disposition: None,
            disposition_reason: None,
            expires_ns: None,
            actor_id: None,
            audit_event_id: None,
            updated_ns: 1_000,
        };
        assert!(kernel.upsert_review_unit_proof(&row, None).is_ok());
        drop(kernel);

        let bundle = collect_incident_bundle(&dir, review_id)
            .unwrap_or_else(|e| panic!("collect_incident_bundle: {e}"));
        let rendered = serde_json::to_string(&bundle).unwrap_or_default();
        assert!(!rendered.contains("ghp_0123456789abcdefghijklmnopqrstuvwxyz"));
        assert_eq!(bundle["proof_bundle"]["status"], "CasEvicted");
        assert_eq!(bundle["audit_chain_ok"], false);
        assert!(bundle["audit_event"].is_null());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_incident_bundle_reads_while_the_daemon_holds_the_store() {
        // A running srxd holds the custody lock of the kernel store (#2164).
        let dir = std::env::temp_dir().join(format!(
            "srx_diag_incident_live_{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        // This writer stands in for the daemon and holds the lock for the read.
        let daemon = srx_store::KernelStore::open(&dir.join("srx-kernel.db"))
            .unwrap_or_else(|e| panic!("open kernel: {e}"));
        let review_id = [0x44; 16];
        let unit = srx_proto::ReviewUnitSummary {
            review_id,
            task_id: [0x11; 16],
            change_id: "chg-live".to_owned(),
            base_commit: [0x22; 32],
            intent_groups_cas_blake3: [0x33; 32],
            latest_receipt_blake3: None,
            conflict_state: srx_proto::ConflictState::Clean,
            graph_completeness: srx_proto::GraphCompleteness::Exact,
            updated_ns: 1_000,
        };
        assert!(daemon.upsert_review_unit(&unit, None).is_ok());
        let row = srx_store::ReviewUnitProofRow {
            review_id,
            repo_id: "sharbh".to_owned(),
            obligation_kind: srx_proto::ObligationKind::FormatOnly,
            tier: srx_proto::ReviewTier::AutoVerified,
            trigger_sentence: "format only".to_owned(),
            touches_protected_root: false,
            graph_completeness: srx_proto::GraphCompleteness::Exact,
            assertions_dropped: false,
            proof_bundle_cas_blake3: [0x55; 32],
            walkthrough_cas_blake3: None,
            policy_epoch: 1,
            disposition: None,
            disposition_reason: None,
            expires_ns: None,
            actor_id: None,
            audit_event_id: None,
            updated_ns: 1_000,
        };
        assert!(daemon.upsert_review_unit_proof(&row, None).is_ok());

        // The daemon writer stays open across the read on purpose.
        let bundle = collect_incident_bundle(&dir, review_id)
            .unwrap_or_else(|e| panic!("read while the daemon holds the store: {e}"));
        assert_eq!(bundle["schema"], "srx.diag.incident/v1");
        assert_eq!(
            bundle["review_id"],
            uuid::Uuid::from_bytes(review_id).to_string()
        );

        drop(daemon);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_incident_bundle_includes_audit_event_and_chain_ok() {
        let dir = std::env::temp_dir().join(format!(
            "srx_diag_incident_audit_{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        let review_id = [0x66; 16];
        let review_uuid = uuid::Uuid::from_bytes(review_id);
        let event_id = uuid::Uuid::now_v7();
        let audit = AuditStore::open(
            &dir.join("srx-audit.db"),
            srx_kernel::BreakerConfig::default(),
        )
        .unwrap_or_else(|e| panic!("open audit: {e}"));
        let payload = serde_json::json!({
            "review_id": review_uuid.to_string(),
            "action": "DecideReview",
            "secret": "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        })
        .to_string();
        let entry = srx_kernel::AuditOutboxEntry {
            outbox_seq: srx_kernel::OutboxSeq(1),
            event_id,
            category: srx_kernel::AuditCategory::PolicyDecision,
            actor: "sarvex".to_owned(),
            payload_jcs: payload,
            created_ns: 1_000,
        };
        assert!(audit.append_event_with_ext(&entry, "{}").is_ok());
        drop(audit);

        let kernel = srx_store::KernelStore::open(&dir.join("srx-kernel.db"))
            .unwrap_or_else(|e| panic!("open kernel: {e}"));
        let unit = srx_proto::ReviewUnitSummary {
            review_id,
            task_id: [0x11; 16],
            change_id: "chg-aud".to_owned(),
            base_commit: [0x22; 32],
            intent_groups_cas_blake3: [0x33; 32],
            latest_receipt_blake3: None,
            conflict_state: srx_proto::ConflictState::Clean,
            graph_completeness: srx_proto::GraphCompleteness::Exact,
            updated_ns: 1_000,
        };
        assert!(kernel.upsert_review_unit(&unit, None).is_ok());
        let row = srx_store::ReviewUnitProofRow {
            review_id,
            repo_id: "sharbh".to_owned(),
            obligation_kind: srx_proto::ObligationKind::DeterministicCheck,
            tier: srx_proto::ReviewTier::WalkthroughRequired,
            trigger_sentence: "Needs review.".to_owned(),
            touches_protected_root: false,
            graph_completeness: srx_proto::GraphCompleteness::Exact,
            assertions_dropped: false,
            proof_bundle_cas_blake3: [0x55; 32],
            walkthrough_cas_blake3: None,
            policy_epoch: 1,
            disposition: None,
            disposition_reason: None,
            expires_ns: None,
            actor_id: Some("sarvex".to_owned()),
            audit_event_id: Some(*event_id.as_bytes()),
            updated_ns: 1_000,
        };
        assert!(kernel.upsert_review_unit_proof(&row, None).is_ok());
        drop(kernel);

        let bundle = collect_incident_bundle(&dir, review_id)
            .unwrap_or_else(|e| panic!("collect_incident_bundle: {e}"));
        assert_eq!(bundle["audit_chain_ok"], true);
        assert_eq!(bundle["audit_event"]["event_id"], event_id.to_string());
        let rendered = serde_json::to_string(&bundle).unwrap_or_default();
        assert!(!rendered.contains("ghp_0123456789abcdefghijklmnopqrstuvwxyz"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diag_action_with_default_state_dir_respects_explicit_override() {
        let global = PathBuf::from("/global/state");
        let local = PathBuf::from("/local/state");
        let inherited = DiagAction::Top {
            state_dir: None,
            json: false,
        }
        .with_default_state_dir(Some(global.clone()));
        assert!(matches!(
            inherited,
            DiagAction::Top {
                state_dir: Some(ref p),
                ..
            } if p == &global
        ));
        let overridden = DiagAction::Top {
            state_dir: Some(local.clone()),
            json: false,
        }
        .with_default_state_dir(Some(global));
        assert!(matches!(
            overridden,
            DiagAction::Top {
                state_dir: Some(ref p),
                ..
            } if p == &local
        ));
    }
}
