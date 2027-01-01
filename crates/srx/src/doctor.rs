//! Metadata-only redacted diagnostic bundle generator (`srx doctor --bundle --redact`).

use crate::diag::validate_out_path;
use crate::plugin;
use clap::Args;
use serde::Serialize;
use srx_policy::sha256_hex_lower;
use srx_sandbox::run_doctor_probes;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Strict upper bound (`4 MiB`) for redacted doctor bundles (`ADR-0034`).
pub const MAX_DOCTOR_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// Schema identifier for redacted doctor bundles.
pub const DOCTOR_BUNDLE_SCHEMA: &str = "sharbh.doctor-bundle/v1";

/// CLI arguments for `srx doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub sarif: bool,
    #[arg(long)]
    pub verify_local: bool,
    #[arg(long)]
    pub airgap: bool,
    #[arg(long)]
    pub advisory: bool,
    #[arg(long)]
    pub identity: bool,
    #[arg(long)]
    pub assurance: bool,
    #[arg(long)]
    pub bots: bool,
    /// Probe installed protocol helpers, run 14 protocol checks, and report bin-locks.toml state.
    #[arg(long)]
    pub protocols: bool,
    /// Trigger a debounced host discovery rescan before printing diagnostics.
    #[arg(long)]
    pub rescan: bool,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Emit a `< 4 MiB` metadata-only diagnostic bundle (requires `--redact`).
    #[arg(long)]
    pub bundle: bool,
    /// Redact raw user paths and content; required with `--bundle`.
    #[arg(long)]
    pub redact: bool,
    /// Optional output path for `--bundle --redact` (symlink-safe, mode `0600`).
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Strictly metadata-only diagnostic payload (`sharbh.doctor-bundle/v1`).
///
/// Contains zero prompts, zero diffs, and zero raw user paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedDoctorBundle {
    pub schema: &'static str,
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub redacted: bool,
    pub generated_unix_secs: u64,
    pub probe_duration_ms: u64,
    pub sandbox_backend: String,
    pub can_enforce_airgap_alone: bool,
    pub cedar_schema_valid: bool,
    pub plugin_active_count: usize,
    pub state_dir_sha256: String,
    pub workspace_sha256: String,
    pub sandbox: String,
    pub secrets_vault: String,
    pub ui_renderer: String,
    pub sync_mode: srx_proto::SyncModeKind,
    pub certification: srx_sandbox::CertificationBadge,
    pub receipt_ids: Vec<String>,
    pub error_classes: Vec<String>,
}

/// Formats the four plain-English doctor status lines plus certification badge (`ADR-0040`).
pub fn format_plain_english_status(report: &srx_sandbox::DoctorReport) -> [String; 5] {
    [
        format!("  sandbox:            {}", report.sandbox),
        format!("  secrets_vault:      {}", report.secrets_vault),
        format!("  ui_renderer:        {}", report.ui_renderer),
        format!("  sync_mode:          {}", report.sync_mode.as_str()),
        format!("  certification:      {:?}", report.certification),
    ]
}

fn sanitize_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect()
}

fn write_bundle_nofollow_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    validate_out_path(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        opts.custom_flags(crate::audit::unix_o_nofollow());
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open bundle output file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = fs::Permissions::from_mode(0o600);
        let _ = file.set_permissions(perms);
    }
    file.write_all(bytes)
        .map_err(|e| format!("failed to write bundle output file: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync bundle output file: {e}"))?;
    Ok(())
}

/// Builds and emits a `< 4 MiB` metadata-only redacted diagnostic bundle.
pub fn cmd_doctor_bundle(
    args: &DoctorArgs,
    state_dir: &Path,
    safe_mode: bool,
) -> Result<(), String> {
    if !args.redact {
        return Err("--bundle requires --redact to enforce metadata-only output".to_owned());
    }
    let start = Instant::now();
    let report = run_doctor_probes();
    let plugin_summary = plugin::doctor_plugin_summary(state_dir, safe_mode);
    let probe_duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let generated_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let cwd_hash = std::env::current_dir()
        .map(|p| sha256_hex_lower(p.to_string_lossy().as_bytes()))
        .unwrap_or_else(|_| sha256_hex_lower(b"unavailable"));

    let mut receipt_ids = vec![
        "SRX-DOCTOR-SANDBOX".to_owned(),
        "SRX-DOCTOR-CEDAR".to_owned(),
    ];
    let mut error_classes = Vec::new();
    if !report.can_enforce_airgap_alone {
        receipt_ids.push("SRX-DOCTOR-AIRGAP".to_owned());
        error_classes.push("airgap_best_effort".to_owned());
    }
    if !report.cedar_schema_valid {
        error_classes.push("cedar_schema_invalid".to_owned());
    }
    if plugin_summary.cas_digests_invalid > 0 {
        receipt_ids.push("SRX-DOCTOR-PLUGIN-CAS".to_owned());
        error_classes.push("plugin_cas_invalid".to_owned());
    }

    let bundle = RedactedDoctorBundle {
        schema: DOCTOR_BUNDLE_SCHEMA,
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        redacted: true,
        generated_unix_secs,
        probe_duration_ms,
        sandbox_backend: sanitize_token(&report.backend_id),
        can_enforce_airgap_alone: report.can_enforce_airgap_alone,
        cedar_schema_valid: report.cedar_schema_valid,
        plugin_active_count: plugin_summary.active,
        state_dir_sha256: sha256_hex_lower(state_dir.to_string_lossy().as_bytes()),
        workspace_sha256: cwd_hash,
        sandbox: report.sandbox.clone(),
        secrets_vault: report.secrets_vault.clone(),
        ui_renderer: report.ui_renderer.clone(),
        sync_mode: report.sync_mode,
        certification: report.certification,
        receipt_ids,
        error_classes,
    };

    let serialized = serde_json::to_string_pretty(&bundle)
        .map_err(|e| format!("failed to serialize doctor bundle: {e}"))?;
    let bytes = serialized.as_bytes();
    if bytes.len() >= MAX_DOCTOR_BUNDLE_BYTES {
        return Err(format!(
            "redacted doctor bundle exceeded {MAX_DOCTOR_BUNDLE_BYTES} byte limit ({} bytes)",
            bytes.len()
        ));
    }

    if let Some(out_path) = &args.out {
        write_bundle_nofollow_0600(out_path, bytes)?;
        let digest = sha256_hex_lower(bytes);
        println!(
            "Wrote redacted doctor bundle ({} bytes, sha256={digest})",
            bytes.len()
        );
    } else {
        println!("{serialized}");
    }
    Ok(())
}
