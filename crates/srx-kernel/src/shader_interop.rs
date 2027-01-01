//! Confined shader compiler interop, kill-switches, and crash boot sentinel (`ADR-0055`, `Gfx-M3`).

use crate::dag::KernelError;
use crate::{MAX_USER_SHADER_BYTES, load_confined_user_shader};
use srx_policy::{
    LinearSecretMatcher, SecretMatcher, decode_base64_bounded, parse_json_no_duplicate_keys,
};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq as _;

/// Filename for the crash-detecting graphics boot sentinel inside a private state directory.
pub const BOOT_SENTINEL_FILENAME: &str = "graphics-boot-sentinel.v1";
/// Canonical schema identifier stored in `graphics-boot-sentinel.v1`.
pub const BOOT_SENTINEL_SCHEMA: &str = "graphics-boot-sentinel.v1";
/// Maximum accepted byte size for the boot sentinel file.
pub const MAX_BOOT_SENTINEL_BYTES: usize = 256;
/// Maximum accepted byte size for a compiled shader envelope JSON document (`80 KiB`).
pub const MAX_SN_SHADER_ENVELOPE_BYTES: usize = 80 * 1024;
/// Maximum accepted byte size for the compiled shader payload field (`64 KiB`).
pub const MAX_SN_SHADER_PAYLOAD_BYTES: usize = 65_536;
/// Maximum accepted JSON nesting depth for `sn-shader` envelopes (matching `pn-core`).
pub const MAX_SN_SHADER_JSON_DEPTH: usize = 16;
/// Maximum accepted stderr capture size from a confined shader compiler invocation (`8 KiB`).
pub const MAX_SN_SHADER_STDERR_BYTES: usize = 8 * 1024;
/// Maximum number of command arguments permitted in [`run_confined_stdio_command`].
pub const MAX_CONFINED_ARGS: usize = 32;
/// Default timeout for a confined shader compiler subprocess in milliseconds.
pub const DEFAULT_SN_SHADER_TIMEOUT_MS: u32 = 250;
/// Hard ceiling timeout for a confined shader compiler subprocess in milliseconds.
pub const MAX_SN_SHADER_TIMEOUT_MS: u32 = 5_000;
/// Required shader profile tier identifier for `Layer 0` background shaders.
pub const SN_SHADER_PROFILE_TIER: &str = "layer0_bg_v1";
/// Maximum weighted IR operation count admitted by the shader cost receipt.
pub const MAX_SN_SHADER_WEIGHTED_IR_OPS: u64 = 256;
/// Maximum uniform buffer size in bytes admitted by the shader cost receipt.
pub const MAX_SN_SHADER_UNIFORM_BYTES: u64 = 256;
/// Maximum local memory size in bytes admitted by the shader cost receipt.
pub const MAX_SN_SHADER_LOCAL_BYTES: u64 = 1_024;
/// Maximum loop trip count admitted by the shader cost receipt.
pub const MAX_SN_SHADER_MAX_LOOP_TRIP: u64 = 16;

const MAX_STDERR_MSG_CHARS: usize = 512;
const ALLOWED_SHADER_TARGETS: &[&str] = &["wgsl", "msl", "hlsl", "spv"];
const ALLOWED_ENVELOPE_KEYS: &[&str] = &[
    "schema_ver",
    "no_fast_math",
    "profile_tier",
    "source_blake3",
    "payload_blake3",
    "payload_utf8",
    "payload_b64",
    "cost_receipt",
    "compiler_ver",
    "target",
    "target_model",
    "uniforms",
];
const ALLOWED_RECEIPT_KEYS: &[&str] = &[
    "source_bytes",
    "weighted_ir_ops",
    "texture_samples",
    "uniform_bytes",
    "local_bytes",
    "max_loop_trip",
];

static TMP_SENTINEL_SEQ: AtomicU64 = AtomicU64::new(0);
static SECRET_MATCHER: OnceLock<LinearSecretMatcher> = OnceLock::new();

fn secret_matcher() -> &'static LinearSecretMatcher {
    SECRET_MATCHER.get_or_init(LinearSecretMatcher::new)
}

const fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn is_disallowed_path_char(c: char) -> bool {
    c.is_control() || crate::is_invisible_format(c) || is_variation_selector(c)
}

fn is_disallowed_shader_text_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || crate::is_invisible_format(c)
        || is_variation_selector(c)
}

fn is_disallowed_sentinel_char(c: char) -> bool {
    (c.is_control() && c != '\n') || crate::is_invisible_format(c) || is_variation_selector(c)
}

/// Graphics runtime kill-switches sourced from environment variables and CLI flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GraphicsKillSwitches {
    pub disable_shaders: bool,
    pub disable_hdr: bool,
    pub safe_graphics: bool,
}

impl GraphicsKillSwitches {
    /// Builds kill-switches from optional environment values and the `--safe-graphics` CLI flag.
    ///
    /// Treats `"1"` and ASCII case-insensitive `"true"` as enabled.
    pub fn from_env_and_cli(
        disable_shaders_env: Option<&str>,
        disable_hdr_env: Option<&str>,
        safe_graphics_cli: bool,
    ) -> Self {
        Self {
            disable_shaders: is_env_flag_enabled(disable_shaders_env),
            disable_hdr: is_env_flag_enabled(disable_hdr_env),
            safe_graphics: safe_graphics_cli,
        }
    }

    /// Reads `SRX_DISABLE_SHADERS` and `SRX_DISABLE_HDR` from the current process environment.
    pub fn from_process_env(safe_graphics_cli: bool) -> Self {
        let disable_shaders = std::env::var("SRX_DISABLE_SHADERS").ok();
        let disable_hdr = std::env::var("SRX_DISABLE_HDR").ok();
        Self::from_env_and_cli(
            disable_shaders.as_deref(),
            disable_hdr.as_deref(),
            safe_graphics_cli,
        )
    }
}

fn is_env_flag_enabled(value: Option<&str>) -> bool {
    let Some(raw) = value else {
        return false;
    };
    let trimmed = raw.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
}

/// Outcome returned when arming [`BootSentinelGuard`] during startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSentinelOutcome {
    /// Previous run exited cleanly or sentinel was absent; startup is now armed.
    Armed,
    /// Previous run crashed or sentinel was quarantined/corrupt; graphics fail closed.
    Quarantined,
}

/// Crash-detecting boot sentinel stored as an atomic `0600` non-symlink file.
pub struct BootSentinelGuard;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SentinelDiskState {
    Missing,
    Armed(u64),
    Disarmed,
    Quarantined(u64),
    Corrupt,
}

fn format_sentinel(status: &str, boot_seq: u64) -> Vec<u8> {
    format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus={status}\nboot_seq={boot_seq}\n").into_bytes()
}

fn parse_canonical_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse::<u64>().ok()
}

fn parse_sentinel_bytes(buf: &[u8]) -> SentinelDiskState {
    if buf.len() > MAX_BOOT_SENTINEL_BYTES {
        return SentinelDiskState::Corrupt;
    }
    let Ok(text) = std::str::from_utf8(buf) else {
        return SentinelDiskState::Corrupt;
    };
    if text.chars().any(is_disallowed_sentinel_char) {
        return SentinelDiskState::Corrupt;
    }
    let Some(body) = text.strip_suffix('\n') else {
        return SentinelDiskState::Corrupt;
    };
    let mut schema: Option<&str> = None;
    let mut status: Option<&str> = None;
    let mut boot_seq: Option<&str> = None;
    let mut line_count = 0usize;
    for line in body.split('\n') {
        line_count += 1;
        let Some((key, val)) = line.split_once('=') else {
            return SentinelDiskState::Corrupt;
        };
        if val.is_empty() {
            return SentinelDiskState::Corrupt;
        }
        match key {
            "schema" if schema.is_none() => schema = Some(val),
            "status" if status.is_none() => status = Some(val),
            "boot_seq" if boot_seq.is_none() => boot_seq = Some(val),
            _ => return SentinelDiskState::Corrupt,
        }
    }
    if line_count != 3 || schema != Some(BOOT_SENTINEL_SCHEMA) {
        return SentinelDiskState::Corrupt;
    }
    let (Some(status_val), Some(seq_raw)) = (status, boot_seq) else {
        return SentinelDiskState::Corrupt;
    };
    let Some(seq) = parse_canonical_u64(seq_raw) else {
        return SentinelDiskState::Corrupt;
    };
    match (status_val, seq) {
        ("disarmed", 0) => SentinelDiskState::Disarmed,
        ("armed", s) if s >= 1 => SentinelDiskState::Armed(s),
        ("quarantined", s) if s >= 1 => SentinelDiskState::Quarantined(s),
        _ => SentinelDiskState::Corrupt,
    }
}

impl BootSentinelGuard {
    /// Arms the sentinel before graphics initialization.
    ///
    /// Transitions missing or `status=disarmed` sentinels to `status=armed` with `boot_seq=1`.
    /// Transitions `armed`, `quarantined`, corrupt, or oversized files to `status=quarantined`
    /// and returns [`BootSentinelOutcome::Quarantined`].
    pub fn arm(state_dir: &Path) -> Result<BootSentinelOutcome, KernelError> {
        let dir = validate_state_dir(state_dir)?;
        let path = dir.join(BOOT_SENTINEL_FILENAME);
        match read_sentinel_state(&path)? {
            SentinelDiskState::Missing | SentinelDiskState::Disarmed => {
                write_sentinel_atomic_0600(&dir, &format_sentinel("armed", 1))?;
                Ok(BootSentinelOutcome::Armed)
            }
            SentinelDiskState::Armed(seq) | SentinelDiskState::Quarantined(seq) => {
                write_sentinel_atomic_0600(&dir, &format_sentinel("quarantined", seq))?;
                Ok(BootSentinelOutcome::Quarantined)
            }
            SentinelDiskState::Corrupt => {
                write_sentinel_atomic_0600(&dir, &format_sentinel("quarantined", 1))?;
                Ok(BootSentinelOutcome::Quarantined)
            }
        }
    }

    /// Disarms the sentinel after Frame 0 presentation or a clean `Dormant0Hz` exit.
    ///
    /// Leaves `status=quarantined` intact until [`Self::reset_quarantine`] runs.
    /// Latches corrupt sentinels to `status=quarantined` and returns an error.
    /// Refuses to silently disarm when the sentinel file is missing.
    pub fn disarm_frame0_or_clean_exit(state_dir: &Path) -> Result<(), KernelError> {
        let dir = validate_state_dir(state_dir)?;
        let path = dir.join(BOOT_SENTINEL_FILENAME);
        match read_sentinel_state(&path)? {
            SentinelDiskState::Quarantined(_) => Ok(()),
            SentinelDiskState::Corrupt => {
                write_sentinel_atomic_0600(&dir, &format_sentinel("quarantined", 1))?;
                Err(KernelError::PolicyDenied(
                    "graphics boot sentinel is corrupt; latched quarantined".to_owned(),
                ))
            }
            SentinelDiskState::Missing => Err(KernelError::PolicyDenied(
                "graphics boot sentinel is missing; cannot disarm without armed token".to_owned(),
            )),
            SentinelDiskState::Armed(_) | SentinelDiskState::Disarmed => {
                write_sentinel_atomic_0600(&dir, &format_sentinel("disarmed", 0))
            }
        }
    }

    /// Clears a quarantined sentinel after explicit user recovery.
    pub fn reset_quarantine(state_dir: &Path) -> Result<(), KernelError> {
        let dir = validate_state_dir(state_dir)?;
        let path = dir.join(BOOT_SENTINEL_FILENAME);
        let _ = read_sentinel_state(&path)?;
        write_sentinel_atomic_0600(&dir, &format_sentinel("disarmed", 0))
    }
}

#[cfg(target_os = "macos")]
fn is_macos_root_symlink(path: &Path) -> bool {
    let expected = match path.to_str() {
        Some("/tmp") => "private/tmp",
        Some("/var") => "private/var",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    let target_str = target.to_string_lossy();
    target_str == expected || target_str == format!("/{expected}")
}

#[cfg(not(target_os = "macos"))]
fn is_macos_root_symlink(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn normalize_macos_root_prefix(path: &Path) -> PathBuf {
    for (alias, real) in [
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias) {
            return Path::new(real).join(rest);
        }
    }
    path.to_path_buf()
}

#[cfg(not(target_os = "macos"))]
fn normalize_macos_root_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn is_forbidden_system_root(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some(
            "/" | "/tmp"
                | "/private"
                | "/private/tmp"
                | "/var"
                | "/private/var"
                | "/etc"
                | "/private/etc"
        )
    )
}

fn validate_path_syntax(path: &Path, label: &str) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be a non-empty absolute path"
        )));
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0') || raw.chars().any(is_disallowed_path_char) {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not contain NUL, control, or BiDi characters"
        )));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not contain parent or current-dir traversal"
        )));
    }
    Ok(())
}

fn validate_state_dir(state_dir: &Path) -> Result<PathBuf, KernelError> {
    validate_path_syntax(state_dir, "graphics state dir")?;
    srx_sys::validate_clean_dir_path(state_dir, "graphics state dir")
        .map_err(|e| KernelError::PolicyDenied(format!("invalid graphics state dir: {e}")))?;
    let normalized = normalize_macos_root_prefix(state_dir);
    if is_forbidden_system_root(&normalized) {
        return Err(KernelError::PolicyDenied(format!(
            "graphics state dir must be a leaf directory, not system root: {}",
            normalized.display()
        )));
    }
    for anc in normalized.ancestors() {
        if anc.as_os_str().is_empty() || is_macos_root_symlink(anc) {
            continue;
        }
        match std::fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(KernelError::PolicyDenied(format!(
                        "graphics state dir ancestor must be a regular directory: {}",
                        anc.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::PolicyDenied(format!(
                    "cannot stat graphics state dir ancestor: {e}"
                )));
            }
        }
    }
    let confined = srx_sys::ensure_private_dir(&normalized, "graphics state dir")
        .map_err(|e| KernelError::PolicyDenied(format!("graphics state dir denied: {e}")))?;
    Ok(confined.as_path().to_path_buf())
}

#[cfg(unix)]
fn verify_sentinel_metadata_unix(meta: &std::fs::Metadata, label: &str) -> Result<(), KernelError> {
    use std::os::unix::fs::MetadataExt;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be a regular file"
        )));
    }
    if meta.nlink() != 1 {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not have hard links (nlink={})",
            meta.nlink()
        )));
    }
    let euid = srx_sys::current_euid();
    if meta.uid() != euid {
        return Err(KernelError::PolicyDenied(format!(
            "{label} owner uid {} does not match euid {euid}",
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must not be group/other accessible (mode={:o})",
            meta.mode() & 0o777
        )));
    }
    Ok(())
}

fn read_sentinel_state(path: &Path) -> Result<SentinelDiskState, KernelError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SentinelDiskState::Missing);
        }
        Err(e) => {
            return Err(KernelError::PolicyDenied(format!(
                "cannot stat graphics boot sentinel: {e}"
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(KernelError::PolicyDenied(
            "graphics boot sentinel must not be a symlink".to_owned(),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(KernelError::PolicyDenied(
            "graphics boot sentinel must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    verify_sentinel_metadata_unix(&meta, "graphics boot sentinel")?;
    if meta.len() > MAX_BOOT_SENTINEL_BYTES as u64 {
        return Ok(SentinelDiskState::Corrupt);
    }
    let Some(file) = srx_sys::open_regular_read_nofollow_if_exists(path).map_err(|e| {
        KernelError::PolicyDenied(format!("cannot open graphics boot sentinel: {e}"))
    })?
    else {
        return Ok(SentinelDiskState::Missing);
    };
    let fmeta = file
        .metadata()
        .map_err(|e| KernelError::PolicyDenied(format!("cannot fstat boot sentinel: {e}")))?;
    if !fmeta.is_file() {
        return Err(KernelError::PolicyDenied(
            "graphics boot sentinel fd must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    verify_sentinel_metadata_unix(&fmeta, "graphics boot sentinel fd")?;
    if fmeta.len() > MAX_BOOT_SENTINEL_BYTES as u64 {
        return Ok(SentinelDiskState::Corrupt);
    }
    let mut buf = Vec::with_capacity(MAX_BOOT_SENTINEL_BYTES + 1);
    file.take((MAX_BOOT_SENTINEL_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| KernelError::PolicyDenied(format!("cannot read boot sentinel: {e}")))?;
    Ok(parse_sentinel_bytes(&buf))
}

fn write_sentinel_atomic_0600(state_dir: &Path, content: &[u8]) -> Result<(), KernelError> {
    let target = state_dir.join(BOOT_SENTINEL_FILENAME);
    if let Ok(meta) = std::fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(KernelError::PolicyDenied(
            "graphics boot sentinel must not be a symlink".to_owned(),
        ));
    }
    let seq = TMP_SENTINEL_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{BOOT_SENTINEL_FILENAME}.tmp.{}.{seq}", std::process::id());
    let tmp_path = state_dir.join(tmp_name);
    let mut file = srx_sys::open_new_private_file(&tmp_path, "graphics boot sentinel temp")
        .map_err(|e| KernelError::PolicyDenied(format!("cannot create boot sentinel temp: {e}")))?;
    if let Err(e) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = srx_sys::remove_regular_file_nofollow(&tmp_path, "graphics boot sentinel temp");
        return Err(KernelError::PolicyDenied(format!(
            "cannot write boot sentinel temp: {e}"
        )));
    }
    drop(file);
    if let Err(e) = srx_sys::rename_nofollow(&tmp_path, &target, "graphics boot sentinel") {
        let _ = srx_sys::remove_regular_file_nofollow(&tmp_path, "graphics boot sentinel temp");
        return Err(KernelError::PolicyDenied(format!(
            "cannot rename boot sentinel atomically: {e}"
        )));
    }
    srx_sys::sync_dir_nofollow(state_dir, "graphics state dir")
        .map_err(|e| KernelError::PolicyDenied(format!("cannot sync graphics state dir: {e}")))
}

/// Verified cost receipt embedded inside an `sn-shader` compilation envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShaderCostReceipt {
    pub source_bytes: u64,
    pub weighted_ir_ops: u64,
    pub texture_samples: u64,
    pub uniform_bytes: u64,
    pub local_bytes: u64,
    pub max_loop_trip: u64,
}

/// Encoding format of the compiled shader payload inside an `sn-shader` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaderPayloadKind {
    /// Text shader target (`wgsl`, `msl`, `hlsl`) encoded in `payload_utf8`.
    Utf8,
    /// Binary SPIR-V target (`spv`) encoded as canonical RFC 4648 base64 in `payload_b64`.
    Base64Spv,
}

/// Validated JSON envelope returned by an out-of-process `sn-shader` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedShaderEnvelope {
    pub schema_ver: u64,
    pub no_fast_math: bool,
    pub profile_tier: String,
    pub target: Option<String>,
    pub source_blake3: String,
    pub payload_blake3: String,
    pub payload_kind: ShaderPayloadKind,
    pub payload_bytes: Vec<u8>,
    pub cost_receipt: ShaderCostReceipt,
}

fn decode_lower_hex_32(hex: &str, label: &str) -> Result<[u8; 32], KernelError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be 64 lowercase ASCII hex characters"
        )));
    }
    let mut out = [0u8; 32];
    for (idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} contains non-lowercase-hex byte"
                )));
            }
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} contains non-lowercase-hex byte"
                )));
            }
        };
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn req_u64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u64, KernelError> {
    obj.get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| KernelError::PolicyDenied(format!("shader envelope missing u64 '{key}'")))
}

fn req_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str, KernelError> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| KernelError::PolicyDenied(format!("shader envelope missing string '{key}'")))
}

fn validate_allowed_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    label: &str,
) -> Result<(), KernelError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(KernelError::PolicyDenied(format!(
                "{label} contains unknown key '{key}'"
            )));
        }
    }
    Ok(())
}

fn validate_target_allowlist(target: &str) -> Result<(), KernelError> {
    if !ALLOWED_SHADER_TARGETS.contains(&target) {
        return Err(KernelError::PolicyDenied(format!(
            "unsupported shader target '{target}'; allowed: wgsl, msl, hlsl, spv"
        )));
    }
    Ok(())
}

/// Validates an `sn-shader` JSON envelope against schema, digest, and cost-receipt limits.
pub fn validate_sn_shader_envelope_json(
    json: &str,
    expected_source_blake3: &str,
) -> Result<ValidatedShaderEnvelope, KernelError> {
    validate_sn_shader_envelope_json_with_source_len(json, expected_source_blake3, None)
}

/// Validates an `sn-shader` JSON envelope and optionally cross-checks `cost_receipt.source_bytes`.
pub fn validate_sn_shader_envelope_json_with_source_len(
    json: &str,
    expected_source_blake3: &str,
    expected_source_len: Option<usize>,
) -> Result<ValidatedShaderEnvelope, KernelError> {
    if json.len() > MAX_SN_SHADER_ENVELOPE_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
        )));
    }
    let expected_bytes = decode_lower_hex_32(expected_source_blake3, "expected_source_blake3")?;
    let val = parse_json_no_duplicate_keys(json.as_bytes(), MAX_SN_SHADER_JSON_DEPTH)
        .map_err(|e| KernelError::PolicyDenied(format!("invalid shader envelope JSON: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| KernelError::PolicyDenied("shader envelope must be a JSON object".into()))?;
    validate_allowed_keys(obj, ALLOWED_ENVELOPE_KEYS, "shader envelope")?;

    let schema_ver = req_u64(obj, "schema_ver")?;
    if schema_ver != 1 {
        return Err(KernelError::PolicyDenied(format!(
            "unsupported shader envelope schema_ver: {schema_ver}"
        )));
    }
    let no_fast_math = obj
        .get("no_fast_math")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| KernelError::PolicyDenied("shader envelope missing no_fast_math".into()))?;
    if !no_fast_math {
        return Err(KernelError::PolicyDenied(
            "shader envelope must set no_fast_math=true".to_owned(),
        ));
    }
    let profile_tier = req_str(obj, "profile_tier")?;
    if profile_tier != SN_SHADER_PROFILE_TIER {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope profile_tier must be {SN_SHADER_PROFILE_TIER}"
        )));
    }
    let target = match obj.get("target") {
        Some(v) => {
            let t = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'target' must be a string".to_owned())
            })?;
            validate_target_allowlist(t)?;
            Some(t.to_owned())
        }
        None => None,
    };
    for opt_key in ["compiler_ver", "target_model"] {
        if let Some(v) = obj.get(opt_key) {
            let s = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied(format!("shader envelope '{opt_key}' must be a string"))
            })?;
            if s.chars().any(is_disallowed_path_char) {
                return Err(KernelError::PolicyDenied(format!(
                    "shader envelope '{opt_key}' contains disallowed control/BiDi character"
                )));
            }
        }
    }
    if let Some(v) = obj.get("uniforms")
        && !v.is_array()
    {
        return Err(KernelError::PolicyDenied(
            "shader envelope 'uniforms' must be an array".to_owned(),
        ));
    }

    let source_blake3 = req_str(obj, "source_blake3")?;
    let source_bytes_digest = decode_lower_hex_32(source_blake3, "source_blake3")?;
    if !bool::from(source_bytes_digest.ct_eq(&expected_bytes)) {
        return Err(KernelError::PolicyDenied(
            "shader envelope source_blake3 mismatch".to_owned(),
        ));
    }

    let payload_blake3 = req_str(obj, "payload_blake3")?;
    let expected_payload_digest = decode_lower_hex_32(payload_blake3, "payload_blake3")?;

    let (payload_kind, payload_bytes) =
        extract_and_validate_payload(obj, target.as_deref(), &expected_payload_digest)?;

    let receipt_obj = obj
        .get("cost_receipt")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            KernelError::PolicyDenied("shader envelope missing cost_receipt object".to_owned())
        })?;
    validate_allowed_keys(receipt_obj, ALLOWED_RECEIPT_KEYS, "shader cost_receipt")?;
    let cost_receipt = ShaderCostReceipt {
        source_bytes: req_u64(receipt_obj, "source_bytes")?,
        weighted_ir_ops: req_u64(receipt_obj, "weighted_ir_ops")?,
        texture_samples: req_u64(receipt_obj, "texture_samples")?,
        uniform_bytes: req_u64(receipt_obj, "uniform_bytes")?,
        local_bytes: req_u64(receipt_obj, "local_bytes")?,
        max_loop_trip: req_u64(receipt_obj, "max_loop_trip")?,
    };
    validate_cost_receipt(cost_receipt)?;
    if let Some(expected_len) = expected_source_len
        && cost_receipt.source_bytes != expected_len as u64
    {
        return Err(KernelError::PolicyDenied(format!(
            "shader cost_receipt source_bytes {} does not match input length {expected_len}",
            cost_receipt.source_bytes
        )));
    }

    Ok(ValidatedShaderEnvelope {
        schema_ver,
        no_fast_math,
        profile_tier: profile_tier.to_owned(),
        target,
        source_blake3: source_blake3.to_owned(),
        payload_blake3: payload_blake3.to_owned(),
        payload_kind,
        payload_bytes,
        cost_receipt,
    })
}

fn extract_and_validate_payload(
    obj: &serde_json::Map<String, serde_json::Value>,
    target: Option<&str>,
    expected_payload_digest: &[u8; 32],
) -> Result<(ShaderPayloadKind, Vec<u8>), KernelError> {
    let utf8_field = obj.get("payload_utf8");
    let b64_field = obj.get("payload_b64");
    let (kind, bytes) = match (utf8_field, b64_field) {
        (Some(v), None) => {
            if target == Some("spv") {
                return Err(KernelError::PolicyDenied(
                    "spv shader envelope must use payload_b64, not payload_utf8".to_owned(),
                ));
            }
            let text = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'payload_utf8' must be a string".into())
            })?;
            if text.len() > MAX_SN_SHADER_PAYLOAD_BYTES {
                return Err(KernelError::PolicyDenied(format!(
                    "shader envelope payload_utf8 exceeds {MAX_SN_SHADER_PAYLOAD_BYTES} byte limit"
                )));
            }
            if text.chars().any(is_disallowed_shader_text_char) {
                return Err(KernelError::PolicyDenied(
                    "shader envelope payload_utf8 contains disallowed control/BiDi character"
                        .to_owned(),
                ));
            }
            (ShaderPayloadKind::Utf8, text.as_bytes().to_vec())
        }
        (None, Some(v)) => {
            if let Some(t) = target
                && t != "spv"
            {
                return Err(KernelError::PolicyDenied(format!(
                    "target '{t}' shader envelope must use payload_utf8, not payload_b64"
                )));
            }
            let b64 = v.as_str().ok_or_else(|| {
                KernelError::PolicyDenied("shader envelope 'payload_b64' must be a string".into())
            })?;
            let decoded = decode_base64_bounded(b64, MAX_SN_SHADER_PAYLOAD_BYTES).map_err(|e| {
                KernelError::PolicyDenied(format!("invalid shader payload_b64: {e}"))
            })?;
            (ShaderPayloadKind::Base64Spv, decoded)
        }
        (Some(_), Some(_)) => {
            return Err(KernelError::PolicyDenied(
                "shader envelope must not contain both payload_utf8 and payload_b64".to_owned(),
            ));
        }
        (None, None) => {
            return Err(KernelError::PolicyDenied(
                "shader envelope missing payload_utf8 or payload_b64".to_owned(),
            ));
        }
    };
    let actual_digest = blake3::hash(&bytes);
    if !bool::from(actual_digest.as_bytes().ct_eq(expected_payload_digest)) {
        return Err(KernelError::PolicyDenied(
            "shader envelope payload_blake3 mismatch".to_owned(),
        ));
    }
    Ok((kind, bytes))
}

fn validate_cost_receipt(receipt: ShaderCostReceipt) -> Result<(), KernelError> {
    if receipt.source_bytes > MAX_USER_SHADER_BYTES as u64 {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt source_bytes exceeds 16384".to_owned(),
        ));
    }
    if receipt.weighted_ir_ops > MAX_SN_SHADER_WEIGHTED_IR_OPS {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt weighted_ir_ops exceeds 256".to_owned(),
        ));
    }
    if receipt.texture_samples != 0 {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt texture_samples must equal 0".to_owned(),
        ));
    }
    if receipt.uniform_bytes > MAX_SN_SHADER_UNIFORM_BYTES {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt uniform_bytes exceeds 256".to_owned(),
        ));
    }
    if receipt.local_bytes > MAX_SN_SHADER_LOCAL_BYTES {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt local_bytes exceeds 1024".to_owned(),
        ));
    }
    if receipt.max_loop_trip > MAX_SN_SHADER_MAX_LOOP_TRIP {
        return Err(KernelError::PolicyDenied(
            "shader cost_receipt max_loop_trip exceeds 16".to_owned(),
        ));
    }
    Ok(())
}

fn validate_executable_bin(bin: &Path) -> Result<(), KernelError> {
    validate_path_syntax(bin, "confined command binary")?;
    for anc in bin.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || is_macos_root_symlink(anc) {
            continue;
        }
        let anc_meta = std::fs::symlink_metadata(anc).map_err(|e| {
            KernelError::PolicyDenied(format!(
                "cannot stat confined command binary ancestor {}: {e}",
                anc.display()
            ))
        })?;
        if anc_meta.file_type().is_symlink() || !anc_meta.file_type().is_dir() {
            return Err(KernelError::PolicyDenied(format!(
                "confined command binary ancestor must be a non-symlink directory: {}",
                anc.display()
            )));
        }
    }
    let meta = std::fs::symlink_metadata(bin).map_err(|e| {
        KernelError::PolicyDenied(format!("cannot stat confined command binary: {e}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(KernelError::PolicyDenied(
            "confined command binary must not be a symlink".to_owned(),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(KernelError::PolicyDenied(
            "confined command binary must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode();
        if (mode & 0o111) == 0 {
            return Err(KernelError::PolicyDenied(
                "confined command binary must be executable".to_owned(),
            ));
        }
        if (mode & 0o022) != 0 {
            return Err(KernelError::PolicyDenied(format!(
                "confined command binary must not be group/other writable (mode={:o})",
                mode & 0o777
            )));
        }
        let euid = srx_sys::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(KernelError::PolicyDenied(format!(
                "confined command binary owner uid {} must match euid {euid} or root",
                meta.uid()
            )));
        }
    }
    Ok(())
}

fn read_bounded_pipe<R: Read>(
    mut reader: R,
    cap: usize,
    overflow_flag: Option<Arc<AtomicBool>>,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut overflow = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                if n > remaining {
                    out.extend_from_slice(&chunk[..remaining]);
                    overflow = true;
                    if let Some(flag) = &overflow_flag {
                        flag.store(true, Ordering::Release);
                    }
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, overflow)
}

fn strip_ansi_control_invisible(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                Some(nc) if ('@'..='_').contains(&nc) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c.is_control()
            || ('\u{0080}'..='\u{009F}').contains(&c)
            || crate::is_invisible_format(c)
            || is_variation_selector(c)
        {
            continue;
        }
        out.push(c);
    }
    out
}

fn scrub_stderr_message(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let matcher = secret_matcher();
    // Redact both stripped-first (catches split secrets like `sk-\x08proj-...` without
    // truncating at the embedded control byte) and raw (catches delimiter-dependent rules).
    let stripped = strip_ansi_control_invisible(&text);
    let (stripped_redacted, stripped_hits) = matcher.redact(&stripped);
    let (raw_redacted, raw_hits) = matcher.redact(&text);
    let chosen = if raw_hits > stripped_hits {
        let re_stripped = strip_ansi_control_invisible(&raw_redacted);
        matcher.redact(&re_stripped).0
    } else {
        matcher
            .redact(&strip_ansi_control_invisible(&stripped_redacted))
            .0
    };
    strip_ansi_control_invisible(&chosen)
        .chars()
        .take(MAX_STDERR_MSG_CHARS)
        .collect()
}

fn terminate_and_join(
    child: &mut Child,
    writer_handle: Option<JoinHandle<()>>,
    stdout_handle: Option<JoinHandle<(Vec<u8>, bool)>>,
    stderr_handle: Option<JoinHandle<(Vec<u8>, bool)>>,
) {
    let _ = child.kill();
    let _ = child.wait();
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
}

/// Runs an external executable with cleared environment, bounded stdio pipes, and a hard timeout.
pub fn run_confined_stdio_command(
    bin: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    timeout_ms: u32,
) -> Result<Vec<u8>, KernelError> {
    if args.len() > MAX_CONFINED_ARGS {
        return Err(KernelError::PolicyDenied(format!(
            "confined command argument count {} exceeds {MAX_CONFINED_ARGS}",
            args.len()
        )));
    }
    if stdin_bytes.len() > MAX_USER_SHADER_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "confined command stdin length {} exceeds {MAX_USER_SHADER_BYTES}",
            stdin_bytes.len()
        )));
    }
    validate_executable_bin(bin)?;
    for arg in args {
        if arg.contains('\0') {
            return Err(KernelError::PolicyDenied(
                "confined command argument must not contain NUL".to_owned(),
            ));
        }
    }
    let effective_ms = if timeout_ms == 0 {
        DEFAULT_SN_SHADER_TIMEOUT_MS
    } else {
        timeout_ms.min(MAX_SN_SHADER_TIMEOUT_MS)
    };
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| KernelError::PolicyDenied(format!("failed to spawn confined command: {e}")))?;

    let stdout_overflow_flag = Arc::new(AtomicBool::new(false));
    let writer_handle = child.stdin.take().map(|mut stdin| {
        let payload = stdin_bytes.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        })
    });
    let stdout_handle = child.stdout.take().map(|stdout| {
        let flag = Arc::clone(&stdout_overflow_flag);
        std::thread::spawn(move || {
            read_bounded_pipe(stdout, MAX_SN_SHADER_ENVELOPE_BYTES, Some(flag))
        })
    });
    let stderr_handle = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || read_bounded_pipe(stderr, MAX_SN_SHADER_STDERR_BYTES, None))
    });

    let deadline = Instant::now() + Duration::from_millis(u64::from(effective_ms));
    let status = loop {
        if stdout_overflow_flag.load(Ordering::Acquire) {
            terminate_and_join(&mut child, writer_handle, stdout_handle, stderr_handle);
            return Err(KernelError::PolicyDenied(format!(
                "confined command stdout exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
            )));
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_and_join(&mut child, writer_handle, stdout_handle, stderr_handle);
                    return Err(KernelError::PolicyDenied("sn-shader timeout".to_owned()));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                terminate_and_join(&mut child, writer_handle, stdout_handle, stderr_handle);
                return Err(KernelError::PolicyDenied(format!(
                    "confined command wait failed: {e}"
                )));
            }
        }
    };

    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    let (stdout_bytes, stdout_overflow) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (Vec::new(), false));
    let (stderr_bytes, _) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (Vec::new(), false));

    // Check overflow before exit status so SIGPIPE from dropping the pipe never masks it.
    if stdout_overflow || stdout_overflow_flag.load(Ordering::Acquire) {
        return Err(KernelError::PolicyDenied(format!(
            "confined command stdout exceeds {MAX_SN_SHADER_ENVELOPE_BYTES} byte limit"
        )));
    }
    if !status.success() {
        let safe_err = scrub_stderr_message(&stderr_bytes);
        return Err(KernelError::PolicyDenied(format!(
            "confined command exited with {status}: {safe_err}"
        )));
    }
    Ok(stdout_bytes)
}

/// Loads a confined user shader, compiles it via `sn_shader_bin`, and validates the envelope.
pub fn compile_confined_user_shader_stdio(
    xdg_config_home: &Path,
    candidate: &Path,
    expected_blake3: &str,
    repo_roots: &[&Path],
    sn_shader_bin: &Path,
    target: &str,
    timeout_ms: u32,
) -> Result<ValidatedShaderEnvelope, KernelError> {
    validate_target_allowlist(target)?;
    let effective_ms = if timeout_ms == 0 {
        DEFAULT_SN_SHADER_TIMEOUT_MS
    } else {
        timeout_ms.min(MAX_SN_SHADER_TIMEOUT_MS)
    };
    let timeout_str = effective_ms.to_string();
    let source =
        load_confined_user_shader(xdg_config_home, candidate, expected_blake3, repo_roots)?;
    let stdout = run_confined_stdio_command(
        sn_shader_bin,
        &[
            "--stdio",
            "--target",
            target,
            "--profile",
            SN_SHADER_PROFILE_TIER,
            "--format",
            "json",
            "--timeout-ms",
            &timeout_str,
        ],
        &source,
        effective_ms,
    )?;
    let json = String::from_utf8(stdout).map_err(|_| {
        KernelError::PolicyDenied("shader compiler stdout must be valid UTF-8".to_owned())
    })?;
    let envelope = validate_sn_shader_envelope_json_with_source_len(
        &json,
        expected_blake3,
        Some(source.len()),
    )?;
    if let Some(env_target) = &envelope.target
        && env_target != target
    {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope target '{env_target}' does not match requested target '{target}'"
        )));
    }
    let expected_kind = if target == "spv" {
        ShaderPayloadKind::Base64Spv
    } else {
        ShaderPayloadKind::Utf8
    };
    if envelope.payload_kind != expected_kind {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope payload encoding does not match requested target '{target}'"
        )));
    }
    Ok(envelope)
}
