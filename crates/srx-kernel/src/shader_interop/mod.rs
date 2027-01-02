//! Confined shader compiler interop, kill-switches, and crash boot sentinel (`ADR-0055`, `Gfx-M3`).

mod envelope;
mod runner;
mod sentinel;

use crate::dag::KernelError;
use crate::load_confined_user_shader;
use std::path::Path;

pub use envelope::{
    ShaderCostReceipt, ShaderPayloadKind, ValidatedShaderEnvelope,
    validate_sn_shader_envelope_json, validate_sn_shader_envelope_json_with_source_len,
};
pub use runner::run_confined_stdio_command;
pub use sentinel::{BootSentinelGuard, BootSentinelOutcome};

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
/// Maximum byte length permitted for one argument in [`run_confined_stdio_command`].
pub const MAX_CONFINED_ARG_BYTES: usize = 4_096;
/// Maximum number of entries permitted in an `sn-shader` envelope `uniforms` array.
pub const MAX_SN_SHADER_UNIFORMS: usize = 64;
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
/// Maximum UTF-8 byte length for a uniform `name` or `ty` field inside an `sn-shader` envelope.
pub const MAX_SN_SHADER_UNIFORM_STR_BYTES: usize = 64;

pub(super) const fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

pub(super) fn is_disallowed_path_char(c: char) -> bool {
    c.is_control() || crate::is_invisible_format(c) || is_variation_selector(c)
}

pub(super) fn sanitize_label(raw: &str, max_chars: usize) -> String {
    runner::strip_ansi_control_invisible(raw)
        .chars()
        .take(max_chars)
        .collect()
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
    envelope::validate_target_allowlist(target)?;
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
