//! Zero-dependency Checkpoint `0C` `N-1` bootstrap verifier launcher and state manager.

use crate::worktree::is_bidi_override;
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static NEXT_BOOTSTRAP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum size of `bootstrap-state.toml` (`16 KiB`).
pub const MAX_BOOTSTRAP_STATE_BYTES: u64 = 16 * 1024;
/// Maximum size of `bootstrap-manifest.dsse.json` (`2 MiB`).
pub const MAX_BOOTSTRAP_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum size of one verifier binary (`256 MiB`).
pub const MAX_BOOTSTRAP_BINARY_BYTES: u64 = 256 * 1024 * 1024;
/// Closed allowlist of binaries sealed in `n-minus-1/` and `n-minus-2/`.
pub const BOOTSTRAP_BINARIES: &[&str] = &["srx-xtask", "srx-verify", "srx-flow"];

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

const VERIFY_BIN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_VERIFY_OUT_BYTES: usize = 512 * 1024;

/// Allowlisted host environment variables forwarded to scrubbed candidate/verifier children.
pub const SCRUBBED_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "CARGO_HOME",
    "CARGO_INCREMENTAL",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
    "TMPDIR",
    "SRX_BOOTSTRAP_HOME",
    #[cfg(windows)]
    "SYSTEMROOT",
    #[cfg(windows)]
    "COMSPEC",
    #[cfg(windows)]
    "USERPROFILE",
    #[cfg(windows)]
    "PATHEXT",
    #[cfg(windows)]
    "TEMP",
    #[cfg(windows)]
    "TMP",
    #[cfg(windows)]
    "LOCALAPPDATA",
];

fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "GIT_CONFIG_PARAMETERS"
            | "GIT_CONFIG_COUNT"
            | "GIT_DIR"
            | "GIT_WORK_TREE"
            | "GIT_EXEC_PATH"
            | "SSH_AUTH_SOCK"
    ) || upper.starts_with("DYLD_")
        || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
        || (upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUNNER"))
        || upper.ends_with("_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_hex_64(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || is_bidi_override(c)
        || matches!(
            c,
            '\u{180E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

/// Exact zero-dependency mirror of `crates/srx-policy/src/paths.rs::is_bootstrap_protected_path`.
pub fn is_bootstrap_protected_path(rel_path: &str) -> bool {
    if rel_path.chars().any(is_invisible_or_control) || rel_path.trim() != rel_path {
        return true;
    }
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
    {
        return true;
    }
    let mut normalized = rel_path;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    if normalized.is_empty() {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.ends_with('.') || s.ends_with(' '))
    {
        return true;
    }
    let first = segments[0];
    let last = segments[segments.len() - 1];
    if first == "plan"
        || segments.iter().any(|seg| {
            matches!(
                *seg,
                ".srx"
                    | ".cargo"
                    | ".git"
                    | ".githooks"
                    | ".agents"
                    | ".claude"
                    | ".codex"
                    | ".cursor"
                    | ".gemini"
                    | ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".kube"
                    | ".vscode"
                    | ".devcontainer"
            )
        })
    {
        return true;
    }
    if segments.len() >= 2
        && first == ".github"
        && matches!(
            segments[1],
            "workflows" | "actions" | "codeowners" | "dependabot.yml" | "dependabot.yaml"
        )
    {
        return true;
    }
    if last.starts_with("rust-toolchain") || last == ".env" || last.starts_with(".env.") {
        return true;
    }
    if segments.len() == 1 && last == "plugin.toml" {
        return true;
    }
    if matches!(
        last,
        "cargo.toml"
            | "cargo.lock"
            | "ddl.rs"
            | "deny.toml"
            | "build.rs"
            | "package.json"
            | "pnpm-workspace.yaml"
            | "pyproject.toml"
            | "setup.py"
            | "makefile"
            | "justfile"
            | "cmakelists.txt"
            | ".envrc"
            | ".npmrc"
            | ".netrc"
            | ".pypirc"
            | ".yarnrc"
            | ".yarnrc.yml"
            | ".pip.conf"
            | "dockerfile"
            | "containerfile"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | "design.md"
            | "skill.md"
            | "codeowners"
            | ".mcp.json"
    ) {
        return true;
    }
    if segments
        .iter()
        .any(|seg| matches!(*seg, "migrations" | "auth"))
    {
        return true;
    }
    if segments.len() >= 2 {
        const BOOTSTRAP_TOOLS: &[&str] = &["srx-xtask", "srx-flow", "srx-docgen", "srx-pqc-sys"];
        const PROTECTED_CRATES: &[&str] = &[
            "srx-policy",
            "srx-sandbox",
            "srx-sandbox-sys",
            "srx-proto",
            "srx-proto-sys",
            "srx-store",
            "srx-vcs",
            "srxd",
            "srx-verify",
            "srx-oracle",
            "srx-kernel",
            "srx-sys",
            "srx-web",
            "srx",
            "srx-agent",
            "srx-llm",
            "srx-wasm",
        ];
        if (segments[0] == "tools" && BOOTSTRAP_TOOLS.contains(&segments[1]))
            || (segments[0] == "crates" && PROTECTED_CRATES.contains(&segments[1]))
        {
            return true;
        }
    }
    false
}

/// Monotonic anti-rollback anchor stored in `$SRX_BOOTSTRAP_HOME/bootstrap-state.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapState {
    pub schema_version: u32,
    pub min_generation: u64,
    pub active_manifest_sha256: String,
    pub srx_xtask_sha256: String,
    pub srx_verify_sha256: String,
    pub srx_flow_sha256: String,
    pub trust_root_version: u64,
    pub last_verified_utc_secs: i64,
    pub frozen: bool,
}

impl BootstrapState {
    /// Returns the pinned lowercase SHA-256 digest for a binary in [`BOOTSTRAP_BINARIES`].
    pub fn expected_binary_sha256(&self, name: &str) -> Option<&str> {
        match name {
            "srx-xtask" => Some(&self.srx_xtask_sha256),
            "srx-verify" => Some(&self.srx_verify_sha256),
            "srx-flow" => Some(&self.srx_flow_sha256),
            _ => None,
        }
    }
}

fn parse_quoted_hex_64(key: &str, val: &str) -> Result<String, String> {
    let inner = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("{key} must be a quoted string"))?;
    if !is_hex_64(inner) {
        return Err(format!("{key} must be 64 hex chars"));
    }
    Ok(inner.to_ascii_lowercase())
}

/// Parses `bootstrap-state.toml` strictly (rejecting unknown keys, duplicates, and >16 KiB).
pub fn parse_bootstrap_state_toml(raw: &str) -> Result<BootstrapState, String> {
    if raw.len() as u64 > MAX_BOOTSTRAP_STATE_BYTES {
        return Err(format!(
            "bootstrap-state.toml exceeds {MAX_BOOTSTRAP_STATE_BYTES} bytes"
        ));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut schema_version: Option<u32> = None;
    let mut min_generation: Option<u64> = None;
    let mut active_manifest_sha256: Option<String> = None;
    let mut srx_xtask_sha256: Option<String> = None;
    let mut srx_verify_sha256: Option<String> = None;
    let mut srx_flow_sha256: Option<String> = None;
    let mut trust_root_version: Option<u64> = None;
    let mut last_verified_utc_secs: Option<i64> = None;
    let mut frozen: Option<bool> = None;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key_raw, val_raw) = trimmed
            .split_once('=')
            .ok_or_else(|| format!("invalid bootstrap-state.toml line {}", idx + 1))?;
        let key = key_raw.trim();
        let val = val_raw.trim();
        if !seen.insert(key) {
            return Err(format!("duplicate key '{key}' in bootstrap-state.toml"));
        }
        match key {
            "schema_version" => {
                schema_version = Some(
                    val.parse::<u32>()
                        .map_err(|e| format!("invalid schema_version: {e}"))?,
                );
            }
            "min_generation" => {
                min_generation = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid min_generation: {e}"))?,
                );
            }
            "active_manifest_sha256" => {
                active_manifest_sha256 = Some(parse_quoted_hex_64(key, val)?);
            }
            "srx_xtask_sha256" => {
                srx_xtask_sha256 = Some(parse_quoted_hex_64(key, val)?);
            }
            "srx_verify_sha256" => {
                srx_verify_sha256 = Some(parse_quoted_hex_64(key, val)?);
            }
            "srx_flow_sha256" => {
                srx_flow_sha256 = Some(parse_quoted_hex_64(key, val)?);
            }
            "trust_root_version" => {
                trust_root_version = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid trust_root_version: {e}"))?,
                );
            }
            "last_verified_utc_secs" => {
                last_verified_utc_secs = Some(
                    val.parse::<i64>()
                        .map_err(|e| format!("invalid last_verified_utc_secs: {e}"))?,
                );
            }
            "frozen" => {
                frozen = match val {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => return Err("frozen must be true or false".to_owned()),
                };
            }
            other => {
                return Err(format!("unknown key '{other}' in bootstrap-state.toml"));
            }
        }
    }

    let sv = schema_version.ok_or_else(|| "missing schema_version".to_owned())?;
    if sv != 1 {
        return Err(format!("unsupported bootstrap-state schema_version {sv}"));
    }
    let state = BootstrapState {
        schema_version: sv,
        min_generation: min_generation.ok_or_else(|| "missing min_generation".to_owned())?,
        active_manifest_sha256: active_manifest_sha256
            .ok_or_else(|| "missing active_manifest_sha256".to_owned())?,
        srx_xtask_sha256: srx_xtask_sha256.ok_or_else(|| "missing srx_xtask_sha256".to_owned())?,
        srx_verify_sha256: srx_verify_sha256
            .ok_or_else(|| "missing srx_verify_sha256".to_owned())?,
        srx_flow_sha256: srx_flow_sha256.ok_or_else(|| "missing srx_flow_sha256".to_owned())?,
        trust_root_version: trust_root_version
            .ok_or_else(|| "missing trust_root_version".to_owned())?,
        last_verified_utc_secs: last_verified_utc_secs
            .ok_or_else(|| "missing last_verified_utc_secs".to_owned())?,
        frozen: frozen.ok_or_else(|| "missing frozen".to_owned())?,
    };
    Ok(state)
}

/// Renders [`BootstrapState`] in canonical `bootstrap-state.toml` format.
pub fn render_bootstrap_state_toml(state: &BootstrapState) -> String {
    format!(
        "schema_version = {}\n\
min_generation = {}\n\
active_manifest_sha256 = \"{}\"\n\
srx_xtask_sha256 = \"{}\"\n\
srx_verify_sha256 = \"{}\"\n\
srx_flow_sha256 = \"{}\"\n\
trust_root_version = {}\n\
last_verified_utc_secs = {}\n\
frozen = {}\n",
        state.schema_version,
        state.min_generation,
        state.active_manifest_sha256.to_ascii_lowercase(),
        state.srx_xtask_sha256.to_ascii_lowercase(),
        state.srx_verify_sha256.to_ascii_lowercase(),
        state.srx_flow_sha256.to_ascii_lowercase(),
        state.trust_root_version,
        state.last_verified_utc_secs,
        state.frozen
    )
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut out = canon_parent;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

/// Resolves `$SRX_BOOTSTRAP_HOME` and rejects paths inside `repo`, `.git`, or `~/Knowledge/worktrees/`.
pub fn resolve_bootstrap_home(repo: &Path, explicit: Option<&Path>) -> Result<PathBuf, String> {
    let raw_home = if let Some(p) = explicit {
        p.to_path_buf()
    } else if let Ok(v) = env::var("SRX_BOOTSTRAP_HOME")
        && !v.trim().is_empty()
    {
        PathBuf::from(v.trim())
    } else {
        let user_home = env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "HOME or SRX_BOOTSTRAP_HOME must be set".to_owned())?;
        PathBuf::from(user_home)
            .join(".local")
            .join("share")
            .join("sharbh")
            .join("bootstrap")
    };
    let raw_str = raw_home.to_string_lossy();
    if raw_home.as_os_str().is_empty()
        || raw_str.trim().is_empty()
        || raw_str.chars().any(is_invisible_or_control)
        || raw_home
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(
            "SRX_BOOTSTRAP_HOME is empty, contains control/BiDi chars, or traverses '..'"
                .to_owned(),
        );
    }
    let check_path = canonicalize_best_effort(&raw_home);
    let canon_repo = canonicalize_best_effort(repo);
    if raw_home == repo
        || raw_home.starts_with(repo)
        || check_path == canon_repo
        || check_path.starts_with(&canon_repo)
    {
        return Err("SRX_BOOTSTRAP_HOME must not reside inside the repository checkout".to_owned());
    }
    let check_lower = check_path.to_string_lossy().to_ascii_lowercase();
    if check_lower.contains("/.git/")
        || check_lower.ends_with("/.git")
        || check_lower.contains("/knowledge/worktrees/")
        || check_lower.ends_with("/knowledge/worktrees")
    {
        return Err(
            "SRX_BOOTSTRAP_HOME must not reside inside .git or ~/Knowledge/worktrees/".to_owned(),
        );
    }
    Ok(raw_home)
}

/// Verifies `home` is a real non-symlink directory with owner-only permissions (`0700` on Unix).
pub fn verify_bootstrap_home_permissions(home: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(home)
        .map_err(|e| format!("cannot stat SRX_BOOTSTRAP_HOME '{}': {e}", home.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "SRX_BOOTSTRAP_HOME '{}' must be a real non-symlink directory",
            home.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "SRX_BOOTSTRAP_HOME '{}' must deny group/other access (got mode {mode:#o})",
                home.display()
            ));
        }
    }
    Ok(())
}

/// Halts immediately if `<home>/FREEZE` exists or `bootstrap-state.toml` sets `frozen = true`.
pub fn check_freeze(bootstrap_home: &Path) -> Result<(), String> {
    let freeze_path = bootstrap_home.join("FREEZE");
    if fs::symlink_metadata(&freeze_path).is_ok() {
        return Err(format!(
            "self-host bootstrap is FROZEN ('{}' exists)",
            freeze_path.display()
        ));
    }
    let state_path = bootstrap_home.join("bootstrap-state.toml");
    if fs::symlink_metadata(&state_path).is_ok() {
        let raw_bytes =
            open_and_verify_file_nofollow(&state_path, false, MAX_BOOTSTRAP_STATE_BYTES, None)?;
        let raw = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "bootstrap-state.toml is not valid UTF-8".to_owned())?;
        let state = parse_bootstrap_state_toml(raw)?;
        if state.frozen {
            return Err(
                "self-host bootstrap is FROZEN (frozen = true in bootstrap-state.toml)".to_owned(),
            );
        }
    }
    Ok(())
}

/// Opens a regular non-symlink file with `O_NOFOLLOW | O_NONBLOCK`, checks `(dev, ino)` and mode,
/// reads bounded bytes, and checks an optional expected SHA-256 hex digest in constant time.
pub fn open_and_verify_file_nofollow(
    path: &Path,
    require_readonly_exec: bool,
    max_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot fstat '{}': {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err(format!(
                "TOCTOU (dev, ino) mismatch opening '{}'",
                path.display()
            ));
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "'{}' must not be group/world writable (mode {mode:#o})",
                path.display()
            ));
        }
        if require_readonly_exec && (mode & 0o222 != 0 || mode & 0o100 == 0) {
            return Err(format!(
                "bootstrap binary '{}' must be read-only executable (expected 0555, got {mode:#o})",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_readonly_exec;

    if fmeta.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    let mut reader = (&mut file).take(max_bytes.saturating_add(1));
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "'{}' grew past maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    if let Some(exp) = expected_sha256 {
        let exp_lower = exp.to_ascii_lowercase();
        if !is_hex_64(&exp_lower) {
            return Err("expected_sha256 must be 64 hex chars".to_owned());
        }
        let act = crate::report::sha256_hex(&buf)?.to_ascii_lowercase();
        if !ct_eq_bytes(act.as_bytes(), exp_lower.as_bytes()) {
            return Err(format!("SHA-256 digest mismatch for '{}'", path.display()));
        }
    }
    Ok(buf)
}

/// Builds the scrubbed child environment allowlist, stripping all compiler/loader/token hazards.
pub fn scrubbed_child_env(
    bootstrap_home: Option<&Path>,
    extra: &[(&str, String)],
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for key in SCRUBBED_ENV_ALLOWLIST {
        if let Ok(val) = env::var(key)
            && !val.is_empty()
            && !is_forbidden_env_key(key)
        {
            out.push(((*key).to_owned(), val));
        }
    }
    if let Some(home) = bootstrap_home {
        out.retain(|(k, _)| k != "SRX_BOOTSTRAP_HOME");
        out.push((
            "SRX_BOOTSTRAP_HOME".to_owned(),
            home.to_string_lossy().into_owned(),
        ));
    }
    for (k, v) in extra {
        if is_forbidden_env_key(k) {
            return Err(format!("refused to forward forbidden env var '{k}'"));
        }
        out.retain(|(ek, _)| ek != k);
        out.push(((*k).to_owned(), v.clone()));
    }
    Ok(out)
}

/// Clears `cmd`'s environment and installs only the scrubbed Checkpoint `0C` allowlist.
pub fn apply_scrubbed_env(
    cmd: &mut Command,
    bootstrap_home: Option<&Path>,
    extra: &[(&str, String)],
) -> Result<(), String> {
    let pairs = scrubbed_child_env(bootstrap_home, extra)?;
    cmd.env_clear();
    for (k, v) in pairs {
        cmd.env(k, v);
    }
    Ok(())
}

/// Formats and validates a `Bootstrap-Receipt: blake3:<64hex>` Git commit trailer.
pub fn format_bootstrap_receipt_trailer(blake3_hex: &str) -> Result<String, String> {
    let trimmed = blake3_hex.trim();
    if !is_hex_64(trimmed) {
        return Err("Bootstrap-Receipt digest must be exactly 64 hex chars".to_owned());
    }
    Ok(format!(
        "Bootstrap-Receipt: blake3:{}",
        trimmed.to_ascii_lowercase()
    ))
}

/// Optional verification flags forwarded to `n-minus-1/srx-verify`.
#[derive(Debug, Clone, Default)]
pub struct BootstrapVerifyOptions<'a> {
    pub min_quorum: Option<u16>,
    pub nonce_db: Option<&'a Path>,
    pub kernel_db: Option<&'a Path>,
}

/// Verifies the `$SRX_BOOTSTRAP_HOME/n-minus-1` bundle, state permissions, and freeze posture.
pub fn verify_n1_bundle(
    repo: &Path,
    bootstrap_home: Option<&Path>,
    trust_root: Option<&Path>,
) -> Result<(PathBuf, BootstrapState), String> {
    verify_n1_bundle_with_options(
        repo,
        bootstrap_home,
        trust_root,
        &BootstrapVerifyOptions::default(),
    )
}

/// Verifies the `$SRX_BOOTSTRAP_HOME/n-minus-1` bundle and forwards optional quorum, nonce,
/// and kernel-db flags to `n-minus-1/srx-verify`.
pub fn verify_n1_bundle_with_options(
    repo: &Path,
    bootstrap_home: Option<&Path>,
    trust_root: Option<&Path>,
    options: &BootstrapVerifyOptions<'_>,
) -> Result<(PathBuf, BootstrapState), String> {
    let home = resolve_bootstrap_home(repo, bootstrap_home)?;
    verify_bootstrap_home_permissions(&home)?;
    check_freeze(&home)?;
    let state_path = home.join("bootstrap-state.toml");
    let state_bytes =
        open_and_verify_file_nofollow(&state_path, false, MAX_BOOTSTRAP_STATE_BYTES, None)?;
    let state_str = std::str::from_utf8(&state_bytes)
        .map_err(|_| "bootstrap-state.toml is not valid UTF-8".to_owned())?;
    let state = parse_bootstrap_state_toml(state_str)?;

    let n1_dir = home.join("n-minus-1");
    let manifest_path = n1_dir.join("bootstrap-manifest.dsse.json");
    let _manifest_bytes = open_and_verify_file_nofollow(
        &manifest_path,
        false,
        MAX_BOOTSTRAP_MANIFEST_BYTES,
        Some(&state.active_manifest_sha256),
    )?;
    for name in BOOTSTRAP_BINARIES {
        let bin_path = n1_dir.join(name);
        let expected_sha = state
            .expected_binary_sha256(name)
            .ok_or_else(|| format!("missing pinned SHA-256 for binary '{name}'"))?;
        let _ = open_and_verify_file_nofollow(
            &bin_path,
            true,
            MAX_BOOTSTRAP_BINARY_BYTES,
            Some(expected_sha),
        )?;
    }
    if let Some(tr_path) = trust_root {
        let verify_bin = n1_dir.join("srx-verify");
        let mut cmd = Command::new(&verify_bin);
        cmd.args([
            "bootstrap-manifest",
            "--verify",
            &manifest_path.to_string_lossy(),
            "--trust-root",
            &tr_path.to_string_lossy(),
            "--min-generation",
            &state.min_generation.to_string(),
            "--dir",
            &n1_dir.to_string_lossy(),
        ]);
        if let Some(q) = options.min_quorum {
            cmd.args(["--min-quorum", &q.to_string()]);
        }
        if let Some(kdb) = options.kernel_db {
            cmd.arg("--kernel-db").arg(kdb);
        }
        apply_scrubbed_env(&mut cmd, Some(&home), &[])?;
        let freeze_path = home.join("FREEZE");
        let out = crate::worktree::run_command_bounded_with_freeze(
            &mut cmd,
            None,
            VERIFY_BIN_TIMEOUT,
            MAX_VERIFY_OUT_BYTES,
            MAX_VERIFY_OUT_BYTES,
            Some(&freeze_path),
        )
        .map_err(|e| format!("failed to run N-1 srx-verify: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "N-1 srx-verify bootstrap-manifest failed: {}",
                stderr.trim()
            ));
        }
    }
    Ok((home, state))
}

fn write_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "cannot inspect output directory '{}': {e}",
            parent.display()
        )
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "refused to write inside symlink or non-directory '{}'",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refused to write through symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output file name '{}'", path.display()))?;
    let seq = NEXT_BOOTSTRAP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("open temp '{}' failed: {e}", tmp.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write '{}' failed: {e}", tmp.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(format!("chmod '{}' failed: {e}", tmp.display()));
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "refused to write through symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename '{}' failed: {e}", path.display()));
    }
    Ok(())
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Prints bootstrap status JSON or plain text.
pub fn cmd_bootstrap_status(repo: &Path, explicit_home: Option<&Path>) -> Result<String, String> {
    let home = resolve_bootstrap_home(repo, explicit_home)?;
    let frozen_file = fs::symlink_metadata(home.join("FREEZE")).is_ok();
    let state_path = home.join("bootstrap-state.toml");
    let state_line = if fs::symlink_metadata(&state_path).is_ok() {
        let bytes =
            open_and_verify_file_nofollow(&state_path, false, MAX_BOOTSTRAP_STATE_BYTES, None)?;
        let raw = std::str::from_utf8(&bytes)
            .map_err(|_| "bootstrap-state.toml is not valid UTF-8".to_owned())?;
        let s = parse_bootstrap_state_toml(raw)?;
        format!(
            "generation={} trust_root_v={} frozen={} manifest_sha256={}",
            s.min_generation, s.trust_root_version, s.frozen, s.active_manifest_sha256
        )
    } else {
        "uninitialized".to_owned()
    };
    Ok(format!(
        "bootstrap_home={} freeze_file={} {state_line}",
        home.display(),
        frozen_file
    ))
}

/// Writes `$SRX_BOOTSTRAP_HOME/FREEZE` (`0600`) and sets `frozen = true` if state exists.
pub fn cmd_bootstrap_freeze(
    repo: &Path,
    explicit_home: Option<&Path>,
    reason: &str,
) -> Result<PathBuf, String> {
    let home = resolve_bootstrap_home(repo, explicit_home)?;
    if !home.exists() {
        fs::create_dir_all(&home).map_err(|e| format!("create '{}': {e}", home.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod '{}': {e}", home.display()))?;
        }
    }
    let freeze_path = home.join("FREEZE");
    let body = format!("frozen_utc_secs={}\nreason={}\n", now_secs(), reason.trim());
    write_file_mode(&freeze_path, body.as_bytes(), 0o600)?;

    let state_path = home.join("bootstrap-state.toml");
    if fs::symlink_metadata(&state_path).is_ok() {
        let raw_bytes =
            open_and_verify_file_nofollow(&state_path, false, MAX_BOOTSTRAP_STATE_BYTES, None)?;
        let raw = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "bootstrap-state.toml is not valid UTF-8".to_owned())?;
        let mut state = parse_bootstrap_state_toml(raw)?;
        state.frozen = true;
        write_file_mode(
            &state_path,
            render_bootstrap_state_toml(&state).as_bytes(),
            0o600,
        )?;
    }
    Ok(freeze_path)
}

/// Promotes a verified `source_dir` into `n-minus-1`, rotating the prior slot to `n-minus-2`.
pub fn cmd_bootstrap_promote_slot(
    repo: &Path,
    explicit_home: Option<&Path>,
    source_dir: &Path,
    new_generation: u64,
    trust_root_version: u64,
) -> Result<BootstrapState, String> {
    let home = resolve_bootstrap_home(repo, explicit_home)?;
    verify_bootstrap_home_permissions(&home)?;
    check_freeze(&home)?;
    let state_path = home.join("bootstrap-state.toml");
    let prev_gen = if fs::symlink_metadata(&state_path).is_ok() {
        let raw_bytes =
            open_and_verify_file_nofollow(&state_path, false, MAX_BOOTSTRAP_STATE_BYTES, None)?;
        let raw = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "bootstrap-state.toml is not valid UTF-8".to_owned())?;
        parse_bootstrap_state_toml(raw)?.min_generation
    } else {
        0
    };
    if new_generation == 0 || new_generation < prev_gen {
        return Err(format!(
            "new generation {new_generation} must be >= previous min_generation {prev_gen}"
        ));
    }
    let manifest_bytes = open_and_verify_file_nofollow(
        &source_dir.join("bootstrap-manifest.dsse.json"),
        false,
        MAX_BOOTSTRAP_MANIFEST_BYTES,
        None,
    )?;
    let manifest_sha = crate::report::sha256_hex(&manifest_bytes)?;
    let n1 = home.join("n-minus-1");
    let n2 = home.join("n-minus-2");
    if n1.is_dir() {
        if n2.exists() {
            fs::remove_dir_all(&n2).map_err(|e| format!("clear n-minus-2: {e}"))?;
        }
        fs::rename(&n1, &n2).map_err(|e| format!("rotate n-minus-1 -> n-minus-2: {e}"))?;
    }
    fs::create_dir_all(&n1).map_err(|e| format!("create n-minus-1: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&n1, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod n-minus-1: {e}"))?;
    }
    write_file_mode(
        &n1.join("bootstrap-manifest.dsse.json"),
        &manifest_bytes,
        0o444,
    )?;
    let mut srx_xtask_sha256 = String::new();
    let mut srx_verify_sha256 = String::new();
    let mut srx_flow_sha256 = String::new();
    for name in BOOTSTRAP_BINARIES {
        let bin_bytes = open_and_verify_file_nofollow(
            &source_dir.join(name),
            false,
            MAX_BOOTSTRAP_BINARY_BYTES,
            None,
        )?;
        let sha = crate::report::sha256_hex(&bin_bytes)?;
        match *name {
            "srx-xtask" => srx_xtask_sha256 = sha,
            "srx-verify" => srx_verify_sha256 = sha,
            "srx-flow" => srx_flow_sha256 = sha,
            _ => {}
        }
        write_file_mode(&n1.join(name), &bin_bytes, 0o555)?;
    }
    let next_state = BootstrapState {
        schema_version: 1,
        min_generation: new_generation,
        active_manifest_sha256: manifest_sha,
        srx_xtask_sha256,
        srx_verify_sha256,
        srx_flow_sha256,
        trust_root_version,
        last_verified_utc_secs: now_secs(),
        frozen: false,
    };
    write_file_mode(
        &state_path,
        render_bootstrap_state_toml(&next_state).as_bytes(),
        0o600,
    )?;
    Ok(next_state)
}

/// Restores `n-minus-2/` into `n-minus-1/` with an explicit `OperatorOverride` audit entry.
pub fn cmd_bootstrap_recover_n2(
    repo: &Path,
    explicit_home: Option<&Path>,
    reason: &str,
    confirm_generation_override: bool,
) -> Result<BootstrapState, String> {
    if reason.trim().is_empty() || reason.chars().any(is_invisible_or_control) {
        return Err("recover-n2 requires a non-empty clean --reason".to_owned());
    }
    let home = resolve_bootstrap_home(repo, explicit_home)?;
    verify_bootstrap_home_permissions(&home)?;
    let n2 = home.join("n-minus-2");
    if !n2.is_dir() {
        return Err("no n-minus-2 fallback bundle available".to_owned());
    }
    if !confirm_generation_override {
        return Err(
            "recover-n2 requires --confirm-generation-override to restore an older slot".to_owned(),
        );
    }
    let manifest_bytes = open_and_verify_file_nofollow(
        &n2.join("bootstrap-manifest.dsse.json"),
        false,
        MAX_BOOTSTRAP_MANIFEST_BYTES,
        None,
    )?;
    let manifest_sha = crate::report::sha256_hex(&manifest_bytes)?;
    let n1 = home.join("n-minus-1");
    if n1.exists() {
        fs::remove_dir_all(&n1).map_err(|e| format!("remove failed n-minus-1: {e}"))?;
    }
    fs::rename(&n2, &n1).map_err(|e| format!("restore n-minus-2 -> n-minus-1: {e}"))?;

    let mut srx_xtask_sha256 = String::new();
    let mut srx_verify_sha256 = String::new();
    let mut srx_flow_sha256 = String::new();
    for name in BOOTSTRAP_BINARIES {
        let bin_bytes =
            open_and_verify_file_nofollow(&n1.join(name), true, MAX_BOOTSTRAP_BINARY_BYTES, None)?;
        let sha = crate::report::sha256_hex(&bin_bytes)?;
        match *name {
            "srx-xtask" => srx_xtask_sha256 = sha,
            "srx-verify" => srx_verify_sha256 = sha,
            "srx-flow" => srx_flow_sha256 = sha,
            _ => {}
        }
    }

    let state_path = home.join("bootstrap-state.toml");
    let prev = if fs::symlink_metadata(&state_path).is_ok() {
        let raw_bytes =
            open_and_verify_file_nofollow(&state_path, false, MAX_BOOTSTRAP_STATE_BYTES, None)?;
        let raw = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "bootstrap-state.toml is not valid UTF-8".to_owned())?;
        parse_bootstrap_state_toml(raw)?
    } else {
        BootstrapState {
            schema_version: 1,
            min_generation: 1,
            active_manifest_sha256: manifest_sha.clone(),
            srx_xtask_sha256: srx_xtask_sha256.clone(),
            srx_verify_sha256: srx_verify_sha256.clone(),
            srx_flow_sha256: srx_flow_sha256.clone(),
            trust_root_version: 1,
            last_verified_utc_secs: now_secs(),
            frozen: false,
        }
    };
    let restored = BootstrapState {
        active_manifest_sha256: manifest_sha.clone(),
        srx_xtask_sha256,
        srx_verify_sha256,
        srx_flow_sha256,
        last_verified_utc_secs: now_secs(),
        frozen: false,
        ..prev
    };
    write_file_mode(
        &state_path,
        render_bootstrap_state_toml(&restored).as_bytes(),
        0o600,
    )?;
    let audit_line = format!(
        "{{\"event\":\"OperatorOverride\",\"action\":\"recover-n2\",\"utc_secs\":{},\"manifest_sha256\":\"{}\",\"reason\":\"{}\"}}\n",
        now_secs(),
        manifest_sha,
        reason.trim().replace('\\', "\\\\").replace('"', "\\\"")
    );
    let log_path = home.join("bootstrap-recovery.jsonl");
    let mut existing = if fs::symlink_metadata(&log_path).is_ok() {
        open_and_verify_file_nofollow(&log_path, false, 4 * 1024 * 1024, None)?
    } else {
        Vec::new()
    };
    existing.extend_from_slice(audit_line.as_bytes());
    write_file_mode(&log_path, &existing, 0o600)?;
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_write_file_mode_atomic_enforces_mode_and_rejects_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-flow-bootstrap-hardening-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;

        let out = dir.join("state.toml");
        write_file_mode(&out, b"frozen = false\n", 0o600)?;
        let got = open_and_verify_file_nofollow(&out, false, 1024, None)?;
        assert_eq!(got, b"frozen = false\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&out)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected mode 0o600, got {mode:o}");

            let sentinel = dir.join("sentinel.txt");
            write_file_mode(&sentinel, b"original", 0o600)?;
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&sentinel, &link)?;
            let res = write_file_mode(&link, b"tampered", 0o600);
            assert!(res.is_err(), "expected symlink write rejection");
            let after = open_and_verify_file_nofollow(&sentinel, false, 1024, None)?;
            assert_eq!(after, b"original");
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
