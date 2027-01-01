//! Crash-detecting graphics boot sentinel (`graphics-boot-sentinel.v1`).

use super::{
    BOOT_SENTINEL_FILENAME, BOOT_SENTINEL_SCHEMA, MAX_BOOT_SENTINEL_BYTES, is_disallowed_path_char,
    is_variation_selector,
};
use crate::dag::KernelError;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SENTINEL_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_disallowed_sentinel_char(c: char) -> bool {
    (c.is_control() && c != '\n') || crate::is_invisible_format(c) || is_variation_selector(c)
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
pub(super) fn is_macos_root_symlink(path: &Path) -> bool {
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
pub(super) fn is_macos_root_symlink(_path: &Path) -> bool {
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

pub(super) fn validate_path_syntax(path: &Path, label: &str) -> Result<(), KernelError> {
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
