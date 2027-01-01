//! Shared sidecar update state, `.srx-update.lock`, and `N-1` standalone slot rollback (`ADR-0043`).

use crate::{
    AdvisoryFileLock, ConfinedDir, FileLock, NativeFs, OsFs, SysError, is_invisible_format,
    remove_dir_all_nofollow, remove_regular_file_nofollow,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Sidecar update state filename written inside `<prefix>` with `0600` / user DACL permissions.
pub const UPDATE_STATE_FILENAME: &str = ".srx-update-state.toml";
/// Cross-process update/rollback lock filename inside `<prefix>`.
pub const UPDATE_LOCK_FILENAME: &str = ".srx-update.lock";
/// Single-starter daemon trial lock filename inside `<state_dir>`.
pub const TRIAL_LOCK_FILENAME: &str = "srxd.trial.lock";
/// Current [`UpdateState`] schema version (`ADR-0043`).
pub const UPDATE_STATE_SCHEMA_VERSION: u32 = 1;
/// Hard byte ceiling (`64 KiB`) for `.srx-update-state.toml`.
pub const MAX_UPDATE_STATE_BYTES: u64 = 64 * 1024;
/// Maximum consecutive daemon boot failures permitted before automatic rollback.
pub const BOOT_WATCHDOG_MAX_ATTEMPTS: u32 = 3;
/// Sliding window (`60 s`) for [`BOOT_WATCHDOG_MAX_ATTEMPTS`].
pub const BOOT_WATCHDOG_WINDOW_SECS: i64 = 60;
/// Uptime (`10 s`) required before `srxd` commits `phase = Committed` and `boot_healthy = true`.
pub const BOOT_HEALTHY_UPTIME_SECS: u64 = 10;
/// Retention age (`24 h`) before `.srx-failed-*` and `.rolled-back-v*` entries are pruned.
pub const FAILED_ARTIFACT_PRUNE_AGE_SECS: i64 = 24 * 3600;

const LOCK_RETRY_ATTEMPTS: u32 = 40;
const LOCK_RETRY_SLEEP_MS: u64 = 25;
const SHARING_RETRY_ATTEMPTS: u32 = 8;
const SHARING_RETRY_BASE_MS: u64 = 25;
const MAX_UPDATE_VERSION_BYTES: usize = 128;
const MAX_AUDIT_FIELD_BYTES: usize = 128;
const MAX_REPLACED_FILES: usize = 256;

/// Crash-safe phase recorded in `<prefix>/.srx-update-state.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    #[default]
    Idle,
    Staging,
    Swapping,
    Trial,
    Committing,
    Committed,
    RollingBack,
    RolledBack,
    RollbackFailed,
}

/// Deferred audit receipt queued when `srx-audit.db` is busy during rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAuditReceipt {
    pub category: String,
    pub actor: String,
    pub payload_jcs: String,
    pub created_utc_secs: i64,
}

/// Prefix-scoped monotonic update and `Boot Watchdog` state (`ADR-0043`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateState {
    pub schema_version: u32,
    pub phase: UpdatePhase,
    pub active_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    pub active_schema_version: u32,
    pub previous_schema_version: u32,
    pub boot_attempts: u32,
    pub first_trial_start_utc_secs: i64,
    pub boot_healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rollback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_audit_receipt: Option<PendingAuditReceipt>,
    pub last_verified_utc_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_allowed_semver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_root_json: Option<String>,
    #[serde(default)]
    pub tuf_root_version: u64,
    #[serde(default)]
    pub tuf_timestamp_version: u64,
    #[serde(default)]
    pub tuf_snapshot_version: u64,
    #[serde(default)]
    pub tuf_revocation_epoch: u64,
    #[serde(default)]
    pub tuf_targets_version: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_seed: Option<String>,
}

fn has_unsafe_text(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_format(c))
}

fn has_unsafe_json_text(s: &str) -> bool {
    s.chars()
        .any(|c| is_invisible_format(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
}

fn validate_safe_filename(name: &str, label: &str) -> Result<(), SysError> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains(['/', '\\'])
        || has_unsafe_text(name)
    {
        return Err(SysError::PathTraversal(format!(
            "{label} must be a single safe filename"
        )));
    }
    Ok(())
}

fn validate_safe_rel_path(rel: &str, label: &str) -> Result<(), SysError> {
    if rel.is_empty()
        || rel.len() > 512
        || rel.starts_with(['/', '\\'])
        || rel.contains('\\')
        || has_unsafe_text(rel)
    {
        return Err(SysError::PathTraversal(format!(
            "{label} must be a safe relative path"
        )));
    }
    let path = Path::new(rel);
    if !path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(SysError::PathTraversal(format!(
            "{label} contains traversal or prefix components"
        )));
    }
    Ok(())
}

/// Validates schema version, character safety, and confined path fields in [`UpdateState`].
pub fn validate_update_state(state: &UpdateState) -> Result<(), SysError> {
    if state.schema_version != UPDATE_STATE_SCHEMA_VERSION {
        return Err(SysError::Io(format!(
            "unsupported update state schema_version {}",
            state.schema_version
        )));
    }
    if state.active_version.is_empty()
        || state.active_version.len() > MAX_UPDATE_VERSION_BYTES
        || has_unsafe_text(&state.active_version)
    {
        return Err(SysError::Io(
            "active_version is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    if let Some(ref prev) = state.previous_version
        && (prev.is_empty() || prev.len() > MAX_UPDATE_VERSION_BYTES || has_unsafe_text(prev))
    {
        return Err(SysError::Io(
            "previous_version is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    if let Some(ref bak) = state.last_backup_path {
        validate_safe_filename(bak, "last_backup_path")?;
    }
    if let Some(ref reason) = state.last_rollback_reason
        && (reason.len() > 512 || has_unsafe_text(reason))
    {
        return Err(SysError::Io(
            "last_rollback_reason is oversized or contains unsafe characters".to_owned(),
        ));
    }
    if let Some(ref floor) = state.min_allowed_semver
        && (floor.is_empty() || floor.len() > 128 || has_unsafe_text(floor))
    {
        return Err(SysError::Io(
            "min_allowed_semver is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    if let Some(ref rcpt) = state.pending_audit_receipt
        && (rcpt.category.is_empty()
            || rcpt.category.len() > MAX_AUDIT_FIELD_BYTES
            || rcpt.actor.is_empty()
            || rcpt.actor.len() > MAX_AUDIT_FIELD_BYTES
            || rcpt.payload_jcs.len() > 16 * 1024
            || has_unsafe_text(&rcpt.category)
            || has_unsafe_text(&rcpt.actor)
            || has_unsafe_text(&rcpt.payload_jcs))
    {
        return Err(SysError::Io(
            "pending_audit_receipt contains invalid or oversized fields".to_owned(),
        ));
    }
    if let Some(ref root_json) = state.active_root_json
        && (root_json.len() as u64 > MAX_UPDATE_STATE_BYTES || has_unsafe_json_text(root_json))
    {
        return Err(SysError::Io(
            "active_root_json exceeds update state ceiling or contains unsafe characters"
                .to_owned(),
        ));
    }
    if state.replaced_files.len() > MAX_REPLACED_FILES {
        return Err(SysError::Io(format!(
            "replaced_files exceeds limit {MAX_REPLACED_FILES}"
        )));
    }
    for rel in &state.replaced_files {
        validate_safe_rel_path(rel, "replaced_files entry")?;
    }
    if let Some(ref seed) = state.cohort_seed
        && (seed.is_empty()
            || seed.len() > 128
            || has_unsafe_text(seed)
            || seed.chars().any(char::is_whitespace))
    {
        return Err(SysError::Io(
            "cohort_seed must be 1..=128 printable non-whitespace bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Returns the canonical `.srx-update-state.toml` path inside `prefix`.
pub fn update_state_path(prefix: &Path) -> PathBuf {
    prefix.join(UPDATE_STATE_FILENAME)
}

/// Returns the canonical `.srx-update.lock` path inside `prefix`.
pub fn update_lock_path(prefix: &Path) -> PathBuf {
    prefix.join(UPDATE_LOCK_FILENAME)
}

/// Loads and validates `<prefix>/.srx-update-state.toml` (`O_NOFOLLOW`, `<= 64 KiB`, Unix `0600`).
pub fn load_update_state(prefix: &Path) -> Result<Option<UpdateState>, SysError> {
    use std::io::Read as _;

    let prefix_meta = match fs::symlink_metadata(prefix) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat update prefix {}: {e}",
                prefix.display()
            )));
        }
    };
    if prefix_meta.file_type().is_symlink() || !prefix_meta.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "update prefix {} must be a regular non-symlink directory",
            prefix.display()
        )));
    }
    let path = update_state_path(prefix);
    let Some(file) = crate::fs::open_regular_read_nofollow_if_exists(&path)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .map_err(|e| SysError::Io(format!("stat update state fd {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(SysError::PathTraversal(format!(
            "update state {} must be a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || (meta.mode() & 0o077) != 0 {
            return Err(SysError::Io(
                "update state must be owner-only 0600 with a single link".to_owned(),
            ));
        }
    }
    if meta.len() > MAX_UPDATE_STATE_BYTES {
        return Err(SysError::Io(format!(
            "update state {} exceeds limit {MAX_UPDATE_STATE_BYTES}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(MAX_UPDATE_STATE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| SysError::Io(format!("read update state {}: {e}", path.display())))?;
    if (bytes.len() as u64) > MAX_UPDATE_STATE_BYTES {
        return Err(SysError::Io(format!(
            "update state {} exceeds limit {MAX_UPDATE_STATE_BYTES}",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|e| SysError::Io(format!("update state is not valid UTF-8: {e}")))?;
    let state: UpdateState = toml::from_str(&text)
        .map_err(|e| SysError::Io(format!("parse update state failed: {e}")))?;
    validate_update_state(&state)?;
    Ok(Some(state))
}

/// Atomically writes and validates `<prefix>/.srx-update-state.toml` with `0600` permissions.
pub fn save_update_state(prefix: &Path, state: &UpdateState) -> Result<(), SysError> {
    validate_update_state(state)?;
    let text = toml::to_string_pretty(state)
        .map_err(|e| SysError::Io(format!("serialize update state failed: {e}")))?;
    if text.len() as u64 > MAX_UPDATE_STATE_BYTES {
        return Err(SysError::Io(format!(
            "serialized update state {} bytes exceeds limit {MAX_UPDATE_STATE_BYTES}",
            text.len()
        )));
    }
    let confined = ConfinedDir::open(prefix)?;
    NativeFs.write_atomic_under(&confined, UPDATE_STATE_FILENAME, text.as_bytes())
}

/// Acquires `<prefix>/.srx-update.lock` with bounded short retry backoff.
pub fn acquire_update_lock(prefix: &Path) -> Result<AdvisoryFileLock, SysError> {
    let lock_path = update_lock_path(prefix);
    let lock_str = lock_path
        .to_str()
        .ok_or_else(|| SysError::PathTraversal("update lock path must be UTF-8".to_owned()))?;
    let lock = AdvisoryFileLock::new();
    for attempt in 0..LOCK_RETRY_ATTEMPTS {
        if lock.try_lock_exclusive(lock_str)? {
            return Ok(lock);
        }
        if attempt + 1 < LOCK_RETRY_ATTEMPTS {
            thread::sleep(Duration::from_millis(LOCK_RETRY_SLEEP_MS));
        }
    }
    Err(SysError::Io(format!(
        "timed out acquiring update lock {}",
        lock_path.display()
    )))
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<(), SysError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SysError::PathTraversal(format!(
            "refusing symlink {label} {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SysError::Io(format!(
            "stat {label} {}: {e}",
            path.display()
        ))),
    }
}

fn is_sharing_violation_err(err: &SysError) -> bool {
    let msg = err.to_string();
    msg.contains("Permission denied") || msg.contains("os error 32") || msg.contains("os error 33")
}

fn rename_with_sharing_retry(src: &Path, dst: &Path) -> Result<(), SysError> {
    let mut last_err = None;
    for attempt in 0..SHARING_RETRY_ATTEMPTS {
        match crate::fs::rename_nofollow(src, dst, "update artifact") {
            Ok(()) => return Ok(()),
            Err(e) if is_sharing_violation_err(&e) && attempt + 1 < SHARING_RETRY_ATTEMPTS => {
                last_err = Some(e);
                let shift = attempt.min(4);
                thread::sleep(Duration::from_millis(SHARING_RETRY_BASE_MS << shift));
            }
            Err(e) => return Err(e),
        }
    }
    Err(SysError::Io(format!(
        "rename {} -> {} failed after retries: {}",
        src.display(),
        dst.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_owned())
    )))
}

fn ensure_ancestors_not_symlink(root: &Path, rel: &str) -> Result<(), SysError> {
    let mut cur = root.to_path_buf();
    let components: Vec<_> = Path::new(rel).components().collect();
    if components.len() <= 1 {
        return Ok(());
    }
    for comp in &components[..components.len() - 1] {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(SysError::PathTraversal(format!(
                            "ancestor {} must be a regular non-symlink directory",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(SysError::Io(format!(
                        "stat ancestor {}: {e}",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn create_failed_quarantine_dir(prefix: &Path, failed_ts: u64) -> Result<PathBuf, SysError> {
    let failed_dir = prefix.join(format!(".srx-failed-{failed_ts}"));
    let _ = crate::fs::ensure_private_dir(&failed_dir, "failed quarantine dir")?;
    Ok(failed_dir)
}

/// Restores the retained `N-1` `.prev` standalone slot and quarantines failed `N` files (`ADR-0043`).
pub fn rollback_standalone_slot(
    prefix: &Path,
    unix_libexec: bool,
    replaced_files: &[String],
    failed_ts: u64,
) -> Result<PathBuf, SysError> {
    let p_meta = fs::symlink_metadata(prefix)
        .map_err(|e| SysError::Io(format!("stat prefix {}: {e}", prefix.display())))?;
    if p_meta.file_type().is_symlink() || !p_meta.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "install prefix {} must be a regular non-symlink directory",
            prefix.display()
        )));
    }

    let failed_dir = create_failed_quarantine_dir(prefix, failed_ts)?;

    if unix_libexec {
        let bin_dir = prefix.join("bin");
        let libexec_parent = prefix.join("libexec");
        let srx_active = bin_dir.join("srx");
        let srx_prev = bin_dir.join("srx.prev");
        let libexec_active = libexec_parent.join("sharbh");
        let libexec_prev = libexec_parent.join("sharbh.prev");
        for (p, label) in [
            (&bin_dir, "bin"),
            (&libexec_parent, "libexec"),
            (&srx_active, "bin/srx"),
            (&srx_prev, "bin/srx.prev"),
            (&libexec_active, "libexec/sharbh"),
            (&libexec_prev, "libexec/sharbh.prev"),
        ] {
            ensure_not_symlink(p, label)?;
        }
        let srx_prev_meta = fs::symlink_metadata(&srx_prev)
            .map_err(|e| SysError::Io(format!("missing N-1 backup {}: {e}", srx_prev.display())))?;
        if !srx_prev_meta.file_type().is_file() {
            return Err(SysError::PathTraversal(
                "bin/srx.prev must be a regular file".to_owned(),
            ));
        }
        let lib_prev_meta = fs::symlink_metadata(&libexec_prev).map_err(|e| {
            SysError::Io(format!(
                "missing N-1 backup {}: {e}",
                libexec_prev.display()
            ))
        })?;
        if !lib_prev_meta.file_type().is_dir() {
            return Err(SysError::PathTraversal(
                "libexec/sharbh.prev must be a directory".to_owned(),
            ));
        }

        let failed_srx = failed_dir.join("srx");
        let failed_libexec = failed_dir.join("sharbh");
        let moved_active_srx = fs::symlink_metadata(&srx_active).is_ok();
        if moved_active_srx {
            rename_with_sharing_retry(&srx_active, &failed_srx)?;
        }
        if let Err(e) = rename_with_sharing_retry(&srx_prev, &srx_active) {
            if moved_active_srx {
                let _ = crate::fs::rename_nofollow(&failed_srx, &srx_active, "restore srx");
            }
            return Err(e);
        }
        let moved_active_lib = fs::symlink_metadata(&libexec_active).is_ok();
        if moved_active_lib
            && let Err(e) = rename_with_sharing_retry(&libexec_active, &failed_libexec)
        {
            let _ = crate::fs::rename_nofollow(&srx_active, &srx_prev, "restore srx.prev");
            if moved_active_srx {
                let _ = crate::fs::rename_nofollow(&failed_srx, &srx_active, "restore srx");
            }
            return Err(e);
        }
        if let Err(e) = rename_with_sharing_retry(&libexec_prev, &libexec_active) {
            if moved_active_lib {
                let _ =
                    crate::fs::rename_nofollow(&failed_libexec, &libexec_active, "restore libexec");
            }
            let _ = crate::fs::rename_nofollow(&srx_active, &srx_prev, "restore srx.prev");
            if moved_active_srx {
                let _ = crate::fs::rename_nofollow(&failed_srx, &srx_active, "restore srx");
            }
            return Err(e);
        }
        return Ok(failed_dir);
    }

    // Flat / Windows layout: restore every tracked entry from its `.prev` sibling.
    if replaced_files.is_empty() {
        return Err(SysError::Io(
            "cannot roll back flat install with empty replaced_files list".to_owned(),
        ));
    }
    for rel in replaced_files {
        validate_safe_rel_path(rel, "replaced_files entry")?;
        ensure_ancestors_not_symlink(prefix, rel)?;
        ensure_ancestors_not_symlink(&failed_dir, rel)?;
        let active = prefix.join(rel);
        let prev = PathBuf::from(format!("{}.prev", active.display()));
        ensure_not_symlink(&active, rel)?;
        ensure_not_symlink(&prev, &format!("{rel}.prev"))?;
        let prev_meta = fs::symlink_metadata(&prev)
            .map_err(|e| SysError::Io(format!("missing N-1 backup {}: {e}", prev.display())))?;
        if prev_meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "refusing symlink {rel}.prev {}",
                prev.display()
            )));
        }
    }
    let mut restored: Vec<(PathBuf, PathBuf, Option<PathBuf>)> = Vec::new();
    for rel in replaced_files {
        let active = prefix.join(rel);
        let prev = PathBuf::from(format!("{}.prev", active.display()));
        let quarantined = if fs::symlink_metadata(&active).is_ok() {
            let dst = failed_dir.join(rel);
            if let Some(parent) = dst.parent() {
                crate::fs::ensure_clean_dir(parent, "quarantine parent")?;
            }
            if let Err(e) = rename_with_sharing_retry(&active, &dst) {
                for (a, p, q) in restored.into_iter().rev() {
                    let _ = crate::fs::rename_nofollow(&a, &p, "restore prev");
                    if let Some(old_q) = q {
                        let _ = crate::fs::rename_nofollow(&old_q, &a, "restore active");
                    }
                }
                return Err(e);
            }
            Some(dst)
        } else {
            None
        };
        if let Err(e) = rename_with_sharing_retry(&prev, &active) {
            if let Some(ref dst) = quarantined {
                let _ = crate::fs::rename_nofollow(dst, &active, "restore active");
            }
            for (a, p, q) in restored.into_iter().rev() {
                let _ = crate::fs::rename_nofollow(&a, &p, "restore prev");
                if let Some(old_q) = q {
                    let _ = crate::fs::rename_nofollow(&old_q, &a, "restore active");
                }
            }
            return Err(e);
        }
        restored.push((active, prev, quarantined));
    }
    Ok(failed_dir)
}

/// Removes `.srx-failed-*` and `.rolled-back-v*` entries inside `dir` older than `24 h`.
pub fn prune_stale_update_artifacts(dir: &Path, now_utc_secs: i64) -> Result<usize, SysError> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat dir {} for prune failed: {e}",
                dir.display()
            )));
        }
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "prune dir {} must be a regular non-symlink directory",
            dir.display()
        )));
    }
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(SysError::Io(format!(
                "read dir {} for prune failed: {e}",
                dir.display()
            )));
        }
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(".srx-failed-") && !name_str.starts_with(".rolled-back-v") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(now_utc_secs);
        if now_utc_secs.saturating_sub(modified_secs) < FAILED_ARTIFACT_PRUNE_AGE_SECS {
            continue;
        }
        if meta.file_type().is_dir() {
            remove_dir_all_nofollow(&path, "stale failed update dir")?;
            removed += 1;
        } else if meta.file_type().is_file() {
            remove_regular_file_nofollow(&path, "stale rolled-back db")?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Returns current wall-clock Unix time in seconds.
pub fn system_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn parse_update_semver_num(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

fn parse_update_semver_key(raw: &str) -> Option<(u64, u64, u64, u8, u64)> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core, pre_str) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major = parse_update_semver_num(parts.next()?)?;
    let minor = parse_update_semver_num(parts.next()?)?;
    let patch = parse_update_semver_num(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    let (rank, num) = match pre_str {
        None => (4u8, 0u64),
        Some(p) => {
            if let Some(r_num) = p.strip_prefix('r')
                && !r_num.is_empty()
                && !r_num.contains('.')
            {
                let n = parse_update_semver_num(r_num)?;
                if n == 0 {
                    return None;
                }
                (0u8, n)
            } else {
                let (kind_s, num_s) = p.split_once('.')?;
                let rank = match kind_s {
                    "alpha" => 1u8,
                    "beta" => 2u8,
                    "rc" => 3u8,
                    _ => return None,
                };
                let n = parse_update_semver_num(num_s)?;
                if n == 0 {
                    return None;
                }
                (rank, n)
            }
        }
    };
    Some((major, minor, patch, rank, num))
}

/// Compares two Sharbh SemVer strings (`-rN` < `-alpha.N` < `-beta.N` < `-rc.N` < stable).
///
/// Rejects leading zeros, zero prerelease numbers, and malformed versions by returning `None`.
pub fn compare_update_semver(lhs: &str, rhs: &str) -> Option<std::cmp::Ordering> {
    Some(parse_update_semver_key(lhs)?.cmp(&parse_update_semver_key(rhs)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_prefix(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-update-state-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    #[test]
    fn save_and_load_update_state_roundtrip_and_rejects_unsafe_fields() {
        let dir = temp_prefix("roundtrip");
        let state = UpdateState {
            schema_version: UPDATE_STATE_SCHEMA_VERSION,
            phase: UpdatePhase::Trial,
            active_version: "0.2.1".to_owned(),
            previous_version: Some("0.2.0".to_owned()),
            active_schema_version: 17,
            previous_schema_version: 16,
            boot_attempts: 1,
            first_trial_start_utc_secs: 1_800_000_000,
            boot_healthy: false,
            last_backup_path: Some("srx-kernel.db.pre-v17.bak".to_owned()),
            last_rollback_reason: None,
            pending_audit_receipt: None,
            last_verified_utc_secs: 1_800_000_000,
            min_allowed_semver: Some("0.2.0".to_owned()),
            active_root_json: None,
            tuf_root_version: 1,
            tuf_timestamp_version: 2,
            tuf_snapshot_version: 2,
            tuf_revocation_epoch: 1,
            tuf_targets_version: 2,
            replaced_files: vec!["bin/srx".to_owned()],
            cohort_seed: Some("seed-0123456789abcdef".to_owned()),
        };
        save_update_state(&dir, &state).unwrap_or_else(|e| panic!("save: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(update_state_path(&dir))
                .unwrap_or_else(|e| panic!("stat: {e}"))
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let loaded = load_update_state(&dir)
            .unwrap_or_else(|e| panic!("load: {e}"))
            .unwrap_or_else(|| panic!("expected Some(state)"));
        assert_eq!(loaded, state);

        let mut bad = state.clone();
        bad.last_backup_path = Some("../escape.bak".to_owned());
        assert!(save_update_state(&dir, &bad).is_err());

        let mut bidi = state;
        bidi.active_version = "0.2.1\u{202E}".to_owned();
        assert!(save_update_state(&dir, &bidi).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_standalone_slot_restores_unix_and_flat_layouts() {
        // Unix layout.
        let unix_dir = temp_prefix("unix-rb");
        fs::create_dir_all(unix_dir.join("bin")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::create_dir_all(unix_dir.join("libexec/sharbh"))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::create_dir_all(unix_dir.join("libexec/sharbh.prev"))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::write(unix_dir.join("bin/srx"), b"new-srx").unwrap_or_else(|e| panic!("write: {e}"));
        fs::write(unix_dir.join("bin/srx.prev"), b"old-srx")
            .unwrap_or_else(|e| panic!("write: {e}"));
        fs::write(unix_dir.join("libexec/sharbh/srxd"), b"new-srxd")
            .unwrap_or_else(|e| panic!("write: {e}"));
        fs::write(unix_dir.join("libexec/sharbh.prev/srxd"), b"old-srxd")
            .unwrap_or_else(|e| panic!("write: {e}"));

        let failed = rollback_standalone_slot(&unix_dir, true, &[], 1234)
            .unwrap_or_else(|e| panic!("unix rollback: {e}"));
        assert_eq!(
            fs::read(unix_dir.join("bin/srx")).ok(),
            Some(b"old-srx".to_vec())
        );
        assert_eq!(
            fs::read(unix_dir.join("libexec/sharbh/srxd")).ok(),
            Some(b"old-srxd".to_vec())
        );
        assert_eq!(fs::read(failed.join("srx")).ok(), Some(b"new-srx".to_vec()));
        let _ = fs::remove_dir_all(&unix_dir);

        // Flat layout.
        let flat_dir = temp_prefix("flat-rb");
        fs::write(flat_dir.join("srx.exe"), b"new-exe").unwrap_or_else(|e| panic!("write: {e}"));
        fs::write(flat_dir.join("srx.exe.prev"), b"old-exe")
            .unwrap_or_else(|e| panic!("write: {e}"));
        let failed_flat = rollback_standalone_slot(&flat_dir, false, &["srx.exe".to_owned()], 5678)
            .unwrap_or_else(|e| panic!("flat rollback: {e}"));
        assert_eq!(
            fs::read(flat_dir.join("srx.exe")).ok(),
            Some(b"old-exe".to_vec())
        );
        assert_eq!(
            fs::read(failed_flat.join("srx.exe")).ok(),
            Some(b"new-exe".to_vec())
        );
        let _ = fs::remove_dir_all(&flat_dir);
    }

    #[test]
    fn prune_stale_update_artifacts_skips_fresh_entries() {
        let dir = temp_prefix("prune");
        let fresh = dir.join(".srx-failed-100");
        fs::create_dir_all(&fresh).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let now = system_utc_secs();
        assert_eq!(prune_stale_update_artifacts(&dir, now).ok(), Some(0));
        assert!(fresh.exists());
        assert_eq!(
            prune_stale_update_artifacts(&dir, now + FAILED_ARTIFACT_PRUNE_AGE_SECS + 10).ok(),
            Some(1)
        );
        assert!(!fresh.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_update_state_rejects_control_chars_and_oversized_fields() {
        let base = UpdateState {
            schema_version: UPDATE_STATE_SCHEMA_VERSION,
            phase: UpdatePhase::Idle,
            active_version: "0.2.1".to_owned(),
            ..UpdateState::default()
        };
        assert!(validate_update_state(&base).is_ok());

        for bad_ver in ["0.2.1\n", "0.2.1\x1b[31m", "0.2.1\u{202E}"] {
            let mut st = base.clone();
            st.active_version = bad_ver.to_owned();
            assert!(validate_update_state(&st).is_err());
        }
        let mut oversized_ver = base.clone();
        oversized_ver.active_version = "1".repeat(MAX_UPDATE_VERSION_BYTES + 1);
        assert!(validate_update_state(&oversized_ver).is_err());

        let mut bad_root = base;
        bad_root.active_root_json = Some("{\"k\":\"v\x07\"}".to_owned());
        assert!(validate_update_state(&bad_root).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn load_prune_and_rollback_reject_permissive_hardlink_and_symlink_ancestors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_prefix("unix-hardening");
        let state = UpdateState {
            schema_version: UPDATE_STATE_SCHEMA_VERSION,
            phase: UpdatePhase::Idle,
            active_version: "0.2.1".to_owned(),
            ..UpdateState::default()
        };
        save_update_state(&dir, &state).unwrap_or_else(|e| panic!("save: {e}"));
        let state_path = update_state_path(&dir);

        // Permissive mode rejected.
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 644: {e}"));
        assert!(load_update_state(&dir).is_err());

        // Restore 0600, add hardlink -> rejected.
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
        assert!(load_update_state(&dir).is_ok());
        let alias = dir.join("state.hardlink");
        fs::hard_link(&state_path, &alias).unwrap_or_else(|e| panic!("hardlink: {e}"));
        assert!(load_update_state(&dir).is_err());

        // Prune refuses symlinked directory.
        let link_dir = dir.join("sym-dir");
        std::os::unix::fs::symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            prune_stale_update_artifacts(&link_dir, system_utc_secs()),
            Err(SysError::PathTraversal(_))
        ));

        // Flat rollback refuses symlinked ancestor directory.
        let rb_dir = temp_prefix("flat-sym-ancestor");
        let outside = temp_prefix("outside-rb");
        fs::write(outside.join("srx.exe"), b"new").unwrap_or_else(|e| panic!("write: {e}"));
        fs::write(outside.join("srx.exe.prev"), b"old").unwrap_or_else(|e| panic!("write: {e}"));
        std::os::unix::fs::symlink(&outside, rb_dir.join("sub"))
            .unwrap_or_else(|e| panic!("symlink sub: {e}"));
        assert!(matches!(
            rollback_standalone_slot(&rb_dir, false, &["sub/srx.exe".to_owned()], 999),
            Err(SysError::PathTraversal(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&rb_dir);
        let _ = fs::remove_dir_all(&outside);
    }
}
