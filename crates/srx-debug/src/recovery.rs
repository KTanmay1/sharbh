//! Crash-safe DAP recovery manifests (`(pid, started_ns)` + file BLAKE3, `ADR-0035`).

use crate::store::{
    MAX_SOURCE_FILE_BYTES, SOURCE_MARKER_PREFIX, atomic_write_nofollow, read_bounded_nofollow_file,
};
use crate::types::DebugError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;

/// Schema version for persisted DAP crash recovery manifests.
pub const RECOVERY_MANIFEST_SCHEMA_VER: u32 = 1;
/// Maximum permitted byte size for one crash recovery manifest (`512 KiB`).
pub const MAX_RECOVERY_MANIFEST_BYTES: u64 = 512 * 1024;
/// Maximum number of tracked probe files per manifest.
pub const MAX_RECOVERY_PROBES: usize = 256;
/// Maximum number of tracked debug target processes per manifest.
pub const MAX_RECOVERY_TARGETS: usize = 64;

/// Launch mode recorded for a debuggee process (`attach` targets are never killed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DebugTargetMode {
    Launch,
    Attach,
}

/// Process identity tuple `(pid, started_ns)` protecting against PID reuse during recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedTargetProcess {
    pub pid: u32,
    pub started_ns: u64,
    pub mode: DebugTargetMode,
}

/// Source probe entry pinned to the post-insert file BLAKE3 digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedProbeFile {
    pub probe_id_hex: String,
    pub rel_path: String,
    pub post_insert_blake3_hex: String,
}

/// Persisted crash-recovery manifest for one debug session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrashRecoveryManifest {
    pub schema_version: u32,
    pub session_id: String,
    pub targets: Vec<TrackedTargetProcess>,
    pub probes: Vec<TrackedProbeFile>,
}

/// Outcome of evaluating one tracked debuggee process during crash recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetReapDecision {
    ReapLaunchTree,
    PreserveAttachTarget,
    SkippedStalePid,
}

/// Recovery report item for one tracked target process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRecoveryItem {
    pub pid: u32,
    pub started_ns: u64,
    pub mode: DebugTargetMode,
    pub decision: TargetReapDecision,
}

/// Outcome of attempting to revert one tracked source probe marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeRecoveryStatus {
    Removed,
    DirtyConflict,
    MissingFile,
}

/// Recovery report item for one tracked probe file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRecoveryItem {
    pub probe_id_hex: String,
    pub rel_path: String,
    pub status: ProbeRecoveryStatus,
}

/// Full report returned by [`recover_crash_manifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashRecoveryReport {
    pub targets: Vec<TargetRecoveryItem>,
    pub probes: Vec<ProbeRecoveryItem>,
}

/// Computes the lowercase 64-hex BLAKE3 digest for `bytes`.
pub fn blake3_hex_lower(bytes: &[u8]) -> String {
    let hash = blake3::hash(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in hash.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decides whether a tracked target process may be reaped after a crash.
pub fn evaluate_target_reap_decision(
    target: &TrackedTargetProcess,
    live_started_ns: Option<u64>,
) -> TargetReapDecision {
    match target.mode {
        DebugTargetMode::Attach => TargetReapDecision::PreserveAttachTarget,
        DebugTargetMode::Launch => {
            if target.pid != 0 && live_started_ns == Some(target.started_ns) {
                TargetReapDecision::ReapLaunchTree
            } else {
                TargetReapDecision::SkippedStalePid
            }
        }
    }
}

impl CrashRecoveryManifest {
    /// Creates an empty manifest at [`RECOVERY_MANIFEST_SCHEMA_VER`].
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            schema_version: RECOVERY_MANIFEST_SCHEMA_VER,
            session_id: session_id.into(),
            targets: Vec::new(),
            probes: Vec::new(),
        }
    }

    /// Validates schema version, bounds, relative paths, and hex digests.
    pub fn validate(&self) -> Result<(), DebugError> {
        if self.schema_version != RECOVERY_MANIFEST_SCHEMA_VER {
            return Err(DebugError::Storage(format!(
                "unsupported recovery manifest schema_version {}",
                self.schema_version
            )));
        }
        if self.session_id.is_empty()
            || self.session_id.len() > 128
            || self
                .session_id
                .chars()
                .any(|c| c.is_control() || crate::disasm::is_invisible_format(c))
        {
            return Err(DebugError::Storage(
                "invalid recovery manifest session_id".to_owned(),
            ));
        }
        if self.targets.len() > MAX_RECOVERY_TARGETS {
            return Err(DebugError::Storage(format!(
                "recovery manifest targets exceed {MAX_RECOVERY_TARGETS}"
            )));
        }
        if self.probes.len() > MAX_RECOVERY_PROBES {
            return Err(DebugError::Storage(format!(
                "recovery manifest probes exceed {MAX_RECOVERY_PROBES}"
            )));
        }
        for probe in &self.probes {
            validate_rel_probe_path(&probe.rel_path)?;
            if !is_lower_hex(&probe.probe_id_hex) || probe.probe_id_hex.len() > 128 {
                return Err(DebugError::Storage(
                    "invalid probe_id_hex in recovery manifest".to_owned(),
                ));
            }
            if probe.post_insert_blake3_hex.len() != 64
                || !is_lower_hex(&probe.post_insert_blake3_hex)
            {
                return Err(DebugError::Storage(
                    "post_insert_blake3_hex must be 64 lowercase hex chars".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Persists the validated manifest atomically with mode `0o600` via `O_NOFOLLOW`.
    pub fn save_nofollow(&self, path: &Path) -> Result<(), DebugError> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| DebugError::Storage(format!("serialize recovery manifest failed: {e}")))?;
        if bytes.len() as u64 > MAX_RECOVERY_MANIFEST_BYTES {
            return Err(DebugError::Storage(format!(
                "recovery manifest exceeds {MAX_RECOVERY_MANIFEST_BYTES} bytes"
            )));
        }
        atomic_write_nofollow(path, &bytes, 0o600)
    }

    /// Reads, parses, and validates a persisted manifest via bounded `O_NOFOLLOW` I/O.
    pub fn load_nofollow(path: &Path) -> Result<Self, DebugError> {
        let (content, _) = read_bounded_nofollow_file(path, MAX_RECOVERY_MANIFEST_BYTES)?;
        let manifest: Self = serde_json::from_str(&content)
            .map_err(|e| DebugError::Storage(format!("parse recovery manifest failed: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Reaps verified `launch` targets and reverts unmodified probe markers without overwriting edits.
pub fn recover_crash_manifest<F, K>(
    workspace_root: &Path,
    manifest: &CrashRecoveryManifest,
    mut lookup_started_ns: F,
    mut reap_launch_pid: K,
) -> Result<CrashRecoveryReport, DebugError>
where
    F: FnMut(u32) -> Option<u64>,
    K: FnMut(u32),
{
    manifest.validate()?;
    let canon_ws = fs::canonicalize(workspace_root).map_err(|e| {
        DebugError::WorkspaceEscape(format!(
            "canonicalize workspace {} failed: {e}",
            workspace_root.display()
        ))
    })?;

    let mut targets = Vec::with_capacity(manifest.targets.len());
    for target in &manifest.targets {
        let live_started_ns = match target.mode {
            DebugTargetMode::Attach => None,
            DebugTargetMode::Launch => lookup_started_ns(target.pid),
        };
        let decision = evaluate_target_reap_decision(target, live_started_ns);
        if decision == TargetReapDecision::ReapLaunchTree {
            reap_launch_pid(target.pid);
        }
        targets.push(TargetRecoveryItem {
            pid: target.pid,
            started_ns: target.started_ns,
            mode: target.mode,
            decision,
        });
    }

    let mut probes = Vec::with_capacity(manifest.probes.len());
    for probe in &manifest.probes {
        let status = recover_single_probe(&canon_ws, probe)?;
        probes.push(ProbeRecoveryItem {
            probe_id_hex: probe.probe_id_hex.clone(),
            rel_path: probe.rel_path.clone(),
            status,
        });
    }

    Ok(CrashRecoveryReport { targets, probes })
}

fn recover_single_probe(
    canon_ws: &Path,
    probe: &TrackedProbeFile,
) -> Result<ProbeRecoveryStatus, DebugError> {
    let Some(abs_path) = resolve_confined_existing_probe(canon_ws, &probe.rel_path)? else {
        return Ok(ProbeRecoveryStatus::MissingFile);
    };
    let (content, original_mode) = read_bounded_nofollow_file(&abs_path, MAX_SOURCE_FILE_BYTES)?;
    let actual_hex = blake3_hex_lower(content.as_bytes());
    if !bool::from(
        actual_hex
            .as_bytes()
            .ct_eq(probe.post_insert_blake3_hex.as_bytes()),
    ) {
        return Ok(ProbeRecoveryStatus::DirtyConflict);
    }
    let eol = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let had_trailing_nl = content.ends_with('\n');
    let needle = format!("{SOURCE_MARKER_PREFIX}{}", probe.probe_id_hex);
    let kept: Vec<&str> = content
        .lines()
        .filter(|line| !line.starts_with(&needle))
        .collect();
    let mut updated = kept.join(eol);
    if had_trailing_nl && !updated.is_empty() {
        updated.push_str(eol);
    }
    atomic_write_nofollow(
        &abs_path,
        updated.as_bytes(),
        original_mode.unwrap_or(0o644),
    )?;
    Ok(ProbeRecoveryStatus::Removed)
}

fn resolve_confined_existing_probe(
    canon_ws: &Path,
    rel_path: &str,
) -> Result<Option<PathBuf>, DebugError> {
    validate_rel_probe_path(rel_path)?;
    let mut current = canon_ws.to_path_buf();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                current.push(seg);
                let meta = match fs::symlink_metadata(&current) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(e) => {
                        return Err(DebugError::WorkspaceEscape(format!(
                            "stat probe path {} failed: {e}",
                            current.display()
                        )));
                    }
                };
                if meta.file_type().is_symlink() {
                    return Err(DebugError::WorkspaceEscape(format!(
                        "symlink rejected during recovery: {}",
                        current.display()
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DebugError::WorkspaceEscape(format!(
                    "probe path escapes workspace root: {rel_path}"
                )));
            }
        }
    }
    let meta = match fs::symlink_metadata(&current) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(DebugError::WorkspaceEscape(format!("stat failed: {e}"))),
    };
    if !meta.file_type().is_file() {
        return Err(DebugError::WorkspaceEscape(format!(
            "probe target is not a regular file: {rel_path}"
        )));
    }
    let canon = fs::canonicalize(&current)
        .map_err(|e| DebugError::WorkspaceEscape(format!("canonicalize failed: {e}")))?;
    if !canon.starts_with(canon_ws) {
        return Err(DebugError::WorkspaceEscape(format!(
            "canonical probe path escapes workspace: {rel_path}"
        )));
    }
    Ok(Some(canon))
}

fn validate_rel_probe_path(rel_path: &str) -> Result<(), DebugError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path.starts_with('/')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::disasm::is_invisible_format(c))
    {
        return Err(DebugError::WorkspaceEscape(format!(
            "invalid probe relative path: {rel_path}"
        )));
    }
    for comp in Path::new(rel_path).components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(DebugError::WorkspaceEscape(format!(
                "probe path escapes workspace root: {rel_path}"
            )));
        }
    }
    Ok(())
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> Result<PathBuf, String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-dbg-recovery-{label}-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
        Ok(dir)
    }

    #[test]
    fn manifest_save_load_0600_and_rejects_bad_schema_or_traversal() -> Result<(), String> {
        let dir = temp_dir("manifest")?;
        let path = dir.join("recovery.json");
        let mut manifest = CrashRecoveryManifest::new("sess-1");
        manifest.targets.push(TrackedTargetProcess {
            pid: 42,
            started_ns: 999,
            mode: DebugTargetMode::Launch,
        });
        manifest.probes.push(TrackedProbeFile {
            probe_id_hex: "abcd".to_owned(),
            rel_path: "src/lib.rs".to_owned(),
            post_insert_blake3_hex: "a".repeat(64),
        });
        manifest.save_nofollow(&path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let reloaded = CrashRecoveryManifest::load_nofollow(&path).map_err(|e| e.to_string())?;
        assert_eq!(reloaded, manifest);

        let mut bad_schema = manifest.clone();
        bad_schema.schema_version = 9;
        assert!(bad_schema.validate().is_err());

        let mut bad_path = manifest;
        bad_path.probes[0].rel_path = "../escape.rs".to_owned();
        assert!(bad_path.validate().is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn recovery_reaps_only_matching_launch_never_kills_attach_or_stale_pid() -> Result<(), String> {
        let dir = temp_dir("targets")?;
        let mut manifest = CrashRecoveryManifest::new("sess-2");
        manifest.targets = vec![
            TrackedTargetProcess {
                pid: 101,
                started_ns: 5000,
                mode: DebugTargetMode::Launch,
            },
            TrackedTargetProcess {
                pid: 102,
                started_ns: 6000,
                mode: DebugTargetMode::Launch,
            },
            TrackedTargetProcess {
                pid: 103,
                started_ns: 7000,
                mode: DebugTargetMode::Attach,
            },
        ];
        let mut reaped = Vec::new();
        let report = recover_crash_manifest(
            &dir,
            &manifest,
            |pid| match pid {
                101 => Some(5000),
                102 => Some(9999),
                103 => Some(7000),
                _ => None,
            },
            |pid| reaped.push(pid),
        )
        .map_err(|e| e.to_string())?;

        assert_eq!(reaped, vec![101]);
        assert_eq!(
            report.targets[0].decision,
            TargetReapDecision::ReapLaunchTree
        );
        assert_eq!(
            report.targets[1].decision,
            TargetReapDecision::SkippedStalePid
        );
        assert_eq!(
            report.targets[2].decision,
            TargetReapDecision::PreserveAttachTarget
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn recovery_removes_clean_probe_and_marks_user_edited_file_dirty_conflict() -> Result<(), String>
    {
        let dir = temp_dir("probes")?;
        let clean_file = dir.join("clean.rs");
        let dirty_file = dir.join("dirty.rs");
        let clean_with_probe = format!("fn a() {{}}\n{SOURCE_MARKER_PREFIX}00aa expr1\n");
        let dirty_with_probe = format!("fn b() {{}}\n{SOURCE_MARKER_PREFIX}00bb expr2\n");
        let dirty_user_edit =
            format!("fn b() {{ let x = 1; }}\n{SOURCE_MARKER_PREFIX}00bb expr2\n");
        fs::write(&clean_file, clean_with_probe.as_bytes()).map_err(|e| e.to_string())?;
        fs::write(&dirty_file, dirty_user_edit.as_bytes()).map_err(|e| e.to_string())?;

        let mut manifest = CrashRecoveryManifest::new("sess-3");
        manifest.probes = vec![
            TrackedProbeFile {
                probe_id_hex: "00aa".to_owned(),
                rel_path: "clean.rs".to_owned(),
                post_insert_blake3_hex: blake3_hex_lower(clean_with_probe.as_bytes()),
            },
            TrackedProbeFile {
                probe_id_hex: "00bb".to_owned(),
                rel_path: "dirty.rs".to_owned(),
                post_insert_blake3_hex: blake3_hex_lower(dirty_with_probe.as_bytes()),
            },
            TrackedProbeFile {
                probe_id_hex: "00cc".to_owned(),
                rel_path: "missing.rs".to_owned(),
                post_insert_blake3_hex: "b".repeat(64),
            },
        ];

        let report =
            recover_crash_manifest(&dir, &manifest, |_| None, |_| {}).map_err(|e| e.to_string())?;
        assert_eq!(report.probes[0].status, ProbeRecoveryStatus::Removed);
        assert_eq!(report.probes[1].status, ProbeRecoveryStatus::DirtyConflict);
        assert_eq!(report.probes[2].status, ProbeRecoveryStatus::MissingFile);

        assert_eq!(
            fs::read_to_string(&clean_file).map_err(|e| e.to_string())?,
            "fn a() {}\n"
        );
        assert_eq!(
            fs::read_to_string(&dirty_file).map_err(|e| e.to_string())?,
            dirty_user_edit
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
