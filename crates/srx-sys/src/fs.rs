//! Root-confined filesystem operations rejecting symlinks, FIFOs, and path traversal.

use crate::{OsFs, SysError};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Opaque validated directory root handle for confined filesystem access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedDir(PathBuf);

impl ConfinedDir {
    /// Opens and validates an existing non-symlink directory root.
    pub fn open(path: &Path) -> Result<Self, SysError> {
        if path
            .to_string_lossy()
            .chars()
            .any(crate::is_invisible_format)
        {
            return Err(SysError::PathTraversal(
                "root contains control or invisible characters".to_owned(),
            ));
        }
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| SysError::Io(format!("stat root {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(SysError::PathTraversal(format!(
                "root is a symlink: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(SysError::Io(format!(
                "root is not a directory: {}",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| SysError::Io(format!("canonicalize root {}: {e}", path.display())))?;
        Ok(Self(canonical))
    }

    /// Returns the canonical root path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

pub(crate) fn validate_rel_components(rel_path: &str) -> Result<Vec<String>, SysError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| SysError::PathTraversal(rel_path.to_owned()))?;
                if s.is_empty()
                    || s.contains('\\')
                    || s.ends_with('.')
                    || s.starts_with(' ')
                    || s.ends_with(' ')
                    || crate::is_windows_reserved_name(s)
                {
                    return Err(SysError::PathTraversal(rel_path.to_owned()));
                }
                parts.push(s.to_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SysError::PathTraversal(rel_path.to_owned()));
            }
        }
    }
    if parts.is_empty() {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    Ok(parts)
}

/// Default root-confined OS filesystem adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeFs;

/// Unix `O_NOFOLLOW` open flag exported from `rustix::fs::OFlags`.
#[cfg(unix)]
pub const UNIX_O_NOFOLLOW: i32 =
    i32::from_ne_bytes(rustix::fs::OFlags::NOFOLLOW.bits().to_ne_bytes());

/// Unix `O_NONBLOCK` open flag exported from `rustix::fs::OFlags`.
#[cfg(unix)]
pub const UNIX_O_NONBLOCK: i32 =
    i32::from_ne_bytes(rustix::fs::OFlags::NONBLOCK.bits().to_ne_bytes());

/// Returns the current Unix effective user ID via safe `rustix`.
#[cfg(unix)]
#[must_use]
pub fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Returns the current Unix real user ID via safe `rustix`.
#[cfg(unix)]
#[must_use]
pub fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Widens a raw `st_mode` value to `u32`.
///
/// The field is `u16` on macOS and `u32` on Linux. The generic bound keeps each call site valid
/// on both platforms. A direct `u32::from` call is a same-type conversion on Linux.
#[cfg(unix)]
fn stat_mode_bits(raw_mode: impl Into<u32>) -> u32 {
    raw_mode.into()
}

#[cfg(unix)]
fn check_dir_fd_stat(
    fd: &rustix::fd::OwnedFd,
    expected_uid: u32,
    forbidden_mode_bits: u32,
    label: &str,
) -> Result<(), SysError> {
    use rustix::fs::{FileType, fstat};
    let st = fstat(fd).map_err(|e| SysError::Io(format!("fstat {label}: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(SysError::PathTraversal(format!(
            "{label} must be a regular non-symlink directory"
        )));
    }
    if st.st_uid != expected_uid {
        return Err(SysError::Io(format!(
            "{label} owner uid {} does not match current uid {expected_uid}",
            st.st_uid
        )));
    }
    let mode = stat_mode_bits(st.st_mode) & 0o7777;
    if (mode & forbidden_mode_bits) != 0 {
        return Err(SysError::Io(format!(
            "{label} mode {mode:04o} violates private mask {forbidden_mode_bits:04o}"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn step_dir_fd_nofollow(
    parent: &rustix::fd::OwnedFd,
    segment: &str,
    expected_uid: u32,
    forbidden_mode_bits: u32,
    label: &str,
) -> Result<rustix::fd::OwnedFd, SysError> {
    use rustix::fs::{Mode, OFlags, openat};
    let fd = openat(
        parent,
        segment,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SysError::PathTraversal(format!("openat {label} `{segment}`: {e}")))?;
    check_dir_fd_stat(&fd, expected_uid, forbidden_mode_bits, label)?;
    Ok(fd)
}

/// Walks `root` -> `subdirs` -> `rel_leaf_parts` on Unix with `openat(O_NOFOLLOW | O_CLOEXEC)`.
///
/// Checks owner UID and mode masks on every directory fd, then checks `nlink == 1`, regular file,
/// owner UID, mode mask `0o7077`, and `max_bytes` on the opened leaf fd before reading.
#[cfg(unix)]
pub fn read_confined_private_file_unix(
    root: &Path,
    subdirs: &[(&str, u32)],
    rel_subdirs: &[&str],
    leaf: &str,
    root_forbidden_mode: u32,
    subdir_forbidden_mode: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, SysError> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use std::io::Read;
    let expected_uid = current_euid();
    let mut dir_fd = openat(
        rustix::fs::CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SysError::PathTraversal(format!("openat root dir: {e}")))?;
    check_dir_fd_stat(&dir_fd, expected_uid, root_forbidden_mode, "root dir")?;

    for &(seg, mask) in subdirs {
        dir_fd = step_dir_fd_nofollow(&dir_fd, seg, expected_uid, mask, "config dir")?;
    }
    for seg in rel_subdirs {
        dir_fd = step_dir_fd_nofollow(
            &dir_fd,
            seg,
            expected_uid,
            subdir_forbidden_mode,
            "shader subdir",
        )?;
    }

    let file_fd = openat(
        &dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SysError::PathTraversal(format!("openat leaf `{leaf}`: {e}")))?;
    let st = fstat(&file_fd).map_err(|e| SysError::Io(format!("fstat leaf `{leaf}`: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(SysError::PathTraversal(format!(
            "leaf `{leaf}` must be a regular non-symlink file"
        )));
    }
    // `st_nlink` is `u16`, `u32`, or `u64` by platform. The literal takes the field type.
    if st.st_nlink != 1 {
        return Err(SysError::PathTraversal(format!(
            "leaf `{leaf}` must not have hard links (nlink={})",
            st.st_nlink
        )));
    }
    if st.st_uid != expected_uid {
        return Err(SysError::Io(format!(
            "leaf `{leaf}` owner uid {} does not match current uid {expected_uid}",
            st.st_uid
        )));
    }
    let mode = stat_mode_bits(st.st_mode) & 0o7777;
    if (mode & 0o7077) != 0 {
        return Err(SysError::Io(format!(
            "leaf `{leaf}` mode {mode:04o} violates private mask 7077"
        )));
    }
    if st.st_size < 0 || (st.st_size as u64) > max_bytes as u64 {
        return Err(SysError::Io(format!(
            "leaf `{leaf}` exceeds {max_bytes} byte limit"
        )));
    }

    let file = std::fs::File::from(file_fd);
    let mut bytes = Vec::with_capacity((st.st_size as u64).min(max_bytes as u64) as usize);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| SysError::Io(format!("read leaf `{leaf}`: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(SysError::Io(format!(
            "leaf `{leaf}` exceeds {max_bytes} byte limit"
        )));
    }
    Ok(bytes)
}

#[cfg(unix)]
mod imp {
    use super::*;
    use rustix::fs::{
        AtFlags, FileType, Mode, OFlags, Stat, fstat, fsync, openat, renameat, unlinkat,
    };
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn open_root_dir(root: &ConfinedDir) -> Result<OwnedFd, SysError> {
        let fd = openat(
            rustix::fs::CWD,
            root.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SysError::PathTraversal(format!("open root failed: {e}")))?;
        Ok(fd)
    }

    /// Classifies a `rustix` error from a confined `openat` walk. `NOENT` means
    /// the name resolved inside the root but does not exist, so it maps to
    /// [`SysError::NotFound`] with the relative path. Every other error keeps
    /// [`SysError::PathTraversal`], so a symlink or other escape never turns into
    /// a not-found reply that could reveal whether an outside file exists.
    fn classify_confined_err(e: rustix::io::Errno, rel_path: &str, what: &str) -> SysError {
        if e == rustix::io::Errno::NOENT {
            SysError::NotFound(rel_path.to_owned())
        } else {
            SysError::PathTraversal(format!("{what}: {e}"))
        }
    }

    fn walk_parents(
        root: &ConfinedDir,
        parents: &[String],
        create: bool,
        rel_path: &str,
    ) -> Result<OwnedFd, SysError> {
        let mut dir_fd = open_root_dir(root)?;
        for seg in parents {
            if create {
                let _ = rustix::fs::mkdirat(&dir_fd, seg.as_str(), Mode::from_bits_truncate(0o755));
            }
            dir_fd = openat(
                &dir_fd,
                seg.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                classify_confined_err(e, rel_path, &format!("segment `{seg}` rejected"))
            })?;
        }
        Ok(dir_fd)
    }

    fn open_stage_dir(
        root: &ConfinedDir,
        parent_fd: &OwnedFd,
    ) -> Result<(OwnedFd, bool), SysError> {
        let root_fd = open_root_dir(root)?;
        if let Ok(git_fd) = openat(
            &root_fd,
            ".git",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            let _ = rustix::fs::mkdirat(&git_fd, "srx-tmp", Mode::from_bits_truncate(0o700));
            if let Ok(tmp_fd) = openat(
                &git_fd,
                "srx-tmp",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                return Ok((tmp_fd, true));
            }
        }
        let cloned = rustix::io::dup(parent_fd)
            .map_err(|e| SysError::Io(format!("dup stage dir failed: {e}")))?;
        Ok((cloned, false))
    }

    pub(super) fn open_read_nofollow_under(
        root: &ConfinedDir,
        rel_path: &str,
    ) -> Result<File, SysError> {
        let parts = validate_rel_components(rel_path)?;
        let (leaf, parents) = match parts.split_last() {
            Some(pair) => pair,
            None => return Err(SysError::PathTraversal(rel_path.to_owned())),
        };
        let parent_fd = walk_parents(root, parents, false, rel_path)?;
        let file_fd = openat(
            &parent_fd,
            leaf.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| classify_confined_err(e, rel_path, &format!("open `{rel_path}` rejected")))?;

        let st: Stat = fstat(&file_fd).map_err(|e| SysError::Io(format!("fstat failed: {e}")))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(SysError::PathTraversal(format!(
                "non-regular file rejected: {rel_path}"
            )));
        }

        Ok(File::from(file_fd))
    }

    pub(super) fn read_capped_under(
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError> {
        let file = open_read_nofollow_under(root, rel_path)?;
        let mut out = Vec::new();
        file.take(max_bytes)
            .read_to_end(&mut out)
            .map_err(|e| SysError::Io(format!("read `{rel_path}` failed: {e}")))?;
        Ok(out)
    }

    pub(super) fn write_atomic_under(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        write_atomic_under_mode(root, rel_path, bytes, None)
    }

    /// Writes `bytes` atomically beneath `root`, keeping the permission bits of an existing
    /// regular target. A new file keeps the private `0600` creation mode.
    pub(super) fn write_atomic_preserving_under(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        let mode = existing_regular_mode(root, rel_path);
        write_atomic_under_mode(root, rel_path, bytes, mode)
    }

    /// Reads the `rwx` bits of an existing regular target beneath `root`. Returns `None` when
    /// the target is absent, a symlink, or not a regular file, so a new file keeps the private
    /// `0600` creation mode and a non-regular target still fails closed in the write path.
    fn existing_regular_mode(root: &ConfinedDir, rel_path: &str) -> Option<u32> {
        let parts = validate_rel_components(rel_path).ok()?;
        let (leaf, parents) = parts.split_last()?;
        let parent_fd = walk_parents(root, parents, false, rel_path).ok()?;
        let st = rustix::fs::statat(&parent_fd, leaf.as_str(), AtFlags::SYMLINK_NOFOLLOW).ok()?;
        (FileType::from_raw_mode(st.st_mode) == FileType::RegularFile)
            .then(|| stat_mode_bits(st.st_mode) & 0o777)
    }

    /// Writes `bytes` atomically beneath `root` and applies the permission bits in `mode`
    /// to the temp file before the rename. `None` keeps the private `0600` creation mode.
    pub(super) fn write_atomic_under_mode(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
        mode: Option<u32>,
    ) -> Result<(), SysError> {
        let parts = validate_rel_components(rel_path)?;
        let (leaf, parents) = match parts.split_last() {
            Some(pair) => pair,
            None => return Err(SysError::PathTraversal(rel_path.to_owned())),
        };
        let parent_fd = walk_parents(root, parents, true, rel_path)?;

        // Reject pre-existing symlink or non-regular file at the target name before writing.
        if let Ok(st) = rustix::fs::statat(&parent_fd, leaf.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        {
            return Err(SysError::PathTraversal(format!(
                "target is not a regular file: {rel_path}"
            )));
        }

        let (stage_fd, in_git_tmp) = open_stage_dir(root, &parent_fd)?;
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".srx-tmp-{}-{seq}", std::process::id());
        let tmp_fd = openat(
            &stage_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("create temp failed: {e}")))?;

        let mut tmp_file = File::from(tmp_fd);
        let write_res = tmp_file
            .write_all(bytes)
            .and_then(|()| apply_mode(&tmp_file, mode))
            .and_then(|()| tmp_file.sync_all());
        if let Err(e) = write_res {
            let _ = unlinkat(&stage_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(SysError::Io(format!("write temp failed: {e}")));
        }
        drop(tmp_file);

        if let Err(e) = renameat(&stage_fd, tmp_name.as_str(), &parent_fd, leaf.as_str()) {
            let _ = unlinkat(&stage_fd, tmp_name.as_str(), AtFlags::empty());
            if in_git_tmp {
                return write_atomic_sibling(&parent_fd, leaf, bytes, mode);
            }
            return Err(SysError::Io(format!("atomic rename failed: {e}")));
        }
        fsync(&parent_fd).map_err(|e| SysError::Io(format!("parent fsync failed: {e}")))?;
        Ok(())
    }

    /// Applies the `rwx` bits of `mode` to the open temp file through `fchmod`.
    /// The mask drops the setuid, setgid, and sticky bits, so a clone never creates
    /// a privileged binary.
    fn apply_mode(file: &File, mode: Option<u32>) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let Some(mode) = mode else {
            return Ok(());
        };
        let masked = mode & 0o777;
        // The temp file is already open with `O_EXCL | O_NOFOLLOW`; this is an fd-based chmod.
        #[allow(clippy::disallowed_methods)]
        let perms = std::fs::Permissions::from_mode(masked);
        file.set_permissions(perms)
    }

    fn write_atomic_sibling(
        parent_fd: &OwnedFd,
        leaf: &str,
        bytes: &[u8],
        mode: Option<u32>,
    ) -> Result<(), SysError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".srx-tmp-{}-{seq}", std::process::id());
        let tmp_fd = openat(
            parent_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("create sibling temp failed: {e}")))?;
        let mut tmp_file = File::from(tmp_fd);
        let write_res = tmp_file
            .write_all(bytes)
            .and_then(|()| apply_mode(&tmp_file, mode))
            .and_then(|()| tmp_file.sync_all());
        if let Err(e) = write_res {
            let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(SysError::Io(format!("write sibling temp failed: {e}")));
        }
        drop(tmp_file);
        if let Err(e) = renameat(parent_fd, tmp_name.as_str(), parent_fd, leaf) {
            let _ = unlinkat(parent_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(SysError::Io(format!("sibling rename failed: {e}")));
        }
        fsync(parent_fd).map_err(|e| SysError::Io(format!("parent fsync failed: {e}")))?;
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn resolve_under(root: &ConfinedDir, rel_path: &str) -> Result<PathBuf, SysError> {
        let parts = validate_rel_components(rel_path)?;
        let mut cur = root.as_path().to_path_buf();
        for (idx, seg) in parts.iter().enumerate() {
            cur.push(seg);
            if idx + 1 < parts.len() {
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                        return Err(SysError::PathTraversal(rel_path.to_owned()));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(SysError::Io(format!("stat {}: {e}", cur.display())));
                    }
                }
            }
        }
        Ok(cur)
    }

    pub(super) fn open_read_nofollow_under(
        root: &ConfinedDir,
        rel_path: &str,
    ) -> Result<File, SysError> {
        let target = resolve_under(root, rel_path)?;
        let meta = fs::symlink_metadata(&target)
            .map_err(|e| SysError::Io(format!("stat {}: {e}", target.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SysError::PathTraversal(rel_path.to_owned()));
        }
        let file = File::open(&target)
            .map_err(|e| SysError::Io(format!("open {}: {e}", target.display())))?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("stat {}: {e}", target.display())))?;
        if !fmeta.file_type().is_file() {
            return Err(SysError::PathTraversal(rel_path.to_owned()));
        }
        Ok(file)
    }

    pub(super) fn read_capped_under(
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError> {
        let file = open_read_nofollow_under(root, rel_path)?;
        let mut out = Vec::new();
        file.take(max_bytes)
            .read_to_end(&mut out)
            .map_err(|e| SysError::Io(format!("read `{rel_path}` failed: {e}")))?;
        Ok(out)
    }

    pub(super) fn write_atomic_under(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        write_atomic_under_mode(root, rel_path, bytes, None)
    }

    /// Windows has no Unix mode bits, so this forwards to `write_atomic_under`.
    pub(super) fn write_atomic_preserving_under(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        write_atomic_under(root, rel_path, bytes)
    }

    /// Writes `bytes` atomically beneath `root`. Windows has no Unix mode bits, so `_mode`
    /// is accepted for API parity and ignored.
    pub(super) fn write_atomic_under_mode(
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
        _mode: Option<u32>,
    ) -> Result<(), SysError> {
        let target = resolve_under(root, rel_path)?;
        let parent = target
            .parent()
            .ok_or_else(|| SysError::PathTraversal(rel_path.to_owned()))?;
        fs::create_dir_all(parent)
            .map_err(|e| SysError::Io(format!("mkdir {}: {e}", parent.display())))?;
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(SysError::PathTraversal(rel_path.to_owned()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SysError::Io(format!("stat {}: {e}", target.display())));
            }
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".srx-tmp-{}-{seq}", std::process::id()));
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| SysError::Io(format!("create temp: {e}")))?;
        if let Err(e) = tmp.write_all(bytes).and_then(|()| tmp.sync_all()) {
            drop(tmp);
            let _ = fs::remove_file(&tmp_path);
            return Err(SysError::Io(format!("write temp: {e}")));
        }
        drop(tmp);
        if let Err(e) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SysError::Io(format!("rename temp: {e}")));
        }
        Ok(())
    }
}

impl NativeFs {
    /// Opens a regular file strictly beneath `root` using `O_NOFOLLOW` for bounded streaming reads.
    pub fn open_read_nofollow_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
    ) -> Result<std::fs::File, SysError> {
        imp::open_read_nofollow_under(root, rel_path)
    }

    /// Writes `bytes` atomically beneath `root` and applies the Unix permission bits in
    /// `mode` to the temp file before the rename. Setuid, setgid, and sticky bits are dropped.
    /// `None` keeps the private `0600` creation mode. Non-Unix targets ignore `mode`.
    pub(crate) fn write_atomic_under_mode(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
        mode: Option<u32>,
    ) -> Result<(), SysError> {
        imp::write_atomic_under_mode(root, rel_path, bytes, mode)
    }
}

impl OsFs for NativeFs {
    fn read_capped_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, SysError> {
        imp::read_capped_under(root, rel_path, max_bytes)
    }

    fn write_atomic_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        imp::write_atomic_under(root, rel_path, bytes)
    }

    fn write_atomic_preserving_under(
        &self,
        root: &ConfinedDir,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), SysError> {
        imp::write_atomic_preserving_under(root, rel_path, bytes)
    }
}

/// Validates that a directory or file path is non-empty, has no parent traversal,
/// and contains no control, BiDi, or invisible formatting characters.
pub fn validate_clean_dir_path(path: &Path, label: &str) -> Result<(), SysError> {
    if path.as_os_str().is_empty() {
        return Err(SysError::PathTraversal(format!(
            "{label} must not be empty"
        )));
    }
    if path
        .to_string_lossy()
        .chars()
        .any(crate::is_invisible_format)
    {
        return Err(SysError::PathTraversal(format!(
            "{label} contains control or invisible characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SysError::PathTraversal(format!(
            "{label} must not contain parent traversal"
        )));
    }
    Ok(())
}

pub(crate) fn check_parent_dir_not_symlink(path: &Path) -> Result<PathBuf, SysError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    #[cfg(unix)]
    let parent = resolve_parent_dir(parent)?;
    #[cfg(not(unix))]
    let parent = parent.to_path_buf();
    let parent_meta = std::fs::symlink_metadata(&parent)
        .map_err(|e| SysError::Io(format!("stat parent `{}` failed: {e}", parent.display())))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "parent is symlink or not a directory: {}",
            parent.display()
        )));
    }
    Ok(parent)
}

/// Opens an existing non-symlink regular file without blocking on FIFOs, returning `Ok(None)`
/// when the path does not exist, and checks `(dev, ino)` equality on Unix to prevent TOCTOU swaps.
pub fn open_regular_read_nofollow_if_exists(
    path: &Path,
) -> Result<Option<std::fs::File>, SysError> {
    validate_clean_dir_path(path, "source")?;
    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat source `{}` failed: {e}",
                path.display()
            )));
        }
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(SysError::PathTraversal(format!(
            "source is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, openat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!("open parent `{}` failed: {e}", parent.display()))
        })?;
        let fd = match openat(
            &dir_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => {
                return Err(SysError::Io(format!(
                    "open source `{}` failed: {e}",
                    path.display()
                )));
            }
        };
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SysError::Io(format!(
                "open source `{}` failed: {e}",
                path.display()
            )));
        }
    };
    let fmeta = file
        .metadata()
        .map_err(|e| SysError::Io(format!("fstat source `{}` failed: {e}", path.display())))?;
    if !fmeta.is_file() {
        return Err(SysError::PathTraversal(format!(
            "source is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(SysError::PathTraversal(format!(
                "source changed between stat and open: {}",
                path.display()
            )));
        }
    }
    Ok(Some(file))
}

/// Opens an existing non-symlink regular file without blocking on FIFOs and checks
/// `(dev, ino)` equality between `symlink_metadata` and `fstat` on Unix to prevent TOCTOU swaps.
pub fn open_regular_read_nofollow(path: &Path) -> Result<std::fs::File, SysError> {
    validate_clean_dir_path(path, "source")?;
    let pre_meta = std::fs::symlink_metadata(path)
        .map_err(|e| SysError::Io(format!("stat source `{}` failed: {e}", path.display())))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(SysError::PathTraversal(format!(
            "source is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, openat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!("open parent `{}` failed: {e}", parent.display()))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SysError::Io(format!("open source `{}` failed: {e}", path.display())))?;
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| SysError::Io(format!("open source `{}` failed: {e}", path.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| SysError::Io(format!("fstat source `{}` failed: {e}", path.display())))?;
    if !fmeta.is_file() {
        return Err(SysError::PathTraversal(format!(
            "source is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(SysError::PathTraversal(format!(
                "source changed between stat and open: {}",
                path.display()
            )));
        }
    }
    Ok(file)
}

/// Reads a non-symlink regular file without blocking on FIFOs, failing closed if size exceeds `max_bytes`.
pub fn read_regular_file_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, SysError> {
    validate_clean_dir_path(path, label)?;
    let file = open_regular_read_nofollow(path)?;
    let fmeta = file
        .metadata()
        .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
    if fmeta.len() > max_bytes {
        return Err(SysError::Io(format!("{label} exceeds {max_bytes} bytes")));
    }
    let mut out = Vec::with_capacity(fmeta.len().min(64 * 1024) as usize);
    let cap = max_bytes.saturating_add(1);
    file.take(cap)
        .read_to_end(&mut out)
        .map_err(|e| SysError::Io(format!("read {label} `{}` failed: {e}", path.display())))?;
    if out.len() as u64 > max_bytes {
        return Err(SysError::Io(format!("{label} exceeds {max_bytes} bytes")));
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn is_system_root_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

#[cfg(not(target_os = "macos"))]
fn is_system_root_symlink(_path: &Path) -> bool {
    false
}

/// Resolves a parent directory that is one of the macOS root links (`/tmp`, `/var`, `/etc`).
///
/// `check_ancestors_no_symlink` already accepts these links. Their canonical `/private/...`
/// path lets a later `O_DIRECTORY | O_NOFOLLOW` open succeed. Every other path is unchanged.
#[cfg(unix)]
pub(crate) fn resolve_parent_dir(parent: &Path) -> Result<PathBuf, SysError> {
    if !is_system_root_symlink(parent) {
        return Ok(parent.to_path_buf());
    }
    std::fs::canonicalize(parent).map_err(|e| {
        SysError::Io(format!(
            "canonicalize parent `{}` failed: {e}",
            parent.display()
        ))
    })
}

pub(crate) fn check_ancestors_no_symlink(path: &Path) -> Result<(), SysError> {
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() || is_system_root_symlink(anc) {
            continue;
        }
        match std::fs::symlink_metadata(anc) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(SysError::PathTraversal(format!(
                    "ancestor is a symlink or non-directory: {}",
                    anc.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SysError::Io(format!(
                    "stat ancestor `{}` failed: {e}",
                    anc.display()
                )));
            }
        }
    }
    Ok(())
}

/// Atomically creates a new non-symlink `0600` regular file (`O_CREAT | O_EXCL | O_NOFOLLOW`).
pub fn open_new_private_file(path: &Path, label: &str) -> Result<std::fs::File, SysError> {
    validate_clean_dir_path(path, label)?;
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
        use std::os::unix::fs::PermissionsExt;
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name for {label}: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("create `{label}` failed: {e}")))?;
        let file = std::fs::File::from(fd);
        let fmeta = match file.metadata() {
            Ok(meta) => meta,
            Err(e) => {
                drop(file);
                let _ = unlinkat(&dir_fd, name, AtFlags::empty());
                return Err(SysError::Io(format!("fstat `{label}` failed: {e}")));
            }
        };
        if !fmeta.is_file() {
            drop(file);
            let _ = unlinkat(&dir_fd, name, AtFlags::empty());
            return Err(SysError::PathTraversal(format!(
                "target `{label}` is not a regular file"
            )));
        }
        #[allow(clippy::disallowed_methods)]
        if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = unlinkat(&dir_fd, name, AtFlags::empty());
            return Err(SysError::Io(format!("chmod 0600 `{label}` failed: {e}")));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[allow(clippy::disallowed_methods)]
        let file = opts
            .open(path)
            .map_err(|e| SysError::Io(format!("create `{label}` failed: {e}")))?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat `{label}` failed: {e}")))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target `{label}` is not a regular file"
            )));
        }
        Ok(file)
    }
}

/// Ensures a non-symlink directory exists after validating against traversal and invisible chars.
pub fn ensure_clean_dir(path: &Path, label: &str) -> Result<ConfinedDir, SysError> {
    validate_clean_dir_path(path, label)?;
    #[cfg(unix)]
    let resolved = resolve_parent_dir(path)?;
    #[cfg(not(unix))]
    let resolved = path.to_path_buf();
    let path = resolved.as_path();
    check_ancestors_no_symlink(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SysError::PathTraversal(format!(
                    "{label} is a symlink or not a directory: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[allow(clippy::disallowed_methods)]
            std::fs::create_dir_all(path)
                .map_err(|err| SysError::Io(format!("create {label} failed: {err}")))?;
        }
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat {label} `{}` failed: {e}",
                path.display()
            )));
        }
    }
    ConfinedDir::open(path)
}

/// Ensures a non-symlink directory exists and enforces mode `0o700` via fd-based `fchmod` on Unix.
pub fn ensure_private_dir(path: &Path, label: &str) -> Result<ConfinedDir, SysError> {
    let confined = ensure_clean_dir(path, label)?;
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, fchmod, openat};
        let dir_fd = openat(
            rustix::fs::CWD,
            confined.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open {label} `{}` failed: {e}",
                confined.as_path().display()
            ))
        })?;
        fchmod(&dir_fd, Mode::from_bits_truncate(0o700)).map_err(|e| {
            SysError::Io(format!(
                "chmod 0700 {label} `{}` failed: {e}",
                confined.as_path().display()
            ))
        })?;
    }
    Ok(confined)
}

/// Enforces mode `0o600` on an existing regular non-symlink file via fd-based `fchmod` on Unix.
///
/// Missing files return `Ok(())`. Symlinks, directories, FIFOs, and traversal paths fail closed.
pub fn harden_regular_file_mode_0600(path: &Path, label: &str) -> Result<(), SysError> {
    validate_clean_dir_path(path, label)?;
    let pre = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat {label} `{}` failed: {e}",
                path.display()
            )));
        }
    };
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(SysError::PathTraversal(format!(
            "refusing to chmod non-regular {label}: {}",
            path.display()
        )));
    }
    let file = open_regular_read_nofollow(path)?;
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, fchmod};
        fchmod(&file, Mode::from_bits_truncate(0o600)).map_err(|e| {
            SysError::Io(format!(
                "chmod 0600 {label} `{}` failed: {e}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// Safely removes a regular non-symlink file without following parent or leaf symlinks.
///
/// Missing files return `Ok(())`. Symlinks, directories, FIFOs, and traversal paths fail closed.
pub fn remove_regular_file_nofollow(path: &Path, label: &str) -> Result<(), SysError> {
    validate_clean_dir_path(path, label)?;
    let pre = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat {label} `{}` failed: {e}",
                path.display()
            )));
        }
    };
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(SysError::PathTraversal(format!(
            "refusing to unlink non-regular {label}: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name for {label}: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        match unlinkat(&dir_fd, name, AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(e) => Err(SysError::Io(format!(
                "unlink {label} `{}` failed: {e}",
                path.display()
            ))),
        }
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::disallowed_methods)]
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SysError::Io(format!(
                "remove {label} `{}` failed: {e}",
                path.display()
            ))),
        }
    }
}

/// Safely removes a directory tree without following parent, root, or inner symlinks.
///
/// Missing paths return `Ok(())`. Symlink roots, non-directory roots, traversal paths, and
/// trees deeper than `128` levels fail closed.
pub fn remove_dir_all_nofollow(path: &Path, label: &str) -> Result<(), SysError> {
    validate_clean_dir_path(path, label)?;
    let pre = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat {label} `{}` failed: {e}",
                path.display()
            )));
        }
    };
    if pre.file_type().is_symlink() || !pre.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "refusing to remove non-directory {label}: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
        let parent = check_parent_dir_not_symlink(path)?;
        let leaf = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing dir name for {label}: {}", path.display()))
        })?;
        let parent_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        let root_fd = match openat(
            &parent_fd,
            leaf,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => {
                return Err(SysError::PathTraversal(format!(
                    "open {label} `{}` failed: {e}",
                    path.display()
                )));
            }
        };
        remove_dir_contents_nofollow(&root_fd, 0, label)?;
        drop(root_fd);
        match unlinkat(&parent_fd, leaf, AtFlags::REMOVEDIR) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(e) => Err(SysError::Io(format!(
                "rmdir {label} `{}` failed: {e}",
                path.display()
            ))),
        }
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::disallowed_methods)]
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SysError::Io(format!(
                "remove {label} `{}` failed: {e}",
                path.display()
            ))),
        }
    }
}

/// Atomically creates a new non-symlink regular file with masked `mode & 0o777` (`O_CREAT | O_EXCL | O_NOFOLLOW`).
pub fn open_new_file_nofollow(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<std::fs::File, SysError> {
    validate_clean_dir_path(path, label)?;
    let safe_mode = mode & 0o777;
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, unlinkat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name for {label}: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(safe_mode as _),
        )
        .map_err(|e| SysError::Io(format!("create {label} `{}` failed: {e}", path.display())))?;
        let file = std::fs::File::from(fd);
        let fmeta = file.metadata().map_err(|e| {
            let _ = unlinkat(&dir_fd, name, AtFlags::empty());
            SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display()))
        })?;
        if !fmeta.is_file() {
            let _ = unlinkat(&dir_fd, name, AtFlags::empty());
            return Err(SysError::PathTraversal(format!(
                "created {label} is not a regular file: {}",
                path.display()
            )));
        }
        fchmod(&file, Mode::from_bits_truncate(safe_mode as _)).map_err(|e| {
            let _ = unlinkat(&dir_fd, name, AtFlags::empty());
            SysError::Io(format!("fchmod {label} `{}` failed: {e}", path.display()))
        })?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = safe_mode;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                SysError::Io(format!("create {label} `{}` failed: {e}", path.display()))
            })?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            let _ = std::fs::remove_file(path);
            return Err(SysError::PathTraversal(format!(
                "created {label} is not a regular file: {}",
                path.display()
            )));
        }
        Ok(file)
    }
}

/// Opens or truncates an owner-only (`0o600`) regular file without following symlinks.
pub fn open_private_truncate_nofollow(path: &Path, label: &str) -> Result<std::fs::File, SysError> {
    validate_clean_dir_path(path, label)?;
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SysError::PathTraversal(format!(
            "refusing symlink or non-regular {label}: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, fchmod, openat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name for {label}: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::TRUNC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("open {label} `{}` failed: {e}", path.display())))?;
        let file = std::fs::File::from(fd);
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target {label} is not a regular file: {}",
                path.display()
            )));
        }
        fchmod(&file, Mode::from_bits_truncate(0o600)).map_err(|e| {
            SysError::Io(format!("fchmod {label} `{}` failed: {e}", path.display()))
        })?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| SysError::Io(format!("open {label} `{}` failed: {e}", path.display())))?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target {label} is not a regular file: {}",
                path.display()
            )));
        }
        Ok(file)
    }
}

/// Opens an existing non-symlink regular file for read/write without blocking on FIFOs.
pub fn open_regular_rw_nofollow(path: &Path, label: &str) -> Result<std::fs::File, SysError> {
    validate_clean_dir_path(path, label)?;
    let pre_meta = std::fs::symlink_metadata(path)
        .map_err(|e| SysError::Io(format!("stat {label} `{}` failed: {e}", path.display())))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(SysError::PathTraversal(format!(
            "refusing symlink or non-regular {label}: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, openat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name for {label}: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SysError::Io(format!("open {label} `{}` failed: {e}", path.display())))?;
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| SysError::Io(format!("open {label} `{}` failed: {e}", path.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
    if !fmeta.is_file() {
        return Err(SysError::PathTraversal(format!(
            "target {label} is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(SysError::PathTraversal(format!(
                "{label} changed between stat and open: {}",
                path.display()
            )));
        }
    }
    Ok(file)
}

/// Hardens an open regular file descriptor to read-only owner mode `0o400` on Unix.
pub fn harden_file_mode_0400(file: &std::fs::File, label: &str) -> Result<(), SysError> {
    let fmeta = file
        .metadata()
        .map_err(|e| SysError::Io(format!("fstat {label} failed: {e}")))?;
    if !fmeta.is_file() {
        return Err(SysError::PathTraversal(format!(
            "{label} is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, fchmod};
        fchmod(file, Mode::from_bits_truncate(0o400))
            .map_err(|e| SysError::Io(format!("fchmod 0400 {label} failed: {e}")))
    }
    #[cfg(not(unix))]
    {
        let mut perms = fmeta.permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)
            .map_err(|e| SysError::Io(format!("set readonly {label} failed: {e}")))
    }
}

/// Renames `from` to `to` via directory-descriptor `renameat` on Unix without following symlinks.
pub fn rename_nofollow(from: &Path, to: &Path, label: &str) -> Result<(), SysError> {
    validate_clean_dir_path(from, label)?;
    validate_clean_dir_path(to, label)?;
    let from_meta = std::fs::symlink_metadata(from)
        .map_err(|e| SysError::Io(format!("stat {label} `{}` failed: {e}", from.display())))?;
    if from_meta.file_type().is_symlink() {
        return Err(SysError::PathTraversal(format!(
            "refusing symlink source for {label}: {}",
            from.display()
        )));
    }
    if let Ok(to_meta) = std::fs::symlink_metadata(to)
        && to_meta.file_type().is_symlink()
    {
        return Err(SysError::PathTraversal(format!(
            "refusing symlink destination for {label}: {}",
            to.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat, renameat};
        let from_parent = check_parent_dir_not_symlink(from)?;
        let to_parent = check_parent_dir_not_symlink(to)?;
        let from_name = from.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!(
                "missing source name for {label}: {}",
                from.display()
            ))
        })?;
        let to_name = to.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing dest name for {label}: {}", to.display()))
        })?;
        let from_dir_fd = openat(
            rustix::fs::CWD,
            &from_parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open source parent `{}` for {label} failed: {e}",
                from_parent.display()
            ))
        })?;
        let to_dir_fd = openat(
            rustix::fs::CWD,
            &to_parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open dest parent `{}` for {label} failed: {e}",
                to_parent.display()
            ))
        })?;
        renameat(&from_dir_fd, from_name, &to_dir_fd, to_name).map_err(|e| {
            SysError::Io(format!(
                "rename {label} `{}` -> `{}` failed: {e}",
                from.display(),
                to.display()
            ))
        })
    }
    #[cfg(not(unix))]
    {
        std::fs::rename(from, to).map_err(|e| {
            SysError::Io(format!(
                "rename {label} `{}` -> `{}` failed: {e}",
                from.display(),
                to.display()
            ))
        })
    }
}

/// Flushes directory metadata to stable storage without following symlinks.
pub fn sync_dir_nofollow(path: &Path, label: &str) -> Result<(), SysError> {
    validate_clean_dir_path(path, label)?;
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, fsync, openat};
        let dir_fd = openat(
            rustix::fs::CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!("open {label} `{}` failed: {e}", path.display()))
        })?;
        fsync(&dir_fd)
            .map_err(|e| SysError::Io(format!("fsync {label} `{}` failed: {e}", path.display())))
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| SysError::Io(format!("stat {label} `{}` failed: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(SysError::PathTraversal(format!(
                "{label} is not a regular directory: {}",
                path.display()
            )));
        }
        Ok(())
    }
}

/// Opens or creates an owner-only (`0o600`) regular lock file without following symlinks.
pub fn open_private_lock_file(path: &Path, label: &str) -> Result<std::fs::File, SysError> {
    validate_clean_dir_path(path, label)?;
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SysError::PathTraversal(format!(
            "refusing symlink or non-regular {label}: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, fchmod, openat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing file name for {label}: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open parent `{}` for {label} failed: {e}",
                parent.display()
            ))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::APPEND
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("open {label} `{}` failed: {e}", path.display())))?;
        let file = std::fs::File::from(fd);
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target {label} is not a regular file: {}",
                path.display()
            )));
        }
        fchmod(&file, Mode::from_bits_truncate(0o600))
            .map_err(|e| SysError::Io(format!("chmod 0600 {label} failed: {e}")))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).read(true).append(true);
        #[allow(clippy::disallowed_methods)]
        let file = opts
            .open(path)
            .map_err(|e| SysError::Io(format!("open {label} `{}` failed: {e}", path.display())))?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat {label} `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target {label} is not a regular file: {}",
                path.display()
            )));
        }
        Ok(file)
    }
}

#[cfg(unix)]
fn remove_dir_contents_nofollow(
    dir_fd: &std::os::fd::OwnedFd,
    depth: usize,
    label: &str,
) -> Result<(), SysError> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat, unlinkat};
    use std::ffi::CString;
    const MAX_REMOVE_DIR_DEPTH: usize = 128;

    if depth > MAX_REMOVE_DIR_DEPTH {
        return Err(SysError::PathTraversal(format!(
            "{label} exceeded max removal depth {MAX_REMOVE_DIR_DEPTH}"
        )));
    }
    let dup_fd =
        rustix::io::dup(dir_fd).map_err(|e| SysError::Io(format!("dup {label} dir: {e}")))?;
    let reader = Dir::read_from(dup_fd)
        .map_err(|e| SysError::Io(format!("read {label} dir entries: {e}")))?;
    let mut names: Vec<CString> = Vec::new();
    for entry_res in reader {
        let entry =
            entry_res.map_err(|e| SysError::Io(format!("iterate {label} dir entry: {e}")))?;
        let name = entry.file_name();
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(name.to_owned());
    }

    for name in names {
        let st = match statat(dir_fd, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => {
                return Err(SysError::Io(format!(
                    "stat {label} child `{}` failed: {e}",
                    name.to_string_lossy()
                )));
            }
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let child_fd = match openat(
                dir_fd,
                name.as_c_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => {
                    return Err(SysError::PathTraversal(format!(
                        "open {label} child dir `{}` failed: {e}",
                        name.to_string_lossy()
                    )));
                }
            };
            remove_dir_contents_nofollow(&child_fd, depth.saturating_add(1), label)?;
            drop(child_fd);
            match unlinkat(dir_fd, name.as_c_str(), AtFlags::REMOVEDIR) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => {
                    return Err(SysError::Io(format!(
                        "rmdir {label} child `{}` failed: {e}",
                        name.to_string_lossy()
                    )));
                }
            }
        } else {
            match unlinkat(dir_fd, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => {
                    return Err(SysError::Io(format!(
                        "unlink {label} child `{}` failed: {e}",
                        name.to_string_lossy()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Validates each relative path before any write.
/// Writes each file atomically under `root`. Earlier files stay written if a later write fails.
pub fn write_atomic_batch_under(
    fs: &dyn OsFs,
    root: &ConfinedDir,
    files: &[(&str, &[u8])],
) -> Result<(), SysError> {
    let mut seen = std::collections::BTreeSet::new();
    for &(rel_path, _) in files {
        let parts = validate_rel_components(rel_path)?;
        let normalized_lower = parts.join("/").to_ascii_lowercase();
        if !seen.insert(normalized_lower.clone()) {
            return Err(SysError::PathTraversal(format!(
                "duplicate batch target: {rel_path}"
            )));
        }
        let prefix = format!("{normalized_lower}/");
        if seen.iter().any(|existing| {
            existing != &normalized_lower
                && (existing.starts_with(&prefix)
                    || normalized_lower.starts_with(&format!("{existing}/")))
        }) {
            return Err(SysError::PathTraversal(format!(
                "batch target conflicts with parent or child path: {rel_path}"
            )));
        }
        let mut cur = root.as_path().to_path_buf();
        let last_idx = parts.len().saturating_sub(1);
        for (idx, part) in parts.iter().enumerate() {
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SysError::PathTraversal(format!(
                            "symlink rejected in batch path: {rel_path}"
                        )));
                    }
                    if idx < last_idx && !meta.file_type().is_dir() {
                        return Err(SysError::Io(format!(
                            "parent component is not a directory: {rel_path}"
                        )));
                    }
                    if idx == last_idx && !meta.file_type().is_file() {
                        return Err(SysError::Io(format!(
                            "batch target is not a regular file: {rel_path}"
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(SysError::Io(format!(
                        "cannot read metadata for {rel_path}: {e}"
                    )));
                }
            }
        }
    }
    for &(rel_path, bytes) in files {
        fs.write_atomic_under(root, rel_path, bytes)?;
    }
    Ok(())
}

/// Enforces non-symlink regular-file custody and Unix mode `0600` on a SQLite DB and its sidecars.
pub fn enforce_sqlite_sidecar_custody_0600(db_path: &Path) -> Result<(), SysError> {
    validate_clean_dir_path(db_path, "sqlite db")?;
    let parent = check_parent_dir_not_symlink(db_path)?;
    let name = db_path.file_name().ok_or_else(|| {
        SysError::PathTraversal(format!("missing db file name: {}", db_path.display()))
    })?;
    let name_str = name.to_string_lossy();
    if name_str == "." || name_str == ".." || crate::is_windows_reserved_name(&name_str) {
        return Err(SysError::PathTraversal(format!(
            "invalid sqlite db file name: {}",
            db_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open sqlite parent `{}` failed: {e}",
                parent.display()
            ))
        })?;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut target_name = name.to_os_string();
            if !suffix.is_empty() {
                target_name.push(suffix);
            }
            enforce_single_sqlite_file_at_0600(&dir_fd, &target_name, &parent)?;
        }
    }
    #[cfg(not(unix))]
    {
        let base = if parent.as_os_str().is_empty() {
            PathBuf::from(name)
        } else if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            canon_parent.join(name)
        } else {
            db_path.to_path_buf()
        };
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut target_os = base.as_os_str().to_owned();
            if !suffix.is_empty() {
                target_os.push(suffix);
            }
            enforce_single_sqlite_file_nonunix(Path::new(&target_os))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn enforce_single_sqlite_file_at_0600(
    dir_fd: &rustix::fd::OwnedFd,
    target_name: &std::ffi::OsStr,
    parent: &Path,
) -> Result<(), SysError> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match openat(dir_fd, target_name, flags, Mode::empty()) {
        Ok(fd) => {
            let file = std::fs::File::from(fd);
            let meta = file.metadata().map_err(|e| {
                SysError::Io(format!(
                    "stat sqlite file `{}/{}`: {e}",
                    parent.display(),
                    target_name.to_string_lossy()
                ))
            })?;
            if !meta.file_type().is_file() {
                return Err(SysError::PathTraversal(format!(
                    "sqlite file is not a regular file: {}/{}",
                    parent.display(),
                    target_name.to_string_lossy()
                )));
            }
            if meta.nlink() > 1 {
                return Err(SysError::PathTraversal(format!(
                    "sqlite file has multiple hardlinks: {}/{}",
                    parent.display(),
                    target_name.to_string_lossy()
                )));
            }
            if (meta.permissions().mode() & 0o7777) != 0o600 {
                rustix::fs::fchmod(&file, rustix::fs::Mode::from_bits_truncate(0o600)).map_err(
                    |e| {
                        SysError::Io(format!(
                            "chmod 0600 `{}/{}`: {e}",
                            parent.display(),
                            target_name.to_string_lossy()
                        ))
                    },
                )?;
            }
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            return Err(SysError::PathTraversal(format!(
                "sqlite file is a symlink or invalid type: {}/{}",
                parent.display(),
                target_name.to_string_lossy()
            )));
        }
        Err(e) => {
            return Err(SysError::Io(format!(
                "open sqlite file `{}/{}` nofollow: {e}",
                parent.display(),
                target_name.to_string_lossy()
            )));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_single_sqlite_file_nonunix(target: &Path) -> Result<(), SysError> {
    use std::io::ErrorKind;
    match std::fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(SysError::PathTraversal(format!(
                "sqlite file must be regular non-symlink: {}",
                target.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat sqlite file `{}`: {e}",
                target.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod fs_atomic_tests {
    use super::{ConfinedDir, NativeFs, OsFs};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn write_atomic_under_writes_file_and_rejects_directory_target() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-sys-fs-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(dir.join("sub_dir"));
        let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open root: {e}"));

        assert!(
            NativeFs
                .write_atomic_under(&root, "ok.txt", b"hello")
                .is_ok()
        );
        assert_eq!(
            NativeFs.read_capped_under(&root, "ok.txt", 64).ok(),
            Some(b"hello".to_vec())
        );
        assert!(
            NativeFs
                .write_atomic_under(&root, "sub_dir", b"bad")
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_preserving_under_keeps_existing_mode_and_defaults_new_to_0600() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-sys-fs-keepmode-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open root: {e}"));

        // An existing executable or read-only file keeps its mode across the atomic replace.
        for mode in [0o755u32, 0o444u32] {
            let rel = format!("script_{mode:o}.sh");
            assert!(
                NativeFs
                    .write_atomic_under(&root, &rel, b"#!/bin/sh\necho one\n")
                    .is_ok()
            );
            fs::set_permissions(dir.join(&rel), fs::Permissions::from_mode(mode))
                .unwrap_or_else(|e| panic!("set {mode:o}: {e}"));
            assert!(
                NativeFs
                    .write_atomic_preserving_under(&root, &rel, b"#!/bin/sh\necho two\n")
                    .is_ok()
            );
            let got = fs::symlink_metadata(dir.join(&rel))
                .unwrap_or_else(|e| panic!("stat {rel}: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                got, mode,
                "preserving write must keep {rel} at {mode:o}, found {got:o}"
            );
        }

        // A brand-new file keeps the private 0600 creation mode.
        assert!(
            NativeFs
                .write_atomic_preserving_under(&root, "fresh.txt", b"new\n")
                .is_ok()
        );
        let fresh = fs::symlink_metadata(dir.join("fresh.txt"))
            .unwrap_or_else(|e| panic!("stat fresh: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            fresh, 0o600,
            "a new file must default to 0600, found {fresh:o}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_batch_rejects_case_insensitive_duplicates_and_conflicts() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-sys-fs-batch-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("open root: {e}"));

        assert!(
            super::write_atomic_batch_under(
                &NativeFs,
                &root,
                &[("Config.toml", b"a"), ("config.toml", b"b")],
            )
            .is_err()
        );
        assert!(
            super::write_atomic_batch_under(
                &NativeFs,
                &root,
                &[("SubDir", b"a"), ("subdir/child.txt", b"b")],
            )
            .is_err()
        );
        assert!(!dir.join("Config.toml").exists());
        assert!(!dir.join("SubDir").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_regular_file_nofollow_handles_regular_missing_traversal_and_symlink() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-sys-fs-rm-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let confined = super::ensure_clean_dir(&dir, "test dir")
            .unwrap_or_else(|e| panic!("ensure_clean_dir: {e}"));
        let target = confined.as_path().join("seed.bin");
        fs::write(&target, b"ok").unwrap_or_else(|e| panic!("write target: {e}"));
        assert!(super::remove_regular_file_nofollow(&target, "seed").is_ok());
        assert!(!target.exists());
        assert!(super::remove_regular_file_nofollow(&target, "seed").is_ok());
        assert!(
            super::remove_regular_file_nofollow(std::path::Path::new("../escape"), "seed").is_err(),
            "parent traversal must be rejected"
        );
        #[cfg(unix)]
        {
            let real = confined.as_path().join("real.bin");
            let link = confined.as_path().join("link.bin");
            fs::write(&real, b"keep").unwrap_or_else(|e| panic!("write real: {e}"));
            std::os::unix::fs::symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(
                super::remove_regular_file_nofollow(&link, "seed").is_err(),
                "symlink target must be rejected"
            );
            assert!(real.exists());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_sets_0700_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-fs-privdir-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("priv");
        let confined = super::ensure_private_dir(&target, "private dir")
            .unwrap_or_else(|e| panic!("ensure_private_dir: {e}"));
        let mode = fs::symlink_metadata(confined.as_path())
            .unwrap_or_else(|e| panic!("stat priv: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        let link = base.join("link");
        std::os::unix::fs::symlink(confined.as_path(), &link)
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(
            super::ensure_private_dir(&link, "private dir").is_err(),
            "symlinked directory must be rejected"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn harden_regular_file_mode_0600_tightens_skips_missing_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-fs-chmod-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let confined = super::ensure_clean_dir(&base, "chmod test dir")
            .unwrap_or_else(|e| panic!("ensure_clean_dir: {e}"));

        let missing = confined.as_path().join("missing.db");
        assert!(super::harden_regular_file_mode_0600(&missing, "state file").is_ok());

        let file = confined.as_path().join("state.db");
        fs::write(&file, b"ok").unwrap_or_else(|e| panic!("write state: {e}"));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("set 0644: {e}"));
        assert!(super::harden_regular_file_mode_0600(&file, "state file").is_ok());
        let mode = fs::symlink_metadata(&file)
            .unwrap_or_else(|e| panic!("stat state: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let link = confined.as_path().join("link.db");
        std::os::unix::fs::symlink(&file, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(
            super::harden_regular_file_mode_0600(&link, "state file").is_err(),
            "symlink target must be rejected"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sidecar_custody_rejects_symlink_and_fixes_0644() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-sys-sidecar-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let confined = super::ensure_clean_dir(&dir, "sidecar test dir")
            .unwrap_or_else(|e| panic!("ensure_clean_dir: {e}"));
        let db = confined.as_path().join("test.db");
        let wal = confined.as_path().join("test.db-wal");
        #[cfg(unix)]
        let shm = confined.as_path().join("test.db-shm");
        fs::write(&db, b"db").unwrap_or_else(|e| panic!("write db: {e}"));
        fs::write(&wal, b"wal").unwrap_or_else(|e| panic!("write wal: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db, fs::Permissions::from_mode(0o644))
                .unwrap_or_else(|e| panic!("chmod db: {e}"));
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o644))
                .unwrap_or_else(|e| panic!("chmod wal: {e}"));
        }
        assert!(super::enforce_sqlite_sidecar_custody_0600(&db).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&db)
                    .unwrap_or_else(|e| panic!("stat db: {e}"))
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&wal)
                    .unwrap_or_else(|e| panic!("stat wal: {e}"))
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let outside = confined.as_path().join("outside.bin");
            fs::write(&outside, b"keep").unwrap_or_else(|e| panic!("write outside: {e}"));
            std::os::unix::fs::symlink(&outside, &shm)
                .unwrap_or_else(|e| panic!("symlink shm: {e}"));
            assert!(super::enforce_sqlite_sidecar_custody_0600(&db).is_err());
            assert!(outside.exists());
        }
        assert!(
            super::enforce_sqlite_sidecar_custody_0600(std::path::Path::new("../bad.db")).is_err()
        );
        assert!(
            super::enforce_sqlite_sidecar_custody_0600(&confined.as_path().join("CON.db")).is_err()
        );
        assert!(
            super::enforce_sqlite_sidecar_custody_0600(&confined.as_path().join("NUL")).is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::remove_file(&shm);
            let sticky_db = confined.as_path().join("sticky.db");
            fs::write(&sticky_db, b"db").unwrap_or_else(|e| panic!("write sticky: {e}"));
            fs::set_permissions(&sticky_db, fs::Permissions::from_mode(0o1600))
                .unwrap_or_else(|e| panic!("chmod sticky: {e}"));
            assert!(super::enforce_sqlite_sidecar_custody_0600(&sticky_db).is_ok());
            assert_eq!(
                fs::metadata(&sticky_db)
                    .unwrap_or_else(|e| panic!("stat sticky: {e}"))
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );

            let hl_target = confined.as_path().join("hl_outside.bin");
            let hl_wal = confined.as_path().join("sticky.db-wal");
            fs::write(&hl_target, b"keep").unwrap_or_else(|e| panic!("write hl target: {e}"));
            fs::set_permissions(&hl_target, fs::Permissions::from_mode(0o644))
                .unwrap_or_else(|e| panic!("chmod hl target: {e}"));
            fs::hard_link(&hl_target, &hl_wal).unwrap_or_else(|e| panic!("hard_link: {e}"));
            assert!(super::enforce_sqlite_sidecar_custody_0600(&sticky_db).is_err());
            assert_eq!(
                fs::metadata(&hl_target)
                    .unwrap_or_else(|e| panic!("stat hl target: {e}"))
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_dir_all_nofollow_removes_nested_tree_without_following_inner_symlink() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-rmdir-tree-{}-{nanos}", std::process::id()));
        let target = base.join("tree");
        let nested = target.join("a").join("b");
        let outside = base.join("outside-keep.txt");
        fs::create_dir_all(&nested).unwrap_or_else(|e| panic!("mkdir nested: {e}"));
        fs::write(nested.join("inner.txt"), b"data").unwrap_or_else(|e| panic!("write inner: {e}"));
        fs::write(&outside, b"sentinel").unwrap_or_else(|e| panic!("write outside: {e}"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, target.join("link-to-outside"))
            .unwrap_or_else(|e| panic!("symlink: {e}"));

        super::remove_dir_all_nofollow(&target, "test-tree")
            .unwrap_or_else(|e| panic!("remove_dir_all_nofollow failed: {e}"));
        assert!(!target.exists());
        assert_eq!(fs::read(&outside).ok(), Some(b"sentinel".to_vec()));
        assert!(super::remove_dir_all_nofollow(&target, "test-tree").is_ok());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn remove_dir_all_nofollow_rejects_symlink_root_without_touching_target() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "srx-sys-rmdir-symroot-{}-{nanos}",
            std::process::id()
        ));
        let real_dir = base.join("real");
        let keep_file = real_dir.join("keep.txt");
        let link = base.join("link");
        fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
        fs::write(&keep_file, b"keep").unwrap_or_else(|e| panic!("write keep: {e}"));
        std::os::unix::fs::symlink(&real_dir, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let err = super::remove_dir_all_nofollow(&link, "test-symroot");
        assert!(matches!(err, Err(crate::SysError::PathTraversal(_))));
        assert!(real_dir.exists());
        assert_eq!(fs::read(&keep_file).ok(), Some(b"keep".to_vec()));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn sync_dir_nofollow_accepts_regular_dir_and_rejects_symlink() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-syncdir-{}-{nanos}", std::process::id()));
        let real_dir = base.join("real");
        let link = base.join("link");
        fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
        std::os::unix::fs::symlink(&real_dir, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        assert!(super::sync_dir_nofollow(&real_dir, "real-dir").is_ok());
        assert!(matches!(
            super::sync_dir_nofollow(&link, "sym-dir"),
            Err(crate::SysError::PathTraversal(_))
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn open_private_lock_file_creates_0600_file_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-lockfile-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));
        let lock_path = base.join("test.lock");
        let file = super::open_private_lock_file(&lock_path, "test-lock")
            .unwrap_or_else(|e| panic!("open lock: {e}"));
        let mode = file
            .metadata()
            .unwrap_or_else(|e| panic!("stat lock: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(file);

        let link = base.join("sym.lock");
        std::os::unix::fs::symlink(&lock_path, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            super::open_private_lock_file(&link, "sym-lock"),
            Err(crate::SysError::PathTraversal(_))
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn rename_nofollow_moves_regular_file_and_rejects_symlink_source_or_dest() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-rename-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));
        let src = base.join("src.txt");
        let dst = base.join("dst.txt");
        fs::write(&src, b"hello").unwrap_or_else(|e| panic!("write src: {e}"));

        super::rename_nofollow(&src, &dst, "test-rename")
            .unwrap_or_else(|e| panic!("rename ok: {e}"));
        assert!(!src.exists());
        assert_eq!(fs::read(&dst).ok(), Some(b"hello".to_vec()));

        let sym_src = base.join("sym-src");
        let dst2 = base.join("dst2.txt");
        std::os::unix::fs::symlink(&dst, &sym_src).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            super::rename_nofollow(&sym_src, &dst2, "sym-src"),
            Err(crate::SysError::PathTraversal(_))
        ));

        let real2 = base.join("real2.txt");
        fs::write(&real2, b"world").unwrap_or_else(|e| panic!("write real2: {e}"));
        assert!(matches!(
            super::rename_nofollow(&real2, &sym_src, "sym-dst"),
            Err(crate::SysError::PathTraversal(_))
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn harden_file_mode_0400_sets_owner_readonly() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-sys-mode0400-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));
        let file_path = base.join("blob.bin");
        let file = super::open_private_truncate_nofollow(&file_path, "blob")
            .unwrap_or_else(|e| panic!("open trunc: {e}"));
        super::harden_file_mode_0400(&file, "blob").unwrap_or_else(|e| panic!("harden 0400: {e}"));
        let mode = file
            .metadata()
            .unwrap_or_else(|e| panic!("stat blob: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400);
        let _ = fs::remove_dir_all(&base);
    }
}
