//! Tier 1 external tests for anti-TOCTOU pinned executable loading and execution (`ADR-0046`).
#![cfg(unix)]

use srx_sandbox_sys::{open_pinned_executable_nofollow, spawn_pinned_executable};
use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "srx-fexecve-pin-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn open_pinned_executable_rejects_symlinks_writable_and_non_exec() -> TestResult {
    let tmp = TempDir::new("open")?;
    let bin = tmp.0.join("tool.sh");
    let link = tmp.0.join("tool-link.sh");
    std::fs::write(&bin, "#!/bin/sh\necho ok\n")?;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
    symlink(&bin, &link)?;

    // Valid regular non-writable executable passes.
    let _file = open_pinned_executable_nofollow(&bin)?;
    // Symlink fails via O_NOFOLLOW.
    assert!(open_pinned_executable_nofollow(&link).is_err());
    // Relative path fails.
    assert!(open_pinned_executable_nofollow(std::path::Path::new("tool.sh")).is_err());
    // Group/world-writable fails.
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775))?;
    assert!(open_pinned_executable_nofollow(&bin).is_err());
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777))?;
    assert!(open_pinned_executable_nofollow(&bin).is_err());
    // Non-executable fails.
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o600))?;
    assert!(open_pinned_executable_nofollow(&bin).is_err());
    Ok(())
}

#[test]
fn spawn_pinned_executable_runs_0500_and_scrubs_parent_env() -> TestResult {
    let tmp = TempDir::new("spawn")?;
    let bin = tmp.0.join("echo-env.sh");
    std::fs::write(
        &bin,
        "#!/bin/sh\nprintf 'arg=%s;clean=%s;home=%s' \"$1\" \"$SRX_CLEAN\" \"$HOME\"\n",
    )?;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o500))?;

    let mut clean_env = BTreeMap::new();
    clean_env.insert("SRX_CLEAN".to_owned(), "yes".to_owned());
    let out = spawn_pinned_executable(&bin, &["hello".to_owned()], &clean_env)?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, "arg=hello;clean=yes;home=");
    Ok(())
}
