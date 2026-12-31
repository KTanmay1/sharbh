#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-verify run` says whether it scanned the whole tree (#1529).

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Tree(PathBuf);

impl Tree {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let root =
            std::env::temp_dir().join(format!("srx-verify-cov-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root)?;
        std::fs::write(root.join("a.txt"), "clean\n")?;
        Ok(Self(root))
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, bytes)?;
        Ok(())
    }

    /// Returns `(verdict, complete)`.
    fn run(&self, full: bool) -> Result<(String, bool), Box<dyn Error>> {
        run(&self.0, full)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(root: &Path, full: bool) -> Result<(String, bool), Box<dyn Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_srx-verify"));
    cmd.args(["run", "--json", "--workspace"]).arg(root);
    if full {
        cmd.arg("--full");
    }
    let out = cmd.output()?;
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stderr)))?;
    Ok((
        json["verdict"].as_str().ok_or("no verdict")?.to_owned(),
        json["complete"].as_bool().ok_or("no complete")?,
    ))
}

fn token() -> String {
    format!("{}{}\n", "ghp_", "0123456789abcdef0123456789abcdef0123")
}

#[test]
fn a_small_clean_tree_is_complete() -> Result<(), Box<dyn Error>> {
    let tree = Tree::new("small")?;
    for full in [false, true] {
        assert_eq!(tree.run(full)?, ("pass".to_owned(), true), "full={full}");
    }
    Ok(())
}

#[test]
fn a_secret_past_the_file_cap_needs_the_full_scan() -> Result<(), Box<dyn Error>> {
    let tree = Tree::new("count")?;
    for n in 0..300 {
        tree.write(&format!("f{n:03}.txt"), b"clean\n")?;
    }
    tree.write("z.txt", token().as_bytes())?;
    assert_eq!(tree.run(false)?, ("pass".to_owned(), false));
    assert_eq!(tree.run(true)?, ("block".to_owned(), true));
    Ok(())
}

#[test]
fn a_secret_in_a_large_binary_or_deep_file_needs_the_full_scan() -> Result<(), Box<dyn Error>> {
    let mut large = vec![b'\n'; 300 * 1024];
    large.extend_from_slice(token().as_bytes());
    let mut binary = vec![0xff, 0xfe, b'\n'];
    binary.extend_from_slice(token().as_bytes());
    for (tag, rel, bytes) in [
        ("large", "big.lock", large),
        ("binary", "blob.bin", binary),
        ("deep", "a/b/c/d/e/f/g/h/i/j/k.txt", token().into_bytes()),
    ] {
        let tree = Tree::new(tag)?;
        tree.write(rel, &bytes)?;
        assert_eq!(tree.run(false)?, ("pass".to_owned(), false), "{tag}");
        assert_eq!(tree.run(true)?, ("block".to_owned(), true), "{tag}");
    }
    Ok(())
}

#[test]
fn the_full_scan_reads_past_the_matcher_input_limit() -> Result<(), Box<dyn Error>> {
    // `MAX_SECRET_SCAN_BYTES` is 2 MiB. One token straddles that offset, one is after it.
    for (tag, offset) in [("edge", 2 * 1024 * 1024 - 8), ("far", 5 * 1024 * 1024)] {
        let tree = Tree::new(tag)?;
        let mut bytes = vec![b'\n'; offset];
        bytes.extend_from_slice(token().as_bytes());
        tree.write("ledger.yaml", &bytes)?;
        assert_eq!(tree.run(true)?, ("block".to_owned(), true), "{tag}");
    }
    Ok(())
}

#[test]
fn the_full_scan_takes_no_partial_selection() -> Result<(), Box<dyn Error>> {
    let tree = Tree::new("select")?;
    for extra in [["--path", "a.txt"], ["--cache-db", "cache.db"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
            .args(["run", "--full", "--json", "--workspace"])
            .arg(&tree.0)
            .args(extra)
            .output()?;
        assert!(!out.status.success(), "{extra:?}");
        assert!(out.stdout.is_empty(), "{extra:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--full"),
            "{extra:?}: {out:?}"
        );
    }
    // A named selection is never complete.
    let out = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
        .args(["run", "--json", "--path", "a.txt", "--workspace"])
        .arg(&tree.0)
        .output()?;
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["complete"], false, "{json}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_or_directory_is_incomplete() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    for (tag, rel, sealed) in [
        ("file", "locked.txt", "locked.txt"),
        ("dir", "locked/x.txt", "locked"),
    ] {
        let tree = Tree::new(tag)?;
        tree.write(rel, b"clean\n")?;
        let sealed = tree.0.join(sealed);
        let before = std::fs::metadata(&sealed)?.permissions();
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000))?;
        // Root ignores the mode, so there is nothing to test.
        let readable = std::fs::read(tree.0.join(rel)).is_ok();
        let result = Command::new(env!("CARGO_BIN_EXE_srx-verify"))
            .args(["run", "--full", "--json", "--workspace"])
            .arg(&tree.0)
            .output();
        std::fs::set_permissions(&sealed, before)?;
        let out = result?;
        if readable {
            continue;
        }
        let complete = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|json| json["complete"].as_bool());
        // An error with no receipt is also a refusal.
        assert_ne!(complete, Some(true), "{tag}");
    }
    Ok(())
}
