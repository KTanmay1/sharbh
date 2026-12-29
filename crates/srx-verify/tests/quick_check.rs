//! Confined Quick Check skip and Makefile execution proofs.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-verify-qc-{tag}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn verify_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_srx-verify"))
}

#[test]
fn quick_check_skip_file_returns_success() {
    let dir = temp_dir("skip");
    fs::write(dir.join("Makefile"), "check:\n\ttrue\n").ok();
    let skip = dir.join("skip-verify");
    fs::write(&skip, "1\n").ok();
    let out = Command::new(verify_bin())
        .args([
            "quick-check",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--skip-file",
            skip.to_str().unwrap_or("skip-verify"),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-verify: {e}"));
    assert!(
        out.status.success(),
        "skip-file should exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"skipped\":true") || stdout.contains("\"skipped\": true"));
    let _ = fs::remove_dir_all(&dir);
}

/// Runs the confined quick check on a Cargo project that contains `source` and `build`.
#[cfg(target_os = "macos")]
fn cargo_quick_check(tag: &str, source: &str, build: &str) -> std::process::Output {
    let dir = temp_dir(tag);
    let project = dir.join("project");
    for sub in ["project/src", "cargo", "tmp"] {
        fs::create_dir_all(dir.join(sub)).unwrap_or_else(|e| panic!("mkdir {sub}: {e}"));
    }
    for (name, text) in [
        (
            "project/Cargo.toml",
            "[package]\nname = \"quick\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        ),
        ("project/src/lib.rs", source),
        ("project/build.rs", build),
        ("cargo/config.toml", "[env]\nQUICK_CONFIG = \"1\"\n"),
        ("cargo/credentials.toml", "[registry]\ntoken = \"fake\"\n"),
    ] {
        fs::write(dir.join(name), text).unwrap_or_else(|e| panic!("write {name}: {e}"));
    }
    let out = Command::new(verify_bin())
        .args(["quick-check", "--json", "--workspace"])
        .arg(&project)
        .env("CARGO_HOME", dir.join("cargo"))
        .env("CARGO_TARGET_DIR", project.join("target"))
        .env("TMPDIR", dir.join("tmp"))
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-verify: {e}"));
    let _ = fs::remove_dir_all(&dir);
    out
}

#[cfg(target_os = "macos")]
#[test]
fn quick_check_runs_cargo_under_confinement() {
    let good = "pub fn one() -> i32 {\n    1\n}\n";
    let out = cargo_quick_check("cargo-good", good, "fn main() {}\n");
    assert!(
        out.status.success(),
        "confined cargo check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The check must still reject code that does not compile.
    let bad = "pub fn one() -> i32 {\n    \"one\"\n}\n";
    let out = cargo_quick_check("cargo-bad", bad, "fn main() {}\n");
    assert!(!out.status.success(), "a compile error must fail the check");
}

#[cfg(target_os = "macos")]
#[test]
fn quick_check_hides_the_cargo_token_from_build_scripts() {
    let build = r#"fn main() {
    let home = std::env::var("CARGO_HOME").unwrap();
    assert!(std::fs::read(format!("{home}/config.toml")).is_ok());
    assert!(std::fs::read(format!("{home}/credentials.toml")).is_err());
}
"#;
    let out = cargo_quick_check("cargo-token", "pub fn one() {}\n", build);
    assert!(
        out.status.success(),
        "the build script read the Cargo token: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn quick_check_makefile_runs_under_confinement() {
    let dir = temp_dir("make");
    fs::write(dir.join("Makefile"), "check:\n\ttrue\n").ok();
    let out = Command::new(verify_bin())
        .args([
            "quick-check",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-verify: {e}"));
    assert!(
        out.status.success(),
        "confined makefile check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}
