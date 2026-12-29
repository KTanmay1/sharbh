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

/// Runs the confined quick check on a Makefile project whose `check` target
/// contains `recipe`, and returns the process output.
fn makefile_quick_check(tag: &str, recipe: &str) -> std::process::Output {
    let dir = temp_dir(tag);
    fs::write(dir.join("Makefile"), format!("check:\n\t{recipe}\n")).ok();
    let out = Command::new(verify_bin())
        .args([
            "quick-check",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-verify: {e}"));
    let _ = fs::remove_dir_all(&dir);
    out
}

#[test]
fn quick_check_failure_reports_tail_reason() {
    let out = makefile_quick_check(
        "fail-reason",
        "@echo 'error[E0308]: mismatched types'; echo ' --> src/lib.rs:2:5'; exit 1",
    );
    assert!(!out.status.success(), "a failing check must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"passed\":false"), "stdout: {stdout}");
    assert!(stdout.contains("\"reason\":"), "no reason field: {stdout}");
    assert!(
        stdout.contains("E0308"),
        "reason missing the error: {stdout}"
    );
}

#[test]
fn quick_check_missing_program_reports_start_failure() {
    let dir = temp_dir("missing-prog");
    // A pyproject project runs `pytest`; an empty PATH makes it unresolvable.
    fs::write(dir.join("pyproject.toml"), "[project]\nname = \"x\"\n").ok();
    let empty = dir.join("empty-path");
    fs::create_dir_all(&empty).ok();
    let out = Command::new(verify_bin())
        .args([
            "quick-check",
            "--workspace",
            dir.to_str().unwrap_or("."),
            "--json",
        ])
        .env("PATH", &empty)
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-verify: {e}"));
    assert!(
        !out.status.success(),
        "a missing program must reject the change"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"passed\":false"), "stdout: {stdout}");
    assert!(
        stdout.contains("could not start the check"),
        "no distinct start-failure reason: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn quick_check_failure_reason_strips_ansi_and_redacts_secret() {
    let out = makefile_quick_check(
        "ansi-secret",
        "@printf '\\033[31merror[E0599]: no method\\033[0m\\n'; \
         printf 'tok ghp_0123456789012345678901234567890123456789\\n'; \
         printf 'error: could not compile\\n'; exit 1",
    );
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("E0599"),
        "reason missing the error: {stdout}"
    );
    assert!(
        !stdout.contains('\u{1b}'),
        "terminal escape leaked: {stdout}"
    );
    assert!(
        !stdout.contains("ghp_0123456789"),
        "secret leaked to the operator: {stdout}"
    );
}

#[test]
fn quick_check_bounds_large_failure_output() {
    let out = makefile_quick_check(
        "large-fail",
        "@i=0; while [ $$i -lt 50000 ]; do echo \"noise $$i padded with filler\"; \
         i=$$((i+1)); done; echo 'error: final failure line'; exit 1",
    );
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The whole JSON result stays small even for multi-megabyte output.
    assert!(
        stdout.len() < 2048,
        "result not bounded: {} bytes",
        stdout.len()
    );
    assert!(
        stdout.contains("final failure line"),
        "bounded tail dropped the last useful line: {stdout}"
    );
}

#[test]
fn quick_check_passing_output_is_unchanged() {
    let out = makefile_quick_check("pass-unchanged", "true");
    assert!(out.status.success(), "a passing check must exit zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"passed\":true"), "stdout: {stdout}");
    // A passing result carries no reason field.
    assert!(
        !stdout.contains("\"reason\":"),
        "passing output changed: {stdout}"
    );
}
