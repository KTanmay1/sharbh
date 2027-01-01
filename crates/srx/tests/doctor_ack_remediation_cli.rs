//! Integration coverage for `srx doctor` BestEffort-acknowledgment advice.
//!
//! When the host requires a one-time BestEffort confinement acknowledgment and
//! it is missing, `srx doctor` must print a remediation line that names the
//! `--acknowledge-best-effort` flag. Before the fix doctor reported
//! `acknowledged=false required=true` with no way to act on it.
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

fn srx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_srx")
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srx-doctor-ack-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create temp home {tag}: {e}"));
    dir
}

fn srx(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(srx_bin())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn srx {args:?}: {e}"))
}

fn ack_line(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find(|l| l.contains("best_effort_ack:"))
        .map(str::to_owned)
}

#[test]
fn doctor_advises_remediation_when_best_effort_ack_is_required_but_missing()
-> Result<(), Box<dyn Error>> {
    let home = temp_home("missing");
    let out = srx(&home, &["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The fault only shows when this host requires the acknowledgment. When it
    // does, doctor must name the flag that records it.
    if let Some(line) = ack_line(&stdout)
        && line.contains("acknowledged=false")
        && line.contains("required=true")
    {
        assert!(
            stdout.contains("remediation:"),
            "doctor must advise remediation when the ack is required but missing; stdout={stdout}"
        );
        assert!(
            stdout.contains("--acknowledge-best-effort"),
            "the remediation must name the --acknowledge-best-effort flag; stdout={stdout}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn doctor_omits_remediation_after_acknowledgment() -> Result<(), Box<dyn Error>> {
    let home = temp_home("recorded");
    // Record the one-time acknowledgment, then re-run doctor.
    let rec = srx(&home, &["--acknowledge-best-effort"]);
    let rec_out = String::from_utf8_lossy(&rec.stdout);
    let out = srx(&home, &["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Some(line) = ack_line(&stdout)
        && line.contains("acknowledged=true")
    {
        assert!(
            !stdout.contains("remediation:"),
            "doctor must not advise remediation once acknowledged; rec={rec_out} stdout={stdout}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
