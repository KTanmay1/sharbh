//! Pure-Rust headless Chromium Web CDP gate (`cargo xtask tdd cdp`).
//!
//! Locates a local Chromium/Chrome binary, builds `srxd`, and runs the
//! zero-mock `srx-web` `web_cdp_live_e2e` integration suite.

use crate::tdd::{EXIT_PASS, EXIT_TDD_DEFECT, EXIT_TDD_INFRA, format_t1_report};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const CHROME_CANDIDATE_NAMES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
];

const MACOS_CHROME_PATHS: &[&str] = &[
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
];

fn resolve_chromium_bin(explicit: Option<&str>, path_var: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = PathBuf::from(raw);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(paths) = path_var {
        for dir in env::split_paths(paths) {
            for name in CHROME_CANDIDATE_NAMES {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    for mac_path in MACOS_CHROME_PATHS {
        let candidate = PathBuf::from(mac_path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Locates a usable Chromium or Google Chrome executable on this host.
pub fn find_chromium_bin() -> Option<PathBuf> {
    let explicit = env::var("SRX_CDP_CHROME_BIN").ok();
    let path_var = env::var("PATH").ok();
    resolve_chromium_bin(explicit.as_deref(), path_var.as_deref())
}

fn gate_mode_is_off(raw_mode: Option<&str>) -> bool {
    raw_mode
        .map(str::trim)
        .is_some_and(|m| m.eq_ignore_ascii_case("off"))
}

/// Runs `srx-web --test web_cdp_live_e2e` against a live `srxd` and headless Chromium.
pub fn run_cdp_gate(repo_root: &Path, offline: bool) -> Result<u8, String> {
    let mode = env::var("CDP_GATE_MODE").ok();
    if gate_mode_is_off(mode.as_deref()) {
        println!("SKIP: CDP_GATE_MODE=off");
        return Ok(EXIT_PASS);
    }

    let Some(chrome_bin) = find_chromium_bin() else {
        eprintln!(
            "{}",
            format_t1_report(
                "T1:WEB-CDP",
                "crates/srx-web/tests/web_cdp_live_e2e.rs",
                "headless Chromium/Chrome binary is required for Web CDP live E2E",
                "install Chromium or set SRX_CDP_CHROME_BIN=/path/to/chrome",
                "cargo xtask tdd cdp"
            )
        );
        return Ok(EXIT_TDD_INFRA);
    };

    let mut build_srxd = Command::new("cargo");
    build_srxd.current_dir(repo_root).args([
        "build",
        "-p",
        "srxd",
        "--bin",
        "srxd",
        "--no-default-features",
    ]);
    if offline {
        build_srxd.arg("--offline");
    }
    let build_status = build_srxd
        .status()
        .map_err(|e| format!("failed to invoke cargo build for srxd: {e}"))?;
    if !build_status.success() {
        return Err(format!(
            "cargo build -p srxd exited with status {:?}",
            build_status.code()
        ));
    }

    let mut test_cmd = Command::new("cargo");
    test_cmd
        .current_dir(repo_root)
        .args(["test", "-p", "srx-web", "--test", "web_cdp_live_e2e"]);
    if offline {
        test_cmd.arg("--offline");
    }
    test_cmd.args(["--", "--nocapture"]);
    test_cmd.env("SRX_CDP_CHROME_BIN", &chrome_bin);
    let in_ci = env::var("CI")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    if in_ci || cfg!(target_os = "linux") {
        test_cmd.env("SRX_CDP_NO_SANDBOX", "1");
    }
    let test_status = test_cmd
        .status()
        .map_err(|e| format!("failed to invoke cargo test web_cdp_live_e2e: {e}"))?;
    if test_status.success() {
        println!("OK: Web CDP live E2E passed using {}", chrome_bin.display());
        Ok(EXIT_PASS)
    } else {
        eprintln!(
            "{}",
            format_t1_report(
                "T1:WEB-CDP",
                "crates/srx-web/tests/web_cdp_live_e2e.rs",
                "zero-mock headless Chromium Web CDP journeys must pass against live srxd",
                "inspect web_cdp_live_e2e failure output and fix srx-web HTML/form/CSP defect",
                "cargo xtask tdd cdp"
            )
        );
        Ok(EXIT_TDD_DEFECT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_chromium_path_wins_when_file_exists() {
        let exe = env::current_exe().ok();
        let exe_str = exe.as_ref().map(|p| p.to_string_lossy().into_owned());
        let found = resolve_chromium_bin(exe_str.as_deref(), None);
        assert_eq!(found, exe);
    }

    #[test]
    fn gate_mode_off_matches_case_insensitively() {
        assert!(gate_mode_is_off(Some("off")));
        assert!(gate_mode_is_off(Some(" OFF ")));
        assert!(!gate_mode_is_off(Some("warn")));
        assert!(!gate_mode_is_off(Some("enforce")));
        assert!(!gate_mode_is_off(None));
    }
}
