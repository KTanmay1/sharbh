//! Integration coverage for `srx config show` on a malformed user config.
//!
//! A broken `config.toml` must be reported (naming the file and the TOML parse
//! location), the same way `srx config set egress` already refuses a malformed
//! file. Before the fix `config show` silently printed default values (exit 0)
//! and never told the user their file was being ignored.
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

fn srx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_srx")
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srx-cfgshow-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".config/srx"))
        .unwrap_or_else(|e| panic!("create temp home {tag}: {e}"));
    dir
}

fn write_config(home: &Path, body: &str) {
    std::fs::write(home.join(".config/srx/config.toml"), body)
        .unwrap_or_else(|e| panic!("write config: {e}"));
}

fn config_show(home: &Path, extra: &[&str]) -> std::process::Output {
    let mut args = vec!["config", "show"];
    args.extend_from_slice(extra);
    Command::new(srx_bin())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .args(&args)
        .output()
        .unwrap_or_else(|e| panic!("spawn srx config show: {e}"))
}

#[test]
fn config_show_reports_a_malformed_config_file() -> Result<(), Box<dyn Error>> {
    let home = temp_home("broken");
    write_config(
        &home,
        "schema_version = 1\n[network\negress_tier = \"airgap-local\"\n",
    );
    let out = config_show(&home, &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "config show must not exit 0 on a malformed config; stdout={stdout} stderr={stderr}"
    );
    let msg = format!("{stderr}{stdout}");
    assert!(
        msg.contains("malformed TOML") || msg.contains("TOML parse error"),
        "must report the malformed TOML; got: {msg}"
    );
    assert!(
        msg.contains("config.toml"),
        "must name the config file; got: {msg}"
    );
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn config_show_still_works_on_valid_or_absent_config() -> Result<(), Box<dyn Error>> {
    // Valid file with an egress tier: shown, exit 0.
    let home = temp_home("valid");
    write_config(
        &home,
        "schema_version = 1\n[network]\negress_tier = \"cloud-proxy\"\n",
    );
    let out = config_show(&home, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "valid config must succeed; stderr={stderr}"
    );
    assert!(
        stdout.contains("InternetRelay") || stdout.to_lowercase().contains("cloud"),
        "valid egress must be reflected; stdout={stdout}"
    );
    let _ = std::fs::remove_dir_all(&home);

    // --defaults skips the file even when it is malformed.
    let home2 = temp_home("defaults");
    write_config(&home2, "this is not [ valid toml\n");
    let out2 = config_show(&home2, &["--defaults"]);
    assert!(
        out2.status.success(),
        "config show --defaults must ignore a broken file; stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let _ = std::fs::remove_dir_all(&home2);
    Ok(())
}
