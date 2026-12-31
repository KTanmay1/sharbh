//! Integration coverage for the global `--theme` slug validation.
//!
//! An unknown `--theme` slug must fail closed with a clear error for every
//! subcommand, the same way `srx theme preview <slug>` already does. Before the
//! fix the global flag silently fell back to the default theme (exit 0).
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;

fn srx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_srx")
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srx-theme-slug-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create temp home {tag}: {e}"));
    dir
}

fn run_config_show(home: &PathBuf, theme: &str) -> std::process::Output {
    Command::new(srx_bin())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env_remove("SRX_THEME")
        .args(["--theme", theme, "config", "show"])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx --theme {theme} config show: {e}"))
}

#[test]
fn unknown_global_theme_slug_fails_closed_for_subcommands() -> Result<(), Box<dyn Error>> {
    let home = temp_home("bad");
    let out = run_config_show(&home, "catppuccino-typo-nope");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "an unknown --theme slug must not exit 0; stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("Unknown theme slug"),
        "stderr must name the unknown slug; stderr={stderr}"
    );
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn valid_global_theme_slugs_still_work() -> Result<(), Box<dyn Error>> {
    // A built-in Trinity slug and an in-catalog community slug must both pass.
    for slug in ["sharbh-dark", "catppuccin-mocha"] {
        let home = temp_home(slug);
        let out = run_config_show(&home, slug);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "valid --theme {slug} must still succeed; stderr={stderr}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
    Ok(())
}
