//! Unified purity wall gate (`cargo xtask wall check`, `design/apps.md` §6, `ADR-0056`).
//!
//! Covers `Layer0Pure` (`--no-default-features` dependency trees with zero `srx-*` edges),
//! `K-INV-12` fallback redactor marker parity against `srx-policy::LinearSecretMatcher`, and
//! delegates `Layer2Surface` / `K-INV-15` checks to [`crate::gui::run_wall`].

use crate::{capture_cargo_stdout, gui};
use std::fs;
use std::path::Path;

/// Crates strictly forbidden inside any `Layer0Pure` `--no-default-features` dependency tree.
pub const FORBIDDEN_LAYER0_CRATES: &[&str] = &[
    "srxd",
    "srx-proto",
    "srx-policy",
    "srx-store",
    "srx-kernel",
    "srx-sandbox",
    "srx-ui",
    "gpui",
    "ratatui",
    "rusqlite",
    "tokio",
    "rustls",
    "openssl-sys",
    "webkit2gtk-sys",
    "gtk4-sys",
    "webview2-com",
    "mupdf",
    "wry",
    "tao",
    "uniffi",
    "cbindgen",
    "srx-sn",
    "pn-sbc",
];

/// `Core 4` crates that have completed Layer 0 extraction (`--no-default-features`, zero `srx-*`).
pub const LAYER0_GRADUATED_CRATES: &[&str] = &["srx-editor", "srx-pty"];

/// Layer 0 fallback redactor hook files checked for `K-INV-12` marker parity.
pub const LAYER0_HOOK_FILES: &[&str] = &[
    "crates/srx-editor/src/hooks.rs",
    "crates/srx-pty/src/hooks.rs",
];

/// Canonical `K-INV-12` secret prefixes required in Layer 0 fallback redactors.
pub const REQUIRED_K_INV_12_MARKERS: &[&str] = &["SRX-RK1-", "Bearer ", "sk-", "ghp_", "AKIA"];

/// Dedicated `Tantrh/<name>` app submodules mapped to their primary Sharbh crate (`ADR-0056`).
pub const APP_SUBMODULE_DIRS: &[(&str, &str)] = &[
    ("apps/shankh", "srx-pty"),
    ("apps/granth", "srx-editor"),
    ("apps/sutrh", "srx-kit"),
    ("apps/netrh", "srx-webview"),
    ("apps/bhedh", "srx-editor"),
    ("apps/kramh", "srx-editor"),
    ("apps/shakh", "srx-vcs"),
    ("apps/shodh", "srx-debug"),
    ("apps/suchi", "srx-index"),
    ("apps/chitr", "srx-webview"),
    ("apps/vyuhh", "srx-kernel"),
    ("apps/sarni", "srx-mcp"),
    ("apps/swarh", "srx-voice"),
    ("apps/sabha", "srx-collab"),
];

/// Verifies initialized `apps/<name>` submodules carry Apache-2.0 `LICENSE` and zero Track B deps.
pub fn check_app_submodules_layout(repo_root: &Path) -> Result<(), String> {
    let mut violations = Vec::new();
    for &(rel_dir, _primary_crate) in APP_SUBMODULE_DIRS {
        let sub_dir = repo_root.join(rel_dir);
        if !sub_dir.join(".git").exists() {
            continue;
        }
        let license_path = sub_dir.join("LICENSE");
        match fs::read_to_string(&license_path) {
            Ok(text) if text.contains("Apache License") && text.contains("Version 2.0") => {}
            Ok(_) => violations.push(format!("{rel_dir}/LICENSE is not Apache-2.0")),
            Err(e) => violations.push(format!("{rel_dir}/LICENSE unreadable: {e}")),
        }
        let cargo_path = sub_dir.join("Cargo.toml");
        if let Ok(cargo_text) = fs::read_to_string(&cargo_path) {
            let (deps, _) = crate::arch::parse_all_deps_and_paths(&cargo_text);
            for dep in deps {
                if dep.starts_with("pn-")
                    || dep.starts_with("sn-")
                    || dep.starts_with("mn-")
                    || dep == "srx-sn"
                    || dep == "srx-sbc"
                {
                    violations.push(format!(
                        "{rel_dir}/Cargo.toml pulls forbidden Track B dep '{dep}'"
                    ));
                }
            }
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "app submodule wall violation(s):\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

fn extract_crate_name(tree_line: &str) -> Option<&str> {
    let trimmed = tree_line.trim_start_matches([' ', '│', '├', '└', '─', '\t']);
    let name = trimmed.split_whitespace().next()?;
    if name.is_empty() || name.starts_with('[') || name.starts_with('(') {
        None
    } else {
        Some(name)
    }
}

/// Validates a `cargo tree -p <pkg> --no-default-features --edges normal` dump against
/// [`FORBIDDEN_LAYER0_CRATES`] and rejects any other `srx-*` crate dependency.
pub fn check_layer0_tree_text(pkg: &str, tree_stdout: &str) -> Result<(), String> {
    let mut violations = Vec::new();
    for line in tree_stdout.lines() {
        let Some(dep) = extract_crate_name(line) else {
            continue;
        };
        if dep == pkg {
            continue;
        }
        if FORBIDDEN_LAYER0_CRATES.contains(&dep) {
            violations.push(format!("{pkg} pulls forbidden Layer 0 crate '{dep}'"));
        } else if dep.starts_with("srx-") || dep == "srxd" {
            violations.push(format!("{pkg} pulls workspace crate '{dep}' in Layer 0"));
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Layer0Pure wall violation(s):\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

/// Verifies Layer 0 fallback redactors carry every required `K-INV-12` marker present in `srx-policy`.
pub fn check_k_inv_12_parity(repo_root: &Path) -> Result<(), String> {
    let policy_path = repo_root.join("crates/srx-policy/src/secrets.rs");
    let policy_text = fs::read_to_string(&policy_path)
        .map_err(|e| format!("read {}: {e}", policy_path.display()))?;

    let mut missing = Vec::new();
    for &marker in REQUIRED_K_INV_12_MARKERS {
        let needle = format!("\"{marker}\"");
        if !policy_text.contains(&needle) {
            missing.push(format!("srx-policy/src/secrets.rs missing marker {needle}"));
        }
    }
    for &rel in LAYER0_HOOK_FILES {
        let hooks_path = repo_root.join(rel);
        let hooks_text = fs::read_to_string(&hooks_path)
            .map_err(|e| format!("read {}: {e}", hooks_path.display()))?;
        for &marker in REQUIRED_K_INV_12_MARKERS {
            let needle = format!("\"{marker}\"");
            if !hooks_text.contains(&needle) {
                missing.push(format!("{rel} missing marker {needle}"));
            }
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "K-INV-12 redactor parity violation(s):\n  - {}",
            missing.join("\n  - ")
        ))
    }
}

/// Runs `cargo xtask wall check` across `Layer0Pure`, `K-INV-12` parity, and `gui::run_wall`.
pub fn run_check(repo_root: &Path) -> Result<(), String> {
    gui::run_wall(repo_root)?;
    for &pkg in LAYER0_GRADUATED_CRATES {
        let stdout = capture_cargo_stdout(
            repo_root,
            &[
                "tree",
                "-p",
                pkg,
                "--no-default-features",
                "--edges",
                "normal",
            ],
        )?;
        check_layer0_tree_text(pkg, &stdout)?;
    }
    check_k_inv_12_parity(repo_root)?;
    check_app_submodules_layout(repo_root)?;
    println!(
        "OK: unified wall check passed (Layer0Pure=[{}], K-INV-12 parity, K-INV-15 gui wall).",
        LAYER0_GRADUATED_CRATES.join(", ")
    );
    Ok(())
}

/// CLI entrypoint for `cargo xtask wall <check>`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("check") => run_check(repo_root),
        Some(other) => Err(format!(
            "Unknown wall subcommand '{other}' (expected 'check')."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer0_tree_accepts_pure_deps_and_rejects_srx_and_forbidden_crates() {
        let clean = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
├── blake3 v1.8.9
│   └── arrayvec v0.7.9
└── ropey v1.6.1
";
        assert!(check_layer0_tree_text("srx-editor", clean).is_ok());

        let with_proto = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
└── srx-proto v0.0.1 (/repo/crates/srx-proto)
";
        assert!(check_layer0_tree_text("srx-editor", with_proto).is_err());

        let with_tokio = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
└── tokio v1.54.2
";
        assert!(check_layer0_tree_text("srx-editor", with_tokio).is_err());

        let with_other_srx = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
└── srx-icons v0.0.1 (/repo/crates/srx-icons)
";
        assert!(check_layer0_tree_text("srx-editor", with_other_srx).is_err());

        let clean_pty = "\
srx-pty v0.0.1 (/repo/crates/srx-pty)
├── alacritty_terminal v0.26.0
│   └── vte v0.15.0
└── vte v0.15.0 (*)
";
        assert!(check_layer0_tree_text("srx-pty", clean_pty).is_ok());

        let pty_with_policy = "\
srx-pty v0.0.1 (/repo/crates/srx-pty)
└── srx-policy v0.0.1 (/repo/crates/srx-policy)
";
        assert!(check_layer0_tree_text("srx-pty", pty_with_policy).is_err());
    }

    #[test]
    fn k_inv_12_parity_matches_live_repo() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."));
        assert!(LAYER0_GRADUATED_CRATES.contains(&"srx-editor"));
        assert!(LAYER0_GRADUATED_CRATES.contains(&"srx-pty"));
        assert_eq!(check_k_inv_12_parity(repo_root), Ok(()));
    }
}
