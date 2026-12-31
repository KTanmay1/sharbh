#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-flow` Checkpoint `0C` `N-1` launcher, freeze, env scrubbing, and trailers.

use srx_flow::bootstrap::{
    BOOTSTRAP_BINARIES, BootstrapState, check_freeze, cmd_bootstrap_freeze,
    cmd_bootstrap_promote_slot, cmd_bootstrap_recover_n2, format_bootstrap_receipt_trailer,
    open_and_verify_file_nofollow, parse_bootstrap_state_toml, render_bootstrap_state_toml,
    resolve_bootstrap_home, scrubbed_child_env, verify_n1_bundle,
};
use srx_flow::guard::is_bootstrap_protected_path;
use srx_flow::queue::validate_candidate_eval_policy;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDir {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("srx-flow-bs-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
    TempDir(p)
}

#[test]
fn flow_bootstrap_protected_path_matches_shared_golden_fixture() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(".srx")
        .join("bootstrap-protected-paths.golden");
    let raw = fs::read_to_string(&fixture)
        .unwrap_or_else(|e| panic!("read golden fixture '{}': {e}", fixture.display()));
    let mut count = 0usize;
    for (line_no, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (label, rel_path) = trimmed
            .split_once(' ')
            .unwrap_or_else(|| panic!("invalid golden line {}: {trimmed:?}", line_no + 1));
        let expected = match label {
            "protected" => true,
            "safe" => false,
            other => panic!("unknown label '{other}' at line {}", line_no + 1),
        };
        assert_eq!(
            is_bootstrap_protected_path(rel_path),
            expected,
            "parity mismatch at line {}: {rel_path:?}",
            line_no + 1
        );
        count += 1;
    }
    assert!(count >= 40);
}

#[test]
fn bootstrap_home_rejects_repo_and_worktrees_and_enforces_state_bounds() {
    let repo = temp_dir("repo");
    let inside = repo.0.join("bootstrap");
    assert!(resolve_bootstrap_home(&repo.0, Some(&inside)).is_err());

    let fake_wt = PathBuf::from("/tmp/Knowledge/worktrees/sharbh-demo/bootstrap");
    assert!(resolve_bootstrap_home(&repo.0, Some(&fake_wt)).is_err());

    let state = BootstrapState {
        schema_version: 1,
        min_generation: 2,
        active_manifest_sha256: "ab".repeat(32),
        srx_xtask_sha256: "11".repeat(32),
        srx_verify_sha256: "22".repeat(32),
        srx_flow_sha256: "33".repeat(32),
        trust_root_version: 1,
        last_verified_utc_secs: 1_800_000_000,
        frozen: false,
    };
    let rendered = render_bootstrap_state_toml(&state);
    assert_eq!(
        parse_bootstrap_state_toml(&rendered).unwrap_or_else(|e| panic!("parse: {e}")),
        state
    );
    assert!(parse_bootstrap_state_toml(&format!("{rendered}extra = 1\n")).is_err());
    assert!(parse_bootstrap_state_toml(&"a".repeat(17 * 1024)).is_err());
    let missing_pin = rendered
        .lines()
        .filter(|l| !l.starts_with("srx_verify_sha256"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(parse_bootstrap_state_toml(&missing_pin).is_err());
}

#[test]
fn launcher_verifies_permissions_symlinks_freeze_promote_and_recover_n2() {
    let repo = temp_dir("r2");
    let home = temp_dir("h2");
    let src1 = temp_dir("s1");
    let src2 = temp_dir("s2");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home.0, fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod 777: {e}"));
        assert!(verify_n1_bundle(&repo.0, Some(&home.0), None).is_err());
        fs::set_permissions(&home.0, fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod 700: {e}"));
    }

    for (src, tag) in [(&src1.0, "gen1"), (&src2.0, "gen2")] {
        fs::write(
            src.join("bootstrap-manifest.dsse.json"),
            format!("{{\"tag\":\"{tag}\"}}"),
        )
        .unwrap_or_else(|e| panic!("write man: {e}"));
        for name in BOOTSTRAP_BINARIES {
            fs::write(src.join(name), format!("#!/bin/sh\necho {tag}-{name}\n"))
                .unwrap_or_else(|e| panic!("write bin: {e}"));
        }
    }

    // Promote gen 1 then gen 2 (rotates gen 1 -> n-minus-2).
    let st1 = cmd_bootstrap_promote_slot(&repo.0, Some(&home.0), &src1.0, 1, 1)
        .unwrap_or_else(|e| panic!("promote 1: {e}"));
    assert_eq!(st1.min_generation, 1);
    let st2 = cmd_bootstrap_promote_slot(&repo.0, Some(&home.0), &src2.0, 2, 1)
        .unwrap_or_else(|e| panic!("promote 2: {e}"));
    assert_eq!(st2.min_generation, 2);
    assert!(verify_n1_bundle(&repo.0, Some(&home.0), None).is_ok());

    // Tampering 1 byte in n-minus-1/srx-verify fails closed BEFORE executing srx-verify.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let vbin = home.0.join("n-minus-1").join("srx-verify");
        let orig = fs::read(&vbin).unwrap_or_else(|e| panic!("read srx-verify: {e}"));
        let mut tampered = orig.clone();
        if let Some(b) = tampered.last_mut() {
            *b ^= 0x01;
        }
        fs::set_permissions(&vbin, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod writable: {e}"));
        fs::write(&vbin, &tampered).unwrap_or_else(|e| panic!("write tampered: {e}"));
        fs::set_permissions(&vbin, fs::Permissions::from_mode(0o555))
            .unwrap_or_else(|e| panic!("chmod 555: {e}"));
        let err = verify_n1_bundle(&repo.0, Some(&home.0), None)
            .err()
            .unwrap_or_default();
        assert!(
            err.contains("SHA-256 digest mismatch"),
            "expected SHA-256 mismatch error, got: {err}"
        );
        fs::set_permissions(&vbin, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod restore: {e}"));
        fs::write(&vbin, &orig).unwrap_or_else(|e| panic!("restore srx-verify: {e}"));
        fs::set_permissions(&vbin, fs::Permissions::from_mode(0o555))
            .unwrap_or_else(|e| panic!("chmod 555 restore: {e}"));
    }

    // Symlink check rejects symlinked file.
    #[cfg(unix)]
    {
        let link = home.0.join("sym-file");
        std::os::unix::fs::symlink(src1.0.join("srx-flow"), &link)
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(open_and_verify_file_nofollow(&link, false, 1024, None).is_err());

        // Bad mode 0644 on executable check rejected.
        let bad = home.0.join("bad-bin");
        fs::write(&bad, b"x").unwrap_or_else(|e| panic!("write bad: {e}"));
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 644: {e}"));
        assert!(open_and_verify_file_nofollow(&bad, true, 1024, None).is_err());
    }

    // Recover n-minus-2 guards empty reason and missing confirmation.
    assert!(cmd_bootstrap_recover_n2(&repo.0, Some(&home.0), "", true).is_err());
    assert!(cmd_bootstrap_recover_n2(&repo.0, Some(&home.0), "bad gen", false).is_err());
    let recovered = cmd_bootstrap_recover_n2(&repo.0, Some(&home.0), "compromised gen2", true)
        .unwrap_or_else(|e| panic!("recover: {e}"));
    assert_eq!(recovered.active_manifest_sha256, st1.active_manifest_sha256);
    let log = fs::read_to_string(home.0.join("bootstrap-recovery.jsonl"))
        .unwrap_or_else(|e| panic!("read log: {e}"));
    assert!(log.contains("OperatorOverride"));

    // Freeze halts immediately.
    let _fp = cmd_bootstrap_freeze(&repo.0, Some(&home.0), "emergency test")
        .unwrap_or_else(|e| panic!("freeze: {e}"));
    assert!(check_freeze(&home.0).is_err());
}

#[test]
fn env_scrub_eval_policy_and_receipt_trailer_work() {
    assert!(scrubbed_child_env(None, &[("GITHUB_TOKEN", "x".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("API_KEY", "x".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("RUSTC_WRAPPER", "evil".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("RUSTFLAGS", "-C link-arg=evil".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("LD_PRELOAD", "/evil.so".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("DYLD_INSERT_LIBRARIES", "x".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("SSH_AUTH_SOCK", "/tmp/ssh".to_owned())]).is_err());
    assert!(scrubbed_child_env(None, &[("GIT_CONFIG_COUNT", "1".to_owned())]).is_err());
    assert!(
        scrubbed_child_env(None, &[("GIT_CONFIG_KEY_0", "core.hooksPath".to_owned())]).is_err()
    );
    assert!(
        scrubbed_child_env(
            None,
            &[(
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
                "x".to_owned()
            )]
        )
        .is_err()
    );
    let ok = scrubbed_child_env(
        None,
        &[
            ("CARGO_TARGET_DIR", "/tmp/t".to_owned()),
            ("HOME", "/tmp/sandbox-home".to_owned()),
            ("CARGO_INCREMENTAL", "0".to_owned()),
            ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
        ],
    )
    .unwrap_or_else(|e| panic!("scrubbed ok: {e}"));
    assert!(
        ok.iter()
            .any(|(k, v)| k == "CARGO_TARGET_DIR" && v == "/tmp/t")
    );
    assert!(
        ok.iter()
            .any(|(k, v)| k == "HOME" && v == "/tmp/sandbox-home")
    );
    assert!(ok.iter().any(|(k, v)| k == "CARGO_INCREMENTAL" && v == "0"));

    // Policy denies --verify-cmd under SRX_SELF_HOST=1 or protected path changes.
    assert!(
        validate_candidate_eval_policy(
            &["crates/srx-kit/src/lib.rs".to_owned()],
            true,
            Some("true")
        )
        .is_err()
    );
    assert!(
        validate_candidate_eval_policy(
            &["crates/srx-policy/src/paths.rs".to_owned()],
            false,
            Some("true")
        )
        .is_err()
    );
    assert!(
        validate_candidate_eval_policy(
            &["crates/srx-kit/src/lib.rs".to_owned()],
            false,
            Some("true")
        )
        .is_ok()
    );

    let dig = "AA".repeat(32);
    assert_eq!(
        format_bootstrap_receipt_trailer(&dig).unwrap_or_else(|e| panic!("trailer: {e}")),
        format!("Bootstrap-Receipt: blake3:{}", "aa".repeat(32))
    );
    assert!(format_bootstrap_receipt_trailer("short").is_err());

    // Strict cross-OS sandbox env does not forward ambient XDG_* or CARGO_NET_OFFLINE unless explicit.
    let default_env = scrubbed_child_env(None, &[]).unwrap_or_else(|e| panic!("default env: {e}"));
    assert!(!default_env.iter().any(|(k, _)| k.starts_with("XDG_")));
    assert!(!default_env.iter().any(|(k, _)| k == "CARGO_NET_OFFLINE"));

    let scrubbed = scrubbed_child_env(
        None,
        &[
            ("TMPDIR", "/tmp/sb/tmp".to_owned()),
            ("XDG_CONFIG_HOME", "/tmp/sb/xdg-config".to_owned()),
            ("XDG_CACHE_HOME", "/tmp/sb/xdg-cache".to_owned()),
            ("NO_COLOR", "1".to_owned()),
            ("CARGO_NET_OFFLINE", "true".to_owned()),
        ],
    )
    .unwrap_or_else(|e| panic!("scrubbed sandbox ok: {e}"));
    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "XDG_CONFIG_HOME" && v == "/tmp/sb/xdg-config")
    );
    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "XDG_CACHE_HOME" && v == "/tmp/sb/xdg-cache")
    );
    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "CARGO_NET_OFFLINE" && v == "true")
    );
    assert!(scrubbed.iter().any(|(k, v)| k == "NO_COLOR" && v == "1"));
}
