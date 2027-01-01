#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx verify gate` with real `srx-verify` and `srx-oracle` receipts (#1529).

#![cfg(unix)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

const SRX_BIN: &str = env!("CARGO_BIN_EXE_srx");
const BLOCK: u8 = 0;
const HOLD: u8 = 1;
const SHIP_ELIGIBLE: u8 = 2;

struct Fixture {
    root: PathBuf,
    repo: PathBuf,
    db: PathBuf,
    oracle: PathBuf,
}

impl Fixture {
    /// Returns `None` when the sibling helpers are not built.
    fn new(tag: &str) -> Result<Option<Self>, Box<dyn Error>> {
        let bin_dir = Path::new(SRX_BIN).parent().ok_or("srx has no parent")?;
        let oracle = bin_dir.join("srx-oracle");
        if !oracle.is_file() || !bin_dir.join("srx-verify").is_file() {
            eprintln!("skipping ship gate test: srx-verify and srx-oracle are not built");
            return Ok(None);
        }
        let root = std::env::temp_dir().join(format!("srx-ship-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo)?;
        std::fs::write(repo.join("lib.rs"), "pub fn one() -> u8 { 1 }\n")?;
        let db = root.join("oracle.db");
        Ok(Some(Self {
            root,
            repo,
            db,
            oracle,
        }))
    }

    fn register_suite_unbound(&self, suite: &str) -> Result<(), Box<dyn Error>> {
        let out = Command::new(&self.oracle)
            .args(["init-budget", "--suite", suite, "--max-probes", "3", "--db"])
            .arg(&self.db)
            .output()?;
        assert!(out.status.success(), "init-budget unbound: {out:?}");
        Ok(())
    }

    fn register_suite_for(
        &self,
        suite: &str,
        cmd: &str,
        args: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        let mut command = Command::new(&self.oracle);
        command
            .args(["init-budget", "--suite", suite, "--max-probes", "3", "--db"])
            .arg(&self.db)
            .args(["--cmd", cmd]);
        for arg in args {
            command.args(["--arg", arg]);
        }
        let out = command.output()?;
        assert!(out.status.success(), "init-budget bound: {out:?}");
        Ok(())
    }

    fn write_holdout_script(&self, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.root.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        Ok(path)
    }

    fn register_suite(&self) -> Result<(), Box<dyn Error>> {
        self.register_suite_for("release", "true", &[])
    }

    fn probes_consumed(&self) -> Result<u64, Box<dyn Error>> {
        let out = Command::new(&self.oracle)
            .args(["status", "--suite", "release", "--json", "--db"])
            .arg(&self.db)
            .output()?;
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        json["probes_consumed"]
            .as_u64()
            .ok_or_else(|| "no probes_consumed".into())
    }

    /// Runs the gate and returns `(exit code, disposition, control outcomes)`.
    fn gate(&self, holdout: Option<&str>) -> Result<(i32, u8, Vec<String>), Box<dyn Error>> {
        let mut cmd = Command::new(SRX_BIN);
        cmd.args(["verify", "gate", "--json", "--repo"])
            .arg(&self.repo)
            .env("HOME", &self.root)
            .env_remove("SRX_LIBEXEC_DIR");
        if let Some(holdout) = holdout {
            cmd.arg("--oracle-db").arg(&self.db).args([
                "--oracle-suite",
                "release",
                "--oracle-task",
                "task-1",
                "--oracle-cmd",
                holdout,
            ]);
        }
        let out = cmd.output()?;
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stderr)))?;
        let disposition = u8::try_from(json["disposition"].as_u64().ok_or("no disposition")?)?;
        let ship = json["controls"]
            .as_array()
            .ok_or("no controls")?
            .iter()
            .filter_map(|c| {
                let id = c["control_id"].as_str()?;
                id.starts_with("SHIP-")
                    .then(|| format!("{id}={}", c["outcome"].as_str().unwrap_or("?")))
            })
            .collect();
        Ok((out.status.code().ok_or("no exit code")?, disposition, ship))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn both_receipts_pass() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("pass")? else {
        return Ok(());
    };
    fx.register_suite()?;
    let (code, disposition, ship) = fx.gate(Some("true"))?;
    assert_eq!(ship, ["SHIP-VERIFY=pass", "SHIP-ORACLE=pass"]);
    // Checkpoint 0F is not reached, so two receipts stop at `ShipEligible`.
    assert_eq!((code, disposition), (0, SHIP_ELIGIBLE));
    assert_eq!(fx.probes_consumed()?, 1);
    Ok(())
}

#[test]
fn a_failed_holdout_blocks() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("fail")? else {
        return Ok(());
    };
    fx.register_suite_for("release", "false", &[])?;
    let (code, disposition, ship) = fx.gate(Some("false"))?;
    assert_eq!(ship, ["SHIP-VERIFY=pass", "SHIP-ORACLE=deny"]);
    assert_eq!((code, disposition), (1, BLOCK));
    Ok(())
}

#[test]
fn an_unusable_oracle_holds() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("hold")? else {
        return Ok(());
    };
    // No oracle database yet.
    let (code, disposition, ship) = fx.gate(Some("true"))?;
    assert_eq!(ship, ["SHIP-VERIFY=pass", "SHIP-ORACLE=hold"]);
    assert_eq!((code, disposition), (75, HOLD));
    // The holdout program does not exist.
    fx.register_suite()?;
    let (code, disposition, _) = fx.gate(Some("srx-no-such-holdout"))?;
    assert_eq!((code, disposition), (75, HOLD));
    Ok(())
}

#[test]
fn a_verify_failure_blocks_without_a_probe() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("secret")? else {
        return Ok(());
    };
    fx.register_suite()?;
    std::fs::write(
        fx.repo.join("leak.txt"),
        format!("{}{}\n", "ghp_", "0123456789abcdef0123456789abcdef0123"),
    )?;
    let (code, disposition, ship) = fx.gate(Some("true"))?;
    assert_eq!(ship, ["SHIP-VERIFY=deny", "SHIP-ORACLE=hold"]);
    assert_eq!((code, disposition), (1, BLOCK));
    assert_eq!(fx.probes_consumed()?, 0);
    Ok(())
}

#[test]
fn holdout_arguments_timeout_and_receipt_pins() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("flags")? else {
        return Ok(());
    };
    fx.register_suite_for("release", "test", &["-f", "lib.rs"])?;
    fx.register_suite_for("slow", "sleep", &["30"])?;
    let cas = fx.root.join("cas");
    let gate = |suite: &str, extra: &[&str]| -> Result<serde_json::Value, Box<dyn Error>> {
        let out = Command::new(SRX_BIN)
            .args(["verify", "gate", "--json", "--repo"])
            .arg(&fx.repo)
            .arg("--cas-dir")
            .arg(&cas)
            .arg("--oracle-db")
            .arg(&fx.db)
            .args(["--oracle-suite", suite, "--oracle-task", "task-1"])
            .args(extra)
            .env("HOME", &fx.root)
            .env_remove("SRX_LIBEXEC_DIR")
            .output()?;
        Ok(serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stderr)))?)
    };

    let report = gate(
        "release",
        &[
            "--oracle-cmd",
            "test",
            "--oracle-arg",
            "-f",
            "--oracle-arg",
            "lib.rs",
        ],
    )?;
    assert_eq!(report["exit_code"], 0, "{report}");
    let kinds: Vec<&str> = report["evidence_cas_pins"]
        .as_array()
        .ok_or("no pins")?
        .iter()
        .filter_map(|pin| pin["kind"].as_str())
        .filter(|kind| kind.ends_with("_receipt"))
        .collect();
    assert_eq!(kinds, ["verify_receipt", "oracle_receipt"]);

    let report = gate(
        "slow",
        &[
            "--oracle-cmd",
            "sleep",
            "--oracle-arg",
            "30",
            "--oracle-timeout-ms",
            "200",
        ],
    )?;
    assert_eq!(report["exit_code"], 75, "{report}");
    Ok(())
}

#[test]
fn a_noop_program_cannot_pass_a_bound_suite() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("binding")? else {
        return Ok(());
    };
    let holdout = fx.write_holdout_script("holdout.sh", "grep -q 'pub fn one' lib.rs")?;
    let holdout_str = holdout.to_string_lossy().into_owned();
    fx.register_suite_for("release", &holdout_str, &[])?;

    // Substituting a no-op program (`true`) is refused without spending probe budget.
    let (code, disposition, ship) = fx.gate(Some("true"))?;
    assert_eq!(ship, ["SHIP-VERIFY=pass", "SHIP-ORACLE=deny"]);
    assert_eq!((code, disposition), (1, BLOCK));
    assert_eq!(fx.probes_consumed()?, 0);

    // Passing extra arguments that do not match the bound suite is refused.
    let out = Command::new(SRX_BIN)
        .args(["verify", "gate", "--json", "--repo"])
        .arg(&fx.repo)
        .arg("--oracle-db")
        .arg(&fx.db)
        .args([
            "--oracle-suite",
            "release",
            "--oracle-task",
            "task-1",
            "--oracle-cmd",
            &holdout_str,
            "--oracle-arg",
            "extra",
        ])
        .env("HOME", &fx.root)
        .env_remove("SRX_LIBEXEC_DIR")
        .output()?;
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(out.status.code(), Some(1), "{json}");
    assert_eq!(json["disposition"], u64::from(BLOCK));
    assert_eq!(fx.probes_consumed()?, 0);

    // Modifying the holdout script bytes after binding is refused.
    let _ = fx.write_holdout_script("holdout.sh", "exit 0")?;
    let (code, disposition, ship) = fx.gate(Some(&holdout_str))?;
    assert_eq!(ship, ["SHIP-VERIFY=pass", "SHIP-ORACLE=deny"]);
    assert_eq!((code, disposition), (1, BLOCK));
    assert_eq!(fx.probes_consumed()?, 0);
    Ok(())
}

#[test]
fn an_unbound_suite_cannot_yield_ship_eligibility() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("unbound")? else {
        return Ok(());
    };
    fx.register_suite_unbound("legacy")?;
    let out = Command::new(SRX_BIN)
        .args(["verify", "gate", "--json", "--repo"])
        .arg(&fx.repo)
        .arg("--oracle-db")
        .arg(&fx.db)
        .args([
            "--oracle-suite",
            "legacy",
            "--oracle-task",
            "task-1",
            "--oracle-cmd",
            "true",
        ])
        .env("HOME", &fx.root)
        .env_remove("SRX_LIBEXEC_DIR")
        .output()?;
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(out.status.code(), Some(1), "{json}");
    assert_eq!(json["disposition"], u64::from(BLOCK));
    let status_out = Command::new(&fx.oracle)
        .args(["status", "--suite", "legacy", "--json", "--db"])
        .arg(&fx.db)
        .output()?;
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)?;
    assert_eq!(status_json["probes_consumed"], 0);
    assert_eq!(status_json["suite_bound"], false);
    Ok(())
}

#[test]
fn a_gate_without_oracle_flags_stays_below_ship() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("plain")? else {
        return Ok(());
    };
    let (code, disposition, ship) = fx.gate(None)?;
    assert!(ship.is_empty());
    assert_eq!((code, disposition), (0, SHIP_ELIGIBLE));
    Ok(())
}

#[test]
fn partial_oracle_flags_are_refused() -> Result<(), Box<dyn Error>> {
    for args in [
        &["--oracle-db", "oracle.db"][..],
        &["--oracle-suite", "release"][..],
        &["--oracle-cmd", "true"][..],
    ] {
        let out = Command::new(SRX_BIN)
            .args(["verify", "gate"])
            .args(args)
            .output()?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("required"), "{args:?}: {stderr}");
    }
    Ok(())
}

#[test]
fn the_report_names_the_tree_and_the_holdout() -> Result<(), Box<dyn Error>> {
    let Some(fx) = Fixture::new("subject")? else {
        return Ok(());
    };
    fx.register_suite()?;
    let out = Command::new(&fx.oracle)
        .args(["hash", "--json", "--workspace"])
        .arg(&fx.repo)
        .output()?;
    let tree: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let gate = |holdout: bool| -> Result<serde_json::Value, Box<dyn Error>> {
        let mut cmd = Command::new(SRX_BIN);
        cmd.args(["verify", "gate", "--json", "--repo"])
            .arg(&fx.repo)
            .env("HOME", &fx.root)
            .env_remove("SRX_LIBEXEC_DIR");
        if holdout {
            cmd.arg("--oracle-db").arg(&fx.db).args([
                "--oracle-suite",
                "release",
                "--oracle-task",
                "task-1",
                "--oracle-cmd",
                "true",
            ]);
        }
        Ok(serde_json::from_slice(&cmd.output()?.stdout)?)
    };

    let report = gate(true)?;
    let subject = &report["subject"];
    assert_eq!(subject["tree_sha384"], tree["tree_sha384"], "{report}");
    assert_eq!(subject["suite_id"], "release");
    assert_eq!(subject["task_id"], "task-1");
    assert_eq!(subject["holdout_cmd"], "true");
    assert_eq!(
        subject["holdout_args_blake3"].as_str().map(str::len),
        Some(64)
    );
    assert!(gate(false)?.get("subject").is_none());
    Ok(())
}

#[test]
fn a_helper_on_path_is_not_trusted() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("srx-ship-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (alone, fakes, repo) = (root.join("alone"), root.join("fakes"), root.join("repo"));
    for dir in [&alone, &fakes, &repo] {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(repo.join("lib.rs"), "pub fn one() -> u8 { 1 }\n")?;
    // `srx` with no sibling helpers, and forged helpers on `PATH` that pass everything.
    let srx = alone.join("srx");
    std::fs::hard_link(SRX_BIN, &srx).or_else(|_| std::fs::copy(SRX_BIN, &srx).map(|_| ()))?;
    let digest = "aa".repeat(48);
    for (name, body) in [
        (
            "srx-verify",
            r#"echo '{"verdict":"pass","blocked":false,"complete":true}'"#.to_owned(),
        ),
        (
            "srx-oracle",
            format!(
                r#"if [ "$1" = hash ]; then echo '{{"tree_sha384":"{digest}"}}'; else echo '{{"suite_id":"release","verdict":"Pass","read_only_verified":true,"pre_tree_sha384":"{digest}","post_tree_sha384":"{digest}"}}'; fi"#
            ),
        ),
    ] {
        let path = fakes.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    }
    let out = Command::new(&srx)
        .args(["verify", "gate", "--json", "--repo"])
        .arg(&repo)
        .args([
            "--oracle-db",
            "oracle.db",
            "--oracle-suite",
            "release",
            "--oracle-task",
            "task-1",
            "--oracle-cmd",
            "true",
        ])
        .env("HOME", &root)
        .env("PATH", format!("{}:/usr/bin:/bin", fakes.display()))
        .env_remove("SRX_LIBEXEC_DIR")
        .output()?;
    let code = out.status.code();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(code, Some(75), "{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}
