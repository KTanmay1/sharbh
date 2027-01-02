//! Repos that render their own agent files must not be judged or rewritten by the Sharbh renderer.

use srx_flow::doors::{DOOR_SOURCES_DIR, render_doors};
use srx_flow::guard::run_doctor;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(name: &str, repo_id: Option<&str>) -> Result<Self, Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("srx-flow-owner-{name}-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join(DOOR_SOURCES_DIR))?;
        let repo = Self(root);
        let init = Command::new("git")
            .args(["init", "-q"])
            .arg(&repo.0)
            .output()?;
        assert!(init.status.success());
        fs::write(
            repo.0.join(DOOR_SOURCES_DIR).join("check.md"),
            "---\ndescription: Run check workflow.\nmanual: true\n---\n\nRun check for $ARGUMENTS.\n",
        )?;
        if let Some(id) = repo_id {
            fs::create_dir_all(repo.0.join(".srx"))?;
            fs::write(
                repo.0.join(".srx/flow.yaml"),
                format!(
                    "schema_version: 1\nrepo_id: {id}\nworktree_prefix: {id}\nlanding_mode: direct-main\nhooks_path: .githooks\nxtask:\n  binary: demo-xtask\n  manifest_path: crates/demo-xtask/Cargo.toml\n  source_paths:\n    - crates/demo-xtask\n"
                ),
            )?;
        }
        Ok(repo)
    }

    fn agents(&self, args: &[&str]) -> std::io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_srx-flow"))
            .arg("agents")
            .args(args)
            .arg("--repo")
            .arg(&self.0)
            .output()
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn doctor_defers_agent_drift_to_the_repo_that_owns_its_renderer() -> TestResult {
    for id in ["prangri", "shulni", "mandrh"] {
        let repo = TempRepo::new(&format!("doctor-{id}"), Some(id))?;
        let report = run_doctor(repo.path());
        assert!(!report.contains("drift issue"), "{report}");
        assert!(
            report.contains(&format!(
                "[info] agents: {id} renders its own agent files (run `cargo xtask agents check`)"
            )),
            "{report}"
        );
    }
    Ok(())
}

#[test]
fn doctor_still_reports_drift_for_repos_srx_flow_renders() -> TestResult {
    for (name, id) in [("plain", None), ("sharbh", Some("sharbh"))] {
        let repo = TempRepo::new(&format!("doctor-{name}"), id)?;
        let report = run_doctor(repo.path());
        assert!(report.contains("drift issue(s)"), "{report}");
    }
    Ok(())
}

#[test]
fn agents_render_and_check_refuse_repos_with_their_own_renderer() -> TestResult {
    let repo = TempRepo::new("refuse", Some("shulni"))?;
    for args in [
        &["render"][..],
        &["render", "--dry-run"][..],
        &["check"][..],
    ] {
        let out = repo.agents(args)?;
        assert!(!out.status.success(), "{args:?} must fail");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("cargo xtask agents"), "{args:?}: {err}");
    }
    assert!(!repo.path().join(".claude").exists());
    assert!(!repo.path().join(".agents/skills").exists());
    Ok(())
}

#[test]
fn agents_list_still_reads_doors_in_repos_with_their_own_renderer() -> TestResult {
    let repo = TempRepo::new("list", Some("shulni"))?;
    let out = repo.agents(&["list"])?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("check"));
    Ok(())
}

#[test]
fn library_render_refuses_repos_with_their_own_renderer() -> TestResult {
    let repo = TempRepo::new("library", Some("mandrh"))?;
    assert!(render_doors(repo.path(), false).is_err());
    assert!(!repo.path().join(".claude").exists());
    Ok(())
}
