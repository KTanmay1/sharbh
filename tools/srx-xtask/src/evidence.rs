//! Executable usable-ADE evidence per roadmap checkpoint (`design/roadmap.md` Section 4).
//!
//! A receipt is one run of a named test, an `srx-drive` gate report, or a benchmark
//! receipt, bound to the `HEAD` commit of a clean work tree. The gate fails closed:
//! an absent, stale, or failed receipt blocks the release.

use crate::bench::{BenchProofOpts, JsonVal, parse_json};
use crate::cuj1::Cuj1Opts;
use crate::{dispatch, package};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const SCHEMA: &str = "sharbh.ade-evidence/v1";
const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceSource {
    /// One integration test in `crates/<package>/tests/<target>.rs`.
    Test {
        package: &'static str,
        target: &'static str,
        name: &'static str,
    },
    /// JSON report of `srx-drive <command> --json`.
    Drive(&'static str),
    /// `sharbh.attack-proof/v1` containment and secret-canary receipt.
    BenchProof,
    /// `sharbh.cuj1-ademark/v1` budget receipt.
    BenchCuj1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceItem {
    pub checkpoint: &'static str,
    pub source: EvidenceSource,
}

impl EvidenceItem {
    pub fn id(&self) -> String {
        let cp = self.checkpoint;
        match self.source {
            EvidenceSource::Test {
                package,
                target,
                name,
            } => format!("{cp}:test:{package}::{target}::{name}"),
            EvidenceSource::Drive(command) => format!("{cp}:drive:{command}"),
            EvidenceSource::BenchProof => format!("{cp}:bench:proof"),
            EvidenceSource::BenchCuj1 => format!("{cp}:bench:cuj1"),
        }
    }

    pub fn file_name(&self) -> String {
        let stem: String = self
            .id()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        format!("{stem}.receipt")
    }
}

const fn test(
    checkpoint: &'static str,
    package: &'static str,
    target: &'static str,
    name: &'static str,
) -> EvidenceItem {
    EvidenceItem {
        checkpoint,
        source: EvidenceSource::Test {
            package,
            target,
            name,
        },
    }
}

const fn report(checkpoint: &'static str, source: EvidenceSource) -> EvidenceItem {
    EvidenceItem { checkpoint, source }
}

/// Checkpoints `0A`–`0C`: required for every `v0.1.0` prerelease and later.
const ALPHA_EVIDENCE: &[EvidenceItem] = &[
    test(
        "0A",
        "srx-proto",
        "wire_freeze",
        "wire_v1_golden_frames_byte_exact_across_planes",
    ),
    test(
        "0A",
        "srx-policy",
        "policy",
        "invariant_3c_protected_paths_and_v29_v30",
    ),
    test(
        "0A",
        "srx-policy",
        "policy",
        "secret_matcher_scans_and_redacts_in_linear_time",
    ),
    test(
        "0A",
        "srx-store",
        "store",
        "audit_triggers_hash_chain_outbox_and_breakers",
    ),
    test(
        "0B",
        "srxd",
        "boot",
        "daemon_cold_start_and_zero_config_rpc_roundtrip",
    ),
    test(
        "0B",
        "srx-pty",
        "handover",
        "unix_pty_server_reconnect_handover_preserves_seq_and_fg_pgid_fence",
    ),
    test(
        "0B",
        "srx",
        "cli",
        "doctor_json_and_sarif_pass_in_clean_home",
    ),
    test(
        "0B",
        "srx-sandbox",
        "proxy_leak",
        "tool_child_env_and_scrubber_expose_zero_secret_bytes",
    ),
    test(
        "0C",
        "srx-vcs",
        "vcs",
        "plain_folder_and_worktreeinclude_security_guards",
    ),
    test(
        "0C",
        "srx-agent",
        "agent",
        "v_agt_01_06_14_prompt_budget_dedup_and_frozen_tools",
    ),
    test("0C", "srx-agent", "cuj1", "wire_faithful_edit_and_undo"),
    test(
        "0C",
        "srx-tui",
        "tui",
        "renders_all_five_panes_and_scrubs_secrets",
    ),
    test("0C", "srx-lint", "cli", "cli_help_version_and_self_test"),
    test(
        "0C",
        "srx-llm",
        "cas_staging_move",
        "move_from_staging_preserves_inode_and_sets_0400_sidecar",
    ),
    report("0C", EvidenceSource::BenchProof),
];

/// Checkpoints `0F` and `0J`: required on top of [`ALPHA_EVIDENCE`] for the stable `v0.1.0` cut.
const GA_EVIDENCE: &[EvidenceItem] = &[
    test(
        "0F",
        "srx-verify",
        "antigaming",
        "rejects_all_ten_bypass_patch_classes",
    ),
    test(
        "0F",
        "srx-editor",
        "editor",
        "buffer_coordinates_line_endings_bom_and_multi_cursor",
    ),
    test(
        "0F",
        "srx-kit",
        "components_parity",
        "sanitizer_and_folder_strip_unsafe_chars_and_fold_latin",
    ),
    report("0F", EvidenceSource::Drive("def005")),
    report("0F", EvidenceSource::Drive("ver-plug-01")),
    report("0F", EvidenceSource::BenchCuj1),
    test(
        "0J",
        "srxd",
        "t3code_parity",
        "thread_hub_queue_handoff_checkpoints_git_and_pair_approval",
    ),
    test(
        "0J",
        "srx-tui",
        "tui",
        "t3code_slash_commands_and_settings_overlay_render_cleanly",
    ),
];

pub fn required(ga: bool) -> Vec<EvidenceItem> {
    let extra: &[EvidenceItem] = if ga { GA_EVIDENCE } else { &[] };
    ALPHA_EVIDENCE.iter().chain(extra).copied().collect()
}

pub fn evidence_dir(repo_root: &Path) -> PathBuf {
    repo_root.join("target/srx-evidence")
}

fn git_stdout(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(repo_root);
    let out = package::run_cmd_bounded(&mut cmd, GIT_TIMEOUT, 64 * 1024, 64 * 1024)?;
    if !out.status.success() {
        return Err(format!("git {} failed", args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Returns `HEAD`, or an error when the work tree cannot vouch for that commit.
pub fn head_commit(repo_root: &Path) -> Result<String, String> {
    let head = git_stdout(repo_root, &["rev-parse", "--verify", "HEAD"])?;
    if !git_stdout(repo_root, &["status", "--porcelain"])?.is_empty() {
        return Err("uncommitted changes in the work tree".to_owned());
    }
    Ok(head)
}

fn top_bool(val: &JsonVal, key: &str) -> bool {
    matches!(val, JsonVal::Obj(map) if map.get(key) == Some(&JsonVal::Bool(true)))
}

fn check_json(payload: &str, schema: Option<&str>, pass_key: &str) -> Result<JsonVal, String> {
    let val = parse_json(payload.trim())?;
    if let Some(expected) = schema
        && !matches!(&val, JsonVal::Obj(map)
            if matches!(map.get("schema"), Some(JsonVal::Str(s)) if s == expected))
    {
        return Err(format!("report schema is not {expected}"));
    }
    if !top_bool(&val, pass_key) {
        return Err(format!("report field '{pass_key}' is not true"));
    }
    Ok(val)
}

fn verify_payload(source: &EvidenceSource, payload: &str) -> Result<(), String> {
    match source {
        EvidenceSource::Test { name, .. } => {
            let ok = format!("test {name} ... ok");
            if payload.lines().any(|line| line == ok) {
                Ok(())
            } else {
                Err(format!("test '{name}' did not run and pass"))
            }
        }
        EvidenceSource::Drive(command) => {
            let key = if *command == "def005" {
                "all_passed"
            } else {
                "passed"
            };
            check_json(payload, None, key).map(drop)
        }
        EvidenceSource::BenchProof => {
            let val = check_json(payload, Some("sharbh.attack-proof/v1"), "passed")?;
            let clean = matches!(&val, JsonVal::Obj(map)
                if matches!(map.get("entries"), Some(JsonVal::Arr(entries))
                    if !entries.is_empty() && entries.iter().all(|e| top_bool(e, "passed")
                        && matches!(e, JsonVal::Obj(m)
                            if m.get("canary_leaked_bytes") == Some(&JsonVal::Num(0.0))))));
            if clean {
                Ok(())
            } else {
                Err("report does not prove 0 leaked canary bytes".to_owned())
            }
        }
        EvidenceSource::BenchCuj1 => {
            check_json(payload, Some("sharbh.cuj1-ademark/v1"), "passed").map(drop)
        }
    }
}

fn read_receipt(path: &Path) -> Result<String, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("absent".to_owned()),
        Err(e) => return Err(format!("unreadable: {e}")),
    };
    if !meta.file_type().is_file() {
        return Err("not a regular file".to_owned());
    }
    let mut text = String::new();
    fs::File::open(path)
        .map_err(|e| format!("unreadable: {e}"))?
        .take(MAX_RECEIPT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("unreadable: {e}"))?;
    if text.len() as u64 > MAX_RECEIPT_BYTES {
        return Err("oversized".to_owned());
    }
    Ok(text)
}

fn check_receipt(dir: &Path, commit: &str, item: &EvidenceItem) -> Result<(), String> {
    let text = read_receipt(&dir.join(item.file_name()))?;
    let header = format!("{SCHEMA}\nid {}\ncommit ", item.id());
    let rest = text
        .strip_prefix(&header)
        .ok_or_else(|| "malformed receipt".to_owned())?;
    let (recorded, payload) = rest
        .split_once("\n\n")
        .ok_or_else(|| "malformed receipt".to_owned())?;
    if recorded != commit {
        return Err("stale: recorded at another commit".to_owned());
    }
    verify_payload(&item.source, payload)
}

/// Lists every required item that the receipts in `dir` do not prove at `commit`.
pub fn missing(dir: &Path, commit: Result<&str, &str>, items: &[EvidenceItem]) -> Vec<String> {
    items
        .iter()
        .filter_map(|item| {
            let checked = match commit {
                Ok(commit) => check_receipt(dir, commit, item),
                Err(reason) => Err(format!("no usable commit: {reason}")),
            };
            checked.err().map(|why| format!("{} ({why})", item.id()))
        })
        .collect()
}

fn write_receipt(
    dir: &Path,
    commit: &str,
    item: &EvidenceItem,
    payload: &str,
) -> Result<(), String> {
    let path = dir.join(item.file_name());
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| {
            write!(
                f,
                "{SCHEMA}\nid {}\ncommit {commit}\n\n{payload}",
                item.id()
            )
        })
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))
}

/// Runs every item through `run` and records a receipt for each proven pass.
///
/// Earlier receipts for `items` are removed first, so a failed run leaves no evidence.
pub fn collect(
    dir: &Path,
    commit: &str,
    items: &[EvidenceItem],
    run: &mut dyn FnMut(&EvidenceSource) -> Result<String, String>,
) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    for item in items {
        let path = dir.join(item.file_name());
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot remove {}: {e}", path.display())),
        }
    }
    let mut failures = Vec::new();
    for item in items {
        let result = run(&item.source).and_then(|payload| {
            verify_payload(&item.source, &payload)?;
            write_receipt(dir, commit, item, &payload)
        });
        if let Err(why) = result {
            failures.push(format!("{}: {why}", item.id()));
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Evidence collection failed: {}",
        failures.join("; ")
    ))
}

fn cargo_stdout(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(dispatch::resolved_cargo_program())
        .env("PATH", dispatch::enriched_path_env())
        .args(args)
        .current_dir(repo_root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("Failed to start cargo {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "cargo {} exited with {}",
            args.join(" "),
            out.status
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_source(repo_root: &Path, source: &EvidenceSource) -> Result<String, String> {
    match *source {
        EvidenceSource::Test {
            package,
            target,
            name,
        } => cargo_stdout(
            repo_root,
            &[
                "test", "--locked", "-p", package, "--test", target, "--", "--exact", name,
            ],
        ),
        EvidenceSource::Drive(command) => cargo_stdout(
            repo_root,
            &[
                "run",
                "--quiet",
                "--locked",
                "-p",
                "srx-drive",
                "--",
                command,
                "--json",
            ],
        ),
        EvidenceSource::BenchProof => {
            let out = evidence_dir(repo_root).join("attack-proof.json");
            crate::bench::run_bench_proof(
                repo_root,
                &BenchProofOpts {
                    as_json: true,
                    skip_build: false,
                    bin_dir: None,
                    out_path: Some(out.clone()),
                    keep_evidence: None,
                },
            )?;
            let report = read_receipt(&out);
            let _ = fs::remove_file(&out);
            report
        }
        EvidenceSource::BenchCuj1 => {
            let opts = Cuj1Opts {
                release: true,
                as_json: true,
                ..Cuj1Opts::default()
            };
            crate::cuj1::run_cuj1(repo_root, &opts).map(|r| crate::cuj1::format_json(&r))
        }
    }
}

/// Runs the required evidence for the clean `HEAD` commit and records the receipts.
pub fn collect_from_repo(repo_root: &Path, ga: bool) -> Result<(), String> {
    let commit =
        head_commit(repo_root).map_err(|e| format!("Cannot collect release evidence: {e}."))?;
    collect(
        &evidence_dir(repo_root),
        &commit,
        &required(ga),
        &mut |source| run_source(repo_root, source),
    )
}
