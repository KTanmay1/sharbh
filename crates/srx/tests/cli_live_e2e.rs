#![cfg(unix)]
#![forbid(unsafe_code)]

//! Zero-mock full-stack `srx` CLI E2E suite against a live spawned `srxd` binary.
//!
//! Spawns real `srxd` and drives independent `srx` subprocesses against real git
//! worktrees, PTY sessions, SQLite-backed orchestration/threads, and vault notes.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn srx_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_srx"))
}

fn find_srxd_bin() -> PathBuf {
    if let Some(dir) = srx_bin().parent() {
        let direct = dir.join("srxd");
        if direct.is_file() {
            return direct;
        }
        if let Some(parent) = dir.parent() {
            let candidate = parent.join("srxd");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        let candidate = PathBuf::from(target_dir).join("debug").join("srxd");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("missing sibling srxd binary; run `cargo build -p srxd --bin srxd` first");
}

fn run_srx(args: &[&str]) -> Output {
    Command::new(srx_bin())
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run srx {args:?}: {e}"))
}

fn run_srx_json(args: &[&str]) -> Value {
    let out = run_srx(args);
    assert!(
        out.status.success(),
        "srx {args:?} failed ({:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "parse JSON for srx {args:?}: {e}\nstdout={}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed ({:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

struct LiveCliHarness {
    _root: TempDirGuard,
    _srxd: ChildGuard,
    state_dir: PathBuf,
    workspace_root: PathBuf,
}

impl LiveCliHarness {
    fn start(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root_path = PathBuf::from(format!(
            "/tmp/srx-ce2e-{}-{tag}-{n}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root_path);
        fs::create_dir_all(&root_path).unwrap_or_else(|e| panic!("mkdir root: {e}"));
        let _ = fs::set_permissions(&root_path, fs::Permissions::from_mode(0o700));
        let root_path = fs::canonicalize(&root_path).unwrap_or(root_path);

        let state_dir = root_path.join("s");
        let workspace_root = root_path.join("w");
        fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));
        fs::create_dir_all(workspace_root.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        fs::create_dir_all(workspace_root.join("pages"))
            .unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        fs::write(
            workspace_root.join("src/lib.rs"),
            "pub fn hello() -> &'static str {\n    \"hello\"\n}\n",
        )
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
        fs::write(
            workspace_root.join("pages/notes.md"),
            "- Initial CLI note\n",
        )
        .unwrap_or_else(|e| panic!("write notes.md: {e}"));

        let _ = git_ok(&workspace_root, &["init", "-b", "main"]);
        let _ = git_ok(&workspace_root, &["config", "user.name", "CLI E2E"]);
        let _ = git_ok(
            &workspace_root,
            &["config", "user.email", "cli-e2e@example.com"],
        );
        let _ = git_ok(&workspace_root, &["config", "commit.gpgsign", "false"]);
        let _ = git_ok(&workspace_root, &["add", "."]);
        let _ = git_ok(&workspace_root, &["commit", "-m", "initial fixture"]);

        let srxd_bin = find_srxd_bin();
        let child = Command::new(&srxd_bin)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--workspace"])
            .arg(&workspace_root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", srxd_bin.display()));

        let state_str = state_dir.to_string_lossy().into_owned();
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut ready = false;
        while Instant::now() < deadline {
            if state_dir.join("client.sock").exists() {
                let out = run_srx(&["daemon", "status", "--state-dir", &state_str, "--json"]);
                if out.status.success() {
                    ready = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(ready, "srxd did not become reachable via srx daemon status");

        Self {
            _root: TempDirGuard(root_path),
            _srxd: ChildGuard(child),
            state_dir,
            workspace_root,
        }
    }

    fn state_str(&self) -> String {
        self.state_dir.to_string_lossy().into_owned()
    }

    fn vault_str(&self) -> String {
        self.workspace_root.to_string_lossy().into_owned()
    }
}

#[test]
fn cli_e2e_j01_j02_worktree_edit_diff_and_real_git_commit() {
    let h = LiveCliHarness::start("j01-j02");
    let st = h.state_str();

    let status = run_srx_json(&["daemon", "status", "--state-dir", &st, "--json"]);
    assert!(
        status.is_object(),
        "daemon status must return JSON object: {status}"
    );

    let wt = run_srx_json(&[
        "worktree",
        "create",
        "cli-e2e-wt",
        "--state-dir",
        &st,
        "--json",
    ]);
    let wt_id = wt["id"]
        .as_str()
        .unwrap_or_else(|| panic!("worktree create missing id: {wt}"))
        .to_owned();
    let wt_path = PathBuf::from(
        wt["path"]
            .as_str()
            .unwrap_or_else(|| panic!("worktree create missing path: {wt}")),
    );

    fs::write(
        wt_path.join("src/lib.rs"),
        "pub fn hello() -> &'static str {\n    \"cli_e2e_diff_66\"\n}\n",
    )
    .unwrap_or_else(|e| panic!("write wt lib.rs: {e}"));

    let diff = run_srx_json(&["worktree", "diff", &wt_id, "--state-dir", &st, "--json"]);
    let diff_str = diff.to_string();
    assert!(
        diff_str.contains("cli_e2e_diff_66"),
        "worktree diff missing edit marker: {diff_str}"
    );

    let _ = run_srx_json(&[
        "worktree",
        "commit",
        &wt_id,
        "-m",
        "feat(cli-e2e): real cli commit",
        "--all",
        "--state-dir",
        &st,
        "--json",
    ]);
    assert_eq!(
        git_ok(&wt_path, &["log", "-1", "--pretty=%s"]),
        "feat(cli-e2e): real cli commit"
    );
}

#[test]
fn cli_e2e_j03_pty_session_spawn_write_read_and_kill() {
    let h = LiveCliHarness::start("j03-pty");
    let st = h.state_str();

    let spawn = run_srx_json(&["session", "spawn", "--state-dir", &st, "--json"]);
    let sid = spawn["session_id"]
        .as_str()
        .or_else(|| spawn["id"].as_str())
        .unwrap_or_else(|| panic!("session spawn missing id: {spawn}"))
        .to_owned();

    let _ = run_srx_json(&[
        "session",
        "send",
        &sid,
        "printf 'SRX_CLI_E2E_PTY_88\\n'\n",
        "--state-dir",
        &st,
        "--json",
    ]);

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut saw_marker = false;
    while Instant::now() < deadline {
        let read = run_srx_json(&[
            "session",
            "read",
            &sid,
            "--after",
            "0",
            "--state-dir",
            &st,
            "--json",
        ]);
        if read.to_string().contains("SRX_CLI_E2E_PTY_88") {
            saw_marker = true;
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    assert!(saw_marker, "PTY marker never appeared in srx session read");

    let _ = run_srx_json(&["session", "kill", &sid, "--state-dir", &st, "--json"]);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let list = run_srx_json(&["session", "list", "--state-dir", &st, "--json"]);
        let alive = list.as_array().is_some_and(|arr| {
            arr.iter().any(|s| {
                (s["session_id"].as_str() == Some(sid.as_str())
                    || s["id"].as_str() == Some(sid.as_str()))
                    && s["alive"].as_bool() == Some(true)
            })
        });
        if !alive {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "session {sid} remained alive after kill: {list}"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn cli_e2e_j04_j05_orca_run_task_mailbox_and_gate_lifecycle() {
    let h = LiveCliHarness::start("j04-j05");
    let st = h.state_str();

    let run = run_srx_json(&[
        "run",
        "create",
        "cli-orca-run",
        "--state-dir",
        &st,
        "--json",
    ]);
    let run_id = run["id"]
        .as_str()
        .unwrap_or_else(|| panic!("run create missing id: {run}"))
        .to_owned();

    let task = run_srx_json(&[
        "task",
        "create",
        "--run",
        &run_id,
        "--title",
        "CLI E2E task",
        "--spec",
        "Verify independent subprocess state",
        "--state-dir",
        &st,
        "--json",
    ]);
    let task_id = task["id"]
        .as_str()
        .unwrap_or_else(|| panic!("task create missing id: {task}"))
        .to_owned();

    let tasks = run_srx_json(&[
        "task",
        "list",
        "--run",
        &run_id,
        "--state-dir",
        &st,
        "--json",
    ]);
    assert!(
        tasks.to_string().contains(&task_id),
        "task list missing {task_id}: {tasks}"
    );

    let _ = run_srx_json(&[
        "inbox",
        "send",
        "--run",
        &run_id,
        "--from",
        "lead",
        "--to",
        "worker-1",
        "cli-mailbox-msg-44",
        "--state-dir",
        &st,
        "--json",
    ]);
    let inbox = run_srx_json(&[
        "inbox",
        "check",
        "--run",
        &run_id,
        "--as",
        "worker-1",
        "--mark-read",
        "--state-dir",
        &st,
        "--json",
    ]);
    assert!(
        inbox.to_string().contains("cli-mailbox-msg-44"),
        "inbox missing sent message: {inbox}"
    );

    let gate = run_srx_json(&[
        "gate",
        "create",
        "--run",
        &run_id,
        "--task",
        &task_id,
        "--question",
        "Ship CLI E2E?",
        "--option",
        "approve",
        "--option",
        "reject",
        "--state-dir",
        &st,
        "--json",
    ]);
    let gate_id = gate["id"]
        .as_str()
        .unwrap_or_else(|| panic!("gate create missing id: {gate}"))
        .to_owned();

    let resolved = run_srx_json(&[
        "gate",
        "resolve",
        &gate_id,
        "--actor",
        "cli-e2e",
        "--decision",
        "approve",
        "--state-dir",
        &st,
        "--json",
    ]);
    assert!(
        resolved.to_string().contains("approve"),
        "gate resolve missing approve: {resolved}"
    );

    let updated = run_srx_json(&[
        "run",
        "update",
        &run_id,
        "completed",
        "--state-dir",
        &st,
        "--json",
    ]);
    assert_eq!(updated["status"].as_str(), Some("completed"));
}

#[test]
fn cli_e2e_j07_plan_apply_and_thread_checkpoint_persistence() {
    let h = LiveCliHarness::start("j07");
    let st = h.state_str();

    let apply = run_srx_json(&[
        "hyperplan",
        "--state-dir",
        &st,
        "--apply",
        "--json",
        "CLI E2E Plan Verification",
    ]);
    assert!(
        apply["apply"]["Applied"]["applied_count"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "hyperplan --apply did not persist entries: {apply}"
    );

    let thread = run_srx_json(&[
        "thread",
        "create",
        "CLI Reload Thread",
        "--provider",
        "claude",
        "--state-dir",
        &st,
        "--json",
    ]);
    let tid = thread["id"]
        .as_str()
        .unwrap_or_else(|| panic!("thread create missing id: {thread}"))
        .to_owned();

    let cp = run_srx_json(&[
        "thread",
        "checkpoint",
        &tid,
        "--turn",
        "1",
        "--label",
        "cli-cp-1",
        "--state-dir",
        &st,
        "--json",
    ]);
    assert!(
        cp.to_string().contains("cli-cp-1"),
        "checkpoint missing label: {cp}"
    );

    let list = run_srx_json(&["thread", "list", "--state-dir", &st, "--json"]);
    assert!(
        list.to_string().contains(&tid),
        "fresh thread list missing {tid}: {list}"
    );

    let cps = run_srx_json(&["thread", "checkpoints", &tid, "--state-dir", &st, "--json"]);
    assert!(
        cps.to_string().contains("cli-cp-1"),
        "fresh thread checkpoints missing cli-cp-1: {cps}"
    );
}

#[test]
fn cli_e2e_outliner_patch_and_secret_rejection() {
    let h = LiveCliHarness::start("outliner");
    let st = h.state_str();
    let vault = h.vault_str();

    let _ = run_srx_json(&[
        "notes",
        "insert-block",
        "pages/notes.md",
        "--block",
        "0",
        "--child",
        "CLI_E2E_OUTLINER_55",
        "--vault",
        &vault,
        "--state-dir",
        &st,
        "--json",
    ]);
    let disk = fs::read_to_string(h.workspace_root.join("pages/notes.md"))
        .unwrap_or_else(|e| panic!("read notes.md: {e}"));
    assert!(
        disk.contains("CLI_E2E_OUTLINER_55"),
        "notes.md did not receive inserted block: {disk:?}"
    );

    let fake_tok = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
    let leak_arg = format!("leak={fake_tok}");
    let out = run_srx(&[
        "notes",
        "insert-block",
        "pages/notes.md",
        "--block",
        "0",
        "--child",
        &leak_arg,
        "--vault",
        &vault,
        "--state-dir",
        &st,
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "expected secret block insertion to fail closed; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let disk_after = fs::read_to_string(h.workspace_root.join("pages/notes.md"))
        .unwrap_or_else(|e| panic!("read notes.md after secret block: {e}"));
    assert!(
        !disk_after.contains(&fake_tok),
        "raw synthetic secret leaked to notes.md!"
    );
}
