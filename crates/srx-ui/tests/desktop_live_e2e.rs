#![cfg(all(unix, feature = "gpui-headless"))]
#![forbid(unsafe_code)]

//! Zero-mock full-stack Desktop GPUI E2E suite.
//!
//! Spawns a real `srxd` binary against a real `git init` workspace and drives
//! `SharbhDesktopView` inside GPUI `VisualTestContext`. Assertions verify real
//! disk files, live PTY output, git commits, SQLite-backed daemon state, and
//! fresh-view reloads.

use gpui::{Bounds, Modifiers, Pixels, Point, TestAppContext, VisualTestContext, point, px, size};
use srx_icons::theme::ThemeId;
use srx_kit::WorkspaceMode;
use srx_proto::{ThreadQueueMode, WorktreeDiffFileReq, WorktreeDiffSummaryReq};
use srx_ui::daemon::UiDaemonBridge;
use srx_ui::gpui_app::SharbhDesktopView;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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

fn find_srxd_bin() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join("srxd");
        if candidate.is_file() {
            return candidate;
        }
        if ancestor
            .file_name()
            .is_some_and(|n| n == "debug" || n == "release")
        {
            break;
        }
    }
    panic!("missing sibling srxd binary; run `cargo build -p srxd --bin srxd` first");
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("git {:?}: {e}", args));
    assert!(
        out.status.success(),
        "git {:?} failed (status {:?}): stdout={} stderr={}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

struct LiveDesktopHarness {
    _root: TempDirGuard,
    _srxd: ChildGuard,
    state_dir: PathBuf,
    workspace_root: PathBuf,
}

impl LiveDesktopHarness {
    fn start(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root_path = PathBuf::from(format!(
            "/tmp/srx-de2e-{}-{tag}-{n}-{nanos}",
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
            workspace_root.join("README.md"),
            "# E2E Fixture\n\nInitial line.\n",
        )
        .unwrap_or_else(|e| panic!("write README.md: {e}"));
        fs::write(
            workspace_root.join("pages/notes.md"),
            "- Initial outliner note\n",
        )
        .unwrap_or_else(|e| panic!("write notes.md: {e}"));

        let _ = git_ok(&workspace_root, &["init", "-b", "main"]);
        let _ = git_ok(&workspace_root, &["config", "user.name", "E2E Tester"]);
        let _ = git_ok(
            &workspace_root,
            &["config", "user.email", "e2e@example.com"],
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

        let sock = state_dir.join("client.sock");
        let probe = UiDaemonBridge::new(state_dir.clone());
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if sock.exists() && probe.poll().connected {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            sock.exists() && probe.poll().connected,
            "srxd did not become reachable at {}",
            sock.display()
        );

        Self {
            _root: TempDirGuard(root_path),
            _srxd: ChildGuard(child),
            state_dir,
            workspace_root,
        }
    }

    fn client(&self) -> UiDaemonBridge {
        UiDaemonBridge::new(self.state_dir.clone())
    }
}

fn open_live_view(
    cx: &mut TestAppContext,
    state_dir: PathBuf,
    workspace_root: PathBuf,
) -> (gpui::Entity<SharbhDesktopView>, &mut VisualTestContext) {
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace(
            Some(state_dir),
            Some(workspace_root),
            false,
            ThemeId::SharbhDark,
            false,
        );
        let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        view.set_focus_handle(handle.clone());
        view.start_daemon_worker(cx);
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    view.update(vcx, |v, cx| {
        let _ = v.drain_daemon_worker_responses();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "visual refresh failed");
    (view, vcx)
}

fn pump_until<F>(
    view: &gpui::Entity<SharbhDesktopView>,
    vcx: &mut VisualTestContext,
    timeout: Duration,
    label: &str,
    mut pred: F,
) where
    F: FnMut(&mut SharbhDesktopView) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let done = view.update(vcx, |v, cx| {
            let _ = v.drain_daemon_worker_responses();
            let ok = pred(v);
            cx.notify();
            ok
        });
        vcx.run_until_parked();
        if done {
            return;
        }
        if Instant::now() >= deadline {
            let status = view.read_with(vcx, |v, _| v.status_message.clone());
            let connected = view.read_with(vcx, |v, _| v.shell.live_state().connected);
            panic!(
                "timed out after {timeout:?} waiting for '{label}' (connected={connected}, status='{status}')"
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn bounds_center(bounds: Bounds<Pixels>) -> Point<Pixels> {
    point(
        bounds.origin.x + bounds.size.width * 0.5,
        bounds.origin.y + bounds.size.height * 0.5,
    )
}

fn must_bounds(vcx: &mut VisualTestContext, selector: &'static str) -> Bounds<Pixels> {
    vcx.debug_bounds(selector)
        .unwrap_or_else(|| panic!("missing debug_bounds for selector '{selector}'"))
}

#[test]
fn e2e_j01_cold_start_live_daemon_attach_workspace_and_mode_switch() {
    let h = LiveDesktopHarness::start("j01");
    let snap = h.client().poll();
    assert!(
        snap.connected,
        "independent client must connect to live srxd"
    );

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    let status = view.read_with(vcx, |v, _| v.status_message.clone());
    assert!(
        !status.to_ascii_lowercase().contains("daemon not attached"),
        "unexpected detached status: {status}"
    );

    let files: Vec<String> = view.read_with(vcx, |v, _| {
        v.workspace
            .files
            .iter()
            .map(|f| f.rel_path.clone())
            .collect()
    });
    assert!(
        files.iter().any(|p| p.ends_with("src/lib.rs")),
        "workspace files missing src/lib.rs: {files:?}"
    );
    assert!(
        files.iter().any(|p| p.ends_with("README.md")),
        "workspace files missing README.md: {files:?}"
    );

    let ide_btn = must_bounds(vcx, "btn-mode-ide");
    vcx.simulate_click(bounds_center(ide_btn), Modifiers::none());
    vcx.run_until_parked();
    let mode = view.read_with(vcx, |v, _| v.shell.layout.mode);
    assert_eq!(mode, WorkspaceMode::IdeFull);
    let _ = must_bounds(vcx, "btn-inspector-toggle");
}

#[test]
fn e2e_j02_editor_open_edit_save_to_disk_and_live_srxd_diff() {
    let h = LiveDesktopHarness::start("j02");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    // Creating a quick worktree re-roots this same view to the isolated worktree directory.
    let wt_id = view.update(vcx, |v, cx| {
        v.create_quick_worktree()
            .unwrap_or_else(|e| panic!("create_quick_worktree: {e}"));
        let id = v
            .selected_worktree
            .clone()
            .unwrap_or_else(|| panic!("selected_worktree"));
        cx.notify();
        id
    });
    vcx.run_until_parked();

    let wt_path = h
        .client()
        .poll()
        .worktrees
        .into_iter()
        .find(|w| w.id == wt_id)
        .map(|w| PathBuf::from(w.path))
        .unwrap_or_else(|| panic!("created worktree must exist in live srxd"));
    let wt_canon = fs::canonicalize(&wt_path).unwrap_or_else(|_| wt_path.clone());
    let primary_canon =
        fs::canonicalize(&h.workspace_root).unwrap_or_else(|_| h.workspace_root.clone());

    let current_root = view
        .read_with(vcx, |v, _| v.workspace.root.clone())
        .unwrap_or_else(|| panic!("workspace.root must be set after create_quick_worktree"));
    let current_canon = fs::canonicalize(&current_root).unwrap_or(current_root);
    assert_eq!(
        current_canon, wt_canon,
        "create_quick_worktree must re-root the active view workspace to the created worktree"
    );

    // Edit and save inside the same view — must write to the worktree and leave primary clean.
    view.update(vcx, |v, cx| {
        v.open_workspace_file("src/lib.rs")
            .unwrap_or_else(|e| panic!("open worktree src/lib.rs: {e}"));
        v.append_editor_note("// SRX_E2E_WORKTREE_DIFF_42")
            .unwrap_or_else(|e| panic!("append worktree note: {e}"));
        let written = v
            .save_active_document()
            .unwrap_or_else(|e| panic!("save worktree lib.rs: {e}"));
        assert!(written > 0, "expected non-empty worktree save");
        cx.notify();
    });
    vcx.run_until_parked();

    let wt_disk = fs::read_to_string(wt_path.join("src/lib.rs"))
        .unwrap_or_else(|e| panic!("read worktree lib.rs: {e}"));
    assert!(
        wt_disk.contains("SRX_E2E_WORKTREE_DIFF_42"),
        "worktree disk file did not receive saved edit: {wt_disk:?}"
    );
    let primary_before = fs::read_to_string(h.workspace_root.join("src/lib.rs"))
        .unwrap_or_else(|e| panic!("read primary lib.rs: {e}"));
    assert!(
        !primary_before.contains("SRX_E2E_WORKTREE_DIFF_42"),
        "worktree edit leaked into primary repository checkout: {primary_before:?}"
    );

    let summary = h
        .client()
        .worktree_diff_summary(&WorktreeDiffSummaryReq {
            worktree_id: wt_id.clone(),
            base_ref: None,
        })
        .unwrap_or_else(|e| panic!("worktree_diff_summary failed: {e}"));
    let diff_file = h
        .client()
        .worktree_diff_file(&WorktreeDiffFileReq {
            worktree_id: wt_id,
            rel_path: "src/lib.rs".to_owned(),
            base_ref: None,
        })
        .unwrap_or_else(|e| panic!("worktree_diff_file failed: {e}"));
    assert!(
        summary.files.iter().any(|f| f.rel_path == "src/lib.rs"),
        "worktree_diff_summary missing src/lib.rs: {summary:?}"
    );
    assert!(
        diff_file
            .hunks
            .iter()
            .any(|h| h.unified_patch.contains("SRX_E2E_WORKTREE_DIFF_42")),
        "worktree_diff_file missing edited line: {diff_file:?}"
    );

    // Clear worktree selection — must restore primary workspace root in the same view.
    view.update(vcx, |v, cx| {
        v.clear_selected_worktree();
        cx.notify();
    });
    vcx.run_until_parked();
    let restored_root = view
        .read_with(vcx, |v, _| v.workspace.root.clone())
        .unwrap_or_else(|| panic!("workspace.root must restore after clear_selected_worktree"));
    let restored_canon = fs::canonicalize(&restored_root).unwrap_or(restored_root);
    assert_eq!(
        restored_canon, primary_canon,
        "clear_selected_worktree must restore primary workspace root"
    );

    view.update(vcx, |v, cx| {
        v.open_workspace_file("src/lib.rs")
            .unwrap_or_else(|e| panic!("open primary src/lib.rs: {e}"));
        v.append_editor_note("// SRX_E2E_SAVED_LINE_42")
            .unwrap_or_else(|e| panic!("append primary note: {e}"));
        let written = v
            .save_active_document()
            .unwrap_or_else(|e| panic!("save primary lib.rs: {e}"));
        assert!(written > 0, "expected non-empty primary save");
        cx.notify();
    });
    vcx.run_until_parked();

    let disk = fs::read_to_string(h.workspace_root.join("src/lib.rs"))
        .unwrap_or_else(|e| panic!("read saved primary lib.rs: {e}"));
    assert!(
        disk.contains("SRX_E2E_SAVED_LINE_42"),
        "primary disk file did not receive saved edit: {disk:?}"
    );

    // Reopen in a brand-new SharbhDesktopView and verify persisted content loads.
    let mut cx2 = TestAppContext::single();
    let (view2, vcx2) = open_live_view(&mut cx2, h.state_dir.clone(), h.workspace_root.clone());
    let loaded = view2.update(vcx2, |v, _| {
        v.open_workspace_file("src/lib.rs")
            .unwrap_or_else(|e| panic!("reopen src/lib.rs: {e}"));
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| String::from_utf8_lossy(&d.buffer.to_bytes()).into_owned())
            .unwrap_or_default()
    });
    assert!(
        loaded.contains("SRX_E2E_SAVED_LINE_42"),
        "reopened view missing saved line: {loaded:?}"
    );
}

#[test]
fn e2e_j03_terminal_pty_spawn_command_output_and_kill() {
    let h = LiveDesktopHarness::start("j03-pty");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    let sid = view.update(vcx, |v, cx| {
        v.new_terminal_and_focus();
        cx.notify();
        v.selected_session.clone()
    });
    let sid = sid.unwrap_or_else(|| {
        let st = view.read_with(vcx, |v, _| v.status_message.clone());
        panic!("new_terminal_and_focus did not create a live PTY session (status='{st}')")
    });

    view.update(vcx, |v, cx| {
        v.send_session_input("printf 'SRX_E2E_PTY_MARKER_991\\n'\n".to_owned())
            .unwrap_or_else(|e| panic!("send_session_input: {e}"));
        cx.notify();
    });

    pump_until(
        &view,
        vcx,
        Duration::from_secs(12),
        "PTY marker output rendered",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.active_session_text().contains("SRX_E2E_PTY_MARKER_991")
        },
    );

    view.update(vcx, |v, cx| {
        v.kill_selected_session()
            .unwrap_or_else(|e| panic!("kill_selected_session: {e}"));
        cx.notify();
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = h.client().poll();
        let still_alive = snap.sessions.iter().any(|s| s.session_id == sid && s.alive);
        if !still_alive {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "session {sid} remained alive in srxd after kill_selected_session"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn e2e_j03_plan_propose_apply_and_approval_capsule_live_srxd() {
    let h = LiveDesktopHarness::start("j03-plan");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    view.update(vcx, |v, cx| {
        v.propose_plan_dry_run("E2E real plan verification".to_owned())
            .unwrap_or_else(|e| panic!("propose_plan_dry_run: {e}"));
        v.apply_active_proposal()
            .unwrap_or_else(|e| panic!("apply_active_proposal: {e}"));
        cx.notify();
    });

    let plan_status = view.read_with(vcx, |v, _| v.status_message.clone());
    assert!(
        plan_status.contains("Applied") && !plan_status.contains("Applied 0"),
        "expected applied plan entries > 0, got status='{plan_status}'"
    );

    // Create a live Orca gate, open Safety Capsule, verify Esc fails closed (VER-SURF-27), resolve.
    let gate_id = view.update(vcx, |v, cx| {
        let run = v
            .start_run(Some("e2e-gate-run".to_owned()))
            .unwrap_or_else(|e| panic!("start_run: {e}"));
        let gate = v
            .create_orca_gate(
                run.id,
                None,
                "Approve live E2E gate?".to_owned(),
                vec!["approve".to_owned(), "reject".to_owned()],
            )
            .unwrap_or_else(|e| panic!("create_orca_gate: {e}"));
        v.open_approval_capsule();
        cx.notify();
        gate.id
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let _ = must_bounds(vcx, "safety-capsule-card");
    view.update(vcx, |v, cx| {
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| v.approval_capsule_open),
        "VER-SURF-27 violated: Escape dismissed safety capsule"
    );

    view.update(vcx, |v, cx| {
        v.resolve_gate(gate_id.clone(), "approve".to_owned())
            .unwrap_or_else(|e| panic!("resolve_gate: {e}"));
        cx.notify();
    });

    let resolved_status = view.read_with(vcx, |v, _| v.status_message.clone());
    assert!(
        resolved_status.contains(&gate_id) && resolved_status.contains("approve"),
        "unexpected resolve_gate status: {resolved_status}"
    );
}

#[test]
fn e2e_j04_j05_orca_task_mailbox_and_real_git_commit() {
    let h = LiveDesktopHarness::start("j04-j05");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    let (task_id, wt_path) = view.update(vcx, |v, cx| {
        v.create_quick_worktree()
            .unwrap_or_else(|e| panic!("create_quick_worktree: {e}"));
        let run = v
            .start_run(Some("e2e-orca-run".to_owned()))
            .unwrap_or_else(|e| panic!("start_run: {e}"));
        let task = v
            .create_orca_task(
                run.id.clone(),
                "Wire live E2E task".to_owned(),
                "Verify mailbox and git commit".to_owned(),
                Vec::new(),
            )
            .unwrap_or_else(|e| panic!("create_orca_task: {e}"));
        let sent = v
            .send_orca_mailbox(
                run.id.clone(),
                "worker-1".to_owned(),
                "E2E mailbox payload 777".to_owned(),
            )
            .unwrap_or_else(|e| panic!("send_orca_mailbox: {e}"));
        let msgs = v
            .check_orca_mailbox(run.id, "worker-1".to_owned(), true)
            .unwrap_or_else(|e| panic!("check_orca_mailbox: {e}"));
        assert!(
            msgs.iter()
                .any(|m| m.id == sent.id && m.body.contains("E2E mailbox payload 777")),
            "mailbox roundtrip missing sent message: {msgs:?}"
        );
        let wt_id = v
            .selected_worktree
            .clone()
            .unwrap_or_else(|| panic!("selected_worktree"));
        let snap = h.client().poll();
        let wt_path = snap
            .worktrees
            .iter()
            .find(|w| w.id == wt_id)
            .map(|w| PathBuf::from(&w.path))
            .unwrap_or_else(|| panic!("created worktree must exist in live srxd"));
        cx.notify();
        (task.id, wt_path)
    });
    assert!(!task_id.is_empty());

    fs::write(wt_path.join("e2e_commit.txt"), "real commit payload\n")
        .unwrap_or_else(|e| panic!("write e2e_commit.txt: {e}"));

    let commit_status = view.update(vcx, |v, cx| {
        let s = v
            .commit_selected_worktree("feat(e2e): real desktop git commit".to_owned())
            .unwrap_or_else(|e| panic!("commit_selected_worktree: {e}"));
        cx.notify();
        s
    });
    assert!(
        commit_status.contains("Committed") && !commit_status.contains("offline preview"),
        "commit_selected_worktree did not execute real commit: {commit_status}"
    );
    let log_subject = git_ok(&wt_path, &["log", "-1", "--pretty=%s"]);
    assert_eq!(log_subject, "feat(e2e): real desktop git commit");
}

#[test]
fn e2e_j07_thread_create_prompt_checkpoint_and_reload_persistence() {
    let h = LiveDesktopHarness::start("j07");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    let thread_id = view.update(vcx, |v, cx| {
        let status = v
            .create_t3_thread(
                "E2E Reload Thread".to_owned(),
                "claude".to_owned(),
                "default".to_owned(),
            )
            .unwrap_or_else(|e| panic!("create_t3_thread: {e}"));
        assert!(
            !status.contains("thr-local-"),
            "thread must be created on live srxd, not locally: {status}"
        );
        let _ = v
            .queue_active_thread_prompt(
                ThreadQueueMode::Queue,
                "Verify reload persistence".to_owned(),
            )
            .unwrap_or_else(|e| panic!("queue_active_thread_prompt: {e}"));
        let cp_status = v
            .checkpoint_active_thread("e2e-cp-1".to_owned())
            .unwrap_or_else(|e| panic!("checkpoint_active_thread: {e}"));
        assert!(
            !cp_status.contains("cp-local-"),
            "checkpoint must persist on live srxd, not locally: {cp_status}"
        );
        cx.notify();
        v.oc.active_thread_id
            .clone()
            .unwrap_or_else(|| panic!("active_thread_id"))
    });

    // Open a brand-new SharbhDesktopView against the same live srxd and assert reload.
    let mut cx2 = TestAppContext::single();
    let (view2, vcx2) = open_live_view(&mut cx2, h.state_dir.clone(), h.workspace_root.clone());
    pump_until(
        &view2,
        vcx2,
        Duration::from_secs(10),
        "reloaded thread visible from live srxd",
        |v| v.oc.threads.iter().any(|t| t.id == thread_id),
    );
}

#[test]
fn e2e_outliner_edit_patch_disk_and_secret_block() {
    let h = LiveDesktopHarness::start("outliner");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    view.update(vcx, |v, cx| {
        v.open_outliner_page_by_rel_path("pages/notes.md".to_owned(), None);
        v.outliner
            .insert_child_block("SRX_E2E_OUTLINER_PERSISTED_88")
            .unwrap_or_else(|e| panic!("insert_child_block: {e}"));
        v.request_outliner_save();
        cx.notify();
    });

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "outliner save landed on disk",
        |_v| {
            fs::read_to_string(h.workspace_root.join("pages/notes.md"))
                .map(|s| s.contains("SRX_E2E_OUTLINER_PERSISTED_88"))
                .unwrap_or(false)
        },
    );

    // Attempt to save a synthetic GitHub secret — must be blocked fail-closed and never land on disk.
    let fake_token = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
    let err = view.update(vcx, |v, cx| {
        let res = v.outliner.insert_child_block(&format!("leak={fake_token}"));
        v.request_outliner_save();
        cx.notify();
        res
    });
    vcx.run_until_parked();
    thread::sleep(Duration::from_millis(200));
    let _ = view.update(vcx, |v, _| v.drain_daemon_worker_responses());

    assert!(
        err.is_err(),
        "expected outliner secret gate to block insertion of synthetic token"
    );
    let disk_after = fs::read_to_string(h.workspace_root.join("pages/notes.md"))
        .unwrap_or_else(|e| panic!("read notes.md: {e}"));
    assert!(
        !disk_after.contains(&fake_token),
        "raw synthetic secret leaked to disk!"
    );
}

#[test]
fn e2e_tasks_runner_trust_prompt_and_confined_terminal_pane() {
    let h = LiveDesktopHarness::start("tasks-runner");
    let srx_dir = h.workspace_root.join(".srx");
    let vscode_dir = h.workspace_root.join(".vscode");
    fs::create_dir_all(&srx_dir).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
    fs::create_dir_all(&vscode_dir).unwrap_or_else(|e| panic!("mkdir .vscode: {e}"));
    fs::write(
        srx_dir.join("tasks.toml"),
        r#"
version = 1

[[tasks]]
label = "greet"
command = "/bin/echo"
args = ["SHARBH_TASK_PTY_OK"]
group = "build"
"#,
    )
    .unwrap_or_else(|e| panic!("write tasks.toml: {e}"));
    fs::write(
        vscode_dir.join("tasks.json"),
        r#"{
  "version": "2.0.0",
  "tasks": [
    { "label": "vs-greet", "command": "/bin/echo", "args": ["SHARBH_VS_TASK_OK"], "group": "test" }
  ]
}"#,
    )
    .unwrap_or_else(|e| panic!("write tasks.json: {e}"));

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    let count = view.update(vcx, |v, cx| {
        let loaded = v
            .load_workspace_tasks()
            .unwrap_or_else(|e| panic!("load_workspace_tasks: {e}"));
        cx.notify();
        loaded
    });
    assert_eq!(count, 2);
    assert!(h.client().poll().sessions.is_empty());

    // Untrusted repo surfaces a trust prompt and does not spawn a PTY session.
    let err = view.update(vcx, |v, cx| {
        let res = v.check_or_run_ui_task("greet");
        cx.notify();
        res
    });
    assert!(err.is_err());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.bottom_drawer_tab, srx_kit::BottomPanelTab::Tasks);
        assert!(
            v.shell
                .subsystems()
                .tasks
                .pending_trust_prompt
                .as_ref()
                .is_some_and(|p| p.task_label == "greet")
        );
        assert!(!v.shell.workspace_trusted());
    });
    assert!(h.client().poll().sessions.is_empty());

    // Dismissing leaves workspace untrusted and spawns no process.
    view.update(vcx, |v, cx| {
        v.dismiss_ui_task_trust_prompt()
            .unwrap_or_else(|e| panic!("dismiss: {e}"));
        cx.notify();
    });
    view.read_with(vcx, |v, _| {
        assert!(v.shell.subsystems().tasks.pending_trust_prompt.is_none());
        assert!(!v.shell.workspace_trusted());
    });

    // Re-requesting and confirming spawns a live PTY session in the terminal pane.
    let spawned = view.update(vcx, |v, cx| {
        assert!(v.check_or_run_ui_task("greet").is_err());
        let info = v
            .confirm_ui_task_trust_and_run()
            .unwrap_or_else(|e| panic!("confirm: {e}"));
        cx.notify();
        info
    });
    let info = spawned.unwrap_or_else(|| panic!("expected spawned task session"));
    view.read_with(vcx, |v, _| {
        assert!(v.shell.workspace_trusted());
        assert_eq!(v.bottom_drawer_tab, srx_kit::BottomPanelTab::Terminal);
        assert_eq!(
            v.selected_session.as_deref(),
            Some(info.session_id.as_str())
        );
    });

    pump_until(
        &view,
        vcx,
        Duration::from_secs(12),
        "task PTY output rendered",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.active_session_text().contains("SHARBH_TASK_PTY_OK")
        },
    );

    // Imported .vscode/tasks.json task still requires explicit review.
    let vs_err = view.update(vcx, |v, cx| {
        let res = v.check_or_run_ui_task("vs-greet");
        cx.notify();
        res
    });
    assert!(vs_err.is_err());
    let vs_spawned = view.update(vcx, |v, cx| {
        let info = v
            .confirm_ui_task_trust_and_run()
            .unwrap_or_else(|e| panic!("confirm vs-greet: {e}"));
        cx.notify();
        info
    });
    let _vs_info = vs_spawned.unwrap_or_else(|| panic!("expected spawned vs-greet session"));

    pump_until(
        &view,
        vcx,
        Duration::from_secs(12),
        "VS Code imported task PTY output rendered",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.active_session_text().contains("SHARBH_VS_TASK_OK")
        },
    );
}

#[test]
fn e2e_test_explorer_discovers_runs_reruns_and_filters_real_cargo_tests() {
    use srx_editor::TestCaseStatus;

    let h = LiveDesktopHarness::start("test-explorer");
    fs::write(
        h.workspace_root.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"srx_e2e_tests\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap_or_else(|e| panic!("write Cargo.toml: {e}"));
    let src_dir = h.workspace_root.join("src");
    fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    let lib_path = src_dir.join("lib.rs");
    fs::write(
        &lib_path,
        r#"#[cfg(test)]
mod tests {
    #[test]
    fn test_alpha_pass() {
        assert_eq!(2 + 2, 4);
    }

    #[test]
    fn test_beta_fail() {
        assert_eq!(1, 2);
    }

    #[ignore]
    #[test]
    fn test_gamma_ignored() {}
}
"#,
    )
    .unwrap_or_else(|e| panic!("write lib.rs: {e}"));

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_live_view(&mut cx, h.state_dir.clone(), h.workspace_root.clone());

    pump_until(
        &view,
        vcx,
        Duration::from_secs(10),
        "daemon connected",
        |v| v.shell.live_state().connected,
    );

    let discovered = view.update(vcx, |v, cx| {
        let count = v
            .discover_workspace_rust_tests()
            .unwrap_or_else(|e| panic!("discover: {e}"));
        cx.notify();
        count
    });
    assert_eq!(discovered, 3);

    // Untrusted workspace blocks execution and spawns zero sessions.
    let err = view.update(vcx, |v, cx| {
        let res = v.run_tests_batch(false);
        cx.notify();
        res
    });
    assert!(err.is_err());
    assert!(h.client().poll().sessions.is_empty());

    // Trust workspace and run all Rust tests via real srxd PTY.
    view.update(vcx, |v, cx| {
        v.shell.set_workspace_trusted(true);
        let count = v
            .run_tests_batch(false)
            .unwrap_or_else(|e| panic!("run_tests_batch: {e}"));
        assert_eq!(count, 3);
        cx.notify();
    });
    view.read_with(vcx, |v, _| {
        assert!(v.shell.subsystems().tests.active_run.is_some());
        assert_eq!(v.bottom_drawer_tab, srx_kit::BottomPanelTab::Terminal);
    });

    pump_until(
        &view,
        vcx,
        Duration::from_secs(45),
        "cargo test run completed",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.shell
                .subsystems()
                .tests
                .active_run
                .as_ref()
                .is_some_and(|r| !r.alive)
        },
    );

    view.update(vcx, |v, _cx| {
        let tests = &v.shell.subsystems().tests;
        assert_eq!(
            tests
                .find_case("src/lib.rs::test_alpha_pass")
                .map(|c| c.status),
            Some(TestCaseStatus::Passed)
        );
        assert_eq!(
            tests
                .find_case("src/lib.rs::test_beta_fail")
                .map(|c| c.status),
            Some(TestCaseStatus::Failed)
        );
        assert_eq!(
            tests
                .find_case("src/lib.rs::test_gamma_ignored")
                .map(|c| c.status),
            Some(TestCaseStatus::Skipped)
        );
        assert!(
            tests
                .active_peek
                .as_ref()
                .is_some_and(|p| p.test_id.contains("test_beta_fail"))
        );

        v.execute_palette_action("tests: filter failed")
            .unwrap_or_else(|e| panic!("filter failed: {e}"));
        let failed = v.shell.subsystems().tests.visible_cases();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].name, "test_beta_fail");

        v.execute_palette_action("tests: filter all")
            .unwrap_or_else(|e| panic!("filter all: {e}"));
        v.execute_palette_action("tests: filter:alpha")
            .unwrap_or_else(|e| panic!("filter alpha: {e}"));
        let alpha = v.shell.subsystems().tests.visible_cases();
        assert_eq!(alpha.len(), 1);
        assert_eq!(alpha[0].name, "test_alpha_pass");

        v.execute_palette_action("tests: filter:")
            .unwrap_or_else(|e| panic!("clear filter: {e}"));
        assert_eq!(v.shell.subsystems().tests.visible_cases().len(), 3);
    });

    // Fix test_beta_fail, run failed only, then verify it passes.
    fs::write(
        &lib_path,
        r#"#[cfg(test)]
mod tests {
    #[test]
    fn test_alpha_pass() {
        assert_eq!(2 + 2, 4);
    }

    #[test]
    fn test_beta_fail() {
        assert_eq!(2, 2);
    }

    #[ignore]
    #[test]
    fn test_gamma_ignored() {}
}
"#,
    )
    .unwrap_or_else(|e| panic!("rewrite lib.rs: {e}"));

    view.update(vcx, |v, cx| {
        let count = v
            .run_tests_batch(true)
            .unwrap_or_else(|e| panic!("run failed: {e}"));
        assert_eq!(count, 1);
        cx.notify();
    });
    pump_until(
        &view,
        vcx,
        Duration::from_secs(45),
        "failed test rerun completed",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.shell
                .subsystems()
                .tests
                .active_run
                .as_ref()
                .is_some_and(|r| !r.alive)
        },
    );
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.shell
                .subsystems()
                .tests
                .find_case("src/lib.rs::test_beta_fail")
                .map(|c| c.status),
            Some(TestCaseStatus::Passed)
        );
    });

    // Rerun last test selection and verify green result.
    view.update(vcx, |v, cx| {
        assert!(
            v.rerun_last_tests()
                .unwrap_or_else(|e| panic!("rerun_last_tests: {e}"))
                .is_some()
        );
        cx.notify();
    });
    pump_until(
        &view,
        vcx,
        Duration::from_secs(45),
        "rerun last completed",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.shell
                .subsystems()
                .tests
                .active_run
                .as_ref()
                .is_some_and(|r| !r.alive)
        },
    );
    view.read_with(vcx, |v, _| {
        let run = v
            .shell
            .subsystems()
            .tests
            .active_run
            .as_ref()
            .unwrap_or_else(|| panic!("expected active_run"));
        assert!(run.passed_count >= 1);
        assert_eq!(run.failed_count, 0);
    });
}
