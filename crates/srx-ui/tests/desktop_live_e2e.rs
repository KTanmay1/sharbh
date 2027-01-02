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

#[gpui::test]
fn e2e_swarm_rpcs_map_and_live_push_streaming(cx: &mut TestAppContext) {
    let h = LiveDesktopHarness::start("swarm");
    fs::write(
        h.workspace_root.join("src/auth.rs"),
        "pub fn verify_session() -> bool {\n    true\n}\n",
    )
    .unwrap_or_else(|e| panic!("write auth.rs: {e}"));

    // Mount without `start_daemon_worker(cx)` so synchronous swarm RPCs never wake
    // GPUI's single-threaded TestScheduler from `srx-ui-bg-ipc`.
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace(
            Some(h.state_dir.clone()),
            Some(h.workspace_root.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();

    // 1. Live PLAN_PROPOSE (0x0133) via /hyperplan + PLAN_PROPOSE_APPLY (0x0137).
    view.update(vcx, |v, cx| {
        let summary = v
            .dispatch_swarm_slash("/hyperplan --dry-run --epic e-ui-swarm Implement desktop swarm")
            .unwrap_or_else(|e| panic!("live desktop /hyperplan failed: {e}"));
        assert!(
            summary.contains("valid=true"),
            "unexpected /hyperplan summary: {summary}"
        );
        assert!(
            v.shell.proposal_review.is_some(),
            "expected staged proposal_review"
        );
        v.apply_active_proposal()
            .unwrap_or_else(|e| panic!("live desktop apply_active_proposal failed: {e}"));
        cx.notify();
    });
    assert!(
        h.workspace_root.join("plan/tasks").is_dir(),
        "expected plan/tasks after desktop PLAN_PROPOSE_APPLY"
    );
    assert!(
        h.workspace_root.join("plan/README.md").is_file(),
        "expected plan/README.md after desktop PLAN_PROPOSE_APPLY"
    );

    // 2. Live /map (0x0800 INDEX_RANGE_START) and /hyperplan --council.
    view.update(vcx, |v, cx| {
        let map_summary = v
            .dispatch_swarm_slash("/map auth")
            .unwrap_or_else(|e| panic!("live desktop /map failed: {e}"));
        assert!(
            map_summary.contains("Map scanned"),
            "unexpected /map summary: {map_summary}"
        );
        let map = v
            .last_map
            .as_ref()
            .unwrap_or_else(|| panic!("expected last_map after /map"));
        assert!(map.offline_capable);
        assert!(
            map.nodes.iter().any(|n| n.file_path == "src/auth.rs"),
            "expected src/auth.rs in last_map nodes: {:?}",
            map.nodes
        );

        let council_summary = v
            .dispatch_swarm_slash("/hyperplan --dry-run --council desktop-council")
            .unwrap_or_else(|e| panic!("live desktop /hyperplan --council failed: {e}"));
        assert!(
            council_summary.contains("council=true"),
            "unexpected council summary: {council_summary}"
        );
        cx.notify();
    });

    // 3. Live SWARM_WORK_DISPATCH (0x0138) and SWARM_LOOP_START (0x0139).
    view.update(vcx, |v, cx| {
        let work_summary = v
            .dispatch_swarm_slash(
                "/work --epic e-ui-swarm --verify true --preset balanced t-ui-work",
            )
            .unwrap_or_else(|e| panic!("live desktop /work failed: {e}"));
        assert!(
            work_summary.contains("valid=true"),
            "unexpected /work summary: {work_summary}"
        );
        let work = v
            .last_work_dispatch
            .as_ref()
            .unwrap_or_else(|| panic!("expected last_work_dispatch"));
        assert!(work.valid);
        assert!(
            work.task_results.first().is_some_and(|r| r.passed),
            "expected passed work task result: {:?}",
            work.task_results
        );

        let loop_summary = v
            .dispatch_swarm_slash("/loop --verify true --preset local-airgap t-ui-loop")
            .unwrap_or_else(|e| panic!("live desktop /loop failed: {e}"));
        assert!(
            loop_summary.contains("accepted=true"),
            "unexpected /loop summary: {loop_summary}"
        );
        let lp = v
            .last_loop_start
            .as_ref()
            .unwrap_or_else(|| panic!("expected last_loop_start"));
        assert!(lp.accepted && lp.converged && lp.ticks_executed == 1);
        cx.notify();
    });

    // 4. Live SWARM_EVENT_SUBSCRIBE (0x013A) -> SWARM_EVENT_PUSH (0x013B) + deduplication.
    view.update(vcx, |v, cx| {
        let first = v
            .poll_swarm_events(32)
            .unwrap_or_else(|e| panic!("live desktop poll_swarm_events failed: {e}"));
        assert!(
            first >= 3 && v.shell.swarm_events.len() >= 3,
            "expected >= 3 live desktop swarm push events, got first={first} len={}",
            v.shell.swarm_events.len()
        );
        assert!(
            v.shell.swarm_events.windows(2).all(|w| w[0].seq < w[1].seq),
            "expected strictly monotonic swarm push seqs: {:?}",
            v.shell.swarm_events
        );
        assert!(
            v.shell
                .swarm_events
                .iter()
                .any(|e| e.kind == "plan_proposal_applied"),
            "missing plan_proposal_applied event: {:?}",
            v.shell.swarm_events
        );
        assert!(
            v.shell
                .swarm_events
                .iter()
                .any(|e| e.kind == "work_completed"),
            "missing work_completed event: {:?}",
            v.shell.swarm_events
        );
        assert!(
            v.shell
                .swarm_events
                .iter()
                .any(|e| e.kind == "loop_finished"),
            "missing loop_finished event: {:?}",
            v.shell.swarm_events
        );

        let dup = v
            .poll_swarm_events(32)
            .unwrap_or_else(|e| panic!("duplicate desktop poll_swarm_events failed: {e}"));
        assert_eq!(
            dup, 0,
            "replayed desktop swarm push events must deduplicate"
        );
        cx.notify();
    });
}

#[gpui::test]
fn e2e_interactive_repl_runs_selection_in_confined_pty_and_shows_output(cx: &mut TestAppContext) {
    let h = LiveDesktopHarness::start("repl");
    let script = "# %% math\necho \"ignored line\"\nprintf 'SRX_REPL_SUM=%d\\n' \"$((19 + 23))\"\n";
    fs::write(h.workspace_root.join("repl_demo.sh"), script)
        .unwrap_or_else(|e| panic!("write repl_demo.sh: {e}"));

    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace(
            Some(h.state_dir.clone()),
            Some(h.workspace_root.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();

    view.update(vcx, |v, cx| {
        v.open_workspace_file("repl_demo.sh")
            .unwrap_or_else(|e| panic!("open repl_demo.sh: {e}"));

        // Untrusted workspace fails closed for both selection and cell execution.
        assert!(v.execute_palette_action("repl: run selection").is_err());
        assert!(v.execute_palette_action("repl: run cell").is_err());

        v.execute_palette_action("repl: grant trust")
            .unwrap_or_else(|e| panic!("grant repl trust: {e}"));
        assert!(
            v.execute_palette_action("repl: run selection").is_err(),
            "run selection must reject empty selection"
        );

        let sel_line = "printf 'SRX_REPL_SUM=%d\\n' \"$((19 + 23))\"";
        let start_byte = script
            .find(sel_line)
            .unwrap_or_else(|| panic!("find sel_line"));
        let start_char = script[..start_byte].chars().count();
        let end_char = start_char + sel_line.chars().count();
        let doc = v
            .workspace
            .active_doc
            .as_mut()
            .unwrap_or_else(|| panic!("active_doc missing"));
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(start_char as u64),
            head: srx_editor::CharOffset(end_char as u64),
            preferred_col: None,
        });

        v.execute_palette_action("repl: run selection")
            .unwrap_or_else(|e| panic!("repl: run selection failed: {e}"));
        assert!(v.zed_repl.session_id.is_some());
        let cell = v
            .zed_repl
            .latest_cell()
            .unwrap_or_else(|| panic!("expected active REPL cell"));
        assert_eq!(cell.code, sel_line);
        cx.notify();
    });

    pump_until(
        &view,
        vcx,
        Duration::from_secs(15),
        "REPL selection output captured",
        |v| {
            let _ = v.poll_selected_session_incremental();
            v.zed_repl.latest_cell().is_some_and(|c| c.completed)
        },
    );

    view.update(vcx, |v, cx| {
        let cell = v
            .zed_repl
            .latest_cell()
            .unwrap_or_else(|| panic!("expected completed REPL cell"));
        assert!(
            cell.output.contains("SRX_REPL_SUM=42"),
            "expected SRX_REPL_SUM=42 in REPL output, got {:?}",
            cell.output
        );
        assert!(
            !cell.output.contains("ignored line"),
            "non-selected line must not run: {:?}",
            cell.output
        );

        v.execute_palette_action("repl: interrupt")
            .unwrap_or_else(|e| panic!("repl: interrupt: {e}"));
        assert!(v.zed_repl.interrupted);

        v.execute_palette_action("repl: restart")
            .unwrap_or_else(|e| panic!("repl: restart: {e}"));
        assert!(v.zed_repl.cells().is_empty());
        assert!(v.zed_repl.session_id.is_none());
        cx.notify();
    });
}

#[gpui::test]
fn e2e_byo_quota_and_cost_telemetry_panel_shows_live_numbers_for_configured_account(
    cx: &mut TestAppContext,
) {
    let h = LiveDesktopHarness::start("quota");
    let client_sock = h.state_dir.join("client.sock");
    let admin_sock = h.state_dir.join("admin.sock");
    assert!(
        client_sock.exists() && admin_sock.exists(),
        "expected client.sock and admin.sock on live srxd"
    );

    let mut admin = srx_proto::LocalRpcClient::connect(&admin_sock, srx_proto::SocketPlane::Admin)
        .unwrap_or_else(|e| panic!("connect admin.sock: {e}"));
    let add_body = serde_json::to_vec(&srx_proto::AuthProviderReq {
        action: "add".to_owned(),
        provider_id: Some("openai".to_owned()),
        account_label: Some("work-seat".to_owned()),
        keyring_ref: Some("keychain:srx-ui-e2e-work".to_owned()),
    })
    .unwrap_or_else(|e| panic!("encode auth add: {e}"));
    let _ = admin
        .call_raw(srx_proto::CMD_AUTH_PROVIDER, add_body)
        .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER add: {e}"));

    let hydrate_bytes = admin
        .call_raw(srx_proto::rpc_kind::CMD_LLM_POOL_HYDRATE, Vec::new())
        .unwrap_or_else(|e| panic!("CMD_LLM_POOL_HYDRATE: {e}"));
    let hydrated: srx_proto::LlmPoolHydrateResp =
        serde_json::from_slice(&hydrate_bytes).unwrap_or_else(|e| panic!("decode hydrate: {e}"));
    let work_id = srx_proto::canonical_account_id("openai", "work-seat");
    let work_fp = srx_proto::account_fingerprint(work_id);
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(1_000_000_000);
    let sync_body = serde_json::to_vec(&serde_json::json!({
        "account_id": work_id,
        "account_fp": work_fp,
        "provider": "openai",
        "handle_label": "work-seat",
        "auth_kind": "oauth",
        "status": "healthy",
        "reason_code": null,
        "consecutive_faults": 0u8,
        "retry_wall_ms": 0u64,
        "cooldown_until_ns": null,
        "weight": 100u32,
        "trust_ring": "org_zdr",
        "draining": false,
        "quota_window": {
            "window_kind": "rolling_5h",
            "billing_class": "quota_pack",
            "trust_ring": "org_zdr",
            "source": "official_header",
            "draining": false,
            "limit_requests": 100u64,
            "remaining_requests": 80u64,
            "limit_tokens": null,
            "remaining_tokens": null,
            "reset_at_ns": now_ns + 3_600_000_000_000i64,
            "pool_epoch": hydrated.pool_epoch,
            "header_parse_fallbacks": 0u32
        }
    }))
    .unwrap_or_else(|e| panic!("encode pool sync: {e}"));
    let _ = admin
        .call_raw(srx_proto::rpc_kind::CMD_LLM_POOL_SYNC, sync_body)
        .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));
    drop(admin);

    let mut client =
        srx_proto::LocalRpcClient::connect(&client_sock, srx_proto::SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client.sock: {e}"));
    let switch_body = serde_json::to_vec(&srx_proto::PoolActionReq {
        action: "switch".to_owned(),
        provider: "openai".to_owned(),
        account_fp: work_fp.clone(),
        trust_ring: None,
        expected_token_epoch: None,
        surface_kind: None,
        scope: None,
        session_id: None,
    })
    .unwrap_or_else(|e| panic!("encode switch: {e}"));
    let _ = client
        .call_raw(srx_proto::rpc_kind::CMD_POOL_ACTION, switch_body)
        .unwrap_or_else(|e| panic!("CMD_POOL_ACTION switch: {e}"));

    // Untrusted project override cannot re-enable BYO telemetry after global disable.
    let global_off = serde_json::to_vec(&serde_json::json!({
        "project_scoped": false,
        "trusted_workspace": true,
        "show_byo_quota_telemetry": false
    }))
    .unwrap_or_else(|e| panic!("encode global_off: {e}"));
    let _ = client
        .call_raw(srx_proto::CMD_SETTINGS_UPDATE, global_off)
        .unwrap_or_else(|e| panic!("CMD_SETTINGS_UPDATE global_off: {e}"));
    let untrusted_on = serde_json::to_vec(&serde_json::json!({
        "project_scoped": true,
        "trusted_workspace": false,
        "show_byo_quota_telemetry": true
    }))
    .unwrap_or_else(|e| panic!("encode untrusted_on: {e}"));
    let clamped_bytes = client
        .call_raw(srx_proto::CMD_SETTINGS_UPDATE, untrusted_on)
        .unwrap_or_else(|e| panic!("CMD_SETTINGS_UPDATE untrusted_on: {e}"));
    let clamped_json: serde_json::Value =
        serde_json::from_slice(&clamped_bytes).unwrap_or_else(|e| panic!("decode clamped: {e}"));
    assert_eq!(
        clamped_json["show_byo_quota_telemetry"],
        serde_json::Value::Bool(false),
        "untrusted workspace override must not enable BYO quota telemetry"
    );

    let trusted_on = serde_json::to_vec(&serde_json::json!({
        "project_scoped": false,
        "trusted_workspace": true,
        "show_byo_quota_telemetry": true
    }))
    .unwrap_or_else(|e| panic!("encode trusted_on: {e}"));
    let _ = client
        .call_raw(srx_proto::CMD_SETTINGS_UPDATE, trusted_on)
        .unwrap_or_else(|e| panic!("CMD_SETTINGS_UPDATE trusted_on: {e}"));
    drop(client);

    // Mount without `start_daemon_worker(cx)` so GPUI TestScheduler stays deterministic.
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace(
            Some(h.state_dir.clone()),
            Some(h.workspace_root.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();

    view.update(vcx, |v, cx| {
        v.shell
            .sync_daemon()
            .unwrap_or_else(|e| panic!("sync_daemon against live srxd failed: {e}"));
        v.settings_desk.model.show_byo_quota_telemetry = true;
        v.open_quota_popover();
        let live = v.shell.live_state();
        let q = live
            .quota_summary
            .as_ref()
            .unwrap_or_else(|| panic!("expected live quota_summary"));
        assert!(
            q.windows.iter().any(|w| {
                w.provider == "openai"
                    && w.handle_label == "work-seat"
                    && w.limit_requests == Some(100)
                    && w.remaining_requests == Some(80)
                    && w.source == "official_header"
            }),
            "expected live openai/work-seat window in quota_summary: {:?}",
            q.windows
        );
        let u = live
            .usage_summary
            .as_ref()
            .unwrap_or_else(|| panic!("expected live usage_summary"));
        assert!(u.task_usd_cap_micros > 0);
        assert!(!u.circuit_breaker_state.is_empty());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("status-quota-pill").is_some(),
        "status-quota-pill must render when live quota telemetry is enabled"
    );
    assert!(
        vcx.debug_bounds("quota-popover-overlay").is_some(),
        "quota-popover-overlay must render"
    );
    assert!(
        vcx.debug_bounds("progress-meter:quota-window-0").is_some(),
        "progress-meter:quota-window-0 must render live BYO account window"
    );
    assert!(
        vcx.debug_bounds("quota-cost-telemetry").is_some(),
        "quota-cost-telemetry must render live cost & usage card"
    );

    // Disabling telemetry hides status-quota-pill even with live usage_summary populated.
    view.update(vcx, |v, cx| {
        v.settings_desk.model.show_byo_quota_telemetry = false;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("status-quota-pill").is_none(),
        "status-quota-pill must hide when BYO quota telemetry is disabled"
    );
}

#[gpui::test]
fn e2e_diff_review_comment_survives_rebase_and_reaches_agent_inbox(cx: &mut TestAppContext) {
    let h = LiveDesktopHarness::start("diff-review");
    let src_dir = h.workspace_root.join("src");
    std::fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    let target_hunk = "pub fn compute(x: i32) -> i32 {\n    x + 1";
    let orig_file = format!(
        "mod a;\nmod b;\nmod c;\n{target_hunk}\n}}\npub fn helper() -> i32 {{\n    42\n}}\n"
    );
    std::fs::write(src_dir.join("lib.rs"), &orig_file)
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));

    let mut rpc = srx_proto::LocalRpcClient::connect(
        &h.state_dir.join("client.sock"),
        srx_proto::SocketPlane::Client,
    )
    .unwrap_or_else(|e| panic!("connect client.sock: {e}"));
    let sess_raw = rpc
        .call_raw(
            srx_proto::CMD_CHAT_SESSION_CREATE,
            serde_json::to_vec(&srx_proto::ChatSessionCreateReq {
                repo_id: None,
                title: Some("desktop-diff-review".to_owned()),
                agent_mode: Some("Build".to_owned()),
                parent_session_id: None,
                worktree_id: None,
            })
            .unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("create session: {e}"));
    let sess: srx_proto::ChatSessionRecord =
        serde_json::from_slice(&sess_raw).unwrap_or_else(|e| panic!("decode session: {e}"));

    let client = srx_ui::daemon::DesktopDaemonClient::new(h.state_dir.clone());
    let added = client
        .add_diff_comment(&srx_proto::DiffCommentAddReq {
            worktree_id: None,
            file_path: "src/lib.rs".to_owned(),
            content_hash: "unused-when-file-present".to_owned(),
            line_start: 4,
            line_end: 5,
            author: "desktop".to_owned(),
            body: "Check overflow on i32::MAX.".to_owned(),
            session_id: Some(sess.session_id.clone()),
        })
        .unwrap_or_else(|e| panic!("add_diff_comment: {e}"));
    assert_eq!(added.anchor_status.as_deref(), Some("exact"));

    // Prepend 5 unrelated lines simulating a rebase above the commented hunk.
    let rebased = format!("// r1\n// r2\n// r3\n// r4\n// r5\n{orig_file}");
    std::fs::write(src_dir.join("lib.rs"), rebased)
        .unwrap_or_else(|e| panic!("write rebased lib.rs: {e}"));

    let listed = client
        .list_diff_comments(Some("src/lib.rs".to_owned()))
        .unwrap_or_else(|e| panic!("list_diff_comments: {e}"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].anchor_status.as_deref(), Some("relocated"));
    assert_eq!(listed[0].anchored_line_start, Some(9));
    assert_eq!(listed[0].anchored_line_end, Some(10));

    // Mount without `start_daemon_worker(cx)` so GPUI TestScheduler stays deterministic.
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace(
            Some(h.state_dir.clone()),
            Some(h.workspace_root.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    view.update(vcx, |v, cx| {
        v.oc.active_session_id = Some(sess.session_id.clone());
        v.oc.diff_comments = listed.clone();
        v.active_drawer_tool = srx_kit::ToolId::Review;
        v.review_sub_tab = srx_ui::gpui_app::ReviewSubTab::Diff;
        v.inspector_open = true;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("insp-diff-comments").is_some(),
        "insp-diff-comments must render"
    );
    assert!(
        vcx.debug_bounds("insp-diff-comment-send-0").is_some(),
        "insp-diff-comment-send-0 button must render"
    );

    let sent = client
        .send_diff_comment(&srx_proto::DiffCommentSendReq {
            annotation_id: added.annotation_id.clone(),
            session_id: sess.session_id.clone(),
            delivery_mode: srx_proto::InboxDeliveryMode::Steer,
        })
        .unwrap_or_else(|e| panic!("send_diff_comment: {e}"));
    assert_eq!(sent.anchor_status, "relocated");
    assert_eq!(sent.line_start, 9);
    assert_eq!(sent.line_end, 10);

    let get_raw = rpc
        .call_raw(
            srx_proto::CMD_CHAT_SESSION_GET,
            serde_json::to_vec(&srx_proto::ChatSessionIdReq {
                session_id: sess.session_id,
            })
            .unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("get session: {e}"));
    let detail: srx_proto::ChatSessionDetailResp =
        serde_json::from_slice(&get_raw).unwrap_or_else(|e| panic!("decode detail: {e}"));
    assert!(
        detail.inbox.iter().any(|item| {
            item.payload_json.contains("L9-L10")
                && item.payload_json.contains("Check overflow on i32::MAX.")
        }),
        "expected relocated comment in agent inbox: {:?}",
        detail.inbox
    );
}
