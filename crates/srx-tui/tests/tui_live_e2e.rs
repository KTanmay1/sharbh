#![cfg(unix)]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-mock full-stack TUI E2E suite against a live spawned `srxd` binary.
//!
//! Exercises `srx-tui` slash commands, keyboard shortcuts (`Ctrl+S`, `ApprovalModal`
//! fail-closed `Esc`), `DaemonBridge`, and `ratatui::backend::TestBackend` rendering
//! against real git worktrees, disk files, PTYs, and daemon SQLite persistence.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use srx_kernel::PathRedactionContext;
use srx_proto::{ApprovalCard, ContentDigest, PlanProposeRequest, SessionId, Sha256Digest};
use srx_tui::{
    ApprovalModal, DaemonBridge, TuiApp, dispatch_submitted_line, handle_key_event, render_app,
};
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
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        let candidate = PathBuf::from(target_dir).join("debug").join("srxd");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("missing sibling srxd binary; run `cargo build -p srxd --bin srxd` first");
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

fn extract_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
}

fn draw_text(app: &TuiApp, cols: u16, rows: u16) -> String {
    let mut term = match Terminal::new(TestBackend::new(cols, rows)) {
        Ok(t) => t,
        Err(e) => match e {},
    };
    match term.draw(|f| render_app(f, app)) {
        Ok(_) => {}
        Err(e) => match e {},
    }
    let buf = term.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_approval_card() -> ApprovalCard {
    ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "tui-e2e".to_owned(),
        agent_label: "srx-agent".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["baseline".to_owned()],
        scope_summary: "Approve gate".to_owned(),
        command_preview: "apply plan".to_owned(),
        diff_hunks: vec!["+pub fn ok() {}".to_owned()],
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["src/lib.rs".to_owned()],
        action_risk: 2,
        reversible: true,
        tainted: false,
        session_scope_eligible: true,
        prompt_options: Vec::new(),
        arming_deadzone_ms: 0,
        expires_ns: 1000,
    }
}

struct LiveTuiHarness {
    _root: TempDirGuard,
    _srxd: ChildGuard,
    state_dir: PathBuf,
    workspace_root: PathBuf,
}

impl LiveTuiHarness {
    fn start(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() % 1_000_000_000)
            .unwrap_or(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root_path = PathBuf::from(format!(
            "/tmp/srx-te2e-{}-{tag}-{n}-{nanos}",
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
        fs::write(
            workspace_root.join("src/lib.rs"),
            "pub fn hello() -> &'static str {\n    \"hello\"\n}\n",
        )
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));

        let _ = git_ok(&workspace_root, &["init", "-b", "main"]);
        let _ = git_ok(&workspace_root, &["config", "user.name", "TUI E2E"]);
        let _ = git_ok(
            &workspace_root,
            &["config", "user.email", "tui-e2e@example.com"],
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
        let probe = DaemonBridge::new(state_dir.clone());
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if sock.exists() && probe.list_worktrees().is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            sock.exists() && probe.list_worktrees().is_ok(),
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

    fn bridge(&self) -> DaemonBridge {
        DaemonBridge::new(self.state_dir.clone())
    }

    fn ctx(&self) -> PathRedactionContext {
        PathRedactionContext::default()
    }
}

#[test]
fn tui_e2e_j01_live_daemon_sync_and_ratatui_grid_render() {
    let h = LiveTuiHarness::start("j01");
    let mut bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    let _ = dispatch_submitted_line(
        &mut app,
        "/wt-create e2e-wt-one",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let last = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        last.contains("wt created") && last.contains("e2e-wt-one"),
        "unexpected /wt-create output: {last}"
    );
    assert!(
        bridge.sync_into(&mut app),
        "sync_into must succeed against live srxd"
    );

    let grid = draw_text(&app, 120, 40);
    assert!(
        grid.contains("e2e-wt-one") || app.chat_lines.iter().any(|l| l.contains("e2e-wt-one")),
        "rendered TUI grid and transcript missing created worktree slug:\n{grid}"
    );
}

#[test]
fn tui_e2e_j02_editor_open_edit_save_to_disk_and_live_diff() {
    let h = LiveTuiHarness::start("j02");
    let bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    let _ = dispatch_submitted_line(
        &mut app,
        "/wt-create ed-diff-wt",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let wt_line = app.chat_lines.last().cloned().unwrap_or_default();
    let wt_id = extract_kv(&wt_line, "id")
        .unwrap_or_else(|| panic!("missing id in wt-create output: {wt_line}"))
        .to_owned();
    let wt_path = bridge
        .list_worktrees()
        .unwrap_or_else(|e| panic!("list_worktrees: {e}"))
        .into_iter()
        .find(|w| w.id == wt_id)
        .map(|w| PathBuf::from(w.path))
        .unwrap_or_else(|| panic!("created worktree not found in srxd"));

    let _ = dispatch_submitted_line(
        &mut app,
        "/editor src/lib.rs",
        &ctx,
        Some(&wt_path),
        Some(&bridge),
    );
    assert_eq!(app.editor.rel_path, "src/lib.rs");
    for ch in "// TUI_E2E_SAVED_91".chars() {
        app.editor
            .insert_char(ch)
            .unwrap_or_else(|e| panic!("insert_char: {e}"));
    }
    assert!(app.editor.dirty);

    // Save using Ctrl+S through handle_key_event.
    let _ = handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
        &ctx,
        Some(&wt_path),
        Some(&bridge),
    );
    assert!(!app.editor.dirty, "Ctrl+S must clear dirty flag");

    let disk = fs::read_to_string(wt_path.join("src/lib.rs"))
        .unwrap_or_else(|e| panic!("read saved worktree lib.rs: {e}"));
    assert!(
        disk.contains("TUI_E2E_SAVED_91"),
        "disk file did not receive Ctrl+S save: {disk:?}"
    );

    let diff = bridge
        .worktree_diff(&srx_proto::WorktreeDiffReq {
            id: wt_id,
            cached: false,
        })
        .unwrap_or_else(|e| panic!("worktree_diff: {e}"));
    assert!(
        diff.diff_utf8.contains("TUI_E2E_SAVED_91"),
        "live srxd worktree_diff missing saved marker: {:?}",
        diff.diff_utf8
    );

    // Verify /save blocks synthetic secrets fail-closed without overwriting disk.
    let fake_tok = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
    for ch in format!(" {fake_tok}").chars() {
        app.editor
            .insert_char(ch)
            .unwrap_or_else(|e| panic!("insert secret char: {e}"));
    }
    let _ = dispatch_submitted_line(&mut app, "/save", &ctx, Some(&wt_path), Some(&bridge));
    let disk_after = fs::read_to_string(wt_path.join("src/lib.rs"))
        .unwrap_or_else(|e| panic!("read lib.rs after secret block: {e}"));
    assert!(
        !disk_after.contains(&fake_tok),
        "raw synthetic secret leaked to disk via /save!"
    );
}

#[test]
fn tui_e2e_j03_pty_spawn_command_output_render_and_kill() {
    let h = LiveTuiHarness::start("j03-pty");
    let bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    let _ = dispatch_submitted_line(
        &mut app,
        "/pty-spawn",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let spawn_line = app.chat_lines.last().cloned().unwrap_or_default();
    let sid = extract_kv(&spawn_line, "id")
        .unwrap_or_else(|| panic!("missing session id in: {spawn_line}"))
        .to_owned();

    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/pty-write {sid} printf 'SRX_TUI_E2E_PTY_77\\n'"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut saw_marker = false;
    while Instant::now() < deadline {
        let _ = dispatch_submitted_line(
            &mut app,
            &format!("/pty-read {sid}"),
            &ctx,
            Some(&h.workspace_root),
            Some(&bridge),
        );
        if app
            .chat_lines
            .iter()
            .any(|l| l.contains("SRX_TUI_E2E_PTY_77"))
        {
            saw_marker = true;
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    assert!(saw_marker, "PTY marker never appeared in /pty-read output");
    let grid = draw_text(&app, 120, 40);
    assert!(
        grid.contains("SRX_TUI_E2E_PTY_77"),
        "rendered ratatui grid did not show PTY output:\n{grid}"
    );

    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/pty-kill {sid}"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let kill_line = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        kill_line.contains("pty killed") && kill_line.contains(&sid),
        "unexpected /pty-kill line: {kill_line}"
    );
}

#[test]
fn tui_e2e_j03_plan_propose_apply_and_gate_resolve() {
    let h = LiveTuiHarness::start("j03-plan");
    let bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    let resp = bridge
        .propose_plan(&PlanProposeRequest {
            topic: "TUI E2E Plan Verification".to_owned(),
            epic: None,
            budget_micro_usd: None,
            max_rounds: None,
            dry_run: true,
            council: false,
            batch: None,
        })
        .unwrap_or_else(|e| panic!("propose_plan: {e}"));
    app.open_proposal_review(resp.batch, None);
    let _ = dispatch_submitted_line(
        &mut app,
        "/plan-apply",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let apply_line = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        apply_line.contains("Applied proposal") && !apply_line.contains("0 entries"),
        "unexpected /plan-apply line: {apply_line}"
    );

    let _ = dispatch_submitted_line(
        &mut app,
        "/run-create tui-gate-run",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let run_line = app.chat_lines.last().cloned().unwrap_or_default();
    let run_id = extract_kv(&run_line, "id")
        .unwrap_or_else(|| panic!("missing run id in: {run_line}"))
        .to_owned();

    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/gate-create {run_id} Approve TUI E2E gate?"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let gate_line = app.chat_lines.last().cloned().unwrap_or_default();
    let gate_id = extract_kv(&gate_line, "id")
        .unwrap_or_else(|| panic!("missing gate id in: {gate_line}"))
        .to_owned();

    // Verify ApprovalModal fails closed on Escape (does not dismiss without explicit decision).
    app.approval_modal = Some(ApprovalModal::new(sample_approval_card()));
    let _ = handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    assert!(
        app.has_open_approval(),
        "ApprovalModal must fail closed on Escape without decision"
    );
    app.approval_modal = None;

    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/gate-resolve {gate_id} approve verified"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let resolved = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        resolved.contains(&gate_id) && resolved.contains("approve"),
        "unexpected /gate-resolve line: {resolved}"
    );
}

#[test]
fn tui_e2e_j04_j05_orca_worktree_commit_and_real_git_log() {
    let h = LiveTuiHarness::start("j04-j05");
    let bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    let _ = dispatch_submitted_line(
        &mut app,
        "/wt-create orca-tui-wt",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let wt_line = app.chat_lines.last().cloned().unwrap_or_default();
    let wt_id = extract_kv(&wt_line, "id")
        .unwrap_or_else(|| panic!("missing wt id in: {wt_line}"))
        .to_owned();
    let wt_path = bridge
        .list_worktrees()
        .unwrap_or_else(|e| panic!("list_worktrees: {e}"))
        .into_iter()
        .find(|w| w.id == wt_id)
        .map(|w| PathBuf::from(w.path))
        .unwrap_or_else(|| panic!("created worktree not found in srxd"));

    let _ = dispatch_submitted_line(
        &mut app,
        "/run-create orca-tui-run",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let run_id = extract_kv(
        app.chat_lines.last().map(String::as_str).unwrap_or(""),
        "id",
    )
    .unwrap_or_else(|| panic!("missing run id"))
    .to_owned();

    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/task-create {run_id} Wire TUI E2E task"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let task_line = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(task_line.contains("task created"), "task line: {task_line}");

    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/inbox-send {run_id} worker-1 tui-mailbox-payload-55"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/inbox {run_id} worker-1 --mark-read"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let inbox_line = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        inbox_line.contains("tui-mailbox-payload-55"),
        "mailbox missing payload: {inbox_line}"
    );

    fs::write(wt_path.join("tui_commit.txt"), "real tui commit\n")
        .unwrap_or_else(|e| panic!("write tui_commit.txt: {e}"));
    let _ = dispatch_submitted_line(
        &mut app,
        &format!("/commit {wt_id} feat(tui-e2e): real tui commit"),
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let commit_line = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        commit_line.starts_with("[commit] ") && !commit_line.contains("usage:"),
        "unexpected /commit line: {commit_line}"
    );
    assert_eq!(
        git_ok(&wt_path, &["log", "-1", "--pretty=%s"]),
        "feat(tui-e2e): real tui commit"
    );
}

#[test]
fn tui_e2e_j07_thread_checkpoint_and_fresh_tui_reload() {
    let h = LiveTuiHarness::start("j07");
    let bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    let _ = dispatch_submitted_line(
        &mut app,
        "/thread new E2E TUI Reload",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let thread_id = app
        .active_thread_id
        .clone()
        .unwrap_or_else(|| panic!("active_thread_id must be set after /thread new"));

    let _ = dispatch_submitted_line(
        &mut app,
        "/checkpoint tui-cp-1",
        &ctx,
        Some(&h.workspace_root),
        Some(&bridge),
    );
    let cp_line = app.chat_lines.last().cloned().unwrap_or_default();
    assert!(
        cp_line.contains("[checkpoint] saved "),
        "unexpected /checkpoint line: {cp_line}"
    );

    // Reload inside a brand-new TuiApp bound to the same live srxd.
    let mut fresh_bridge = h.bridge();
    let mut fresh_app = TuiApp::new();
    let threads = fresh_bridge
        .thread_list()
        .unwrap_or_else(|e| panic!("thread_list: {e}"));
    assert!(
        threads.iter().any(|t| t.id == thread_id),
        "fresh TUI bridge missing persisted thread {thread_id}: {threads:?}"
    );
    let _ = fresh_bridge.sync_into(&mut fresh_app);
    fresh_app.active_thread_id = Some(thread_id.clone());
    let _ = dispatch_submitted_line(
        &mut fresh_app,
        "/checkpoints",
        &ctx,
        Some(&h.workspace_root),
        Some(&fresh_bridge),
    );
    let list_line = fresh_app
        .chat_lines
        .iter()
        .rev()
        .find(|l| l.contains("tui-cp-1") || l.contains("[checkpoints]"))
        .cloned()
        .unwrap_or_default();
    assert!(
        fresh_app.chat_lines.iter().any(|l| l.contains("tui-cp-1")),
        "fresh TUI /checkpoints missing tui-cp-1 (saw: {list_line})"
    );
}

#[test]
fn tui_e2e_swarm_rpcs_map_and_live_push_streaming() {
    let h = LiveTuiHarness::start("swarm");
    fs::write(
        h.workspace_root.join("src/auth.rs"),
        "pub fn verify_token() -> bool {\n    true\n}\n",
    )
    .unwrap_or_else(|e| panic!("write auth.rs: {e}"));

    let bridge = h.bridge();
    let ctx = h.ctx();
    let mut app = TuiApp::new();

    // 1. Live PLAN_PROPOSE (0x0133) via /hyperplan slash command.
    let prop_env = match app.handle_slash_command(
        "/hyperplan --epic e-tui-swarm Implement token rotation",
        ctx.clone(),
    ) {
        srx_tui::SlashCommandResult::SwarmDispatch(env) => env,
        other => panic!("expected SwarmDispatch for /hyperplan, got {other:?}"),
    };
    let prop_summary = bridge
        .dispatch_swarm_into(&mut app, &prop_env)
        .unwrap_or_else(|e| panic!("live /hyperplan failed: {e}"));
    assert!(
        prop_summary.contains("valid=true") || app.proposal_review.is_some(),
        "unexpected /hyperplan summary: {prop_summary}"
    );
    assert!(
        app.proposal_review.is_some(),
        "expected staged proposal_review after live PLAN_PROPOSE"
    );

    // 2. Live PLAN_PROPOSE_APPLY (0x0137) persists plan/tasks/*.md and plan/README.md.
    let applied = bridge
        .apply_active_proposal(&mut app, None)
        .unwrap_or_else(|e| panic!("live apply_active_proposal failed: {e}"));
    match applied {
        srx_proto::PlanProposalApplyResponse::Applied { applied_count, .. } => {
            assert!(applied_count >= 1, "expected >= 1 applied entry");
        }
        other => panic!("expected Applied response, got {other:?}"),
    }
    assert!(
        app.proposal_review.is_none(),
        "proposal_review must clear after apply"
    );
    assert!(
        h.workspace_root.join("plan/tasks").is_dir(),
        "expected plan/tasks directory after PLAN_PROPOSE_APPLY"
    );
    assert!(
        h.workspace_root.join("plan/README.md").is_file(),
        "expected plan/README.md after PLAN_PROPOSE_APPLY"
    );

    // 3. Live /map query (0x0800 INDEX_RANGE_START) finds src/auth.rs.
    let map_env = match app.handle_slash_command("/map auth", ctx.clone()) {
        srx_tui::SlashCommandResult::SwarmDispatch(env) => env,
        other => panic!("expected SwarmDispatch for /map, got {other:?}"),
    };
    let _ = bridge
        .dispatch_swarm_into(&mut app, &map_env)
        .unwrap_or_else(|e| panic!("live /map failed: {e}"));
    assert!(
        app.dag_lines.iter().any(|l| l.contains("src/auth.rs")),
        "expected src/auth.rs in dag_lines, got {:?}",
        app.dag_lines
    );

    // 4. Live SWARM_WORK_DISPATCH (0x0138) and SWARM_LOOP_START (0x0139).
    let work_env = match app.handle_slash_command(
        "/work --epic e-tui-swarm --verify true --preset balanced t-tui-work",
        ctx.clone(),
    ) {
        srx_tui::SlashCommandResult::SwarmDispatch(env) => env,
        other => panic!("expected SwarmDispatch for /work, got {other:?}"),
    };
    let work_summary = bridge
        .dispatch_swarm_into(&mut app, &work_env)
        .unwrap_or_else(|e| panic!("live /work failed: {e}"));
    assert!(
        work_summary.contains("work valid=true"),
        "unexpected /work summary: {work_summary}"
    );

    let loop_env = match app
        .handle_slash_command("/loop --verify true --preset local-airgap t-tui-loop", ctx)
    {
        srx_tui::SlashCommandResult::SwarmDispatch(env) => env,
        other => panic!("expected SwarmDispatch for /loop, got {other:?}"),
    };
    let loop_summary = bridge
        .dispatch_swarm_into(&mut app, &loop_env)
        .unwrap_or_else(|e| panic!("live /loop failed: {e}"));
    assert!(
        loop_summary.contains("loop accepted=true") && loop_summary.contains("converged=true"),
        "unexpected /loop summary: {loop_summary}"
    );

    // 5. Live SWARM_EVENT_SUBSCRIBE (0x013A) -> SWARM_EVENT_PUSH (0x013B) + deduplication.
    let sub_req = srx_proto::SwarmEventSubscribeRequest {
        run_id: None,
        max_events: 32,
    };
    let first = bridge
        .drain_swarm_events_into(&mut app, &sub_req, Duration::from_millis(300))
        .unwrap_or_else(|e| panic!("live drain_swarm_events_into failed: {e}"));
    assert!(
        first >= 3 && app.swarm_events.len() >= 3,
        "expected >= 3 live swarm push events, got first={first} len={}",
        app.swarm_events.len()
    );
    assert!(
        app.swarm_events.windows(2).all(|w| w[0].seq < w[1].seq),
        "expected strictly increasing swarm event seqs: {:?}",
        app.swarm_events
    );
    assert!(
        app.swarm_events
            .iter()
            .any(|e| e.kind == "plan_proposal_applied"),
        "missing plan_proposal_applied push event: {:?}",
        app.swarm_events
    );
    assert!(
        app.swarm_events.iter().any(|e| e.kind == "work_completed"),
        "missing work_completed push event: {:?}",
        app.swarm_events
    );
    assert!(
        app.swarm_events.iter().any(|e| e.kind == "loop_finished"),
        "missing loop_finished push event: {:?}",
        app.swarm_events
    );

    let dup = bridge
        .drain_swarm_events_into(&mut app, &sub_req, Duration::from_millis(200))
        .unwrap_or_else(|e| panic!("duplicate drain_swarm_events_into failed: {e}"));
    assert_eq!(dup, 0, "replayed swarm push events must deduplicate");

    let frame = draw_text(&app, 120, 36);
    assert!(!frame.trim().is_empty(), "TUI frame rendered empty");
}

#[test]
fn tui_e2e_diff_review_renders_relocated_annotation_and_sends_to_agent_inbox() {
    let h = LiveTuiHarness::start("diff-review");
    let src_dir = h.workspace_root.join("src");
    fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    let target_hunk = "pub fn compute(x: i32) -> i32 {\n    x + 1";
    let orig_file = format!(
        "mod a;\nmod b;\nmod c;\n{target_hunk}\n}}\npub fn helper() -> i32 {{\n    42\n}}\n"
    );
    fs::write(src_dir.join("lib.rs"), &orig_file).unwrap_or_else(|e| panic!("write lib.rs: {e}"));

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
                title: Some("tui-diff-review".to_owned()),
                agent_mode: Some("Build".to_owned()),
                parent_session_id: None,
                worktree_id: None,
            })
            .unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("create session: {e}"));
    let sess: srx_proto::ChatSessionRecord =
        serde_json::from_slice(&sess_raw).unwrap_or_else(|e| panic!("decode session: {e}"));

    let bridge = h.bridge();
    let added = bridge
        .add_diff_comment(&srx_proto::DiffCommentAddReq {
            worktree_id: None,
            file_path: "src/lib.rs".to_owned(),
            content_hash: "unused-when-file-present".to_owned(),
            line_start: 4,
            line_end: 5,
            author: "tui".to_owned(),
            body: "Add checked_add guard.".to_owned(),
            session_id: Some(sess.session_id.clone()),
        })
        .unwrap_or_else(|e| panic!("add_diff_comment: {e}"));

    // Prepend 5 unrelated lines simulating a rebase above the commented hunk.
    let rebased = format!("// r1\n// r2\n// r3\n// r4\n// r5\n{orig_file}");
    fs::write(src_dir.join("lib.rs"), rebased)
        .unwrap_or_else(|e| panic!("write rebased lib.rs: {e}"));

    let listed = bridge
        .list_diff_comments(Some("src/lib.rs".to_owned()))
        .unwrap_or_else(|e| panic!("list_diff_comments: {e}"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].anchor_status.as_deref(), Some("relocated"));
    assert_eq!(listed[0].anchored_line_start, Some(9));

    let sent = bridge
        .send_diff_comment(&srx_proto::DiffCommentSendReq {
            annotation_id: added.annotation_id,
            session_id: sess.session_id.clone(),
            delivery_mode: srx_proto::InboxDeliveryMode::Steer,
        })
        .unwrap_or_else(|e| panic!("send_diff_comment: {e}"));
    assert_eq!(sent.anchor_status, "relocated");
    assert_eq!(sent.line_start, 9);
    assert_eq!(sent.line_end, 10);

    let mut app = TuiApp::new();
    app.active_pane = srx_tui::TuiPane::DiffReview;
    app.diff_review.comments = listed;
    let frame = draw_text(&app, 120, 36);
    assert!(
        frame.contains("REVIEW COMMENTS")
            && frame.contains("relocated")
            && frame.contains("L9")
            && frame.contains("Add checked_add guard."),
        "expected relocated diff review comment in TUI frame:\n{frame}"
    );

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
                && item.payload_json.contains("Add checked_add guard.")
        }),
        "expected relocated comment in agent inbox: {:?}",
        detail.inbox
    );
}
