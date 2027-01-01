//! Integration tests for Orca parity daemon routes and 0 B JS SSR panel inside `srx-web`.

use srx_proto::EgressTier;
use srx_web::ui::{PolicyProbeInput, WorkspaceView, render_workspace_page};
use srx_web::{
    DaemonSnapshot, WebSecurityConfig, WebServer, WebSessionSummary, WorkspacePlanBoard,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .unwrap_or_else(|e| panic!("write: {e}"));
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .unwrap_or_else(|e| panic!("read: {e}"));
    let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 0")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_owned())
}

fn call_once(
    server: &Arc<WebServer>,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let srv = Arc::clone(server);
    let h = thread::spawn(move || {
        let _ = srv.serve_once();
    });
    let resp = send_http(server.local_addr(), method, path, body, bearer);
    let _ = h.join();
    resp
}

#[test]
fn orca_routes_enforce_auth_kiosk_readonly_and_zero_js_panel() {
    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));

    // Unauthenticated callers fail closed with 401.
    let (st, _) = call_once(&server, "GET", "/api/v1/daemon/tasks?run_id=r1", "", None);
    assert_eq!(st, 401);
    let (st, _) = call_once(&server, "POST", "/api/v1/daemon/workers/start", "{}", None);
    assert_eq!(st, 401);

    // Mint + claim Operator token via single-use handoff path.
    let (mint_st, mint_body) = call_once(
        &server,
        "POST",
        "/api/v1/pair/mint",
        "{\"role\":\"Operator\"}",
        None,
    );
    assert_eq!(mint_st, 200, "mint body: {mint_body}");
    let mint_json: serde_json::Value =
        serde_json::from_str(&mint_body).unwrap_or_else(|e| panic!("mint json: {e}"));
    let op_handoff = mint_json["handoff_path"]
        .as_str()
        .unwrap_or_else(|| panic!("missing handoff_path: {mint_body}"));
    let (claim_st, claim_html) = call_once(&server, "POST", op_handoff, "", None);
    assert_eq!(claim_st, 200, "claim status: {claim_st}");
    let marker = "name=\"session_token\" value=\"";
    let op_start = claim_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing session_token in operator HTML"))
        + marker.len();
    let op_end = claim_html[op_start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated session_token in operator HTML"))
        + op_start;
    let op_tok = &claim_html[op_start..op_end];

    // Missing or empty run_id query parameter fails closed with 400.
    let (st, body) = call_once(&server, "GET", "/api/v1/daemon/tasks", "", Some(op_tok));
    assert_eq!(st, 400, "tasks missing run_id: {body}");
    let (st, body) = call_once(
        &server,
        "GET",
        "/api/v1/daemon/tasks?run_id=",
        "",
        Some(op_tok),
    );
    assert_eq!(st, 400, "tasks blank run_id: {body}");
    let (st, body) = call_once(
        &server,
        "GET",
        "/api/v1/daemon/workers?run_id=%20%20",
        "",
        Some(op_tok),
    );
    assert_eq!(st, 400, "workers whitespace run_id: {body}");
    let (st, body) = call_once(
        &server,
        "GET",
        "/api/v1/daemon/gates?run_id=",
        "",
        Some(op_tok),
    );
    assert_eq!(st, 400, "gates blank run_id: {body}");

    // Fail-fast state-machine validation on Operator API routes.
    let (st, body) = call_once(
        &server,
        "POST",
        "/api/v1/daemon/tasks/update",
        "{\"task_id\":\"t-1\",\"status\":\"dispatched\"}",
        Some(op_tok),
    );
    assert_eq!(st, 400, "tasks/update dispatched: {body}");
    assert!(body.contains("dispatched"), "tasks/update body: {body}");

    for bad_outcome in ["dispatched", "pending"] {
        let payload = format!(
            "{{\"task_id\":\"t-1\",\"dispatch_id\":\"d-1\",\"outcome\":\"{bad_outcome}\",\"summary\":\"\"}}"
        );
        let (st, body) = call_once(
            &server,
            "POST",
            "/api/v1/daemon/workers/done",
            &payload,
            Some(op_tok),
        );
        assert_eq!(st, 400, "workers/done {bad_outcome}: {body}");
    }

    for bad_run in [
        "{\"run_id\":\"   \",\"status\":\"active\"}",
        "{\"run_id\":\"r-1\",\"status\":\"bogus\"}",
    ] {
        let (st, body) = call_once(&server, "POST", "/api/v1/daemon/run", bad_run, Some(op_tok));
        assert_eq!(st, 400, "run {bad_run}: {body}");
    }

    for (path, payload) in [
        (
            "/api/v1/daemon/runs",
            "{\"name\":\"   \",\"worktree_id\":null,\"max_depth\":2}",
        ),
        (
            "/api/v1/daemon/tasks",
            "{\"run_id\":\"  \",\"title\":\"t1\",\"spec\":\"\",\"depends_on\":[]}",
        ),
        (
            "/api/v1/daemon/tasks",
            "{\"run_id\":\"r1\",\"title\":\"  \",\"spec\":\"\",\"depends_on\":[]}",
        ),
        (
            "/api/v1/daemon/workers/start",
            "{\"run_id\":\"r1\",\"task_id\":\"  \",\"worktree_id\":null,\"agent\":\"claude\",\"command\":[],\"parent_depth\":0}",
        ),
        (
            "/api/v1/daemon/workers/start",
            "{\"run_id\":\"r1\",\"task_id\":\"t1\",\"worktree_id\":null,\"agent\":\"  \",\"command\":[],\"parent_depth\":0}",
        ),
        (
            "/api/v1/daemon/inbox/send",
            "{\"run_id\":\"r1\",\"sender\":\"op\",\"recipient\":\"@all\",\"body\":\"  \"}",
        ),
        (
            "/api/v1/daemon/inbox/check",
            "{\"run_id\":\"  \",\"recipient\":\"@all\",\"mark_read\":false}",
        ),
        (
            "/api/v1/daemon/inbox/check",
            "{\"run_id\":\"r1\",\"recipient\":\"  \",\"mark_read\":false}",
        ),
        (
            "/api/v1/daemon/gates",
            "{\"run_id\":\"r1\",\"task_id\":null,\"question\":\"  \",\"options\":[]}",
        ),
        (
            "/api/v1/daemon/gates/resolve",
            "{\"gate_id\":\"g1\",\"actor\":\"  \",\"decision\":\"approve\",\"note\":null}",
        ),
        (
            "/api/v1/daemon/worktrees",
            "{\"slug\":\"   \",\"branch\":null,\"base_ref\":null,\"cow_seed\":false}",
        ),
        (
            "/api/v1/daemon/worktrees/card",
            "{\"id\":\"  \",\"card_state\":\"in-progress\"}",
        ),
        (
            "/api/v1/daemon/worktrees/remove",
            "{\"id\":\"  \",\"force\":false}",
        ),
        (
            "/api/v1/daemon/worktrees/commit",
            "{\"worktree_id\":\"  \",\"message\":\"feat: test\",\"stage_all\":false}",
        ),
        (
            "/api/v1/daemon/worktrees/commit",
            "{\"worktree_id\":\"wt1\",\"message\":\"   \",\"stage_all\":false}",
        ),
        ("/api/v1/daemon/worktrees/push", "{\"worktree_id\":\"  \"}"),
        (
            "/api/v1/daemon/worktrees/pr-draft",
            "{\"worktree_id\":\"  \"}",
        ),
    ] {
        let (st, body) = call_once(&server, "POST", path, payload, Some(op_tok));
        assert_eq!(st, 400, "{path} {payload}: {body}");
        assert!(
            !body.contains("No --state-dir configured."),
            "expected fail-fast validation before state_dir on {path}: {body}"
        );
    }

    // Fail-fast validation on Operator HTML Orca forms (before Standalone mode).
    for (path, fields) in [
        ("/workspace/daemon/worktree/create", "slug=%20"),
        ("/workspace/daemon/worktree/remove", "worktree_id=%20"),
        ("/workspace/daemon/run/create", "name=%20"),
        ("/workspace/daemon/gate/resolve", "gate_id=g1&decision=%20"),
        ("/workspace/daemon/task/create", "run_id=r1&title=%20"),
        (
            "/workspace/daemon/worker/start",
            "run_id=r1&task_id=t1&agent=%20",
        ),
        (
            "/workspace/daemon/worker/done",
            "task_id=%20&dispatch_id=d1&outcome=completed",
        ),
        (
            "/workspace/daemon/worker/done",
            "task_id=t1&dispatch_id=d1&outcome=dispatched",
        ),
        (
            "/workspace/daemon/inbox/send",
            "run_id=r1&recipient=@all&body=%20",
        ),
        ("/workspace/daemon/gate/create", "run_id=r1&question=%20"),
        (
            "/workspace/daemon/worktree/card",
            "worktree_id=%20&card_state=in-progress",
        ),
        (
            "/workspace/daemon/worktree/card",
            "worktree_id=wt1&card_state=bogus",
        ),
        ("/workspace/daemon/worktree-diff", "worktree_id=%20"),
    ] {
        let form = format!("session_token={op_tok}&{fields}");
        let (st, resp) = call_once(&server, "POST", path, &form, None);
        assert_eq!(st, 200, "form {path} {fields}: {resp}");
        assert!(
            resp.contains("alert-bad"),
            "expected alert-bad for {path} {fields}: {resp}"
        );
        assert!(
            !resp.contains("Standalone mode: pass --state-dir"),
            "expected fail-fast validation before Standalone mode on {path} {fields}: {resp}"
        );
    }

    // Mint + claim KioskViewer token via single-use invite handoff.
    let (inv_st, inv_body) = call_once(
        &server,
        "POST",
        "/api/v1/workspace/invite",
        "{\"role\":\"KioskViewer\",\"ttl_secs\":60}",
        Some(op_tok),
    );
    assert_eq!(inv_st, 200, "kiosk invite body: {inv_body}");
    let inv_json: serde_json::Value = serde_json::from_str(&inv_body)
        .unwrap_or_else(|e| panic!("kiosk invite json: {e}: {inv_body}"));
    let handoff = inv_json["handoff_path"]
        .as_str()
        .unwrap_or_else(|| panic!("missing handoff_path: {inv_body}"));
    let (k_claim_st, k_claim_html) = call_once(&server, "POST", handoff, "", None);
    assert_eq!(k_claim_st, 200, "kiosk claim status: {k_claim_st}");
    let start = k_claim_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing session_token in kiosk HTML"))
        + marker.len();
    let end = k_claim_html[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated session_token in kiosk HTML"))
        + start;
    let kiosk_tok = &k_claim_html[start..end];

    // KioskViewer is forbidden (403) on every Orca mutating route.
    for (path, body) in [
        ("/api/v1/daemon/tasks", "{}"),
        ("/api/v1/daemon/tasks/update", "{}"),
        ("/api/v1/daemon/workers/start", "{}"),
        ("/api/v1/daemon/workers/done", "{}"),
        ("/api/v1/daemon/inbox/send", "{}"),
        (
            "/api/v1/daemon/inbox/check",
            "{\"run_id\":\"r1\",\"recipient\":\"@all\",\"mark_read\":true}",
        ),
        ("/api/v1/daemon/gates", "{}"),
    ] {
        let (st, resp) = call_once(&server, "POST", path, body, Some(kiosk_tok));
        assert_eq!(st, 403, "expected 403 for KioskViewer on {path}: {resp}");
    }

    // KioskViewer is forbidden (403) on every Orca mutating HTML form route.
    for (path, body) in [
        (
            "/workspace/daemon/task/create",
            &format!("session_token={kiosk_tok}&run_id=r1&title=t"),
        ),
        (
            "/workspace/daemon/worker/start",
            &format!("session_token={kiosk_tok}&run_id=r1&task_id=t1&agent=claude"),
        ),
        (
            "/workspace/daemon/worker/done",
            &format!("session_token={kiosk_tok}&task_id=t1&dispatch_id=d1&outcome=completed"),
        ),
        (
            "/workspace/daemon/inbox/send",
            &format!("session_token={kiosk_tok}&run_id=r1&recipient=@all&body=hi"),
        ),
        (
            "/workspace/daemon/gate/create",
            &format!("session_token={kiosk_tok}&run_id=r1&question=ship?"),
        ),
        (
            "/workspace/daemon/inbox/check",
            &format!("session_token={kiosk_tok}&run_id=r1&recipient=@all&mark_read=1"),
        ),
    ] {
        let (st, resp) = call_once(&server, "POST", path, body, None);
        assert_eq!(
            st, 403,
            "expected 403 for KioskViewer form POST on {path}: {resp}"
        );
    }

    // Read-only HTML form inbox check (no mark_read) is allowed for KioskViewer (200 standalone).
    let (st, resp) = call_once(
        &server,
        "POST",
        "/workspace/daemon/inbox/check",
        &format!("session_token={kiosk_tok}&run_id=r1&recipient=@all"),
        None,
    );
    assert_eq!(st, 200, "read-only kiosk HTML inbox check: {resp}");
    assert!(resp.contains("Standalone mode"));

    // Blank run_id on HTML form inbox check is rejected fail-closed with 400.
    let (st, resp) = call_once(
        &server,
        "POST",
        "/workspace/daemon/inbox/check",
        &format!("session_token={kiosk_tok}&run_id=%20%20&recipient=@all"),
        None,
    );
    assert_eq!(st, 400, "blank run_id HTML inbox check: {resp}");

    // Read-only inbox check (mark_read: false) passes role gate and hits missing state_dir (400).
    let (st, resp) = call_once(
        &server,
        "POST",
        "/api/v1/daemon/inbox/check",
        "{\"run_id\":\"r1\",\"recipient\":\"@all\",\"mark_read\":false}",
        Some(kiosk_tok),
    );
    assert_eq!(st, 400, "read-only inbox check: {resp}");

    // Workspace SSR HTML contains Orca Parity summary strip and Operator controls with zero <script tags.
    let session = WebSessionSummary {
        session_token: "tok".to_owned(),
        sas_code: "123-456".to_owned(),
        role: "Operator".to_owned(),
        expires_ns: 1_000_000_000,
        gpu_backend: "webgpu-glyph-grid".to_owned(),
        theme_family: "sharbh".to_owned(),
        theme_slug: "sharbh-dark".to_owned(),
        cvd_safe: false,
        ui_density: srx_kit::UiDensity::Normal,
        morph_profile: "f2".to_owned(),
    };
    let board = WorkspacePlanBoard::default();
    let daemon = DaemonSnapshot {
        connected: true,
        runs: vec![
            srx_proto::RunRecord {
                id: "run-1".to_owned(),
                name: "active-run".to_owned(),
                worktree_id: None,
                max_depth: 2,
                status: "active".to_owned(),
                created_ns: 1,
            },
            srx_proto::RunRecord {
                id: "run-2".to_owned(),
                name: "stopped-run".to_owned(),
                worktree_id: None,
                max_depth: 2,
                status: "stopped".to_owned(),
                created_ns: 2,
            },
        ],
        tasks: vec![
            srx_proto::TaskRecord {
                id: "t-ready-1".to_owned(),
                run_id: "run-1".to_owned(),
                title: "ready-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
                status: srx_proto::OrchTaskStatus::Ready,
                note: None,
                created_ns: 1,
                updated_ns: 1,
            },
            srx_proto::TaskRecord {
                id: "t-pending-1".to_owned(),
                run_id: "run-1".to_owned(),
                title: "pending-task".to_owned(),
                spec: String::new(),
                depends_on: vec!["t-ready-1".to_owned()],
                status: srx_proto::OrchTaskStatus::Pending,
                note: None,
                created_ns: 2,
                updated_ns: 2,
            },
        ],
        dispatches: vec![srx_proto::DispatchRecord {
            dispatch_id: "disp-parity-1".to_owned(),
            run_id: "run-1".to_owned(),
            task_id: "t-1".to_owned(),
            worktree_id: None,
            session_id: None,
            agent: "claude".to_owned(),
            depth: 0,
            status: "dispatched".to_owned(),
            summary: None,
            created_ns: 1,
            settled_ns: None,
        }],
        ..DaemonSnapshot::default()
    };
    let probe = PolicyProbeInput::default();
    let html = render_workspace_page(&WorkspaceView {
        egress: EgressTier::AirgapLocal,
        session: &session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    assert!(html.contains("Orca Parity"));
    assert!(html.contains("srx worktree create"));
    assert!(html.contains("@worktree:"));
    assert!(html.contains("srx import orca"));
    assert!(html.contains("name=\"cow_seed\""));
    assert!(html.contains("action=\"/workspace/daemon/task/create\""));
    assert!(!html.contains("<option value=\"dispatched\">"));
    assert!(html.contains("<option value=\"blocked\">"));
    assert!(html.contains("action=\"/workspace/daemon/worker/start\""));
    assert!(html.contains("action=\"/workspace/daemon/worker/done\""));
    assert!(html.contains("Workers:"));
    assert!(html.contains("Orca Workers"));
    assert!(html.contains("disp-parity-1"));
    assert!(html.contains(
        "<input type=\"hidden\" name=\"run_id\" value=\"run-2\"><input type=\"hidden\" name=\"status\" value=\"active\">"
    ));
    assert!(html.contains(
        "<input type=\"hidden\" name=\"run_id\" value=\"run-1\"><input type=\"hidden\" name=\"status\" value=\"stopped\">"
    ));
    assert!(html.contains("t-ready-1"));
    assert!(html.contains("t-pending-1"));
    assert!(html.contains(
        "<input type=\"hidden\" name=\"task_id\" value=\"t-ready-1\"><input type=\"hidden\" name=\"agent\" value=\"claude\">"
    ));
    assert!(!html.contains(
        "<input type=\"hidden\" name=\"task_id\" value=\"t-pending-1\"><input type=\"hidden\" name=\"agent\" value=\"claude\">"
    ));
    assert!(html.contains("action=\"/workspace/daemon/inbox/send\""));
    assert!(html.contains("action=\"/workspace/daemon/inbox/check\""));
    assert!(html.contains("name=\"mark_read\""));
    assert!(html.contains("action=\"/workspace/daemon/gate/create\""));
    assert!(html.contains("action=\"/workspace/orca/preview\""));
    assert!(!html.to_ascii_lowercase().contains("<script"));

    // KioskViewer SSR HTML omits mutating Orca orchestration forms.
    let kiosk_session = WebSessionSummary {
        role: "KioskViewer".to_owned(),
        ..session
    };
    let kiosk_html = render_workspace_page(&WorkspaceView {
        egress: EgressTier::AirgapLocal,
        session: &kiosk_session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/task/create\""));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/worker/start\""));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/worker/done\""));
    assert!(kiosk_html.contains("Workers:"));
    assert!(kiosk_html.contains("Orca Workers"));
    assert!(kiosk_html.contains("disp-parity-1"));
    assert!(kiosk_html.contains("t-ready-1"));
    assert!(kiosk_html.contains("t-pending-1"));
    assert!(kiosk_html.contains("run-1"));
    assert!(kiosk_html.contains("run-2"));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/run\""));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/task/update\""));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/inbox/send\""));
    assert!(kiosk_html.contains("action=\"/workspace/daemon/inbox/check\""));
    assert!(!kiosk_html.contains("name=\"mark_read\""));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/gate/create\""));
    assert!(kiosk_html.contains("action=\"/workspace/orca/preview\""));
    assert!(!kiosk_html.to_ascii_lowercase().contains("<script"));
}

#[test]
fn orca_web_passive_yaml_preview_reads_workspace_and_rejects_symlinks() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ws_dir = std::env::temp_dir().join(format!(
        "srx-web-orca-preview-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&ws_dir);
    std::fs::create_dir_all(&ws_dir).unwrap_or_else(|e| panic!("mkdir ws: {e}"));

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        workspace_dir: Some(ws_dir.clone()),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));

    // Unauthenticated preview fails closed with 401.
    let (st, _) = call_once(&server, "POST", "/workspace/orca/preview", "", None);
    assert_eq!(st, 401);

    // Mint + claim Operator token and KioskViewer token.
    let (mint_st, mint_body) = call_once(
        &server,
        "POST",
        "/api/v1/pair/mint",
        "{\"role\":\"Operator\"}",
        None,
    );
    assert_eq!(mint_st, 200, "mint body: {mint_body}");
    let mint_json: serde_json::Value =
        serde_json::from_str(&mint_body).unwrap_or_else(|e| panic!("mint json: {e}"));
    let op_handoff = mint_json["handoff_path"]
        .as_str()
        .unwrap_or_else(|| panic!("missing handoff_path: {mint_body}"));
    let (claim_st, claim_html) = call_once(&server, "POST", op_handoff, "", None);
    assert_eq!(claim_st, 200, "claim status: {claim_st}");
    let marker = "name=\"session_token\" value=\"";
    let op_start = claim_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing session_token in operator HTML"))
        + marker.len();
    let op_end = claim_html[op_start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated session_token in operator HTML"))
        + op_start;
    let op_tok = &claim_html[op_start..op_end];

    let (inv_st, inv_body) = call_once(
        &server,
        "POST",
        "/api/v1/workspace/invite",
        "{\"role\":\"KioskViewer\",\"ttl_secs\":60}",
        Some(op_tok),
    );
    assert_eq!(inv_st, 200, "kiosk invite body: {inv_body}");
    let inv_json: serde_json::Value =
        serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("kiosk invite json: {e}"));
    let handoff = inv_json["handoff_path"]
        .as_str()
        .unwrap_or_else(|| panic!("missing handoff_path: {inv_body}"));
    let (k_claim_st, k_claim_html) = call_once(&server, "POST", handoff, "", None);
    assert_eq!(k_claim_st, 200, "kiosk claim status: {k_claim_st}");
    let k_start = k_claim_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing session_token in kiosk HTML"))
        + marker.len();
    let k_end = k_claim_html[k_start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated session_token in kiosk HTML"))
        + k_start;
    let kiosk_tok = &k_claim_html[k_start..k_end];

    // Missing orca.yaml returns friendly notice with zero JS.
    let (st, html) = call_once(
        &server,
        "POST",
        "/workspace/orca/preview",
        &format!("session_token={kiosk_tok}"),
        None,
    );
    assert_eq!(st, 200, "missing preview: {html}");
    assert!(html.contains("No orca.yaml found in workspace root."));
    assert!(!html.to_ascii_lowercase().contains("<script"));

    // Valid orca.yaml renders passive preview and strips unsafe keys.
    let orca_path = ws_dir.join("orca.yaml");
    std::fs::write(
        &orca_path,
        "theme: sharbh-dark\nfont_size: 15\nhooks: echo pwned\ncommand: id\n",
    )
    .unwrap_or_else(|e| panic!("write orca.yaml: {e}"));
    let (st, html) = call_once(
        &server,
        "POST",
        "/workspace/orca/preview",
        &format!("session_token={kiosk_tok}"),
        None,
    );
    assert_eq!(st, 200, "valid preview: {html}");
    assert!(html.contains("theme=sharbh-dark"));
    assert!(html.contains("font_size=15"));
    assert!(html.contains("hooks"));
    assert!(html.contains("command"));
    assert!(html.contains("auto_run_denied=true"));
    assert!(!html.to_ascii_lowercase().contains("<script"));

    // Symlink orca.yaml is rejected on Unix.
    #[cfg(unix)]
    {
        let secret_target = ws_dir.join("secret.yaml");
        std::fs::write(&secret_target, "theme: secret-theme\n")
            .unwrap_or_else(|e| panic!("write secret: {e}"));
        std::fs::remove_file(&orca_path).unwrap_or_else(|e| panic!("rm orca.yaml: {e}"));
        std::os::unix::fs::symlink(&secret_target, &orca_path)
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        let (st, html) = call_once(
            &server,
            "POST",
            "/workspace/orca/preview",
            &format!("session_token={kiosk_tok}"),
            None,
        );
        assert_eq!(st, 200, "symlink preview: {html}");
        assert!(html.contains("Refusing symlink"), "got: {html}");
        assert!(!html.contains("secret-theme"));
    }

    let _ = std::fs::remove_dir_all(&ws_dir);
}
