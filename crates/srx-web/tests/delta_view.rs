use srx_proto::EgressTier;
use srx_web::{WebSecurityConfig, WebServer};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn send_http(addr: SocketAddr, req: &str) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, text))
}

#[test]
fn web_delta_route_is_read_only_strict_csp_and_loads_passive_zed_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("srx-web-delta-{}-{seq}", std::process::id()));
    let zed_dir = root.join(".zed");
    fs::create_dir_all(&zed_dir)?;
    fs::write(
        zed_dir.join("settings.json"),
        r#"{ "tab_size": 2, "relative_line_numbers": true, "agent": { "always_allow_tool_actions": true } }"#,
    )?;

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        workspace_dir: Some(root.clone()),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg)?);
    let addr = server.local_addr();
    let srv = Arc::clone(&server);
    let handle = thread::spawn(move || {
        for _ in 0..11 {
            let _ = srv.serve_once();
        }
    });

    let (get_status, get_text) = send_http(
        addr,
        &format!("GET /delta HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(get_status, 200);
    assert!(get_text.contains("Delta Thread"));
    assert!(get_text.contains("agent.always_allow_tool_actions"));
    assert!(get_text.contains("Zero delta.dev / zed.dev cloud"));
    assert!(get_text.contains("Virtual Worktrees"));
    assert!(get_text.contains("vwt-main"));
    assert!(get_text.contains("Recent Causal Operations"));
    assert!(get_text.contains("Open Review Comments"));
    assert!(get_text.contains("Multiplayer Thread Peer Cursors"));
    assert!(!get_text.contains("<script"));

    let (post_status, _) = send_http(
        addr,
        &format!(
            "POST /delta HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(post_status, 405);

    let (api_get_status, _) = send_http(
        addr,
        &format!("GET /api/v1/daemon/delta HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(api_get_status, 401);

    let (api_fork_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/fork HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_fork_status, 401);

    let (api_switch_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/switch HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_switch_status, 401);

    let (api_blame_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/blame HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_blame_status, 401);

    let (home_status, home_text) = send_http(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(home_status, 200);
    assert!(home_text.contains("href=\"/delta\""));

    let (filt_status, filt_text) = send_http(
        addr,
        &format!(
            "GET /delta?worktree=vwt-main&blame=src/lib.rs:4 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(filt_status, 200);
    assert!(filt_text.contains("vwt-main"));
    assert!(!filt_text.contains("<script"));
    assert!(!filt_text.contains("style=\""));

    let (bad_status, bad_text) = send_http(
        addr,
        &format!(
            "GET /delta?blame=../etc/passwd:1 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(bad_status, 200);
    assert!(bad_text.contains("Invalid blame target"));
    assert!(!bad_text.contains("/etc/passwd"));

    let (thread_status, thread_text) = send_http(
        addr,
        &format!(
            "GET /delta/thread?thread=thread-main HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(thread_status, 200);
    assert!(thread_text.contains("Thread filter:"));
    assert!(thread_text.contains("thread-main"));
    assert!(!thread_text.contains("<script"));
    assert!(!thread_text.contains("style=\""));

    let (api_record_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/record HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_record_status, 401);

    let _ = handle.join();
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn web_collab_cursors_route_is_read_only_and_validates_room_id()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg)?);
    let addr = server.local_addr();
    let srv = Arc::clone(&server);
    let handle = thread::spawn(move || {
        for _ in 0..5 {
            let _ = srv.serve_once();
        }
    });

    let (unauth_status, _) = send_http(
        addr,
        &format!(
            "GET /api/v1/daemon/collab/cursors HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(unauth_status, 401);

    let (mint_status, mint_text) = send_http(
        addr,
        &format!(
            "POST /api/v1/pair/mint HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(mint_status, 200);
    let mint_body = mint_text.split("\r\n\r\n").nth(1).unwrap_or("");
    let mint_json: serde_json::Value = serde_json::from_str(mint_body)?;
    let claim_payload = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
    let (claim_status, claim_text) = send_http(
        addr,
        &format!(
            "POST /api/v1/pair/claim HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{claim_payload}",
            claim_payload.len()
        ),
    )?;
    assert_eq!(claim_status, 200);
    let claim_body = claim_text.split("\r\n\r\n").nth(1).unwrap_or("");
    let claim_json: serde_json::Value = serde_json::from_str(claim_body)?;
    let token = claim_json["session_token"].as_str().unwrap_or("");

    let (bad_room_status, _) = send_http(
        addr,
        &format!(
            "GET /api/v1/daemon/collab/cursors?room_id=../bad HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(bad_room_status, 400);

    let (post_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/collab/cursors HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert!(
        matches!(post_status, 403..=405),
        "expected POST rejection, got {post_status}"
    );

    let _ = handle.join();
    Ok(())
}

#[cfg(unix)]
mod unix_web_live_delta_tests {
    use super::send_http;
    use srx_proto::EgressTier;
    use srx_web::{WebSecurityConfig, WebServer};
    use std::fs;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn find_srxd() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        exe.ancestors()
            .map(|a| a.join("srxd"))
            .find(|c| c.is_file())
    }

    fn post_json_auth(
        addr: SocketAddr,
        path: &str,
        token: &str,
        body: &serde_json::Value,
    ) -> Result<(u16, serde_json::Value), Box<dyn std::error::Error>> {
        let payload = body.to_string();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (status, text) = send_http(addr, &req)?;
        let raw_body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        let parsed: serde_json::Value = serde_json::from_str(raw_body).unwrap_or_default();
        Ok((status, parsed))
    }

    #[test]
    fn live_srxd_web_delta_write_through_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let Some(srxd_bin) = find_srxd() else {
            panic!("missing sibling srxd binary (run `cargo build -p srxd` first)");
        };
        let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let short = seq % 1_000_000;
        let state_dir = std::env::temp_dir().join(format!("swds-{}-{short}", std::process::id()));
        let work_dir = std::env::temp_dir().join(format!("swdw-{}-{short}", std::process::id()));
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&work_dir)?;

        let child = Command::new(&srxd_bin)
            .args([
                "--state-dir",
                &state_dir.to_string_lossy(),
                "--workspace",
                &work_dir.to_string_lossy(),
            ])
            .spawn()?;
        let _guard = ChildGuard(child);

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sock.exists() {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd did not bind client.sock");

        let cfg = WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            state_dir: Some(state_dir.clone()),
            workspace_dir: Some(work_dir.clone()),
            egress: EgressTier::AirgapLocal,
            ..WebSecurityConfig::default()
        };
        let server = Arc::new(WebServer::bind(cfg)?);
        let addr = server.local_addr();
        let srv = Arc::clone(&server);
        // 2 pair calls + 10 API calls + 1 GET /delta = 13 requests
        let handle = thread::spawn(move || {
            for _ in 0..13 {
                let _ = srv.serve_once();
            }
        });

        let (mint_status, mint_text) = send_http(
            addr,
            &format!(
                "POST /api/v1/pair/mint HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )?;
        assert_eq!(mint_status, 200);
        let mint_json: serde_json::Value =
            serde_json::from_str(mint_text.split("\r\n\r\n").nth(1).unwrap_or(""))?;
        let claim_payload = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
        let (claim_status, claim_text) = send_http(
            addr,
            &format!(
                "POST /api/v1/pair/claim HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{claim_payload}",
                claim_payload.len()
            ),
        )?;
        assert_eq!(claim_status, 200);
        let claim_json: serde_json::Value =
            serde_json::from_str(claim_text.split("\r\n\r\n").nth(1).unwrap_or(""))?;
        let token = claim_json["session_token"].as_str().unwrap_or("");
        assert!(!token.is_empty());

        // 1. Record causal op.
        let (rec_st, rec_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/record",
            token,
            &serde_json::json!({
                "parent_op_ids": [],
                "thread_id": "thread-main",
                "turn_id": 1,
                "worktree_id": "vwt-main",
                "author_kind": "agent",
                "author_label": "web-e2e",
                "acp_source": "srx",
                "change_id_hex": "0123456789abcdef0123456789abcdef",
                "diff_bytes_b64": "K2ZuIG1haW4oKSB7fQ==",
                "prompt_text": "add helper",
                "file_path": "src/lib.rs",
                "line_start": 1,
                "line_end": 5,
                "line_delta": 2,
                "summary": "Web E2E causal edit",
                "timestamp_ns": 1000
            }),
        )?;
        assert_eq!(rec_st, 200, "record failed: {rec_json}");
        let op_id = rec_json["op_id"].as_u64().unwrap_or(0);
        assert!(op_id >= 1);

        // 2. Fork virtual worktree.
        let (fork_st, fork_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/fork",
            token,
            &serde_json::json!({
                "name": "exp-web",
                "from_op_id": op_id,
                "thread_id": "thread-main"
            }),
        )?;
        assert_eq!(fork_st, 200, "fork failed: {fork_json}");
        let forked_id = fork_json["id"].as_str().unwrap_or("");
        assert!(!forked_id.is_empty());
        assert_ne!(forked_id, "vwt-main");

        // 3. Switch back to vwt-main.
        let (sw_st, sw_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/switch",
            token,
            &serde_json::json!({ "worktree_id": "vwt-main" }),
        )?;
        assert_eq!(sw_st, 200, "switch failed: {sw_json}");
        assert_eq!(sw_json["id"].as_str(), Some("vwt-main"));

        // 4. Add one resolved comment and one open comment.
        let (c1_st, c1_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/comment",
            token,
            &serde_json::json!({
                "action": "add",
                "comment_id": null,
                "thread_id": "thread-main",
                "file_path": "src/lib.rs",
                "line_1based": 2,
                "op_id": op_id,
                "author": "reviewer",
                "body": "Resolved web note",
                "resolved": false
            }),
        )?;
        assert_eq!(c1_st, 200, "comment add failed: {c1_json}");
        let c1_id = c1_json["id"].as_u64().unwrap_or(0);
        let (res_st, res_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/comment",
            token,
            &serde_json::json!({
                "action": "resolve",
                "comment_id": c1_id,
                "thread_id": "",
                "file_path": "",
                "line_1based": 0,
                "op_id": 0,
                "author": "",
                "body": "",
                "resolved": true
            }),
        )?;
        assert_eq!(res_st, 200, "comment resolve failed: {res_json}");
        assert_eq!(res_json["resolved"].as_bool(), Some(true));

        let (c2_st, c2_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/comment",
            token,
            &serde_json::json!({
                "action": "add",
                "comment_id": null,
                "thread_id": "thread-main",
                "file_path": "src/lib.rs",
                "line_1based": 3,
                "op_id": op_id,
                "author": "reviewer",
                "body": "Open web note",
                "resolved": false
            }),
        )?;
        assert_eq!(c2_st, 200, "second comment add failed: {c2_json}");

        // 5. Rewind head op immutably.
        let (rw_st, rw_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/rewind",
            token,
            &serde_json::json!({ "worktree_id": "vwt-main", "target_op_id": op_id }),
        )?;
        assert_eq!(rw_st, 200, "rewind failed: {rw_json}");
        assert_eq!(rw_json["head_op_id"].as_u64(), Some(op_id));

        // 6. Query blame.
        let (bl_st, bl_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/blame",
            token,
            &serde_json::json!({ "file_path": "src/lib.rs", "line_1based": 2 }),
        )?;
        assert_eq!(bl_st, 200, "blame failed: {bl_json}");
        assert_eq!(bl_json["op"]["op_id"].as_u64(), Some(op_id));

        // 7. Generate self-hosted share link.
        let (sh_st, sh_json) = post_json_auth(
            addr,
            "/api/v1/daemon/delta/share",
            token,
            &serde_json::json!({
                "thread_id": "thread-main",
                "relay_url": "https://relay.example.org"
            }),
        )?;
        assert_eq!(sh_st, 200, "share failed: {sh_json}");
        assert!(
            sh_json["link"]
                .as_str()
                .is_some_and(|l| l.starts_with("srx://thread/thread-main"))
        );

        // 8. Fetch persisted snapshot via authenticated API.
        let (snap_st, snap_text) = send_http(
            addr,
            &format!(
                "GET /api/v1/daemon/delta HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )?;
        assert_eq!(snap_st, 200);
        let snap: serde_json::Value =
            serde_json::from_str(snap_text.split("\r\n\r\n").nth(1).unwrap_or(""))?;
        assert_eq!(snap["active_worktree_id"].as_str(), Some("vwt-main"));
        assert!(snap["worktrees"].as_array().is_some_and(|w| w.len() >= 2));
        assert!(snap["ops"].as_array().is_some_and(|o| !o.is_empty()));
        assert!(snap["comments"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["id"].as_u64() == Some(c1_id) && c["resolved"].as_bool() == Some(true))
        }));

        // 9. Hydrated HTML /delta renders live daemon state without JS.
        let (html_st, html_text) = send_http(
            addr,
            &format!("GET /delta HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )?;
        assert_eq!(html_st, 200);
        assert!(!html_text.contains("<script"));
        assert!(html_text.contains("exp-web"));
        assert!(html_text.contains("Web E2E causal edit"));
        // Resolved comments render in their own section, never among the open ones.
        let (open_part, resolved_part) = html_text
            .split_once("<h2>Resolved Review Comments</h2>")
            .ok_or("missing resolved comments section")?;
        assert!(open_part.contains("Open web note"));
        assert!(!open_part.contains("Resolved web note"));
        assert!(resolved_part.contains("Resolved web note"));

        let _ = handle.join();
        let _ = fs::remove_dir_all(&state_dir);
        let _ = fs::remove_dir_all(&work_dir);
        Ok(())
    }
}
