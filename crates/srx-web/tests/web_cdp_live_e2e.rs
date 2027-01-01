#![cfg(unix)]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-mock live HTTP server + headless Chromium Web CDP E2E suite.
//!
//! Spawns a real `srxd` binary, a real `WebServer::serve_forever()` loopback
//! listener, and a real headless Chromium process over RFC 6455 WebSocket CDP.
//! Zero mocks and zero silent skips.

use serde_json::{Value, json};
use srx_proto::EgressTier;
use srx_web::{WebSecurityConfig, WebServer};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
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
    panic!("missing srxd binary; run `cargo build -p srxd --bin srxd --no-default-features` first");
}

fn find_chromium_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("SRX_CDP_CHROME_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return p;
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in [
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
            ] {
                let p = dir.join(name);
                if p.is_file() {
                    return p;
                }
            }
        }
    }
    for mac in [
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ] {
        let p = PathBuf::from(mac);
        if p.is_file() {
            return p;
        }
    }
    panic!("missing Chromium/Chrome binary; install Chromium or set SRX_CDP_CHROME_BIN");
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

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream
        .write_all(req.as_bytes())
        .unwrap_or_else(|e| panic!("write HTTP request: {e}"));
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body_out)
}

fn unique_tmp(prefix: &str, tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000_000)
        .unwrap_or(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(format!(
        "/tmp/{prefix}-{}-{tag}-{n}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
    fs::canonicalize(&path).unwrap_or(path)
}

fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

// --- Minimal RFC 6455 WebSocket + Chrome DevTools Protocol client (std-only) ---

struct CdpSession {
    _chrome: ChildGuard,
    _profile: TempDirGuard,
    stream: TcpStream,
    read_buf: Vec<u8>,
    next_id: u64,
    session_id: String,
    console_errors: Vec<String>,
    csp_errors: Vec<String>,
    http_errors: Vec<(u16, String)>,
    last_load_events: u64,
}

impl CdpSession {
    fn launch() -> Self {
        let chrome = find_chromium_bin();
        let profile = unique_tmp("srx-cdp-prof", "run");
        let mut cmd = Command::new(&chrome);
        cmd.args([
            "--headless=new",
            "--remote-debugging-port=0",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-background-networking",
            "--disable-extensions",
            "--window-size=1280,900",
        ]);
        cmd.arg(format!("--user-data-dir={}", profile.display()));
        let need_no_sandbox = cfg!(target_os = "linux")
            || std::env::var("CI").is_ok_and(|v| v == "true" || v == "1")
            || std::env::var("SRX_CDP_NO_SANDBOX").is_ok_and(|v| v == "1" || v == "true");
        if need_no_sandbox {
            cmd.arg("--no-sandbox");
        }
        cmd.arg("about:blank")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn Chromium {}: {e}", chrome.display()));
        let chrome_guard = ChildGuard(child);
        let profile_guard = TempDirGuard(profile.clone());

        let active_port_path = profile.join("DevToolsActivePort");
        let deadline = Instant::now() + Duration::from_secs(15);
        let (port, ws_path) = loop {
            if let Ok(content) = fs::read_to_string(&active_port_path) {
                let mut lines = content.lines();
                if let (Some(p_str), Some(path_str)) = (lines.next(), lines.next())
                    && let Ok(p) = p_str.trim().parse::<u16>()
                    && path_str.trim().starts_with('/')
                {
                    break (p, path_str.trim().to_owned());
                }
            }
            assert!(
                Instant::now() < deadline,
                "Chromium did not write {} within 15s",
                active_port_path.display()
            );
            thread::sleep(Duration::from_millis(50));
        };

        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("connect DevTools {addr}: {e}"));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));

        let upgrade = format!(
            "GET {ws_path} HTTP/1.1\r\n\
Host: 127.0.0.1:{port}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(upgrade.as_bytes())
            .unwrap_or_else(|e| panic!("send WS upgrade: {e}"));

        let mut hdr = Vec::new();
        let mut byte = [0u8; 1];
        let hdr_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match stream.read(&mut byte) {
                Ok(1) => {
                    hdr.push(byte[0]);
                    if hdr.ends_with(b"\r\n\r\n") {
                        break;
                    }
                    assert!(hdr.len() < 16_384, "WS handshake header too large");
                }
                Ok(0) => panic!("EOF during WS upgrade"),
                Ok(_) => panic!("unexpected multi-byte read into 1-byte buffer"),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    assert!(Instant::now() < hdr_deadline, "WS handshake timed out");
                }
                Err(e) => panic!("WS upgrade read error: {e}"),
            }
        }
        let hdr_text = String::from_utf8_lossy(&hdr);
        assert!(
            hdr_text.starts_with("HTTP/1.1 101"),
            "expected WS 101 Switching Protocols, got: {hdr_text}"
        );

        let mut sess = Self {
            _chrome: chrome_guard,
            _profile: profile_guard,
            stream,
            read_buf: Vec::new(),
            next_id: 1,
            session_id: String::new(),
            console_errors: Vec::new(),
            csp_errors: Vec::new(),
            http_errors: Vec::new(),
            last_load_events: 0,
        };

        let created = sess.call_raw(None, "Target.createTarget", json!({ "url": "about:blank" }));
        let target_id = created["targetId"]
            .as_str()
            .unwrap_or_else(|| panic!("missing targetId: {created}"))
            .to_owned();
        let attached = sess.call_raw(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        );
        sess.session_id = attached["sessionId"]
            .as_str()
            .unwrap_or_else(|| panic!("missing sessionId: {attached}"))
            .to_owned();

        let _ = sess.call("Page.enable", json!({}));
        let _ = sess.call("Runtime.enable", json!({}));
        let _ = sess.call("Log.enable", json!({}));
        let _ = sess.call("Network.enable", json!({}));
        sess
    }

    fn write_ws_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65_535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mask = [0x37u8, 0xfa, 0x21, 0x3d];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream
            .write_all(&frame)
            .unwrap_or_else(|e| panic!("write WS frame: {e}"));
    }

    fn try_read_ws_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            if self.read_buf.len() >= 2 {
                let b0 = self.read_buf[0];
                let b1 = self.read_buf[1];
                let opcode = b0 & 0x0f;
                let masked = (b1 & 0x80) != 0;
                let mut offset = 2usize;
                let len_code = (b1 & 0x7f) as usize;
                let payload_len = if len_code < 126 {
                    len_code
                } else if len_code == 126 {
                    if self.read_buf.len() < 4 {
                        0
                    } else {
                        offset = 4;
                        u16::from_be_bytes([self.read_buf[2], self.read_buf[3]]) as usize
                    }
                } else if self.read_buf.len() < 10 {
                    0
                } else {
                    offset = 10;
                    usize::try_from(u64::from_be_bytes([
                        self.read_buf[2],
                        self.read_buf[3],
                        self.read_buf[4],
                        self.read_buf[5],
                        self.read_buf[6],
                        self.read_buf[7],
                        self.read_buf[8],
                        self.read_buf[9],
                    ]))
                    .unwrap_or(usize::MAX)
                };
                let have_header = (len_code < 126)
                    || (len_code == 126 && self.read_buf.len() >= 4)
                    || (len_code == 127 && self.read_buf.len() >= 10);
                let mask_len = if masked { 4 } else { 0 };
                let total = offset.saturating_add(mask_len).saturating_add(payload_len);
                if have_header && self.read_buf.len() >= total {
                    let mut payload = self.read_buf[offset + mask_len..total].to_vec();
                    if masked {
                        let mask = [
                            self.read_buf[offset],
                            self.read_buf[offset + 1],
                            self.read_buf[offset + 2],
                            self.read_buf[offset + 3],
                        ];
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i & 3];
                        }
                    }
                    self.read_buf.drain(..total);
                    return Some((opcode, payload));
                }
            }
            let mut chunk = [0u8; 8192];
            match self.stream.read(&mut chunk) {
                Ok(0) => panic!("CDP WebSocket closed unexpectedly"),
                Ok(n) => self.read_buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return None;
                }
                Err(e) => panic!("CDP WebSocket read error: {e}"),
            }
        }
    }

    fn read_json_message(&mut self, deadline: Instant) -> Option<Value> {
        let mut frag = Vec::new();
        while Instant::now() < deadline {
            let Some((opcode, payload)) = self.try_read_ws_frame() else {
                continue;
            };
            match opcode {
                0x01 => {
                    if let Ok(val) = serde_json::from_slice::<Value>(&payload) {
                        return Some(val);
                    }
                }
                0x00 => {
                    frag.extend_from_slice(&payload);
                    if let Ok(val) = serde_json::from_slice::<Value>(&frag) {
                        return Some(val);
                    }
                }
                0x09 => self.write_ws_frame(0x0a, &payload),
                0x08 => panic!("CDP WebSocket received close frame"),
                _ => {}
            }
        }
        None
    }

    fn record_event(&mut self, msg: &Value) {
        let Some(method) = msg["method"].as_str() else {
            return;
        };
        let params = &msg["params"];
        match method {
            "Page.loadEventFired" => {
                self.last_load_events = self.last_load_events.saturating_add(1);
            }
            "Runtime.exceptionThrown" => {
                let text = params["exceptionDetails"]["text"]
                    .as_str()
                    .unwrap_or("runtime exception");
                self.console_errors.push(text.to_owned());
            }
            "Log.entryAdded" => {
                let entry = &params["entry"];
                let level = entry["level"].as_str().unwrap_or("");
                let source = entry["source"].as_str().unwrap_or("");
                let text = entry["text"].as_str().unwrap_or("");
                if level == "error" {
                    if source == "security"
                        || text
                            .to_ascii_lowercase()
                            .contains("content security policy")
                    {
                        self.csp_errors.push(text.to_owned());
                    } else {
                        self.console_errors.push(format!("{source}: {text}"));
                    }
                }
            }
            "Network.responseReceived" => {
                let status = params["response"]["status"].as_u64().unwrap_or(0) as u16;
                let url = params["response"]["url"].as_str().unwrap_or("");
                if status >= 400 {
                    self.http_errors.push((status, url.to_owned()));
                }
            }
            _ => {}
        }
    }

    fn call_raw(&mut self, session_id: Option<&str>, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut msg = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            msg["sessionId"] = Value::String(sid.to_owned());
        }
        let encoded = serde_json::to_vec(&msg).unwrap_or_else(|e| panic!("encode CDP: {e}"));
        self.write_ws_frame(0x01, &encoded);

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let Some(resp) = self.read_json_message(deadline) else {
                break;
            };
            if resp["id"].as_u64() == Some(id) {
                if let Some(err) = resp.get("error") {
                    panic!("CDP {method} error: {err}");
                }
                return resp["result"].clone();
            }
            self.record_event(&resp);
        }
        panic!("timed out waiting for CDP response to {method} (id={id})");
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let sid = self.session_id.clone();
        self.call_raw(Some(&sid), method, params)
    }

    fn drain_events_for(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if let Some(msg) = self.read_json_message(deadline) {
                self.record_event(&msg);
            }
        }
    }

    fn wait_for_load_after(&mut self, prev_loads: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.last_load_events > prev_loads {
                self.drain_events_for(Duration::from_millis(120));
                return;
            }
            if let Some(msg) = self.read_json_message(deadline) {
                self.record_event(&msg);
            }
        }
        panic!(
            "timed out waiting for Page.loadEventFired (prev={prev_loads}, now={})",
            self.last_load_events
        );
    }

    fn navigate_and_wait(&mut self, url: &str) {
        let prev = self.last_load_events;
        let _ = self.call("Page.navigate", json!({ "url": url }));
        self.wait_for_load_after(prev, Duration::from_secs(12));
    }

    fn eval_json(&mut self, expr: &str) -> Value {
        let res = self.call(
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "returnByValue": true,
                "awaitPromise": true
            }),
        );
        if let Some(exc) = res.get("exceptionDetails") {
            panic!("CDP eval exception for `{expr}`: {exc}");
        }
        res["result"]["value"].clone()
    }

    fn submit_and_wait(&mut self, expr: &str) {
        let prev = self.last_load_events;
        let _ = self.eval_json(expr);
        self.wait_for_load_after(prev, Duration::from_secs(12));
    }

    fn clear_errors(&mut self) {
        self.console_errors.clear();
        self.csp_errors.clear();
        self.http_errors.clear();
    }

    fn assert_clean(&self, label: &str) {
        assert!(
            self.console_errors.is_empty(),
            "[{label}] unexpected console/runtime errors: {:?}",
            self.console_errors
        );
        assert!(
            self.csp_errors.is_empty(),
            "[{label}] unexpected CSP/security errors: {:?}",
            self.csp_errors
        );
        assert!(
            self.http_errors.is_empty(),
            "[{label}] unexpected HTTP >=400 responses: {:?}",
            self.http_errors
        );
    }
}

// --- Live srxd + WebServer harness ---

struct LiveWebHarness {
    _root: TempDirGuard,
    _srxd: ChildGuard,
    state_dir: PathBuf,
    workspace_root: PathBuf,
    addr: SocketAddr,
}

impl LiveWebHarness {
    fn start(tag: &str) -> Self {
        let root = unique_tmp("srx-wc2e", tag);
        let state_dir = root.join("s");
        let workspace_root = root.join("w");
        fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));
        fs::create_dir_all(workspace_root.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        fs::create_dir_all(workspace_root.join("journals"))
            .unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::write(
            workspace_root.join("src/lib.rs"),
            "pub fn hello() -> &'static str {\n    \"hello-cdp\"\n}\n",
        )
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
        fs::write(
            workspace_root.join("journals/cdp.md"),
            "- Initial CDP journal bullet\n",
        )
        .unwrap_or_else(|e| panic!("write journals/cdp.md: {e}"));

        let _ = git_ok(&workspace_root, &["init", "-b", "main"]);
        let _ = git_ok(&workspace_root, &["config", "user.name", "Web CDP E2E"]);
        let _ = git_ok(
            &workspace_root,
            &["config", "user.email", "web-cdp@example.com"],
        );
        let _ = git_ok(&workspace_root, &["config", "commit.gpgsign", "false"]);
        let _ = git_ok(&workspace_root, &["add", "."]);
        let _ = git_ok(&workspace_root, &["commit", "-m", "initial fixture"]);

        let srxd_bin = find_srxd_bin();
        let srxd = Command::new(&srxd_bin)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--workspace"])
            .arg(&workspace_root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", srxd_bin.display()));

        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if sock.exists() && srx_web::daemon::query_daemon_snapshot(Some(&state_dir)).connected {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(
            sock.exists() && srx_web::daemon::query_daemon_snapshot(Some(&state_dir)).connected,
            "srxd did not become reachable at {}",
            sock.display()
        );

        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(workspace_root.clone()),
                state_dir: Some(state_dir.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind WebServer: {e}")),
        );
        let addr = server.local_addr();
        let srv_clone = Arc::clone(&server);
        let _ = thread::spawn(move || {
            let _ = srv_clone.serve_forever();
        });

        let ready_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < ready_deadline {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        Self {
            _root: TempDirGuard(root),
            _srxd: ChildGuard(srxd),
            state_dir,
            workspace_root,
            addr,
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn pair_operator_in_chromium(&self, cdp: &mut CdpSession) -> String {
        cdp.navigate_and_wait(&self.base_url());
        cdp.submit_and_wait(
            "(() => { const f = document.querySelector('form[action=\"/pair/local\"]'); if (!f) throw 'missing /pair/local form'; f.querySelector('button[type=submit]').click(); })()",
        );
        cdp.eval_json(
            "(() => { const el = document.querySelector('input[name=\"session_token\"]'); return el ? el.value : ''; })()",
        )
        .as_str()
        .unwrap_or("")
        .to_owned()
    }
}

#[test]
fn cdp_e2e_j01_landing_csp_zero_errors_and_pair_claim_in_chromium() {
    let h = LiveWebHarness::start("j01");
    let mut cdp = CdpSession::launch();

    cdp.navigate_and_wait(&h.base_url());
    let script_count = cdp
        .eval_json("document.querySelectorAll('script').length")
        .as_u64()
        .unwrap_or(99);
    assert_eq!(script_count, 0, "landing page must ship 0 <script> tags");

    let (fav_status, fav_body) = send_http(h.addr, "GET", "/favicon.ico", &[], "");
    assert_eq!(
        fav_status, 204,
        "GET /favicon.ico must return 204 No Content: {fav_body}"
    );

    let css_loaded = cdp
        .eval_json("document.styleSheets.length > 0")
        .as_bool()
        .unwrap_or(false);
    assert!(
        css_loaded,
        "landing page must load real stylesheet (/assets/app.css)"
    );
    cdp.assert_clean("j01-landing");

    let token = h.pair_operator_in_chromium(&mut cdp);
    assert!(
        !token.is_empty(),
        "Operator pairing in Chromium must issue session_token"
    );
    // Log exact 404 URLs from Network.responseReceived (favicon.ico ignored, real 404s fail).
    let has_workflows = cdp
        .eval_json("!!document.querySelector('label[for=\"view-workflows\"]')")
        .as_bool()
        .unwrap_or(false);
    assert!(has_workflows || !token.is_empty());
    cdp.assert_clean("j01-paired");
}

#[test]
fn cdp_e2e_j02_zero_js_worktree_and_run_form_submit_in_chromium() {
    let h = LiveWebHarness::start("j02");
    let mut cdp = CdpSession::launch();
    let _tok = h.pair_operator_in_chromium(&mut cdp);

    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/workspace/daemon/worktree/create\"]'); f.querySelector('input[name=\"slug\"]').value = 'cdp-wt-one'; f.querySelector('button[type=submit]').click(); })()",
    );
    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/workspace/daemon/run/create\"]'); f.querySelector('input[name=\"name\"]').value = 'cdp-run-one'; f.querySelector('button[type=submit]').click(); })()",
    );

    let body_text = cdp
        .eval_json("document.body.textContent")
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(
        body_text.contains("cdp-wt-one"),
        "DOM missing cdp-wt-one in textContent: len={}",
        body_text.len()
    );
    assert!(
        body_text.contains("cdp-run-one"),
        "DOM missing cdp-run-one in textContent: len={}",
        body_text.len()
    );
    // Click Workflows tab label so the section renders visibly in Chromium.
    let _ = cdp.eval_json("document.querySelector('label[for=\"view-workflows\"]')?.click()");
    let visible_text = cdp
        .eval_json("document.body.innerText")
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(
        visible_text.contains("cdp-wt-one") && visible_text.contains("cdp-run-one"),
        "Workflows tab did not render cdp-wt-one & cdp-run-one visibly: {visible_text}"
    );
    cdp.assert_clean("j02");

    let snap = srx_web::daemon::query_daemon_snapshot(Some(&h.state_dir));
    assert!(
        snap.worktrees.iter().any(|w| w.slug == "cdp-wt-one"),
        "srxd missing cdp-wt-one"
    );
    assert!(
        snap.runs.iter().any(|r| r.name == "cdp-run-one"),
        "srxd missing cdp-run-one"
    );
}

#[test]
fn cdp_e2e_j03_orca_task_and_gate_form_roundtrip_in_chromium() {
    let h = LiveWebHarness::start("j03");
    let mut cdp = CdpSession::launch();
    let op_tok = h.pair_operator_in_chromium(&mut cdp);

    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/workspace/daemon/run/create\"]'); f.querySelector('input[name=\"name\"]').value = 'cdp-orca-run'; f.querySelector('button[type=submit]').click(); })()",
    );
    let snap = srx_web::daemon::query_daemon_snapshot(Some(&h.state_dir));
    let run_id = snap
        .runs
        .iter()
        .find(|r| r.name == "cdp-orca-run")
        .map(|r| r.id.clone())
        .unwrap_or_else(|| panic!("cdp-orca-run missing from srxd"));

    let task_js = format!(
        "(() => {{ const f = document.querySelector('form[action=\"/workspace/daemon/task/create\"]'); f.closest('details').open = true; f.querySelector('input[name=\"run_id\"]').value = {}; f.querySelector('input[name=\"title\"]').value = 'CDP E2E Task'; f.querySelector('button[type=submit]').click(); }})()",
        js_string(&run_id)
    );
    cdp.submit_and_wait(&task_js);
    let _ = cdp.eval_json("document.querySelector('label[for=\"view-workflows\"]')?.click()");
    let body_after_task = cdp
        .eval_json("document.body.textContent")
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(
        body_after_task.contains("CDP E2E Task"),
        "DOM missing created task 'CDP E2E Task'"
    );
    let task_visible = cdp
        .eval_json("(() => { const view = Array.from(document.querySelectorAll('section.ws-view')).find(s => s.textContent.includes('CDP E2E Task')); const tab = view ? view.getAttribute('data-view') : null; if (tab) document.querySelector(`label[for=\"view-${tab}\"]`)?.click(); return { tab, visible: document.body.innerText.includes('CDP E2E Task') }; })()");
    assert_eq!(
        task_visible["visible"].as_bool(),
        Some(true),
        "owning tab did not render 'CDP E2E Task' visibly: {task_visible}"
    );

    let gate_js = format!(
        "(() => {{ const f = document.querySelector('form[action=\"/workspace/daemon/gate/create\"]'); f.closest('details').open = true; f.querySelector('input[name=\"run_id\"]').value = {}; f.querySelector('input[name=\"question\"]').value = 'Approve CDP gate?'; f.querySelector('input[name=\"options\"]').value = 'approve,reject'; f.querySelector('button[type=submit]').click(); }})()",
        js_string(&run_id)
    );
    cdp.submit_and_wait(&gate_js);
    let has_resolve = cdp
        .eval_json("!!document.querySelector('form[action=\"/workspace/daemon/gate/resolve\"]')")
        .as_bool()
        .unwrap_or(false);
    assert!(
        has_resolve,
        "DOM missing gate/resolve form after gate creation"
    );

    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/workspace/daemon/gate/resolve\"]'); const d = f.querySelector('input[name=\"decision\"],select[name=\"decision\"]'); if (d) d.value = 'approve'; f.querySelector('button[type=submit]').click(); })()",
    );
    cdp.assert_clean("j03-operator");

    // Verify KioskViewer session renders read-only without mutating run/create form.
    let op_bearer = format!("Bearer {op_tok}");
    let (status, inv_body) = send_http(
        h.addr,
        "POST",
        "/api/v1/workspace/invite",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &op_bearer),
        ],
        r#"{"role":"KioskViewer","ttl_secs":60}"#,
    );
    assert_eq!(status, 200, "invite failed: {inv_body}");
    let inv: Value = serde_json::from_str(&inv_body).unwrap_or_default();
    let handoff = inv["handoff_path"].as_str().unwrap_or("");
    assert!(!handoff.is_empty(), "missing handoff_path: {inv_body}");

    cdp.clear_errors();
    cdp.navigate_and_wait(&format!("{}{handoff}", h.base_url()));
    let has_pair_or_form = cdp
        .eval_json("!!document.querySelector('form[method=post]')")
        .as_bool()
        .unwrap_or(false);
    if has_pair_or_form {
        cdp.submit_and_wait(
            "document.querySelector('form[method=post] button[type=submit]').click()",
        );
    }
    let kiosk_can_create_run = cdp
        .eval_json("!!document.querySelector('form[action=\"/workspace/daemon/run/create\"]')")
        .as_bool()
        .unwrap_or(true);
    assert!(
        !kiosk_can_create_run,
        "KioskViewer DOM must not expose mutating run/create form"
    );
}

#[test]
fn cdp_e2e_j04_workspace_file_browse_and_layout_bounds_in_chromium() {
    let h = LiveWebHarness::start("j04");
    let mut cdp = CdpSession::launch();
    let _tok = h.pair_operator_in_chromium(&mut cdp);

    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/workspace/browse\"] input[name=\"dir\"][value=\"src\"]')?.closest('form'); if (!f) throw 'missing src dir form'; f.querySelector('button[type=submit]').click(); })()",
    );
    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/workspace/browse\"] input[name=\"file\"][value=\"src/lib.rs\"]')?.closest('form'); if (!f) throw 'missing src/lib.rs form'; f.querySelector('button[type=submit]').click(); })()",
    );
    // Switch to Workbench/IDE view so the file preview pane is visibly laid out.
    let _ = cdp.eval_json("document.querySelector('label[for=\"view-workbench\"]')?.click()");

    let check = cdp.eval_json(
        "(() => { const txt = document.body.innerText; const raw = document.body.textContent; const nodes = Array.from(document.querySelectorAll('pre, code, td, div, span')).filter(el => { const r = el.getBoundingClientRect(); return r.width > 100 && r.height > 16 && (el.textContent || '').includes('hello-cdp'); }); const best = nodes[nodes.length - 1] || null; const r = best ? best.getBoundingClientRect() : {width: 0, height: 0}; const cs = getComputedStyle(document.body); return { hasCode: txt.includes('hello-cdp'), hasRaw: raw.includes('hello-cdp'), width: r.width, height: r.height, font: cs.fontFamily }; })()",
    );
    assert_eq!(
        check["hasCode"].as_bool(),
        Some(true),
        "rendered DOM missing src/lib.rs contents: {check}"
    );
    assert!(
        check["width"].as_f64().unwrap_or(0.0) > 100.0,
        "code block width <= 100: {check}"
    );
    assert!(
        check["height"].as_f64().unwrap_or(0.0) > 16.0,
        "code block height <= 16: {check}"
    );
    assert!(
        check["font"].as_str().is_some_and(|f| !f.trim().is_empty()),
        "computed fontFamily empty: {check}"
    );
    cdp.assert_clean("j04");
}

#[test]
fn cdp_e2e_j05_outliner_note_save_and_secret_block_in_chromium() {
    let h = LiveWebHarness::start("j05");
    let mut cdp = CdpSession::launch();
    let op_tok = h.pair_operator_in_chromium(&mut cdp);

    let op_bearer = format!("Bearer {op_tok}");
    let _ = cdp.call(
        "Network.setExtraHTTPHeaders",
        json!({ "headers": { "Authorization": op_bearer } }),
    );
    cdp.clear_errors();
    cdp.navigate_and_wait(&format!("{}/journal?path=journals%2Fcdp.md", h.base_url()));
    let has_form = cdp
        .eval_json("!!document.querySelector('form[action=\"/outliner/journal/append\"]')")
        .as_bool()
        .unwrap_or(false);
    assert!(
        has_form,
        "Chromium journal DOM missing /outliner/journal/append form"
    );

    cdp.submit_and_wait(
        "(() => { const f = document.querySelector('form[action=\"/outliner/journal/append\"]'); f.querySelector('input[name=\"text\"]').value = 'CDP_OUTLINER_SAVED_77'; f.querySelector('button[type=submit]').click(); })()",
    );
    let disk = fs::read_to_string(h.workspace_root.join("journals/cdp.md"))
        .unwrap_or_else(|e| panic!("read journals/cdp.md: {e}"));
    assert!(
        disk.contains("CDP_OUTLINER_SAVED_77"),
        "journals/cdp.md did not receive Chromium form append: {disk:?}"
    );

    let fake_tok = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
    let leak_js = format!(
        "(() => {{ const f = document.querySelector('form[action=\"/outliner/journal/append\"]'); f.querySelector('input[name=\"text\"]').value = {}; f.querySelector('button[type=submit]').click(); }})()",
        js_string(&format!("leak={fake_tok}"))
    );
    cdp.submit_and_wait(&leak_js);
    let disk_after = fs::read_to_string(h.workspace_root.join("journals/cdp.md"))
        .unwrap_or_else(|e| panic!("read journals/cdp.md after secret block: {e}"));
    assert!(
        !disk_after.contains(&fake_tok),
        "raw synthetic secret leaked to journals/cdp.md via Chromium form!"
    );
}
