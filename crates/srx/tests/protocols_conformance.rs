#![forbid(unsafe_code)]

//! Live end-to-end multi-binary protocol conformance sweep (`ADR-0035`).
//!
//! Set `SRX_REQUIRE_ALL_PROTOCOL_BINS=1` after building `srx`, `srx-index`, `srx-agent`,
//! `srx-debug`, `srx-relay`, and `srx-webview` to fail if any sibling binary is missing.

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn srx_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_srx"))
}

fn require_sibling(name: &str) -> Result<Option<PathBuf>, String> {
    let dir = srx_bin()
        .parent()
        .ok_or_else(|| "srx binary has no parent directory".to_owned())?
        .to_path_buf();
    let candidate = dir.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    });
    if candidate.is_file() {
        return Ok(Some(candidate));
    }
    if std::env::var_os("SRX_REQUIRE_ALL_PROTOCOL_BINS").is_some() {
        return Err(format!(
            "required sibling binary '{name}' missing at {}",
            candidate.display()
        ));
    }
    Ok(None)
}

fn temp_dir(label: &str) -> Result<PathBuf, String> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "srx-proto-e2e-{label}-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}

fn run_ndjson_session(args: &[&str], lines: &[Value]) -> Result<(i32, Vec<Value>), String> {
    let mut child = Command::new(srx_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn srx {}: {e}", args.join(" ")))?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "child stdin unavailable".to_owned())?;
        for msg in lines {
            let enc = serde_json::to_string(msg).map_err(|e| e.to_string())?;
            writeln!(stdin, "{enc}").map_err(|e| format!("write stdin: {e}"))?;
        }
        stdin.flush().map_err(|e| format!("flush stdin: {e}"))?;
    }
    drop(child.stdin.take());
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait_with_output: {e}"))?;
    let mut responses = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("bad json line '{trimmed}': {e}"))?;
        responses.push(val);
    }
    Ok((out.status.code().unwrap_or(-1), responses))
}

fn frame_lsp(msg: &Value) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn read_all_lsp_frames(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let mut reader = BufReader::new(bytes);
    let mut frames = Vec::new();
    let mut line = String::new();
    loop {
        let mut content_len: Option<usize> = None;
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("read lsp header: {e}"))?;
            if n == 0 {
                return Ok(frames);
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
                let len = rest
                    .trim()
                    .parse::<usize>()
                    .map_err(|e| format!("bad Content-Length: {e}"))?;
                content_len = Some(len);
            }
        }
        let Some(len) = content_len else {
            return Err("LSP frame missing Content-Length".to_owned());
        };
        let mut body = vec![0u8; len];
        reader
            .read_exact(&mut body)
            .map_err(|e| format!("read lsp body: {e}"))?;
        let val: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        frames.push(val);
    }
}

fn build_minimal_scip(tool_name: &str) -> Vec<u8> {
    let name = tool_name.as_bytes();
    let mut tool_info = Vec::with_capacity(2 + name.len());
    tool_info.push((1 << 3) | 2);
    tool_info.push(name.len() as u8);
    tool_info.extend_from_slice(name);
    let mut meta = Vec::with_capacity(2 + tool_info.len());
    meta.push((2 << 3) | 2);
    meta.push(tool_info.len() as u8);
    meta.extend_from_slice(&tool_info);
    let mut index = Vec::with_capacity(2 + meta.len());
    index.push((1 << 3) | 2);
    index.push(meta.len() as u8);
    index.extend_from_slice(&meta);
    index
}

fn write_and_cleanup(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

#[test]
fn acp_live_stdio_initialize_and_session_new() -> Result<(), String> {
    let ws = temp_dir("acp")?;
    let state = temp_dir("acp-state")?;
    let state_str = state.to_string_lossy().into_owned();
    let cwd_str = ws.to_string_lossy().into_owned();
    let (code, resps) = run_ndjson_session(
        &["acp", "--state-dir", &state_str],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": cwd_str }
            }),
        ],
    )?;
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&state);
    assert_eq!(code, 0);
    assert!(resps.len() >= 2, "expected 2 ACP responses, got {resps:?}");
    assert_eq!(resps[0]["result"]["protocolVersion"], 1);
    let sid = resps[1]["result"]["sessionId"]
        .as_str()
        .ok_or_else(|| format!("missing sessionId in {:?}", resps[1]))?;
    assert!(!sid.is_empty());
    Ok(())
}

#[test]
fn acp_resolves_default_state_dir_and_bans_silent_offline_success() -> Result<(), String> {
    let empty_home = temp_dir("acp-default-state-empty")?;
    let mut child = Command::new(srx_bin())
        .args(["acp"])
        .env("XDG_STATE_HOME", &empty_home)
        .env("HOME", &empty_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn srx acp: {e}"))?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "missing srx acp stdin".to_owned())?;
        for msg in [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "learn/apply",
                "params": {
                    "kind": "rule",
                    "slug": "demo",
                    "markdown": "# Demo\n",
                    "confirmed_sha256_hex": "0000000000000000000000000000000000000000000000000000000000000000"
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "schedule/create",
                "params": {
                    "repo_root": "/repo",
                    "cron_expr": "0 * * * *",
                    "prompt_text": "check",
                    "enabled": true
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "browser/navigate",
                "params": {
                    "profile": "default",
                    "url": "https://example.com"
                }
            }),
        ] {
            writeln!(stdin, "{msg}").map_err(|e| e.to_string())?;
        }
        stdin.flush().map_err(|e| e.to_string())?;
    }
    drop(child.stdin.take());
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait srx acp: {e}"))?;
    let _ = fs::remove_dir_all(&empty_home);
    assert!(
        out.status.success(),
        "srx acp exited non-zero: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resps: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(resps[0]["id"], 1);
    assert_eq!(resps[0]["result"]["protocolVersion"], 1);
    for id in [2, 3, 4] {
        let resp = resps
            .iter()
            .find(|v| v["id"] == id)
            .ok_or_else(|| format!("missing response for id={id}: {resps:?}"))?;
        assert_eq!(
            resp["error"]["code"],
            json!(srx_proto::JSONRPC_ERR_DAEMON_UNAVAILABLE),
            "expected -32003 for id={id}, got {resp}"
        );
    }
    assert!(
        !resps.iter().any(|v| v["result"]["offline"] == true),
        "silent offline:true reply leaked: {resps:?}"
    );

    let manifest = srx_proto::McpAppManifest {
        mcp_server_id: "github".to_owned(),
        widget_uri: "ui://github/panel".to_owned(),
        title: "Panel".to_owned(),
        max_payload_bytes: 65_536,
        requires_iframe: true,
        fallback_schema_ver: 1,
    };
    assert_eq!(
        srx_proto::project_mcp_app_fallback(&manifest, srx_proto::SurfaceKind::DesktopGui, &[])
            .kind,
        srx_proto::McpAppFallbackKind::WebviewIframe
    );
    assert_eq!(
        srx_proto::project_mcp_app_fallback(&manifest, srx_proto::SurfaceKind::Web, &[]).kind,
        srx_proto::McpAppFallbackKind::WebviewIframe
    );
    assert_eq!(
        srx_proto::project_mcp_app_fallback(&manifest, srx_proto::SurfaceKind::Tui, &["Open"]).kind,
        srx_proto::McpAppFallbackKind::StructuredTextMenu
    );
    assert_eq!(
        srx_proto::project_mcp_app_fallback(&manifest, srx_proto::SurfaceKind::Cli, &[]).kind,
        srx_proto::McpAppFallbackKind::MetadataNotice
    );
    assert_eq!(
        srx_proto::project_mcp_app_fallback(&manifest, srx_proto::SurfaceKind::TvKiosk, &[]).kind,
        srx_proto::McpAppFallbackKind::ReadOnlySummary
    );
    Ok(())
}

#[test]
fn mcp_serve_live_stdio_fail_closed_and_enabled_roundtrip() -> Result<(), String> {
    let ws = temp_dir("mcp")?;
    let state = temp_dir("mcp-state")?;
    let ws_str = ws.to_string_lossy().into_owned();
    let state_str = state.to_string_lossy().into_owned();

    let (_code_off, off_resps) = run_ndjson_session(
        &[
            "mcp",
            "serve",
            "--state-dir",
            &state_str,
            "--workspace",
            &ws_str,
        ],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        ],
    )?;
    assert_eq!(
        off_resps.get(1).map(|r| &r["error"]["code"]),
        Some(&json!(-32001)),
        "expected fail-closed -32001 on tools/list, got {off_resps:?}"
    );

    let (code_on, on_resps) = run_ndjson_session(
        &[
            "mcp",
            "serve",
            "--enable",
            "--state-dir",
            &state_str,
            "--workspace",
            &ws_str,
        ],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {} }),
        ],
    )?;
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&state);
    assert_eq!(code_on, 0);
    assert_eq!(on_resps.len(), 4, "expected 4 MCP responses: {on_resps:?}");
    assert_eq!(on_resps[0]["result"]["protocolVersion"], "2025-11-25");
    let tools = on_resps[1]["result"]["tools"]
        .as_array()
        .ok_or_else(|| "missing tools array".to_owned())?;
    assert!(!tools.is_empty());
    Ok(())
}

#[test]
fn lsp_serve_and_scip_inspect_live_via_srx() -> Result<(), String> {
    if require_sibling("srx-index")?.is_none() {
        return Ok(());
    }
    let dir = temp_dir("lsp")?;
    let uri = "file:///workspace/src/lib.rs";
    let caller_uri = "file:///workspace/src/caller.rs";
    let msgs = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "capabilities": { "general": { "positionEncodings": ["utf-8", "utf-16"] } } }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "rust",
                    "version": 1,
                    "text": "pub fn greet() {}\n// bidi \u{202e} comment\n"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": caller_uri,
                    "languageId": "rust",
                    "version": 1,
                    "text": "pub fn run() { greet(); }\nlet _ = gr\n"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/documentSymbol",
            "params": { "textDocument": { "uri": uri } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/diagnostic",
            "params": { "textDocument": { "uri": uri } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "workspace/symbol",
            "params": { "query": "greet" }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "textDocument/references",
            "params": {
                "textDocument": { "uri": caller_uri },
                "position": { "line": 0, "character": 16 },
                "context": { "includeDeclaration": true }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": { "uri": uri },
                "range": {
                    "start": { "line": 1, "character": 0 },
                    "end": { "line": 1, "character": 20 }
                },
                "context": { "diagnostics": [] }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "textDocument/completion",
            "params": {
                "textDocument": { "uri": caller_uri },
                "position": { "line": 1, "character": 10 }
            }
        }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": null }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ];

    let mut child = Command::new(srx_bin())
        .args(["index", "lsp-serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn srx index lsp-serve: {e}"))?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "lsp stdin unavailable".to_owned())?;
        for msg in &msgs {
            stdin
                .write_all(&frame_lsp(msg)?)
                .map_err(|e| format!("write lsp: {e}"))?;
        }
        stdin.flush().map_err(|e| format!("flush lsp: {e}"))?;
    }
    drop(child.stdin.take());
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait lsp: {e}"))?;
    assert!(out.status.success(), "lsp-serve failed: {:?}", out.stderr);
    let frames = read_all_lsp_frames(&out.stdout)?;
    assert!(
        frames.iter().any(|f| f.to_string().contains("greet")),
        "expected greet symbol in {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f["id"] == 3
            && f["result"]["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty())),
        "expected BiDi diagnostic item in {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f["id"] == 5
            && f["result"].as_array().is_some_and(|syms| syms
                .iter()
                .any(|s| s["name"] == "greet" && s["location"]["uri"] == uri))),
        "expected workspace/symbol greet in {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f["id"] == 6
            && f["result"]
                .as_array()
                .is_some_and(|locs| locs.iter().any(|l| l["uri"] == uri)
                    && locs.iter().any(|l| l["uri"] == caller_uri))),
        "expected cross-file textDocument/references in {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f["id"] == 7
            && f["result"]
                .as_array()
                .is_some_and(|actions| actions.iter().any(|a| {
                    a["kind"] == "quickfix"
                        && a["isPreferred"] == true
                        && a["edit"]["changes"][uri].as_array().is_some_and(|edits| {
                            !edits.is_empty() && edits.iter().all(|e| e["newText"] == "")
                        })
                }))),
        "expected BiDi quickfix textDocument/codeAction in {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f["id"] == 8
            && f["result"]["items"]
                .as_array()
                .is_some_and(|items| items.iter().any(|i| i["label"] == "greet"))),
        "expected greet textDocument/completion in {frames:?}"
    );

    let scip_path = dir.join("index.scip");
    write_and_cleanup(&scip_path, &build_minimal_scip("rust-analyzer"))?;
    let scip_out = Command::new(srx_bin())
        .args([
            "index",
            "scip-inspect",
            "--file",
            &scip_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .map_err(|e| format!("run scip-inspect: {e}"))?;
    let _ = fs::remove_dir_all(&dir);
    assert!(scip_out.status.success());
    let summary: Value = serde_json::from_slice(&scip_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(summary["tool_name"], "rust-analyzer");
    Ok(())
}

#[test]
fn a2a_serve_live_stdio_roundtrip_and_secret_scrubbing_via_srx() -> Result<(), String> {
    if require_sibling("srx-agent")?.is_none() {
        return Ok(());
    }
    let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let mut child = Command::new(srx_bin())
        .args(["protocols", "a2a-serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn a2a-serve: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "a2a stdin unavailable".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "a2a stdout unavailable".to_owned())?;
    let mut reader = BufReader::new(stdout);

    let send_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": {
            "contextId": "ctx-e2e",
            "message": {
                "role": "user",
                "parts": [{ "kind": "text", "text": format!("token {fake_secret}") }]
            }
        }
    });
    writeln!(
        stdin,
        "{}",
        serde_json::to_string(&send_req).map_err(|e| e.to_string())?
    )
    .map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    assert!(!line.contains(&fake_secret), "A2A leaked synthetic secret");
    let send_resp: Value = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
    assert_eq!(send_resp["result"]["state"], "submitted");
    let task_id = send_resp["result"]["id"]
        .as_str()
        .ok_or_else(|| "missing task id".to_owned())?
        .to_owned();

    let get_req =
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tasks/get", "params": { "id": task_id } });
    writeln!(
        stdin,
        "{}",
        serde_json::to_string(&get_req).map_err(|e| e.to_string())?
    )
    .map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())?;
    line.clear();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let get_resp: Value = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
    assert_eq!(get_resp["result"]["context_id"], "ctx-e2e");

    let cancel_req =
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tasks/cancel", "params": { "id": task_id } });
    writeln!(
        stdin,
        "{}",
        serde_json::to_string(&cancel_req).map_err(|e| e.to_string())?
    )
    .map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())?;
    line.clear();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let cancel_resp: Value = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
    assert_eq!(cancel_resp["result"]["state"], "canceled");

    drop(stdin);
    let status = child.wait().map_err(|e| e.to_string())?;
    assert!(status.success());
    Ok(())
}

#[test]
fn protocols_status_and_check_all_workers_live() -> Result<(), String> {
    for bin in [
        "srx-index",
        "srx-agent",
        "srx-debug-worker",
        "srx-relay",
        "srx-webview",
        "srx-mcp",
        "srx-wasm",
        "srx-telemetry",
        "srx-llm",
    ] {
        if require_sibling(bin)?.is_none() {
            return Ok(());
        }
    }

    let status_out = Command::new(srx_bin())
        .args(["protocols", "status", "--json"])
        .output()
        .map_err(|e| format!("run protocols status: {e}"))?;
    assert!(status_out.status.success());
    let status: Value = serde_json::from_slice(&status_out.stdout).map_err(|e| e.to_string())?;
    let available = status["available"]
        .as_u64()
        .ok_or_else(|| "missing available count".to_owned())?;
    assert!(available >= 9, "expected >=9 helpers, got {status}");

    let check_out = Command::new(srx_bin())
        .args(["protocols", "check", "--json", "--require-all"])
        .output()
        .map_err(|e| format!("run protocols check: {e}"))?;
    assert!(
        check_out.status.success(),
        "protocols check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let report: Value = serde_json::from_slice(&check_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(report["ok"], true);
    assert_eq!(report["passed"], 15);
    assert_eq!(report["failed"], 0);
    assert_eq!(report["missing"], 0);
    assert_eq!(report["checks"]["git3_reftable"]["status"], "pass");
    assert_eq!(report["checks"]["wasi_03"]["status"], "pass");
    assert_eq!(report["checks"]["acp_bidir"]["status"], "pass");
    assert_eq!(report["checks"]["sarif_21"]["status"], "pass");
    assert_eq!(report["checks"]["oauth_21"]["status"], "pass");
    assert_eq!(report["checks"]["bin_locks"]["status"], "pass");
    assert_eq!(report["checks"]["interaction_queue"]["status"], "pass");
    assert_eq!(report["checks"]["otlp"]["status"], "pass");
    assert_eq!(report["checks"]["lsp_scip"]["status"], "pass");
    assert_eq!(report["checks"]["mcp_2025"]["status"], "pass");
    assert_eq!(report["checks"]["llm_dialects"]["status"], "pass");

    let bl_out = Command::new(srx_bin())
        .args(["protocols", "bin-locks-check", "--json"])
        .output()
        .map_err(|e| format!("run bin-locks-check: {e}"))?;
    assert!(
        bl_out.status.success(),
        "bin-locks-check failed: stderr={}",
        String::from_utf8_lossy(&bl_out.stderr)
    );
    let bl_json: Value = serde_json::from_slice(&bl_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(bl_json["status"], "ok");
    assert_eq!(bl_json["schema_version"], 2);
    assert_eq!(bl_json["tofu_auto_pinned"], true);
    assert_eq!(bl_json["repo_blocked"], true);
    assert_eq!(bl_json["drift_blocked"], true);

    let llm_out = Command::new(srx_bin())
        .args(["protocols", "llm-check", "--json"])
        .output()
        .map_err(|e| format!("run llm-check: {e}"))?;
    assert!(
        llm_out.status.success(),
        "llm-check failed: stderr={}",
        String::from_utf8_lossy(&llm_out.stderr)
    );
    let llm_json: Value = serde_json::from_slice(&llm_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(llm_json["status"], "ok");
    assert_eq!(llm_json["dialects"], 6);
    assert_eq!(llm_json["responses_store_false"], true);
    assert_eq!(llm_json["anthropic_thinking_sig"], true);
    assert_eq!(llm_json["traceparent_derived"], true);
    assert_eq!(llm_json["policy_attr_stripped"], true);

    let oauth_out = Command::new(srx_bin())
        .args(["protocols", "oauth-check", "--json"])
        .output()
        .map_err(|e| format!("run oauth-check: {e}"))?;
    assert!(
        oauth_out.status.success(),
        "oauth-check failed: stderr={}",
        String::from_utf8_lossy(&oauth_out.stderr)
    );
    let oauth_json: Value = serde_json::from_slice(&oauth_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(oauth_json["status"], "ok");
    assert_eq!(oauth_json["pkce_method"], "S256");
    assert_eq!(oauth_json["airgap_blocked"], true);
    assert_eq!(oauth_json["ssrf_blocked"], true);
    assert_eq!(oauth_json["rfc9728_valid"], true);
    assert_eq!(oauth_json["audience_bound"], true);

    let lsp_out = Command::new(srx_bin())
        .args(["protocols", "lsp-check", "--json"])
        .output()
        .map_err(|e| format!("run lsp-check: {e}"))?;
    assert!(
        lsp_out.status.success(),
        "lsp-check failed: stderr={}",
        String::from_utf8_lossy(&lsp_out.stderr)
    );
    let lsp_json: Value = serde_json::from_slice(&lsp_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(lsp_json["status"], "ok");
    assert_eq!(lsp_json["quickfix_edits"], 1);
    assert_eq!(lsp_json["scip_decoded"], true);

    let mcp_out = Command::new(srx_bin())
        .args(["protocols", "mcp-check", "--json"])
        .output()
        .map_err(|e| format!("run mcp-check: {e}"))?;
    assert!(
        mcp_out.status.success(),
        "mcp-check failed: stderr={}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_json: Value = serde_json::from_slice(&mcp_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(mcp_json["status"], "ok");
    assert!(mcp_json["tools"].as_u64().is_some_and(|n| n >= 10));
    assert_eq!(mcp_json["airgap_fail_closed"], true);
    assert_eq!(mcp_json["plan_surface_ok"], true);
    assert_eq!(mcp_json["reverse_rpc_fail_closed"], true);

    let otlp_out = Command::new(srx_bin())
        .args(["protocols", "otlp-check", "--json"])
        .output()
        .map_err(|e| format!("run otlp-check: {e}"))?;
    assert!(
        otlp_out.status.success(),
        "otlp-check failed: stderr={}",
        String::from_utf8_lossy(&otlp_out.stderr)
    );
    let otlp_json: Value = serde_json::from_slice(&otlp_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(otlp_json["status"], "ok");
    assert_eq!(otlp_json["opt_in_enforced"], true);
    assert_eq!(otlp_json["scrubbed"], true);

    let sarif_out = Command::new(srx_bin())
        .args(["protocols", "sarif-check", "--json"])
        .output()
        .map_err(|e| format!("run sarif-check: {e}"))?;
    assert!(sarif_out.status.success());
    let sarif_json: Value = serde_json::from_slice(&sarif_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(sarif_json["schema"], "2.1.0");
    assert_eq!(sarif_json["findings"], 1);
    assert_eq!(sarif_json["traversal_blocked"], true);

    let acp_out = Command::new(srx_bin())
        .args(["protocols", "acp-probe", "--json"])
        .output()
        .map_err(|e| format!("run acp-probe: {e}"))?;
    assert!(
        acp_out.status.success(),
        "acp-probe failed: stderr={}",
        String::from_utf8_lossy(&acp_out.stderr)
    );
    let acp_json: Value = serde_json::from_slice(&acp_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(acp_json["status"], "ok");
    assert_eq!(acp_json["protocol_version"], 1);
    assert_eq!(acp_json["stop_reason"], "end_turn");

    let rt_out = Command::new(srx_bin())
        .args(["protocols", "reftable-check", "--json"])
        .output()
        .map_err(|e| format!("run reftable-check: {e}"))?;
    assert!(rt_out.status.success());
    let rt_json: Value = serde_json::from_slice(&rt_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(rt_json["version"], 2);
    assert_eq!(rt_json["algo"], "Sha256");

    let wasi_out = Command::new(srx_bin())
        .args(["protocols", "wasi-check", "--json"])
        .output()
        .map_err(|e| format!("run wasi-check: {e}"))?;
    assert!(wasi_out.status.success());
    let wasi_json: Value = serde_json::from_slice(&wasi_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(wasi_json["preferred"], "preview3");
    assert_eq!(wasi_json["ambient_denied"], true);

    for args in [
        &["protocols", "dap-check", "--json"][..],
        &["protocols", "h3-check", "--json"][..],
        &["protocols", "mcp-ui-check"][..],
    ] {
        let out = Command::new(srx_bin())
            .args(args)
            .output()
            .map_err(|e| format!("run {args:?}: {e}"))?;
        assert!(
            out.status.success(),
            "{args:?} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn protocols_surface_cli_uds_roundtrip() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("sp{}-{}", std::process::id(), stamp % 100_000));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;
    let sock_path = dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).map_err(|e| format!("bind client.sock: {e}"))?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod client.sock: {e}"))?;

    let server = std::thread::spawn(move || -> Result<(), String> {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        for _ in 0..3 {
            let (mut stream, _) = listener
                .accept()
                .map_err(|e| format!("accept client.sock: {e}"))?;
            let mut recv_seq = srx_proto::StreamSeqTracker::new();
            let (_hdr, _hello) = srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq)
                .map_err(|e| format!("read ClientHello: {e}"))?;
            let sh = srx_proto::ServerHello {
                negotiated: srx_proto::ProtoVersion::CURRENT,
                daemon_nonce: [0x5a; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let sh_body =
                postcard::to_allocvec(&sh).map_err(|e| format!("encode ServerHello: {e}"))?;
            let sh_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: srx_proto::ipc::KIND_SERVER_HELLO,
                body_bytes: sh_body,
                ext_bytes: Vec::new(),
            };
            srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                0,
                &sh_env,
                true,
            )
            .map_err(|e| format!("write ServerHello: {e}"))?;
            let (_hdr, _ready) = srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq)
                .map_err(|e| format!("read Ready: {e}"))?;

            let (_hdr, req_env) = srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq)
                .map_err(|e| format!("read rpc request: {e}"))?;
            match req_env.kind {
                srx_proto::CMD_PROTOCOL_SURFACE_INGEST => {
                    let req: srx_proto::ProtocolSurfaceIngestReq =
                        serde_json::from_slice(&req_env.body_bytes)
                            .map_err(|e| format!("decode ingest: {e}"))?;
                    if let Some(task) = req.a2a_task {
                        state.apply_a2a_task(task);
                    }
                    if let Some(ev) = req.ag_ui_event {
                        state.apply_ag_ui_event(ev);
                    }
                    if let Some(diag) = req.lsp_diag {
                        state.apply_lsp_diag(diag);
                    }
                }
                srx_proto::CMD_PROTOCOL_SURFACE_GET => {}
                srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP => {
                    let req: srx_proto::ProtocolSurfaceClearLspReq =
                        serde_json::from_slice(&req_env.body_bytes)
                            .map_err(|e| format!("decode clear-lsp: {e}"))?;
                    state.clear_lsp_uri(&req.uri);
                }
                other => return Err(format!("unexpected opcode {other:#x}")),
            }
            let resp = srx_proto::ProtocolSurfaceSnapshotResp {
                state: state.clone(),
            };
            let body = serde_json::to_vec(&resp).map_err(|e| format!("encode resp: {e}"))?;
            let resp_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: req_env.kind,
                body_bytes: body,
                ext_bytes: Vec::new(),
            };
            srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                1,
                &resp_env,
                true,
            )
            .map_err(|e| format!("write rpc resp: {e}"))?;
        }
        Ok(())
    });

    let dir_str = dir.to_string_lossy().into_owned();
    let ingest_out = Command::new(srx_bin())
        .args([
            "protocols",
            "ingest",
            "--state-dir",
            &dir_str,
            "--a2a-id",
            "t-\u{202e}1",
            "--a2a-summary",
            "ok",
            "--lsp-uri",
            "file:///a.rs",
            "--lsp-message",
            "warn",
            "--json",
        ])
        .output()
        .map_err(|e| format!("run protocols ingest: {e}"))?;
    assert!(
        ingest_out.status.success(),
        "ingest failed: stderr={}",
        String::from_utf8_lossy(&ingest_out.stderr)
    );
    let ingested: Value = serde_json::from_slice(&ingest_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(ingested["state"]["a2a_tasks"][0]["id"], "t-1");
    assert_eq!(ingested["state"]["a2a_tasks"][0]["trust_rank"], 0);
    assert_eq!(
        ingested["state"]["lsp_diags"].as_array().map(Vec::len),
        Some(1)
    );

    let surface_out = Command::new(srx_bin())
        .args(["protocols", "surface", "--state-dir", &dir_str, "--json"])
        .output()
        .map_err(|e| format!("run protocols surface: {e}"))?;
    assert!(
        surface_out.status.success(),
        "surface failed: stderr={}",
        String::from_utf8_lossy(&surface_out.stderr)
    );
    let surface: Value = serde_json::from_slice(&surface_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(
        surface["state"]["a2a_tasks"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        surface["state"]["lsp_diags"].as_array().map(Vec::len),
        Some(1)
    );

    let clear_out = Command::new(srx_bin())
        .args([
            "protocols",
            "clear-lsp",
            "--state-dir",
            &dir_str,
            "--uri",
            "file:///a.rs",
            "--json",
        ])
        .output()
        .map_err(|e| format!("run protocols clear-lsp: {e}"))?;
    assert!(
        clear_out.status.success(),
        "clear-lsp failed: stderr={}",
        String::from_utf8_lossy(&clear_out.stderr)
    );
    let cleared: Value = serde_json::from_slice(&clear_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(
        cleared["state"]["lsp_diags"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(
        cleared["state"]["a2a_tasks"].as_array().map(Vec::len),
        Some(1)
    );

    server
        .join()
        .map_err(|_| "mock UDS server panicked".to_owned())??;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a2a_and_lsp_workers_push_into_protocol_surface_uds() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    if require_sibling("srx-agent")?.is_none() || require_sibling("srx-index")?.is_none() {
        return Ok(());
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("spw{}-{}", std::process::id(), stamp % 100_000));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;
    let sock_path = dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).map_err(|e| format!("bind client.sock: {e}"))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod client.sock: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let seen_traces = Arc::new(std::sync::Mutex::new(Vec::<([u8; 16], [u8; 8])>::new()));
    let seen_traces_srv = Arc::clone(&seen_traces);
    let server = std::thread::spawn(move || -> Result<(), String> {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let mut recv_seq = srx_proto::StreamSeqTracker::new();
            let (_hdr, _hello) = srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq)
                .map_err(|e| format!("read ClientHello: {e}"))?;
            let sh = srx_proto::ServerHello {
                negotiated: srx_proto::ProtoVersion::CURRENT,
                daemon_nonce: [0x6b; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let sh_body =
                postcard::to_allocvec(&sh).map_err(|e| format!("encode ServerHello: {e}"))?;
            let sh_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: srx_proto::ipc::KIND_SERVER_HELLO,
                body_bytes: sh_body,
                ext_bytes: Vec::new(),
            };
            srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                0,
                &sh_env,
                true,
            )
            .map_err(|e| format!("write ServerHello: {e}"))?;
            let (_hdr, _ready) = srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq)
                .map_err(|e| format!("read Ready: {e}"))?;
            let (_hdr, req_env) = srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq)
                .map_err(|e| format!("read rpc request: {e}"))?;
            match req_env.kind {
                srx_proto::CMD_PROTOCOL_SURFACE_INGEST => {
                    if !req_env.ext_bytes.is_empty()
                        && let Ok(tlvs) = srx_proto::decode_ext_tlv(
                            &req_env.ext_bytes,
                            &[srx_proto::EXT_TAG_TRACE_CTX],
                        )
                        && let Some(entry) = tlvs.first()
                        && let Some(ctx) = srx_proto::TraceContext::from_ext_bytes(&entry.value)
                        && let Ok(mut guard) = seen_traces_srv.lock()
                    {
                        guard.push((ctx.trace_id.0, ctx.span_id.0));
                    }
                    let req: srx_proto::ProtocolSurfaceIngestReq =
                        serde_json::from_slice(&req_env.body_bytes)
                            .map_err(|e| format!("decode ingest: {e}"))?;
                    if let Some(task) = req.a2a_task {
                        state.apply_a2a_task(task);
                    }
                    if let Some(ev) = req.ag_ui_event {
                        state.apply_ag_ui_event(ev);
                    }
                    if let Some(diag) = req.lsp_diag {
                        state.apply_lsp_diag(diag);
                    }
                }
                srx_proto::CMD_PROTOCOL_SURFACE_GET => {}
                srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP => {
                    let req: srx_proto::ProtocolSurfaceClearLspReq =
                        serde_json::from_slice(&req_env.body_bytes)
                            .map_err(|e| format!("decode clear-lsp: {e}"))?;
                    state.clear_lsp_uri(&req.uri);
                }
                other => return Err(format!("unexpected opcode {other:#x}")),
            }
            let resp = srx_proto::ProtocolSurfaceSnapshotResp {
                state: state.clone(),
            };
            let body = serde_json::to_vec(&resp).map_err(|e| format!("encode resp: {e}"))?;
            let resp_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: req_env.kind,
                body_bytes: body,
                ext_bytes: Vec::new(),
            };
            srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                1,
                &resp_env,
                true,
            )
            .map_err(|e| format!("write rpc resp: {e}"))?;
        }
        Ok(())
    });

    let dir_str = dir.to_string_lossy().into_owned();
    let run_lsp_stream = |msgs: &[Value]| -> Result<(), String> {
        let mut child = Command::new(srx_bin())
            .args(["index", "lsp-serve", "--daemon-state-dir", &dir_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn lsp-serve: {e}"))?;
        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| "missing lsp-serve stdin".to_owned())?;
            for msg in msgs {
                stdin
                    .write_all(&frame_lsp(msg)?)
                    .map_err(|e| format!("write lsp: {e}"))?;
            }
            stdin.flush().map_err(|e| e.to_string())?;
        }
        drop(child.stdin.take());
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait lsp-serve: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "lsp-serve failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    };
    let query_surface = || -> Result<Value, String> {
        let out = Command::new(srx_bin())
            .args(["protocols", "surface", "--state-dir", &dir_str, "--json"])
            .output()
            .map_err(|e| format!("run protocols surface: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "protocols surface failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())
    };

    // Step A: A2A worker pushes submitted task with UntrustedExternal.
    let (code, _a2a_resps) = run_ndjson_session(
        &["protocols", "a2a-serve", "--daemon-state-dir", &dir_str],
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "contextId": "ctx-live",
                "metadata": {
                    "traceparent": "00-102030405060708090a0b0c0d0e0f001-a1a2a3a4a5a6a7a8-01"
                },
                "message": { "role": "user", "parts": [{ "kind": "text", "text": "hello live" }] }
            }
        })],
    )?;
    assert_eq!(code, 0);
    let snap_a = query_surface()?;
    assert_eq!(
        snap_a["state"]["a2a_tasks"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(snap_a["state"]["a2a_tasks"][0]["trust_rank"], 0);
    assert_eq!(snap_a["state"]["a2a_tasks"][0]["summary"], "hello live");
    let a2a_traces = seen_traces
        .lock()
        .map_err(|_| "seen_traces lock poisoned".to_owned())?
        .clone();
    assert!(
        a2a_traces.contains(&(
            [
                0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
                0xf0, 0x01
            ],
            [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]
        )),
        "expected A2A EXT_TAG_TRACE_CTX in {a2a_traces:?}"
    );

    // Step B: LSP worker pushes BiDi diagnostic on didOpen.
    let uri = "file:///repo/live.rs";
    run_lsp_stream(&[
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "capabilities": { "general": { "positionEncodings": ["utf-16"] } } }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": uri, "languageId": "rust", "version": 1, "text": "// \u{202e}bidi\n" } }
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": null }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ])?;
    let snap_b = query_surface()?;
    assert_eq!(
        snap_b["state"]["lsp_diags"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(snap_b["state"]["lsp_diags"][0]["code"], "BIDI");

    // Step C: LSP worker clears diagnostic on didClose while A2A task remains.
    run_lsp_stream(&[
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "capabilities": { "general": { "positionEncodings": ["utf-16"] } } }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didClose",
            "params": { "textDocument": { "uri": uri } }
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": null }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ])?;
    let snap_c = query_surface()?;
    assert_eq!(
        snap_c["state"]["lsp_diags"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(
        snap_c["state"]["a2a_tasks"].as_array().map(Vec::len),
        Some(1)
    );

    // Step D: AG-UI check pushes scrubbed events (no secret leak).
    let ag_out = Command::new(srx_bin())
        .args([
            "protocols",
            "ag-ui-check",
            "--daemon-state-dir",
            &dir_str,
            "--json",
        ])
        .output()
        .map_err(|e| format!("run ag-ui-check: {e}"))?;
    if !ag_out.status.success() {
        return Err(format!(
            "ag-ui-check failed: stderr={}",
            String::from_utf8_lossy(&ag_out.stderr)
        ));
    }
    let snap_d = query_surface()?;
    assert_eq!(
        snap_d["state"]["ag_ui_events"].as_array().map(Vec::len),
        Some(3)
    );
    let leaked_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    assert!(!snap_d.to_string().contains(&leaked_secret));

    // Step E: srx-mcp app-control reads live protocol surface over CMD_PROTOCOL_SURFACE_GET in Plan mode.
    if let Some(mcp_bin) = require_sibling("srx-mcp")? {
        let mut mcp_child = Command::new(mcp_bin)
            .args([
                "app-control",
                "--mode",
                "plan",
                "--egress",
                "lan",
                "--state-dir",
                &dir_str,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn srx-mcp app-control: {e}"))?;
        {
            let stdin = mcp_child
                .stdin
                .as_mut()
                .ok_or_else(|| "missing srx-mcp stdin".to_owned())?;
            let call = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "srx.protocols.surface",
                    "arguments": {}
                }
            });
            writeln!(stdin, "{call}").map_err(|e| format!("write srx-mcp: {e}"))?;
            stdin.flush().map_err(|e| e.to_string())?;
        }
        drop(mcp_child.stdin.take());
        let mcp_out = mcp_child
            .wait_with_output()
            .map_err(|e| format!("wait srx-mcp: {e}"))?;
        if !mcp_out.status.success() {
            return Err(format!(
                "srx-mcp app-control failed: stderr={}",
                String::from_utf8_lossy(&mcp_out.stderr)
            ));
        }
        let line = String::from_utf8_lossy(&mcp_out.stdout)
            .lines()
            .find(|l| !l.trim().is_empty())
            .ok_or_else(|| "missing srx-mcp response line".to_owned())?
            .to_owned();
        let mcp_resp: Value =
            serde_json::from_str(&line).map_err(|e| format!("parse srx-mcp response: {e}"))?;
        assert!(
            mcp_resp.get("error").is_none(),
            "srx-mcp returned error: {mcp_resp}"
        );
        let surface = &mcp_resp["result"]["structuredContent"];
        assert_eq!(
            surface["a2a_tasks"].as_array().map(Vec::len),
            Some(1),
            "unexpected mcp_resp: {mcp_resp}"
        );
        assert_eq!(surface["a2a_tasks"][0]["trust_rank"], 0);
        assert_eq!(surface["ag_ui_events"].as_array().map(Vec::len), Some(3));
        assert_eq!(surface["lsp_diags"].as_array().map(Vec::len), Some(0));
        assert!(!mcp_resp.to_string().contains(&leaked_secret));
    }

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    server
        .join()
        .map_err(|_| "mock UDS server panicked".to_owned())??;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
#[cfg(unix)]
#[test]
fn acp_stdio_pushes_ag_ui_events_into_protocol_surface_uds() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("sxa{}-{}", std::process::id(), stamp % 100_000));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;
    let sock_path = dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).map_err(|e| format!("bind client.sock: {e}"))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod client.sock: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let seen_traces = Arc::new(std::sync::Mutex::new(Vec::<([u8; 16], [u8; 8])>::new()));
    let seen_traces_srv = Arc::clone(&seen_traces);
    let server = std::thread::spawn(move || -> Result<(), String> {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut recv_seq = srx_proto::StreamSeqTracker::new();
            if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                continue;
            }
            let sh = srx_proto::ServerHello {
                negotiated: srx_proto::ProtoVersion::CURRENT,
                daemon_nonce: [0x51; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let sh_body =
                postcard::to_allocvec(&sh).map_err(|e| format!("encode ServerHello: {e}"))?;
            let sh_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: srx_proto::ipc::KIND_SERVER_HELLO,
                body_bytes: sh_body,
                ext_bytes: Vec::new(),
            };
            if srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                0,
                &sh_env,
                true,
            )
            .is_err()
            {
                continue;
            }
            if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                continue;
            }
            let Ok((_hdr, req_env)) =
                srx_proto::ipc::read_wire_frame(&mut stream, false, &mut recv_seq)
            else {
                continue;
            };
            match req_env.kind {
                srx_proto::CMD_PROTOCOL_SURFACE_INGEST => {
                    if !req_env.ext_bytes.is_empty()
                        && let Ok(tlvs) = srx_proto::decode_ext_tlv(
                            &req_env.ext_bytes,
                            &[srx_proto::EXT_TAG_TRACE_CTX],
                        )
                        && let Some(entry) = tlvs.first()
                        && let Some(ctx) = srx_proto::TraceContext::from_ext_bytes(&entry.value)
                        && let Ok(mut guard) = seen_traces_srv.lock()
                    {
                        guard.push((ctx.trace_id.0, ctx.span_id.0));
                    }
                    let req: srx_proto::ProtocolSurfaceIngestReq =
                        serde_json::from_slice(&req_env.body_bytes)
                            .map_err(|e| format!("decode ingest: {e}"))?;
                    if let Some(ev) = req.ag_ui_event {
                        state.apply_ag_ui_event(ev);
                    }
                }
                srx_proto::CMD_PROTOCOL_SURFACE_GET => {}
                _ => {
                    let err_env = srx_proto::RpcEnvelope {
                        proto_version: srx_proto::ProtoVersion::CURRENT,
                        kind: req_env.kind,
                        body_bytes: b"unsupported in mock".to_vec(),
                        ext_bytes: Vec::new(),
                    };
                    let _ = srx_proto::ipc::write_wire_frame(
                        &mut stream,
                        srx_proto::SocketPlane::Client,
                        srx_proto::FrameFlags::ERROR,
                        1,
                        &err_env,
                        false,
                    );
                    continue;
                }
            }
            let resp = srx_proto::ProtocolSurfaceSnapshotResp {
                state: state.clone(),
            };
            let body = serde_json::to_vec(&resp).map_err(|e| format!("encode resp: {e}"))?;
            let resp_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: req_env.kind,
                body_bytes: body,
                ext_bytes: Vec::new(),
            };
            let _ = srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                1,
                &resp_env,
                false,
            );
        }
        Ok(())
    });

    let dir_str = dir.to_string_lossy().into_owned();
    let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let (code, resps) = run_ndjson_session(
        &["acp", "--state-dir", &dir_str],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/tmp" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": "acp-1",
                    "prompt": format!("summarize secret={fake_secret}"),
                    "_meta": {
                        "traceparent": "00-0102030405060708090a0b0c0d0e0f10-1112131415161718-01"
                    }
                }
            }),
        ],
    )?;
    assert_eq!(code, 0);
    let session_id = resps
        .iter()
        .find(|r| r["id"] == 2)
        .and_then(|r| r["result"]["sessionId"].as_str())
        .ok_or_else(|| format!("missing sessionId in {resps:?}"))?
        .to_owned();
    assert_eq!(session_id, "acp-1");

    let out = Command::new(srx_bin())
        .args(["protocols", "surface", "--state-dir", &dir_str, "--json"])
        .output()
        .map_err(|e| format!("run protocols surface: {e}"))?;
    assert!(out.status.success());
    let snap: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let events = snap["state"]["ag_ui_events"]
        .as_array()
        .ok_or_else(|| format!("missing ag_ui_events in {snap}"))?;
    assert_eq!(events.len(), 2, "expected RunStarted + RunFinished: {snap}");
    assert_eq!(events[0]["RunStarted"]["thread_id"], session_id);
    assert_eq!(events[1]["RunFinished"]["thread_id"], session_id);
    assert!(!snap.to_string().contains(&fake_secret));
    let traces = seen_traces
        .lock()
        .map_err(|_| "seen_traces lock poisoned".to_owned())?
        .clone();
    assert_eq!(traces.len(), 2, "expected EXT_TAG_TRACE_CTX on both events");
    for (tid, sid) in traces {
        assert_eq!(tid, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        assert_eq!(sid, [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    }

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    server
        .join()
        .map_err(|_| "mock UDS server panicked".to_owned())??;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn acp_client_drives_live_srx_acp_server_and_projects_ag_ui() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    if require_sibling("srx-agent")?.is_none() {
        return Ok(());
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("sxb{}-{}", std::process::id(), stamp % 100_000));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;
    let sock_path = dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).map_err(|e| format!("bind client.sock: {e}"))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod client.sock: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let server = std::thread::spawn(move || -> Result<(), String> {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut recv_seq = srx_proto::StreamSeqTracker::new();
            if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                continue;
            }
            let sh = srx_proto::ServerHello {
                negotiated: srx_proto::ProtoVersion::CURRENT,
                daemon_nonce: [0x61; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let sh_body =
                postcard::to_allocvec(&sh).map_err(|e| format!("encode ServerHello: {e}"))?;
            let sh_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: srx_proto::ipc::KIND_SERVER_HELLO,
                body_bytes: sh_body,
                ext_bytes: Vec::new(),
            };
            if srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                0,
                &sh_env,
                true,
            )
            .is_err()
            {
                continue;
            }
            if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                continue;
            }
            let Ok((_hdr, req_env)) =
                srx_proto::ipc::read_wire_frame(&mut stream, false, &mut recv_seq)
            else {
                continue;
            };
            match req_env.kind {
                srx_proto::CMD_PROTOCOL_SURFACE_INGEST => {
                    let req: srx_proto::ProtocolSurfaceIngestReq =
                        serde_json::from_slice(&req_env.body_bytes)
                            .map_err(|e| format!("decode ingest: {e}"))?;
                    if let Some(ev) = req.ag_ui_event {
                        state.apply_ag_ui_event(ev);
                    }
                }
                srx_proto::CMD_PROTOCOL_SURFACE_GET => {}
                _ => {
                    let err_env = srx_proto::RpcEnvelope {
                        proto_version: srx_proto::ProtoVersion::CURRENT,
                        kind: req_env.kind,
                        body_bytes: b"unsupported in mock".to_vec(),
                        ext_bytes: Vec::new(),
                    };
                    let _ = srx_proto::ipc::write_wire_frame(
                        &mut stream,
                        srx_proto::SocketPlane::Client,
                        srx_proto::FrameFlags::ERROR,
                        1,
                        &err_env,
                        false,
                    );
                    continue;
                }
            }
            let resp = srx_proto::ProtocolSurfaceSnapshotResp {
                state: state.clone(),
            };
            let body = serde_json::to_vec(&resp).map_err(|e| format!("encode resp: {e}"))?;
            let resp_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: req_env.kind,
                body_bytes: body,
                ext_bytes: Vec::new(),
            };
            let _ = srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                1,
                &resp_env,
                false,
            );
        }
        Ok(())
    });

    let dir_str = dir.to_string_lossy().into_owned();
    let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let blocked_out = Command::new(srx_bin())
        .args([
            "protocols",
            "acp-probe",
            "--arg",
            "acp",
            "--arg",
            "--state-dir",
            "--arg",
            &dir_str,
            "--prompt",
            &format!("ping secret={fake_secret}"),
            "--json",
        ])
        .output()
        .map_err(|e| format!("run blocked acp-probe: {e}"))?;
    assert!(
        !blocked_out.status.success(),
        "expected outbound ACP secret guard to block fake secret"
    );
    let blocked_stderr = String::from_utf8_lossy(&blocked_out.stderr);
    assert!(
        blocked_stderr.contains("outbound ACP payload contains secret material"),
        "unexpected blocked stderr: {blocked_stderr}"
    );
    assert!(!blocked_stderr.contains(&fake_secret));

    let probe_out = Command::new(srx_bin())
        .args([
            "protocols",
            "acp-probe",
            "--arg",
            "acp",
            "--arg",
            "--state-dir",
            "--arg",
            &dir_str,
            "--prompt",
            "ping live acp",
            "--json",
        ])
        .output()
        .map_err(|e| format!("run acp-probe: {e}"))?;
    assert!(
        probe_out.status.success(),
        "acp-probe failed: stderr={}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_stdout = String::from_utf8_lossy(&probe_out.stdout);
    let probe_json: Value = serde_json::from_str(probe_stdout.trim()).map_err(|e| e.to_string())?;
    assert_eq!(probe_json["protocol_version"], 1);
    assert_eq!(probe_json["session_id"], "acp-1");
    assert_eq!(probe_json["stop_reason"], "end_turn");

    let out = Command::new(srx_bin())
        .args(["protocols", "surface", "--state-dir", &dir_str, "--json"])
        .output()
        .map_err(|e| format!("run protocols surface: {e}"))?;
    assert!(out.status.success());
    let snap: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let events = snap["state"]["ag_ui_events"]
        .as_array()
        .ok_or_else(|| format!("missing ag_ui_events in {snap}"))?;
    assert_eq!(events.len(), 2, "expected RunStarted + RunFinished: {snap}");
    assert_eq!(events[0]["RunStarted"]["thread_id"], "acp-1");
    assert_eq!(events[1]["RunFinished"]["thread_id"], "acp-1");
    assert!(!snap.to_string().contains(&fake_secret));

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    server
        .join()
        .map_err(|_| "mock UDS server panicked".to_owned())??;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn dap_stdio_ipc_worker_enforces_fail_closed_session_and_eval_guards() -> Result<(), String> {
    let Some(bin) = require_sibling("srx-debug-worker")? else {
        return Ok(());
    };
    let dir = temp_dir("dap-ipc")?;
    let mut child = Command::new(bin)
        .args(["--stdio-ipc", "--workspace"])
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn srx-debug-worker: {e}"))?;

    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "missing srx-debug-worker stdin".to_owned())?;
        let eval_req = srx_proto::DapEvaluateReq {
            session_id: "no-such-session".to_owned(),
            expression: "os.system('id')".to_owned(),
            frame_id: None,
            context: None,
            approval_granted: false,
        };
        let eval_env = srx_proto::RpcEnvelope {
            proto_version: srx_proto::ProtoVersion::CURRENT,
            kind: srx_proto::CMD_DAP_EVALUATE,
            ext_bytes: Vec::new(),
            body_bytes: serde_json::to_vec(&eval_req).map_err(|e| e.to_string())?,
        };
        let stop_req = srx_proto::DapStopReq {
            session_id: "no-such-session".to_owned(),
        };
        let stop_env = srx_proto::RpcEnvelope {
            proto_version: srx_proto::ProtoVersion::CURRENT,
            kind: srx_proto::CMD_DAP_STOP,
            ext_bytes: Vec::new(),
            body_bytes: serde_json::to_vec(&stop_req).map_err(|e| e.to_string())?,
        };
        for (seq, env) in [(0u64, &eval_env), (1u64, &stop_env)] {
            let wire = srx_proto::encode_worker_frame(srx_proto::FrameFlags::empty(), seq, env)
                .map_err(|e| format!("encode_worker_frame: {e}"))?;
            stdin
                .write_all(&wire)
                .map_err(|e| format!("write dap worker frame: {e}"))?;
        }
        stdin.flush().map_err(|e| e.to_string())?;
    }
    drop(child.stdin.take());
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait srx-debug-worker: {e}"))?;
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "srx-debug-worker exited non-zero: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut offset = 0usize;
    let mut seq = srx_proto::StreamSeqTracker::new();
    let mut replies = Vec::new();
    while offset < out.stdout.len() {
        let hdr = srx_proto::decode_worker_frame_header(&out.stdout[offset..])
            .map_err(|e| format!("decode dap header: {e}"))?;
        let total = srx_proto::FRAME_HEADER_LEN
            .checked_add(hdr.payload_len as usize)
            .ok_or_else(|| "dap frame length overflow".to_owned())?;
        let (_h, env) =
            srx_proto::decode_worker_frame(&out.stdout[offset..offset + total], &mut seq)
                .map_err(|e| format!("decode dap frame: {e}"))?;
        replies.push(env);
        offset += total;
    }
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0].kind, srx_proto::CMD_DAP_WORKER_ERROR);
    assert_eq!(replies[1].kind, srx_proto::CMD_DAP_STOP);
    let stop_resp: srx_proto::DapStopResp =
        serde_json::from_slice(&replies[1].body_bytes).map_err(|e| e.to_string())?;
    assert_eq!(stop_resp.session_id, "no-such-session");
    assert!(stop_resp.stopped);
    Ok(())
}

#[cfg(unix)]
struct KillOnDrop(std::process::Child);

#[cfg(unix)]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn post_mcp_http(
    addr: &str,
    host: &str,
    origin: Option<&str>,
    bearer: Option<&str>,
    session_id: Option<&str>,
    body: &str,
) -> Result<(u16, std::collections::BTreeMap<String, String>, String), String> {
    use std::net::TcpStream;
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(o) = origin {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write HTTP request: {e}"))?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| format!("read HTTP response: {e}"))?;
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response: {raw:?}"))?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("bad HTTP status line: {status_line}"))?
        .parse()
        .map_err(|e| format!("bad HTTP status code: {e}"))?;
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((status, headers, resp_body.to_owned()))
}

#[cfg(unix)]
#[test]
fn mcp_listen_streamable_http_enforces_auth_dns_rebinding_and_projects_surface()
-> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    if require_sibling("srx-mcp")?.is_none() {
        return Ok(());
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("sxh{}-{}", std::process::id(), stamp % 100_000));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;
    let sock_path = dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).map_err(|e| format!("bind client.sock: {e}"))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod client.sock: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let server = std::thread::spawn(move || -> Result<(), String> {
        let mut state = srx_proto::ProtocolSurfaceState::default();
        state.a2a_tasks.push(srx_proto::A2aTaskSummary {
            id: "http-task-1".to_owned(),
            context_id: "ctx-http".to_owned(),
            status: srx_proto::A2aTaskStatus::Working,
            trust_rank: srx_proto::TrustRank::UntrustedExternal,
            summary: "live streamable http".to_owned(),
        });
        state.lsp_diags.push(srx_proto::LspDiagSummary {
            uri: "file:///http.rs".to_owned(),
            line: 0,
            character: 0,
            severity: 1,
            code: Some("BIDI".to_owned()),
            message: "bidi diag".to_owned(),
        });
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut recv_seq = srx_proto::StreamSeqTracker::new();
            if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                continue;
            }
            let sh = srx_proto::ServerHello {
                negotiated: srx_proto::ProtoVersion::CURRENT,
                daemon_nonce: [0x71; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let sh_body =
                postcard::to_allocvec(&sh).map_err(|e| format!("encode ServerHello: {e}"))?;
            let sh_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: srx_proto::ipc::KIND_SERVER_HELLO,
                body_bytes: sh_body,
                ext_bytes: Vec::new(),
            };
            if srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                0,
                &sh_env,
                true,
            )
            .is_err()
            {
                continue;
            }
            if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                continue;
            }
            let Ok((_hdr, req_env)) =
                srx_proto::ipc::read_wire_frame(&mut stream, false, &mut recv_seq)
            else {
                continue;
            };
            if req_env.kind != srx_proto::CMD_PROTOCOL_SURFACE_GET {
                let err_env = srx_proto::RpcEnvelope {
                    proto_version: srx_proto::ProtoVersion::CURRENT,
                    kind: req_env.kind,
                    body_bytes: b"unsupported in mock".to_vec(),
                    ext_bytes: Vec::new(),
                };
                let _ = srx_proto::ipc::write_wire_frame(
                    &mut stream,
                    srx_proto::SocketPlane::Client,
                    srx_proto::FrameFlags::ERROR,
                    1,
                    &err_env,
                    false,
                );
                continue;
            }
            let resp = srx_proto::ProtocolSurfaceSnapshotResp {
                state: state.clone(),
            };
            let body = serde_json::to_vec(&resp).map_err(|e| format!("encode resp: {e}"))?;
            let resp_env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: req_env.kind,
                body_bytes: body,
                ext_bytes: Vec::new(),
            };
            let _ = srx_proto::ipc::write_wire_frame(
                &mut stream,
                srx_proto::SocketPlane::Client,
                srx_proto::FrameFlags::empty(),
                1,
                &resp_env,
                false,
            );
        }
        Ok(())
    });

    let token_path = dir.join("mcp.token");
    let mut child = KillOnDrop(
        Command::new(srx_bin())
            .args([
                "mcp",
                "listen",
                "--state-dir",
                &dir.to_string_lossy(),
                "--egress",
                "lan",
                "--allow-tool",
                "srx.protocols.surface",
                "--http",
                "127.0.0.1:0",
                "--token-file",
                &token_path.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn srx mcp listen: {e}"))?,
    );
    let stderr = child
        .0
        .stderr
        .take()
        .ok_or_else(|| "missing srx mcp listen stderr".to_owned())?;
    let mut banner = String::new();
    BufReader::new(stderr)
        .read_line(&mut banner)
        .map_err(|e| format!("read listen banner: {e}"))?;
    let addr = banner
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("http://")?.strip_suffix("/mcp"))
        .ok_or_else(|| format!("unexpected listen banner: {banner:?}"))?
        .to_owned();
    let token = fs::read_to_string(&token_path)
        .map_err(|e| format!("read token file: {e}"))?
        .trim()
        .to_owned();
    assert_eq!(token.len(), 64, "expected 64-char hex bearer token");

    let init_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "conformance", "version": "1" }
        }
    }))
    .map_err(|e| e.to_string())?;

    let (st_unauth, _, _) = post_mcp_http(&addr, &addr, None, None, None, &init_body)?;
    assert_eq!(st_unauth, 401, "missing bearer must return 401");

    let (st_bad_host, _, _) = post_mcp_http(
        &addr,
        "evil.example:9999",
        None,
        Some(&token),
        None,
        &init_body,
    )?;
    assert_eq!(st_bad_host, 403, "spoofed Host must return 403");

    let (st_bad_origin, _, _) = post_mcp_http(
        &addr,
        &addr,
        Some("https://evil.example"),
        Some(&token),
        None,
        &init_body,
    )?;
    assert_eq!(st_bad_origin, 403, "spoofed Origin must return 403");

    let (st_init, init_hdrs, init_resp) =
        post_mcp_http(&addr, &addr, None, Some(&token), None, &init_body)?;
    assert_eq!(st_init, 200, "initialize failed: {init_resp}");
    let session_id = init_hdrs
        .get("mcp-session-id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing Mcp-Session-Id header in {init_hdrs:?}"))?
        .clone();

    let surface_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "srx.protocols.surface", "arguments": {} }
    }))
    .map_err(|e| e.to_string())?;
    let (st_surf, _, surf_resp) = post_mcp_http(
        &addr,
        &addr,
        None,
        Some(&token),
        Some(&session_id),
        &surface_body,
    )?;
    assert_eq!(st_surf, 200, "surface call HTTP failed: {surf_resp}");
    let surf_json: Value = serde_json::from_str(&surf_resp).map_err(|e| e.to_string())?;
    assert!(
        surf_json["error"].is_null(),
        "surface call returned RPC error: {surf_json}"
    );
    assert!(
        surf_resp.contains("http-task-1") && surf_resp.contains("file:///http.rs"),
        "expected projected surface entries in {surf_resp}"
    );

    let denied_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "srx.session.list", "arguments": {} }
    }))
    .map_err(|e| e.to_string())?;
    let (st_denied, _, denied_resp) = post_mcp_http(
        &addr,
        &addr,
        None,
        Some(&token),
        Some(&session_id),
        &denied_body,
    )?;
    assert_eq!(st_denied, 200, "denied call HTTP failed: {denied_resp}");
    let denied_json: Value = serde_json::from_str(&denied_resp).map_err(|e| e.to_string())?;
    assert_eq!(
        denied_json["error"]["code"],
        json!(-32001),
        "ungranted tool must fail closed with -32001: {denied_json}"
    );

    drop(child);
    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    server
        .join()
        .map_err(|_| "mock UDS server panicked".to_owned())??;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn live_srxd_projects_a2a_lsp_acp_and_serves_mcp_http_and_cli() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let Some(srxd_bin) = require_sibling("srxd")? else {
        return Ok(());
    };
    for bin in ["srx-agent", "srx-index", "srx-mcp"] {
        if require_sibling(bin)?.is_none() {
            return Ok(());
        }
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let state_dir =
        std::env::temp_dir().join(format!("sxd{}-{}", std::process::id(), stamp % 100_000));
    let work_dir =
        std::env::temp_dir().join(format!("sxw{}-{}", std::process::id(), stamp % 100_000));
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&state_dir).map_err(|e| format!("mkdir state_dir: {e}"))?;
    fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work_dir: {e}"))?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state_dir: {e}"))?;
    let state_str = state_dir.to_string_lossy().into_owned();
    let work_str = work_dir.to_string_lossy().into_owned();

    let srxd = KillOnDrop(
        Command::new(&srxd_bin)
            .args(["--state-dir", &state_str, "--workspace", &work_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn srxd: {e}"))?,
    );
    let sock = state_dir.join("client.sock");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(sock.exists(), "real srxd client.sock did not appear");

    // 1. A2A worker pushes secret-scrubbed UntrustedExternal task with W3C traceparent.
    let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let (a2a_code, a2a_resps) = run_ndjson_session(
        &["protocols", "a2a-serve", "--daemon-state-dir", &state_str],
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "contextId": "ctx-real-srxd",
                "metadata": {
                    "traceparent": "00-102030405060708090a0b0c0d0e0f001-a1a2a3a4a5a6a7a8-01"
                },
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": format!("real srxd secret={fake_secret}") }]
                }
            }
        })],
    )?;
    assert_eq!(a2a_code, 0);
    assert_eq!(a2a_resps[0]["result"]["state"], "submitted");
    assert!(!a2a_resps[0].to_string().contains(&fake_secret));

    // 2. LSP 3.18 worker pushes Trojan-Source BiDi diagnostic into real srxd.
    let lsp_uri = "file:///live-srxd.rs";
    let mut lsp_child = Command::new(srx_bin())
        .args(["index", "lsp-serve", "--daemon-state-dir", &state_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn lsp-serve: {e}"))?;
    {
        let stdin = lsp_child
            .stdin
            .as_mut()
            .ok_or_else(|| "missing lsp-serve stdin".to_owned())?;
        for msg in [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "capabilities": { "general": { "positionEncodings": ["utf-16"] } } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": lsp_uri,
                        "languageId": "rust",
                        "version": 1,
                        "text": "// \u{202e}bidi live\n"
                    }
                }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": null }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ] {
            stdin
                .write_all(&frame_lsp(&msg)?)
                .map_err(|e| format!("write lsp: {e}"))?;
        }
        stdin.flush().map_err(|e| e.to_string())?;
    }
    drop(lsp_child.stdin.take());
    let lsp_out = lsp_child
        .wait_with_output()
        .map_err(|e| format!("wait lsp-serve: {e}"))?;
    assert!(
        lsp_out.status.success(),
        "lsp-serve failed: stderr={}",
        String::from_utf8_lossy(&lsp_out.stderr)
    );

    // 3. ACP server projects metadata-only AG-UI events with W3C traceparent into real srxd.
    let (acp_code, _acp_resps) = run_ndjson_session(
        &["acp", "--state-dir", &state_str],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": work_str }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": "acp-1",
                    "prompt": "/compact",
                    "_meta": {
                        "traceparent": "00-0102030405060708090a0b0c0d0e0f10-1112131415161718-01"
                    }
                }
            }),
        ],
    )?;
    assert_eq!(acp_code, 0);

    // 4. CLI reads unified state from real srxd.
    let surf_out = Command::new(srx_bin())
        .args(["protocols", "surface", "--state-dir", &state_str, "--json"])
        .output()
        .map_err(|e| format!("run protocols surface: {e}"))?;
    assert!(
        surf_out.status.success(),
        "protocols surface failed: stderr={}",
        String::from_utf8_lossy(&surf_out.stderr)
    );
    let snap: Value = serde_json::from_slice(&surf_out.stdout).map_err(|e| e.to_string())?;
    assert!(
        snap["state"]["a2a_tasks"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "missing a2a_tasks in {snap}"
    );
    assert_eq!(snap["state"]["a2a_tasks"][0]["trust_rank"], 0);
    assert!(!snap.to_string().contains(&fake_secret));
    assert!(
        snap["state"]["lsp_diags"]
            .as_array()
            .is_some_and(|d| d.iter().any(|x| x["uri"] == lsp_uri)),
        "missing lsp_diag for {lsp_uri} in {snap}"
    );
    assert!(
        snap["state"]["ag_ui_events"]
            .as_array()
            .is_some_and(|e| e.len() >= 2),
        "missing ag_ui_events in {snap}"
    );

    // 5. StreamableHTTP MCP listener reads the same unified state from real srxd.
    let token_path = state_dir.join("mcp.token");
    let mut mcp_http = KillOnDrop(
        Command::new(srx_bin())
            .args([
                "mcp",
                "listen",
                "--state-dir",
                &state_str,
                "--egress",
                "lan",
                "--allow-tool",
                "srx.protocols.surface",
                "--http",
                "127.0.0.1:0",
                "--token-file",
                &token_path.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn srx mcp listen: {e}"))?,
    );
    let stderr = mcp_http
        .0
        .stderr
        .take()
        .ok_or_else(|| "missing srx mcp listen stderr".to_owned())?;
    let mut banner = String::new();
    BufReader::new(stderr)
        .read_line(&mut banner)
        .map_err(|e| format!("read listen banner: {e}"))?;
    let addr = banner
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("http://")?.strip_suffix("/mcp"))
        .ok_or_else(|| format!("unexpected listen banner: {banner:?}"))?
        .to_owned();
    let token = fs::read_to_string(&token_path)
        .map_err(|e| format!("read token file: {e}"))?
        .trim()
        .to_owned();
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "live-srxd-e2e", "version": "1" }
        }
    })
    .to_string();
    let (st_init, hdrs, init_resp) =
        post_mcp_http(&addr, &addr, None, Some(&token), None, &init_body)?;
    assert_eq!(st_init, 200, "MCP init failed: {init_resp}");
    let sid = hdrs
        .get("mcp-session-id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing Mcp-Session-Id in {hdrs:?}"))?
        .clone();
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "srx.protocols.surface", "arguments": {} }
    })
    .to_string();
    let (st_call, _, call_resp) =
        post_mcp_http(&addr, &addr, None, Some(&token), Some(&sid), &call_body)?;
    assert_eq!(st_call, 200, "MCP surface call failed: {call_resp}");
    assert!(
        call_resp.contains(lsp_uri) && call_resp.contains("RunFinished"),
        "MCP HTTP surface missing projected state: {call_resp}"
    );
    assert!(!call_resp.contains(&fake_secret));
    drop(mcp_http);

    // 5b. CMD_DIAG_BUNDLE on real srxd reports per-protocol connection, queue-depth, and drop counters.
    let mut rpc = srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
        .map_err(|e| format!("connect client.sock for diag bundle: {e}"))?;
    let diag_bytes = rpc
        .call_raw(srx_proto::CMD_DIAG_BUNDLE, Vec::new())
        .map_err(|e| format!("CMD_DIAG_BUNDLE failed: {e}"))?;
    let diag: srx_proto::DiagBundleDto =
        serde_json::from_slice(&diag_bytes).map_err(|e| format!("decode DiagBundleDto: {e}"))?;
    let counters = diag
        .protocol_counters
        .ok_or_else(|| "missing protocol_counters in CMD_DIAG_BUNDLE".to_owned())?;
    for key in ["mcp", "lsp", "dap", "acp", "a2a", "ag_ui"] {
        assert!(
            counters.contains_key(key),
            "missing protocol counter '{key}' in {counters:?}"
        );
    }
    assert!(counters["a2a"].connections_total >= 1);
    assert!(counters["a2a"].queue_depth >= 1);
    assert!(counters["lsp"].connections_total >= 1);
    assert!(counters["lsp"].queue_depth >= 1);
    assert!(counters["ag_ui"].connections_total >= 2);
    assert!(counters["ag_ui"].queue_depth >= 2);
    assert!(counters["acp"].connections_total >= 1);

    // 6. Clear LSP diagnostics on real srxd and confirm empty list.
    let clear_out = Command::new(srx_bin())
        .args([
            "protocols",
            "clear-lsp",
            "--state-dir",
            &state_str,
            "--uri",
            lsp_uri,
            "--json",
        ])
        .output()
        .map_err(|e| format!("run clear-lsp: {e}"))?;
    assert!(
        clear_out.status.success(),
        "clear-lsp failed: stderr={}",
        String::from_utf8_lossy(&clear_out.stderr)
    );
    let cleared: Value = serde_json::from_slice(&clear_out.stdout).map_err(|e| e.to_string())?;
    assert_eq!(
        cleared["state"]["lsp_diags"].as_array().map(Vec::len),
        Some(0),
        "expected empty lsp_diags after clear-lsp: {cleared}"
    );

    drop(srxd);
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&work_dir);
    Ok(())
}

#[test]
fn doctor_protocols_and_bin_locks_cli_live_roundtrip() -> Result<(), String> {
    for bin in [
        "srx-index",
        "srx-agent",
        "srx-debug-worker",
        "srx-relay",
        "srx-webview",
        "srx-mcp",
        "srx-wasm",
        "srx-telemetry",
        "srx-llm",
    ] {
        if require_sibling(bin)?.is_none() {
            return Ok(());
        }
    }

    let dir = temp_dir("doctor-proto")?;
    let state_dir = dir.join("state");
    let state_str = state_dir.to_string_lossy().into_owned();
    let real_bin = dir.join("mock-lsp");
    fs::write(&real_bin, b"#!/bin/sh\necho ok\n").map_err(|e| format!("write mock-lsp: {e}"))?;
    #[cfg(unix)]
    let target_path = {
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod mock-lsp: {e}"))?;
        let link = dir.join("mock-lsp-link");
        symlink(&real_bin, &link).map_err(|e| format!("symlink mock-lsp: {e}"))?;
        link
    };
    #[cfg(not(unix))]
    let target_path = real_bin.clone();
    let target_str = target_path.to_string_lossy().into_owned();

    let res = (|| -> Result<(), String> {
        let doc1_out = Command::new(srx_bin())
            .args(["doctor", "--protocols", "--state-dir", &state_str, "--json"])
            .output()
            .map_err(|e| format!("run doctor --protocols: {e}"))?;
        assert!(
            doc1_out.status.success(),
            "doctor --protocols failed: stdout={} stderr={}",
            String::from_utf8_lossy(&doc1_out.stdout),
            String::from_utf8_lossy(&doc1_out.stderr)
        );
        let doc1: Value = serde_json::from_slice(&doc1_out.stdout).map_err(|e| e.to_string())?;
        assert_eq!(doc1["ok"], true);
        assert!(
            doc1["helpers"]["available"]
                .as_u64()
                .is_some_and(|n| n >= 9)
        );
        assert_eq!(doc1["checks"]["passed"], 15);
        assert_eq!(doc1["checks"]["failed"], 0);
        assert_eq!(doc1["bin_locks"]["pinned_count"], 0);

        let pin_out = Command::new(srx_bin())
            .args([
                "protocols",
                "bin-locks",
                "pin",
                "--state-dir",
                &state_str,
                "--tool-id",
                "lsp:test",
                "--path",
                &target_str,
                "--read-only",
                "--json",
            ])
            .output()
            .map_err(|e| format!("run bin-locks pin: {e}"))?;
        assert!(
            pin_out.status.success(),
            "bin-locks pin failed: stderr={}",
            String::from_utf8_lossy(&pin_out.stderr)
        );

        let list_out = Command::new(srx_bin())
            .args([
                "protocols",
                "bin-locks",
                "list",
                "--state-dir",
                &state_str,
                "--json",
            ])
            .output()
            .map_err(|e| format!("run bin-locks list: {e}"))?;
        assert!(list_out.status.success());
        let list_json: Value =
            serde_json::from_slice(&list_out.stdout).map_err(|e| e.to_string())?;
        assert_eq!(list_json["count"], 1);
        assert_eq!(list_json["entries"][0]["tool_id"], "lsp:test");

        let verify_out = Command::new(srx_bin())
            .args([
                "protocols",
                "bin-locks",
                "verify",
                "--state-dir",
                &state_str,
                "--json",
            ])
            .output()
            .map_err(|e| format!("run bin-locks verify: {e}"))?;
        assert!(
            verify_out.status.success(),
            "bin-locks verify failed: stderr={}",
            String::from_utf8_lossy(&verify_out.stderr)
        );

        let doc2_out = Command::new(srx_bin())
            .args(["doctor", "--protocols", "--state-dir", &state_str, "--json"])
            .output()
            .map_err(|e| format!("run doctor --protocols after pin: {e}"))?;
        assert!(doc2_out.status.success());
        let doc2: Value = serde_json::from_slice(&doc2_out.stdout).map_err(|e| e.to_string())?;
        assert_eq!(doc2["bin_locks"]["present"], true);
        assert_eq!(doc2["bin_locks"]["pinned_count"], 1);

        fs::write(&real_bin, b"#!/bin/sh\necho drifted\n")
            .map_err(|e| format!("overwrite mock-lsp: {e}"))?;
        let drift_out = Command::new(srx_bin())
            .args([
                "protocols",
                "bin-locks",
                "verify",
                "--state-dir",
                &state_str,
                "--json",
            ])
            .output()
            .map_err(|e| format!("run bin-locks verify after drift: {e}"))?;
        assert!(
            !drift_out.status.success(),
            "expected non-zero exit on bin-locks drift"
        );
        Ok(())
    })();
    let _ = fs::remove_dir_all(&dir);
    res
}

#[test]
fn live_srxd_interaction_queue_provenance_allow_always_and_non_interactive_fail_closed()
-> Result<(), String> {
    use std::time::{Duration, Instant};

    let Some(srxd_bin) = require_sibling("srxd")? else {
        return Ok(());
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let state_dir =
        std::env::temp_dir().join(format!("siq{}-{}", std::process::id(), stamp % 100_000));
    let work_dir =
        std::env::temp_dir().join(format!("siw{}-{}", std::process::id(), stamp % 100_000));
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&work_dir);
    let res = (|| -> Result<(), String> {
        fs::create_dir_all(&state_dir).map_err(|e| format!("mkdir state: {e}"))?;
        fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod state: {e}"))?;
        }
        let state_str = state_dir.to_string_lossy().into_owned();
        let work_str = work_dir.to_string_lossy().into_owned();

        let _srxd = KillOnDrop(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_str, "--workspace", &work_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn srxd: {e}"))?,
        );
        let sock = state_dir.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        // 1. Enqueue Cedar, ACP, MCP elicitation, and MCP sampling entries via CLI.
        for args in [
            vec![
                "protocols",
                "queue",
                "enqueue",
                "--state-dir",
                &state_str,
                "--id",
                "q-cedar",
                "--session",
                "s1",
                "--source",
                "cedar",
                "--fingerprint",
                "fp-cedar",
                "--summary",
                "policy gate",
                "--json",
            ],
            vec![
                "protocols",
                "queue",
                "enqueue",
                "--state-dir",
                &state_str,
                "--id",
                "q-acp",
                "--session",
                "s1",
                "--source",
                "acp-permission",
                "--name",
                "claude",
                "--fingerprint",
                "fp-acp",
                "--summary",
                "run cargo test",
                "--json",
            ],
            vec![
                "protocols",
                "queue",
                "enqueue",
                "--state-dir",
                &state_str,
                "--id",
                "q-elicit",
                "--session",
                "s1",
                "--source",
                "mcp-elicitation",
                "--name",
                "github",
                "--fingerprint",
                "fp-elicit",
                "--summary",
                "create issue",
                "--json",
            ],
            vec![
                "protocols",
                "queue",
                "enqueue",
                "--state-dir",
                &state_str,
                "--id",
                "q-sample",
                "--session",
                "s1",
                "--source",
                "mcp-sampling",
                "--name",
                "sqlite",
                "--fingerprint",
                "fp-sample",
                "--summary",
                "summarize rows",
                "--json",
            ],
        ] {
            let out = Command::new(srx_bin())
                .args(&args)
                .output()
                .map_err(|e| format!("queue enqueue: {e}"))?;
            assert!(
                out.status.success(),
                "queue enqueue failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let list_out = Command::new(srx_bin())
            .args([
                "protocols",
                "queue",
                "list",
                "--state-dir",
                &state_str,
                "--json",
            ])
            .output()
            .map_err(|e| format!("queue list: {e}"))?;
        assert!(list_out.status.success());
        let list_json: Value =
            serde_json::from_slice(&list_out.stdout).map_err(|e| e.to_string())?;
        let items = list_json["items"]
            .as_array()
            .ok_or_else(|| "missing items array".to_owned())?;
        assert_eq!(items.len(), 4);
        assert_eq!(items[0]["provenance_badge"], "[Policy: Cedar]");
        assert_eq!(items[1]["provenance_badge"], "[ACP Agent: claude]");
        assert_eq!(items[2]["provenance_badge"], "[MCP: github]");
        assert_eq!(items[3]["provenance_badge"], "[MCP: sqlite]");

        // 2. Non-TTY `srx protocols queue decide --decision allow-once` fails closed.
        let ni_out = Command::new(srx_bin())
            .args([
                "protocols",
                "queue",
                "decide",
                "--state-dir",
                &state_str,
                "--id",
                "q-acp",
                "--decision",
                "allow-once",
                "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("queue decide non-interactive: {e}"))?;
        assert!(
            !ni_out.status.success(),
            "non-TTY allow-once must fail closed"
        );
        let ni_json: Value = serde_json::from_slice(&ni_out.stdout).map_err(|e| e.to_string())?;
        assert_eq!(ni_json["item"]["status"], 4);

        // 3. Interactive AllowAlways via LocalRpcClient scopes grant to (session, fingerprint),
        //    and Cedar forbid overrides it. Secret-bearing answer_json is rejected.
        let mut client = srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
            .map_err(|e| format!("connect client.sock: {e}"))?;

        let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        let bad_resp = client.call_raw(
            srx_proto::CMD_INTERACTION_DECIDE,
            serde_json::to_vec(&srx_proto::InteractionDecideReq {
                id: "q-elicit".to_owned(),
                decision: srx_proto::InteractionDecisionKind::AllowOnce,
                actor: "operator".to_owned(),
                non_interactive: false,
                answer_json: Some(json!({ "token": fake_gh }).to_string()),
            })
            .map_err(|e| e.to_string())?,
        );
        assert!(
            bad_resp.is_err(),
            "secret-bearing answer_json must fail closed"
        );

        let allow_bytes = client
            .call_raw(
                srx_proto::CMD_INTERACTION_DECIDE,
                serde_json::to_vec(&srx_proto::InteractionDecideReq {
                    id: "q-elicit".to_owned(),
                    decision: srx_proto::InteractionDecisionKind::AllowAlways,
                    actor: "operator".to_owned(),
                    non_interactive: false,
                    answer_json: Some(r#"{"ok":true}"#.to_owned()),
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("interactive allow-always: {e}"))?;
        let allow_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&allow_bytes).map_err(|e| e.to_string())?;
        assert_eq!(
            allow_resp.item.status,
            srx_proto::InteractionStatus::AllowedSessionGrant
        );

        let reuse_bytes = client
            .call_raw(
                srx_proto::CMD_INTERACTION_ENQUEUE,
                serde_json::to_vec(&srx_proto::InteractionEnqueueReq {
                    id: "q-elicit-2".to_owned(),
                    session_id: "s1".to_owned(),
                    source: srx_proto::InteractionSource::McpElicitation {
                        server_name: "github".to_owned(),
                    },
                    tool_fingerprint: "fp-elicit".to_owned(),
                    summary: "same session and fp".to_owned(),
                    cedar_forbidden: false,
                    non_interactive: false,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("reuse grant enqueue: {e}"))?;
        let reuse_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&reuse_bytes).map_err(|e| e.to_string())?;
        assert_eq!(
            reuse_resp.item.status,
            srx_proto::InteractionStatus::AllowedSessionGrant
        );

        let other_sess_bytes = client
            .call_raw(
                srx_proto::CMD_INTERACTION_ENQUEUE,
                serde_json::to_vec(&srx_proto::InteractionEnqueueReq {
                    id: "q-elicit-s2".to_owned(),
                    session_id: "s2".to_owned(),
                    source: srx_proto::InteractionSource::McpElicitation {
                        server_name: "github".to_owned(),
                    },
                    tool_fingerprint: "fp-elicit".to_owned(),
                    summary: "other session".to_owned(),
                    cedar_forbidden: false,
                    non_interactive: false,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("other session enqueue: {e}"))?;
        let other_sess_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&other_sess_bytes).map_err(|e| e.to_string())?;
        assert_eq!(
            other_sess_resp.item.status,
            srx_proto::InteractionStatus::Pending
        );

        let forbid_bytes = client
            .call_raw(
                srx_proto::CMD_INTERACTION_ENQUEUE,
                serde_json::to_vec(&srx_proto::InteractionEnqueueReq {
                    id: "q-elicit-forbid".to_owned(),
                    session_id: "s1".to_owned(),
                    source: srx_proto::InteractionSource::McpElicitation {
                        server_name: "github".to_owned(),
                    },
                    tool_fingerprint: "fp-elicit".to_owned(),
                    summary: "cedar forbid wins".to_owned(),
                    cedar_forbidden: true,
                    non_interactive: false,
                })
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("cedar forbid enqueue: {e}"))?;
        let forbid_resp: srx_proto::InteractionItemResp =
            serde_json::from_slice(&forbid_bytes).map_err(|e| e.to_string())?;
        assert_eq!(
            forbid_resp.item.status,
            srx_proto::InteractionStatus::DeniedCedarForbid
        );

        let diag_bytes = client
            .call_raw(srx_proto::CMD_DIAG_BUNDLE, Vec::new())
            .map_err(|e| format!("diag bundle: {e}"))?;
        let diag: srx_proto::DiagBundleDto =
            serde_json::from_slice(&diag_bytes).map_err(|e| e.to_string())?;
        let counters = diag
            .protocol_counters
            .ok_or_else(|| "missing protocol_counters in diag bundle".to_owned())?;
        assert!(
            counters
                .get("interaction")
                .is_some_and(|c| c.connections_total >= 7),
            "expected interaction counter >= 7, got {counters:?}"
        );
        Ok(())
    })();
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::remove_dir_all(&work_dir);
    res
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Some(candidate);
    }
    None
}

fn write_lsp_frame(writer: &mut impl Write, payload: &Value) -> Result<(), String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len()).map_err(|e| e.to_string())?;
    writer.write_all(&body).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn read_lsp_frame(reader: &mut impl BufRead) -> Result<Value, String> {
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF reading LSP header".to_owned());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_len = rest.trim().parse::<usize>().ok();
        }
    }
    let len = content_len.ok_or_else(|| "missing Content-Length header".to_owned())?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

#[test]
fn sandbox_piped_peer_stderr_ring_scrubs_secrets_caps_16k_and_records_reap() -> Result<(), String> {
    use std::io::Read;
    use std::time::Duration;

    let work_dir = temp_dir("sandbox-stderr-ring")?;
    let provider = srx_sandbox::LocalSandboxProvider::new(false);
    let spec = srx_sandbox::SandboxSpec {
        session_id: srx_proto::SessionId([0x33; 16]),
        requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
        egress_tier: srx_proto::EgressTier::AirgapLocal,
        worktree_root: work_dir.to_string_lossy().into_owned(),
        read_only_mounts: Vec::new(),
        command: vec![
            srx_bin().to_string_lossy().into_owned(),
            "--unknown-flag-to-emit-stderr".to_owned(),
        ],
        clean_env: std::collections::BTreeMap::new(),
        wall_timeout: Duration::from_secs(5),
        memory_limit_bytes: 128 * 1024 * 1024,
        cpu_quota_percent: 100,
        max_pids: 16,
        local_ca_bundle_path: None,
        proxy_listen_addr: None,
        writable_dirs: Vec::new(),
        allow_unix_socket_dir: None,
        inherit_handles: Vec::new(),
        allow_debugger: false,
    };
    let started_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    let mut child = provider.spawn_piped(&spec).map_err(|e| e.to_string())?;
    let drain =
        srx_sandbox::spawn_stderr_ring_drain(child.stderr, srx_sandbox::MAX_STDERR_RING_BYTES);
    let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    if let Ok(mut guard) = drain.ring().lock() {
        guard.push_str(&"x".repeat(srx_sandbox::MAX_STDERR_RING_BYTES + 1024));
        guard.push_str(&format!(" secret={fake_gh}\n"));
    }
    let mut out = Vec::new();
    let _ = child.stdout.read_to_end(&mut out);
    let rec = provider
        .reap_tree_recorded(
            &child.handle,
            "srx:invalid-flag",
            child.pid,
            started_ns,
            srx_sandbox::SandboxReapReason::NormalExit,
            Some(drain),
            Duration::from_millis(200),
        )
        .map_err(|e| e.to_string())?;
    let _ = fs::remove_dir_all(&work_dir);

    assert_eq!(rec.peer_id, "srx:invalid-flag");
    assert!(rec.pid > 0);
    assert!(rec.reaped_ns >= rec.started_ns);
    assert!(!rec.stderr_tail.contains(&fake_gh));
    assert!(rec.stderr_tail.len() <= srx_sandbox::MAX_STDERR_RING_BYTES);
    assert!(rec.stderr_truncated_bytes >= 1024);
    assert!(rec.stderr_redacted_count >= 1);
    Ok(())
}

#[test]
fn opt_in_real_peer_conformance_tier_checks_installed_toolchains() -> Result<(), String> {
    use std::io::Read;
    use std::time::Duration;

    if std::env::var("SRX_CONFORMANCE_REAL_PEERS").ok().as_deref() != Some("1") {
        assert!(find_in_path("definitely-missing-srx-peer-xyz").is_none());
        return Ok(());
    }

    let work_dir = temp_dir("real-peers")?;
    let provider = srx_sandbox::LocalSandboxProvider::new(false);

    if let Some(ra_path) = find_in_path("rust-analyzer") {
        let started_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);
        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([0x44; 16]),
            requested_tier: srx_proto::SandboxTier::Tier2OsSandbox,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: work_dir.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![ra_path.to_string_lossy().into_owned()],
            clean_env: std::collections::BTreeMap::new(),
            wall_timeout: Duration::from_secs(15),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let mut child = provider.spawn_piped(&spec).map_err(|e| e.to_string())?;
        let drain =
            srx_sandbox::spawn_stderr_ring_drain(child.stderr, srx_sandbox::MAX_STDERR_RING_BYTES);
        let mut reader = BufReader::new(child.stdout);
        write_lsp_frame(
            &mut child.stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "processId": null,
                    "rootUri": null,
                    "capabilities": {}
                }
            }),
        )?;
        let reply = read_lsp_frame(&mut reader)?;
        assert!(
            reply["result"]["capabilities"].is_object(),
            "rust-analyzer initialize missing capabilities: {reply}"
        );
        let _ = write_lsp_frame(
            &mut child.stdin,
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": null }),
        );
        let _ = write_lsp_frame(
            &mut child.stdin,
            &json!({ "jsonrpc": "2.0", "method": "exit" }),
        );
        drop(child.stdin);
        let rec = provider
            .reap_tree_recorded(
                &child.handle,
                "lsp:rust-analyzer",
                child.pid,
                started_ns,
                srx_sandbox::SandboxReapReason::NormalExit,
                Some(drain),
                Duration::from_millis(500),
            )
            .map_err(|e| e.to_string())?;
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
    }

    if let Some(lldb_path) = find_in_path("lldb-dap") {
        let started_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);
        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([0x45; 16]),
            requested_tier: srx_proto::SandboxTier::Tier2OsSandbox,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: work_dir.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![
                lldb_path.to_string_lossy().into_owned(),
                "--version".to_owned(),
            ],
            clean_env: std::collections::BTreeMap::new(),
            wall_timeout: Duration::from_secs(10),
            memory_limit_bytes: 256 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: true,
        };
        let mut child = provider.spawn_piped(&spec).map_err(|e| e.to_string())?;
        let drain =
            srx_sandbox::spawn_stderr_ring_drain(child.stderr, srx_sandbox::MAX_STDERR_RING_BYTES);
        let mut buf = Vec::new();
        let _ = child.stdout.read_to_end(&mut buf);
        let rec = provider
            .reap_tree_recorded(
                &child.handle,
                "dap:lldb-dap",
                child.pid,
                started_ns,
                srx_sandbox::SandboxReapReason::NormalExit,
                Some(drain),
                Duration::from_millis(200),
            )
            .map_err(|e| e.to_string())?;
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
    }

    let _ = fs::remove_dir_all(&work_dir);
    Ok(())
}
