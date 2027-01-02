#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_proto::{EgressTier, is_invisible_or_control};
use srx_sandbox::{LoopbackPreviewProxy, PreviewProxy, PreviewRoute};
use srx_webview::hooks::{EngineDiagEvent, EngineTelemetrySink, StderrTelemetrySink};
use srx_webview::{
    BrowserProfileId, FrameElementSpec, IsolatedWebviewEngine, LinkPreviewRequest,
    MCP_UI_IFRAME_SANDBOX, McpUiBridgeIntent, McpUiBridgeSession, McpUiFrameRequest, WebviewAction,
    WebviewError, WebviewPolicy, WebviewRole, is_vault_domain_blocked, render_pdf_visual_preview,
    validate_link_preview_request, validate_mcp_ui_frame,
};
use std::env;
use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::sync::Arc;

fn sanitize_cli_arg(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !is_invisible_or_control(*c))
        .collect();
    if cleaned.len() <= 128 {
        return cleaned;
    }
    let mut end = 128;
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_owned()
}

fn run_self_test() -> Result<(), String> {
    let now_ns = 1_000_000_000i64;
    let proxy = Arc::new(LoopbackPreviewProxy::try_new().map_err(|e| e.to_string())?);
    let fwd = srx_sandbox::generate_forward_uuid().map_err(|e| e.to_string())?;
    let host = proxy.format_loopback_host("main", "wt-1", &fwd);
    proxy
        .register_route(
            &PreviewRoute {
                branch_slug: "main".to_owned(),
                worktree_id: "wt-1".to_owned(),
                forward_uuid: fwd,
                leased_port: 3000,
                loopback_host: host.clone(),
                expires_ns: now_ns + 60_000_000_000,
            },
            now_ns,
        )
        .map_err(|e| e.to_string())?;

    let engine = IsolatedWebviewEngine::new(Some(proxy.clone()), EgressTier::AirgapLocal, false);
    let p_a = BrowserProfileId::parse("profile-a").map_err(|e| e.to_string())?;
    let p_b = BrowserProfileId::parse("profile-b").map_err(|e| e.to_string())?;
    engine
        .open_profile_sync(WebviewPolicy {
            profile: p_a.clone(),
            user_agent_override: Some("SharbhWebview/0.0.1".to_owned()),
            allow_downloads: false,
            preview_proxy_only: true,
        })
        .map_err(|e| e.to_string())?;
    engine
        .open_profile_sync(WebviewPolicy {
            profile: p_b.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: true,
        })
        .map_err(|e| e.to_string())?;

    engine
        .set_cookie(&p_a, "session", "alpha")
        .map_err(|e| e.to_string())?;
    if engine
        .get_cookie(&p_b, "session")
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("profile cookie isolation breached".to_owned());
    }

    let url = format!("http://{host}/index.html");
    let epoch1 = engine
        .navigate(
            &p_a,
            &url,
            &[],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Run".to_owned(),
            }],
            now_ns,
        )
        .map_err(|e| e.to_string())?;
    let refs = engine
        .snapshot_refs_sync(&p_a, 128)
        .map_err(|e| e.to_string())?;
    let first = refs
        .first()
        .ok_or_else(|| "missing @e1 ref".to_owned())?
        .clone();
    let click_json = serde_json::to_string(&WebviewAction::Click).map_err(|e| e.to_string())?;
    let _ = engine
        .invoke_ref_sync(&p_a, &first, &click_json)
        .map_err(|e| e.to_string())?;

    let epoch2 = engine
        .navigate(&p_a, &url, &[], &[], now_ns)
        .map_err(|e| e.to_string())?;
    if epoch2 <= epoch1 {
        return Err("frame_epoch did not advance".to_owned());
    }
    if !matches!(
        engine.invoke_ref_sync(&p_a, &first, &click_json),
        Err(WebviewError::StaleElementEpoch { .. })
    ) {
        return Err("stale @e1 handle was not rejected".to_owned());
    }

    let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Title (Spec) >> endobj\n2 0 obj << /Type /Page >> endobj\n(Hello Sharbh)\n";
    let visual = render_pdf_visual_preview(pdf, 0, 64, 64).map_err(|e| e.to_string())?;
    if !visual.external_handoff_required || !visual.rendered_page.rgba_pixels.is_empty() {
        return Err("expected metadata-only PDF output with external handoff signal".to_owned());
    }

    if !matches!(
        is_vault_domain_blocked("https://1password.com/app", &[]),
        Ok(true)
    ) {
        return Err("vault domain blocklist did not block 1password.com".to_owned());
    }

    let ssrf = validate_link_preview_request(
        &LinkPreviewRequest {
            url: "https://metadata.internal/latest".to_owned(),
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            egress_tier: EgressTier::InternetRelay,
            allow_lan_rfc1918: false,
            redirect_hops: Vec::new(),
        },
        Some(&proxy),
        now_ns,
    );
    if ssrf.is_ok() {
        return Err("metadata SSRF IP was not blocked".to_owned());
    }

    let ui_req = McpUiFrameRequest {
        server_id: "self-test-mcp".to_owned(),
        resource_uri: "ui://mcp.local/panel".to_owned(),
        title: "Self-Test Panel".to_owned(),
        mime_type: "text/html;profile=mcp-app".to_owned(),
        html_payload: "<!doctype html><html><body>ok</body></html>".to_owned(),
        max_payload_bytes: 64 * 1024,
    };
    let grant = validate_mcp_ui_frame(&ui_req).map_err(|e| e.to_string())?;
    if grant.sandbox_attr != MCP_UI_IFRAME_SANDBOX {
        return Err("MCP UI sandbox attribute mismatch".to_owned());
    }
    let mut bad_ui_req = ui_req;
    bad_ui_req.resource_uri = "https://evil.example/panel".to_owned();
    if validate_mcp_ui_frame(&bad_ui_req).is_ok() {
        return Err("non-ui:// MCP frame was not rejected".to_owned());
    }
    let mut bridge = McpUiBridgeSession::new(grant);
    let init = bridge
        .handle_post_message(
            br#"{"jsonrpc":"2.0","id":1,"method":"ui/initialize","params":{}}"#,
            100,
        )
        .map_err(|e| e.to_string())?;
    if !matches!(init, McpUiBridgeIntent::Initialized { .. }) {
        return Err("MCP UI bridge did not initialize".to_owned());
    }
    let call = bridge
        .handle_post_message(
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping","arguments":{}}}"#,
            150,
        )
        .map_err(|e| e.to_string())?;
    if !matches!(call, McpUiBridgeIntent::RequiresCedarAndGrant { .. }) {
        return Err("MCP UI tool call did not require Cedar and grant".to_owned());
    }

    println!(
        "srx-webview self-test OK: profiles=isolated preview_proxy=enforced epochs=pass pdf=rgba vault_blocklist=enforced ssrf=blocked mcp_ui=pass"
    );
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ServeOptions {
    sock_path: String,
    requests: u64,
    egress_tier: EgressTier,
    mode: WebviewRole,
}

#[derive(Debug, PartialEq, Eq)]
enum WebviewCommand {
    Version,
    Help,
    SelfTest,
    Serve(ServeOptions),
    CdpMock(Vec<String>),
}

fn parse_serve_args(args: &[String]) -> Result<ServeOptions, String> {
    use std::path::Path;

    let mut sock: Option<&str> = None;
    let mut requests: Option<u64> = None;
    let mut egress_tier: Option<EgressTier> = None;
    let mut mode: Option<WebviewRole> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" => {
                if sock.is_some() {
                    return Err("duplicate --sock option".to_owned());
                }
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --sock".to_owned())?;
                sock = Some(raw.as_str());
                i += 1;
            }
            "--requests" => {
                if requests.is_some() {
                    return Err("duplicate --requests option".to_owned());
                }
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --requests".to_owned())?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --requests value: {}", sanitize_cli_arg(raw)))?;
                if parsed > 10_000 {
                    return Err("--requests must be 0..=10000 (0 = serve continuously)".to_owned());
                }
                requests = Some(parsed);
                i += 1;
            }
            "--egress" => {
                if egress_tier.is_some() {
                    return Err("duplicate --egress option".to_owned());
                }
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --egress".to_owned())?;
                let parsed = match raw.to_ascii_lowercase().as_str() {
                    "airgap" | "airgap-local" => EgressTier::AirgapLocal,
                    "relay" | "internet" | "internet-relay" => EgressTier::InternetRelay,
                    other => {
                        return Err(format!(
                            "invalid --egress value '{}' (expected airgap or relay)",
                            sanitize_cli_arg(other)
                        ));
                    }
                };
                egress_tier = Some(parsed);
                i += 1;
            }
            "--mode" => {
                if mode.is_some() {
                    return Err("duplicate --mode option".to_owned());
                }
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --mode".to_owned())?;
                let parsed = match raw.to_ascii_lowercase().as_str() {
                    "browser" => WebviewRole::Browser,
                    "media" => WebviewRole::Media,
                    other => {
                        return Err(format!(
                            "invalid --mode value '{}' (expected browser or media)",
                            sanitize_cli_arg(other)
                        ));
                    }
                };
                mode = Some(parsed);
                i += 1;
            }
            other => {
                return Err(format!("unknown serve option: {}", sanitize_cli_arg(other)));
            }
        }
        i += 1;
    }
    let sock_path = sock.ok_or_else(|| {
        "usage: srx-webview serve --sock <path> [--mode <browser|media>] [--requests <N>] [--egress <airgap|relay>]"
            .to_owned()
    })?;
    if sock_path.is_empty()
        || sock_path.trim() != sock_path
        || sock_path.starts_with('-')
        || sock_path.contains('\\')
        || Path::new(sock_path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || sock_path.chars().any(is_invisible_or_control)
    {
        return Err(
            "invalid --sock path: empty, traversal, control, or invisible character".to_owned(),
        );
    }
    let resolved_mode = mode.unwrap_or(WebviewRole::Browser);
    let resolved_egress = egress_tier.unwrap_or(EgressTier::AirgapLocal);
    if resolved_mode == WebviewRole::Media && resolved_egress != EgressTier::AirgapLocal {
        return Err("--mode media requires airgap (zero-network)".to_owned());
    }
    Ok(ServeOptions {
        sock_path: sock_path.to_owned(),
        requests: requests.unwrap_or(1),
        egress_tier: resolved_egress,
        mode: resolved_mode,
    })
}

fn parse_cli_args(args: &[String]) -> Result<WebviewCommand, String> {
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            if args.len() != 1 {
                return Err("unexpected trailing arguments after --version".to_owned());
            }
            Ok(WebviewCommand::Version)
        }
        Some("--self-test") => {
            if args.len() != 1 {
                return Err("unexpected trailing arguments after --self-test".to_owned());
            }
            Ok(WebviewCommand::SelfTest)
        }
        Some("serve") => Ok(WebviewCommand::Serve(parse_serve_args(&args[1..])?)),
        Some("cdp-mock") => Ok(WebviewCommand::CdpMock(args[1..].to_vec())),
        Some("--help") | Some("-h") => {
            if args.len() != 1 {
                return Err("unexpected trailing arguments after --help".to_owned());
            }
            Ok(WebviewCommand::Help)
        }
        None => Ok(WebviewCommand::Help),
        Some(other) => Err(format!("unknown argument: {}", sanitize_cli_arg(other))),
    }
}

#[cfg(unix)]
fn run_serve(opts: ServeOptions) -> Result<(), String> {
    use srx_webview::WebviewIpcServer;
    use std::path::Path;

    let server = WebviewIpcServer::bind(Path::new(&opts.sock_path)).map_err(|e| e.to_string())?;
    let mut engine = IsolatedWebviewEngine::new(None, opts.egress_tier, false);
    if let Ok(raw) = std::env::var("SRX_HTML_ALLOWLIST") {
        let origins: Vec<&str> = raw
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect();
        engine = engine
            .with_html_allowlist(&origins)
            .map_err(|e| e.to_string())?;
    }
    let telemetry = StderrTelemetrySink;
    if opts.requests == 0 {
        loop {
            if let Err(err) = server.serve_one_for_role(&engine, opts.mode) {
                telemetry.record_event(EngineDiagEvent {
                    code: "WEBVIEW-IPC",
                    message: format!(
                        "srx-webview request error: {}",
                        sanitize_cli_arg(&err.to_string())
                    ),
                });
            }
        }
    }
    for _ in 0..opts.requests {
        server
            .serve_one_for_role(&engine, opts.mode)
            .map_err(|e| e.to_string())?;
    }
    println!(
        "srx-webview serve OK: mode={} handled={} sock={}",
        opts.mode.as_str(),
        opts.requests,
        sanitize_cli_arg(&opts.sock_path)
    );
    Ok(())
}

#[cfg(not(unix))]
fn run_serve(_opts: ServeOptions) -> Result<(), String> {
    Err("srx-webview serve over UDS requires Unix".to_owned())
}

fn run_cdp_mock(raw_args: &[String]) -> Result<(), String> {
    use srx_webview::{MAX_CDP_FRAME_BYTES, validate_tier_a_launch_args};
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::path::Path;

    let profile_dir = raw_args
        .iter()
        .find_map(|a| a.strip_prefix("--user-data-dir="))
        .ok_or_else(|| "cdp-mock requires --user-data-dir=<path>".to_owned())?;
    let refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    validate_tier_a_launch_args(&refs, Path::new(profile_dir)).map_err(|e| e.to_string())?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

    loop {
        let mut buf = Vec::new();
        let read = reader
            .by_ref()
            .take((MAX_CDP_FRAME_BYTES + 1) as u64)
            .read_until(b'\0', &mut buf)
            .map_err(|e| format!("cdp-mock stdin read failed: {e}"))?;
        if read == 0 {
            break;
        }
        if buf.last() != Some(&b'\0') || buf.len() > MAX_CDP_FRAME_BYTES + 1 {
            return Err("cdp-mock frame exceeded bound or lacked NUL terminator".to_owned());
        }
        buf.pop();
        let req: serde_json::Value = match serde_json::from_slice(&buf) {
            Ok(v) => v,
            Err(e) => return Err(format!("cdp-mock invalid JSON: {e}")),
        };
        let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = req
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let resp = match method {
            "Emulation.setDeviceMetricsOverride"
            | "Page.reload"
            | "Input.dispatchMouseEvent"
            | "Input.dispatchKeyEvent" => serde_json::json!({ "id": id, "result": {} }),
            "Page.navigate" => {
                serde_json::json!({ "id": id, "result": { "frameId": "mock-frame-1" } })
            }
            "Page.captureScreenshot" => {
                serde_json::json!({ "id": id, "result": { "data": png_b64 } })
            }
            "Accessibility.getFullAXTree" => serde_json::json!({
                "id": id,
                "result": {
                    "nodes": [{ "nodeId": "1", "role": { "value": "RootWebArea" } }]
                }
            }),
            _ => serde_json::json!({
                "id": id,
                "error": { "code": -32601, "message": "method denied" }
            }),
        };
        let mut out = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
        out.push(b'\0');
        writer
            .write_all(&out)
            .map_err(|e| format!("cdp-mock stdout write failed: {e}"))?;
        writer
            .flush()
            .map_err(|e| format!("cdp-mock stdout flush failed: {e}"))?;
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    // `srxd` passes `--parent-pid`, so that no worker survives it.
    srx_sys::watch_parent_from_args(&mut args)?;
    match parse_cli_args(&args)? {
        WebviewCommand::Version => {
            println!("srx-webview {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        WebviewCommand::SelfTest => run_self_test(),
        WebviewCommand::Serve(opts) => run_serve(opts),
        WebviewCommand::CdpMock(raw) => run_cdp_mock(&raw),
        WebviewCommand::Help => {
            println!(
                "Usage: srx-webview [--version | --self-test | serve --sock <path> [--mode <browser|media>] [--requests <N>] [--egress <airgap|relay>] [--parent-pid <pid>] | cdp-mock --remote-debugging-pipe --user-data-dir=<dir>]"
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            StderrTelemetrySink.record_event(EngineDiagEvent {
                code: "WEBVIEW-FATAL",
                message: format!("error: {msg}"),
            });
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn top_level_flags_reject_trailing_arguments() {
        assert_eq!(
            parse_cli_args(&args(&["--version"])),
            Ok(WebviewCommand::Version)
        );
        assert_eq!(
            parse_cli_args(&args(&["--self-test"])),
            Ok(WebviewCommand::SelfTest)
        );
        assert_eq!(parse_cli_args(&args(&["--help"])), Ok(WebviewCommand::Help));
        assert!(parse_cli_args(&args(&["--version", "--extra"])).is_err());
        assert!(parse_cli_args(&args(&["--self-test", "extra"])).is_err());
        assert!(parse_cli_args(&args(&["--help", "extra"])).is_err());
    }

    #[test]
    fn serve_rejects_duplicate_flags_missing_sock_and_hangul_filler() {
        assert!(parse_cli_args(&args(&["serve", "--sock"])).is_err());
        assert!(parse_cli_args(&args(&["serve", "--sock", "/tmp/a", "--sock", "/tmp/b"])).is_err());
        assert!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/a",
                "--requests",
                "1",
                "--requests",
                "2",
            ]))
            .is_err()
        );
        assert!(
            parse_cli_args(&args(&[
                "serve", "--sock", "/tmp/a", "--egress", "airgap", "--egress", "relay",
            ]))
            .is_err()
        );
        assert!(parse_cli_args(&args(&["serve", "--sock", "/tmp/a\u{3164}b"])).is_err());
        assert_eq!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/wv.sock",
                "--requests",
                "5",
                "--egress",
                "relay",
            ])),
            Ok(WebviewCommand::Serve(ServeOptions {
                sock_path: "/tmp/wv.sock".to_owned(),
                requests: 5,
                egress_tier: EgressTier::InternetRelay,
                mode: WebviewRole::Browser,
            }))
        );
    }

    #[test]
    fn serve_mode_flag_parses_roles_and_enforces_media_airgap() {
        assert_eq!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/wv.sock",
                "--mode",
                "media"
            ])),
            Ok(WebviewCommand::Serve(ServeOptions {
                sock_path: "/tmp/wv.sock".to_owned(),
                requests: 1,
                egress_tier: EgressTier::AirgapLocal,
                mode: WebviewRole::Media,
            }))
        );
        assert_eq!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/wv.sock",
                "--mode",
                "browser",
                "--egress",
                "relay",
            ])),
            Ok(WebviewCommand::Serve(ServeOptions {
                sock_path: "/tmp/wv.sock".to_owned(),
                requests: 1,
                egress_tier: EgressTier::InternetRelay,
                mode: WebviewRole::Browser,
            }))
        );
        assert!(parse_cli_args(&args(&["serve", "--sock", "/tmp/wv.sock", "--mode"])).is_err());
        assert!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/wv.sock",
                "--mode",
                "invalid",
            ]))
            .is_err()
        );
        assert!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/wv.sock",
                "--mode",
                "media",
                "--mode",
                "browser",
            ]))
            .is_err()
        );
        assert!(
            parse_cli_args(&args(&[
                "serve",
                "--sock",
                "/tmp/wv.sock",
                "--mode",
                "media",
                "--egress",
                "relay",
            ]))
            .is_err()
        );
        for bad_sock in [
            "-flag.sock",
            "/tmp/a\\b.sock",
            " /tmp/wv.sock",
            "/tmp/a\u{FFF9}b.sock",
            "/tmp/a\u{00AD}b.sock",
            "/tmp/a\u{034F}b.sock",
            "/tmp/a\u{3164}b.sock",
            "/tmp/a\u{E0001}b.sock",
        ] {
            assert!(
                parse_cli_args(&args(&["serve", "--sock", bad_sock])).is_err(),
                "expected rejection for --sock {bad_sock:?}"
            );
        }
        assert_eq!(
            sanitize_cli_arg("a\u{00AD}\u{034F}\u{3164}\u{E0001}b"),
            "ab"
        );
    }
}
