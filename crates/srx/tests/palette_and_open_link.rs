//! External Tier 1 tests for `srx palette`, flag-safe `srx open-link --`, `srx doctor`, and `srx ask`.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::process::Command;

fn srx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_srx")
}

#[test]
fn doctor_reports_protocol_handler_and_ask_alias_remains_live() {
    let doctor_out = Command::new(srx_bin())
        .args(["doctor", "--json"])
        .output()
        .unwrap_or_else(|e| panic!("run srx doctor --json: {e}"));
    assert!(
        doctor_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&doctor_out.stdout)
        .unwrap_or_else(|e| panic!("invalid doctor JSON: {e}"));
    let ph = val
        .get("protocol_handler")
        .unwrap_or_else(|| panic!("missing protocol_handler in doctor JSON"));
    assert_eq!(
        ph.get("bridge_command").and_then(|v| v.as_str()),
        Some("srx open-link -- <uri>")
    );

    let ask_out = Command::new(srx_bin())
        .args(["ask", "--help"])
        .output()
        .unwrap_or_else(|e| panic!("run srx ask --help: {e}"));
    assert!(
        ask_out.status.success(),
        "srx ask alias broke: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
}

#[cfg(unix)]
mod unix_ipc {
    use super::srx_bin;
    use srx_proto::{
        CMD_DEEP_LINK_DISPATCH, CMD_PALETTE_QUERY, CMD_PALETTE_SUMMON, CMD_PING,
        DeepLinkDispatchReq, DeepLinkDispatchResp, FrameFlags, KIND_CLIENT_HELLO,
        KIND_SERVER_HELLO, LinkActionMode, PaletteEntry, PaletteQueryReq, PaletteQueryResp,
        PaletteSummonReq, PaletteSummonResp, ProtoVersion, RpcEnvelope, SocketPlane,
        StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sp-{tag}-{}-{nanos:x}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    fn spawn_mock_daemon(state_dir: &Path) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
        let sock_path = state_dir.join("client.sock");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("nonblocking: {e}"));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let mut rx = StreamSeqTracker::new();
                let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
                    continue;
                };
                if hello.kind != KIND_CLIENT_HELLO {
                    continue;
                }
                let mut sh_bytes = Vec::with_capacity(36);
                sh_bytes.extend_from_slice(&[
                    srx_proto::PROTO_MAJOR as u8,
                    srx_proto::PROTO_MINOR as u8,
                ]);
                sh_bytes.extend_from_slice(&[7u8; 32]);
                sh_bytes.extend_from_slice(&[0u8, 0u8]);
                let sh = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: sh_bytes,
                    ext_bytes: Vec::new(),
                };
                if write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    0,
                    &sh,
                    true,
                )
                .is_err()
                {
                    continue;
                }
                if read_wire_frame(&mut stream, true, &mut rx).is_err() {
                    continue;
                }
                let Ok((_hdr, req)) = read_wire_frame(&mut stream, false, &mut rx) else {
                    continue;
                };
                let resp_bytes = match req.kind {
                    CMD_PING => br#"{"ok":true}"#.to_vec(),
                    CMD_PALETTE_SUMMON => {
                        let _parsed: PaletteSummonReq =
                            serde_json::from_slice(&req.body_bytes).unwrap_or_default();
                        serde_json::to_vec(&PaletteSummonResp { delivered: true })
                            .unwrap_or_default()
                    }
                    CMD_PALETTE_QUERY => {
                        let parsed: PaletteQueryReq = serde_json::from_slice(&req.body_bytes)
                            .unwrap_or_else(|e| panic!("bad PaletteQueryReq: {e}"));
                        let all = [
                            PaletteEntry {
                                id: "cmd:show-plan".to_owned(),
                                title: "Show Plan".to_owned(),
                                kind: "command".to_owned(),
                                workspace: None,
                            },
                            PaletteEntry {
                                id: "cmd:review-diff".to_owned(),
                                title: "Review Diff".to_owned(),
                                kind: "command".to_owned(),
                                workspace: None,
                            },
                        ];
                        let start = parsed
                            .cursor
                            .as_deref()
                            .and_then(|c| c.parse::<usize>().ok())
                            .unwrap_or(0);
                        let limit = usize::from(parsed.limit.max(1));
                        let filtered: Vec<PaletteEntry> = all
                            .iter()
                            .filter(|e| {
                                parsed.query.is_empty()
                                    || e.title
                                        .to_ascii_lowercase()
                                        .contains(&parsed.query.to_ascii_lowercase())
                            })
                            .cloned()
                            .collect();
                        let items: Vec<PaletteEntry> =
                            filtered.iter().skip(start).take(limit).cloned().collect();
                        let next_cursor = (start + items.len() < filtered.len())
                            .then(|| (start + items.len()).to_string());
                        serde_json::to_vec(&PaletteQueryResp { items, next_cursor })
                            .unwrap_or_default()
                    }
                    CMD_DEEP_LINK_DISPATCH => {
                        let parsed: DeepLinkDispatchReq = serde_json::from_slice(&req.body_bytes)
                            .unwrap_or_else(|e| panic!("bad DeepLinkDispatchReq: {e}"));
                        let resp = if parsed.raw_uri.starts_with("sharbh://v1/") {
                            DeepLinkDispatchResp {
                                mode: LinkActionMode::Open,
                                action: None,
                                approval_id: None,
                                challenge_blake3: None,
                                deny_reason: None,
                            }
                        } else {
                            DeepLinkDispatchResp {
                                mode: LinkActionMode::Deny,
                                action: None,
                                approval_id: None,
                                challenge_blake3: None,
                                deny_reason: Some("unsupported deep link scheme".to_owned()),
                            }
                        };
                        serde_json::to_vec(&resp).unwrap_or_default()
                    }
                    _ => br#"{"ok":false}"#.to_vec(),
                };
                let reply = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: req.kind,
                    body_bytes: resp_bytes,
                    ext_bytes: Vec::new(),
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    1,
                    &reply,
                    false,
                );
            }
        });
        (stop, handle)
    }

    #[test]
    fn palette_summon_and_paginated_query_roundtrip() {
        let dir = unique_temp_dir("palette");
        let (stop, handle) = spawn_mock_daemon(&dir);

        let summon = Command::new(srx_bin())
            .args([
                "palette",
                "--query",
                "review diff",
                "--state-dir",
                dir.to_str().unwrap_or_default(),
            ])
            .output()
            .unwrap_or_else(|e| panic!("run palette summon: {e}"));
        assert!(
            summon.status.success(),
            "summon failed: {}",
            String::from_utf8_lossy(&summon.stderr)
        );

        let page1 = Command::new(srx_bin())
            .args([
                "palette",
                "--query",
                "",
                "--json",
                "--limit",
                "1",
                "--state-dir",
                dir.to_str().unwrap_or_default(),
            ])
            .output()
            .unwrap_or_else(|e| panic!("run palette query page 1: {e}"));
        assert!(page1.status.success());
        let p1: PaletteQueryResp =
            serde_json::from_slice(&page1.stdout).unwrap_or_else(|e| panic!("parse page1: {e}"));
        assert_eq!(p1.items.len(), 1);
        let cursor = p1
            .next_cursor
            .unwrap_or_else(|| panic!("expected next_cursor"));

        let page2 = Command::new(srx_bin())
            .args([
                "palette",
                "--query",
                "",
                "--json",
                "--limit",
                "1",
                "--cursor",
                &cursor,
                "--state-dir",
                dir.to_str().unwrap_or_default(),
            ])
            .output()
            .unwrap_or_else(|e| panic!("run palette query page 2: {e}"));
        assert!(page2.status.success());
        let p2: PaletteQueryResp =
            serde_json::from_slice(&page2.stdout).unwrap_or_else(|e| panic!("parse page2: {e}"));
        assert_eq!(p2.items.len(), 1);
        assert!(p2.next_cursor.is_none());

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_link_blocks_flag_injection_and_auto_exec() {
        let dir = unique_temp_dir("open-link");
        let (stop, handle) = spawn_mock_daemon(&dir);
        let sd = dir.to_str().unwrap_or_default();

        let ok = Command::new(srx_bin())
            .args([
                "open-link",
                "--state-dir",
                sd,
                "--no-spawn-ui",
                "--json",
                "--",
                "sharbh://v1/show-plan",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run open-link ok: {e}"));
        assert!(
            ok.status.success(),
            "open-link ok failed: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let ok_resp: DeepLinkDispatchResp =
            serde_json::from_slice(&ok.stdout).unwrap_or_else(|e| panic!("parse ok resp: {e}"));
        assert_eq!(ok_resp.mode, LinkActionMode::Open);

        for injected in ["--safe-mode", "--config=/etc/passwd", "srx://run?cmd=id"] {
            let res = Command::new(srx_bin())
                .args([
                    "open-link",
                    "--state-dir",
                    sd,
                    "--no-spawn-ui",
                    "--json",
                    "--",
                    injected,
                ])
                .output()
                .unwrap_or_else(|e| panic!("run open-link {injected}: {e}"));
            assert_eq!(
                res.status.code(),
                Some(2),
                "expected exit 2 for `{injected}`, stderr: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            let deny_resp: DeepLinkDispatchResp = serde_json::from_slice(&res.stdout)
                .unwrap_or_else(|e| panic!("parse deny resp for {injected}: {e}"));
            assert_eq!(deny_resp.mode, LinkActionMode::Deny);
        }

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
