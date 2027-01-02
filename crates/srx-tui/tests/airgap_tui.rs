#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for persistent `[AIRGAP:LOCAL]` and `[BLE:ACTIVE]` header badges in `srx-tui`.

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use srx_kit::ProximitySurfaceView;
use srx_proto::{EgressTier, HostRadioAdvisory};
use srx_tui::{TuiApp, render_app};

fn render_header_text(app: &TuiApp) -> Result<String, Box<dyn std::error::Error>> {
    let backend = TestBackend::new(140, 32);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|frame| render_app(frame, app))?;
    let buf = terminal.backend().buffer();
    let mut text = String::new();
    for y in 0..3u16 {
        for x in 0..140u16 {
            text.push_str(buf[(x, y)].symbol());
        }
        text.push('\n');
    }
    Ok(text)
}

#[test]
fn tui_header_shows_airgap_and_ble_badges_with_airgap_override()
-> Result<(), Box<dyn std::error::Error>> {
    let mut app = TuiApp::new();
    let initial = render_header_text(&app)?;
    assert!(initial.contains("[AIRGAP:LOCAL]"), "header was:\n{initial}");
    assert!(!initial.contains("[BLE:ACTIVE]"), "header was:\n{initial}");

    // Under AirgapLocal, attempting to activate proximity stays overridden.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    assert!(!app.proximity_view.radio_active);
    let still_airgap = render_header_text(&app)?;
    assert!(still_airgap.contains("[AIRGAP:LOCAL]"));
    assert!(!still_airgap.contains("[BLE:ACTIVE]"));

    // Transition to LanVpnMesh and activate proximity badge.
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    let active_ble = render_header_text(&app)?;
    assert!(!active_ble.contains("[AIRGAP:LOCAL]"));
    assert!(
        active_ble.contains("[BLE:ACTIVE]"),
        "header was:\n{active_ble}"
    );

    // Returning to AirgapLocal immediately suppresses [BLE:ACTIVE].
    app.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
    assert!(!app.proximity_view.radio_active);
    let reverted = render_header_text(&app)?;
    assert!(reverted.contains("[AIRGAP:LOCAL]"));
    assert!(!reverted.contains("[BLE:ACTIVE]"));
    Ok(())
}

#[test]
fn tui_proximity_disclosure_line_respects_airgap_override() {
    let mut app = TuiApp::new();
    assert_eq!(app.proximity_disclosure_line(), None);

    app.set_proximity_view(ProximitySurfaceView::active(900, None));
    assert_eq!(app.proximity_disclosure_line(), None);

    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    app.set_proximity_view(ProximitySurfaceView::active(900, None));
    let line = app.proximity_disclosure_line();
    let Some(text) = line else {
        panic!("expected proximity disclosure line when active under LanVpnMesh");
    };
    assert!(text.contains("0x2A00"), "disclosure was: {text}");
    assert!(
        text.contains("Bluetooth controller"),
        "disclosure was: {text}"
    );
    assert!(text.contains("900s"), "disclosure was: {text}");
    assert!(
        text.contains("srx bundle export --change <id>"),
        "disclosure was: {text}"
    );

    app.set_proximity_view(ProximitySurfaceView::active(900, None).with_dtn_telemetry(
        Some("l2cap_coc".to_owned()),
        5,
        2,
        3,
        1,
    ));
    let tel_line = app.proximity_disclosure_line();
    let Some(tel_text) = tel_line else {
        panic!("expected DTN telemetry disclosure line");
    };
    assert!(
        tel_text.contains("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1"),
        "disclosure was: {tel_text}"
    );

    app.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
    assert_eq!(app.proximity_disclosure_line(), None);

    // Binary 17-byte DTN telemetry wire codec respects AirgapLocal override and rejects malformed frames.
    let wire: [u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES] =
        [2, 5, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0];
    assert!(app.apply_dtn_telemetry_wire(&wire).is_ok());
    assert_eq!(app.proximity_disclosure_line(), None);
    assert_eq!(
        app.dtn_telemetry_wire(),
        Ok([0u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES])
    );

    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    app.set_proximity_view(ProximitySurfaceView::active(900, None));
    assert!(app.apply_dtn_telemetry_wire(&wire).is_ok());
    assert!(
        app.proximity_disclosure_line()
            .as_deref()
            .is_some_and(|s| s.contains("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1"))
    );
    assert_eq!(app.dtn_telemetry_wire(), Ok(wire));
    assert!(app.apply_dtn_telemetry_wire(&wire[..16]).is_err());
    let mut bad_mode = wire;
    bad_mode[0] = 9;
    assert!(app.apply_dtn_telemetry_wire(&bad_mode).is_err());
}

#[test]
fn tui_header_keeps_airgap_and_approval_beacons_visible_at_80_cols()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_proto::{ApprovalCard, ContentDigest, SessionId, Sha256Digest};
    use srx_tui::ApprovalModal;

    let mut app = TuiApp::new();
    let mut modal = ApprovalModal::new(ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "wt-main".to_owned(),
        agent_label: "agent-1".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["inv-5-egress-require-approval".to_owned()],
        scope_summary: "egress call".to_owned(),
        command_preview: "curl https://example.com".to_owned(),
        diff_hunks: Vec::new(),
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["src/lib.rs".to_owned()],
        action_risk: 2,
        reversible: true,
        tainted: false,
        session_scope_eligible: true,
        prompt_options: vec!["Allow once".to_owned(), "Deny".to_owned()],
        arming_deadzone_ms: 400,
        expires_ns: 9_999_999_999,
    });
    modal.minimized = true;
    app.approval_modal = Some(modal);

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|frame| render_app(frame, &app))?;
    let buf = terminal.backend().buffer();
    let mut header = String::new();
    for y in 0..3u16 {
        for x in 0..80u16 {
            header.push_str(buf[(x, y)].symbol());
        }
        header.push('\n');
    }
    assert!(header.contains("[AIRGAP:LOCAL]"), "header was:\n{header}");
    assert!(
        header.contains("[APPROVAL PENDING (Alt+A)]"),
        "header was:\n{header}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn tui_daemon_bridge_syncs_egress_and_proximity_badges_live()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_proto::{
        CMD_PING, FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
        SocketPlane, StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_tui::DaemonBridge;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = PathBuf::from(format!(
        "/tmp/stui-{}-{}",
        std::process::id(),
        nanos % 1_000_000
    ));
    std::fs::create_dir_all(&dir)?;
    let sock = dir.join("client.sock");
    let listener = UnixListener::bind(&sock)?;
    listener.set_nonblocking(true)?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = std::sync::Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        let mut accepted = 0usize;
        while accepted < 2 && !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((mut s, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            accepted += 1;
            let _ = s.set_nonblocking(false);
            let mut rx = StreamSeqTracker::new();
            let Ok((_h, hello)) = read_wire_frame(&mut s, true, &mut rx) else {
                continue;
            };
            if hello.kind != KIND_CLIENT_HELLO {
                continue;
            }
            let mut sh_bytes = Vec::with_capacity(36);
            sh_bytes
                .extend_from_slice(&[srx_proto::PROTO_MAJOR as u8, srx_proto::PROTO_MINOR as u8]);
            sh_bytes.extend_from_slice(&[3u8; 32]);
            sh_bytes.extend_from_slice(&[0u8, 0u8]);
            let sh = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: sh_bytes,
                ext_bytes: Vec::new(),
            };
            if write_wire_frame(
                &mut s,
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
            if read_wire_frame(&mut s, true, &mut rx).is_err() {
                continue;
            }
            let mut tx_seq = 1u64;
            while let Ok((_hdr, req)) = read_wire_frame(&mut s, false, &mut rx) {
                let body_bytes = match req.kind {
                    CMD_PING => br#"{"egress_tier":1}"#.to_vec(),
                    k if k == rpc_kind::CMD_PROXIMITY_STATUS => {
                        br#"{"active":true,"remaining_ttl_secs":900}"#.to_vec()
                    }
                    _ => b"[]".to_vec(),
                };
                let resp = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: req.kind,
                    body_bytes,
                    ext_bytes: Vec::new(),
                };
                if write_wire_frame(
                    &mut s,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    tx_seq,
                    &resp,
                    false,
                )
                .is_err()
                {
                    break;
                }
                tx_seq += 1;
            }
        }
    });

    let mut bridge = DaemonBridge::new(dir.clone());
    let mut app = TuiApp::new();
    assert!(bridge.sync_into(&mut app));
    assert_eq!(app.airgap_view.egress_tier, EgressTier::LanVpnMesh);
    assert!(app.proximity_view.radio_active);
    assert_eq!(app.proximity_view.ttl_remaining_secs, 900);
    let header = render_header_text(&app)?;
    assert!(!header.contains("[AIRGAP:LOCAL]"), "header was:\n{header}");
    assert!(header.contains("[BLE:ACTIVE]"), "header was:\n{header}");

    let prox = bridge
        .query_proximity_status()
        .map_err(|e| format!("query_proximity_status: {e}"))?;
    assert!(prox.radio_active);
    assert_eq!(prox.ttl_remaining_secs, 900);

    drop(bridge);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn tui_daemon_bridge_proximity_enable_disable_and_airgap_fail_closed() -> Result<(), String> {
    use srx_proto::{
        FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, SocketPlane,
        StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_tui::DaemonBridge;
    use std::os::unix::net::UnixListener;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-tui-prox-w15-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let sock = dir.join("client.sock");
    let listener = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = std::sync::Arc::clone(&stop);

    let bridge = DaemonBridge::new(dir.clone());
    // AirgapLocal and invalid TTL fail closed before touching the socket.
    assert!(
        bridge
            .enable_proximity(EgressTier::AirgapLocal, Some(60))
            .is_err()
    );
    assert!(
        bridge
            .enable_proximity(EgressTier::LanVpnMesh, Some(0))
            .is_err()
    );
    assert!(
        bridge
            .enable_proximity(EgressTier::LanVpnMesh, Some(86_401))
            .is_err()
    );
    assert!(
        bridge
            .pair_proximity(EgressTier::AirgapLocal, "ABCD-1234", true)
            .is_err()
    );
    assert!(
        bridge
            .pair_proximity(EgressTier::LanVpnMesh, "ABCD-1234", false)
            .is_err()
    );
    assert!(
        bridge
            .pair_proximity(EgressTier::LanVpnMesh, "ab", true)
            .is_err()
    );
    assert!(
        bridge
            .pair_proximity(EgressTier::LanVpnMesh, "BAD FP!", true)
            .is_err()
    );
    assert!(
        bridge
            .enqueue_proximity(EgressTier::AirgapLocal, 128, false, None)
            .is_err()
    );
    assert!(
        bridge
            .enqueue_proximity(EgressTier::LanVpnMesh, 0, false, None)
            .is_err()
    );
    assert!(
        bridge
            .enqueue_proximity(EgressTier::LanVpnMesh, 128, false, Some("-opt"))
            .is_err()
    );
    assert!(
        bridge
            .enqueue_proximity(EgressTier::LanVpnMesh, 128, false, Some("../escape"))
            .is_err()
    );

    let server = std::thread::spawn(move || {
        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((mut s, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            let _ = s.set_nonblocking(false);
            let mut rx = StreamSeqTracker::new();
            let Ok((_h, hello)) = read_wire_frame(&mut s, true, &mut rx) else {
                continue;
            };
            if hello.kind != KIND_CLIENT_HELLO {
                continue;
            }
            let mut sh_bytes = Vec::with_capacity(36);
            sh_bytes
                .extend_from_slice(&[srx_proto::PROTO_MAJOR as u8, srx_proto::PROTO_MINOR as u8]);
            sh_bytes.extend_from_slice(&[3u8; 32]);
            sh_bytes.extend_from_slice(&[0u8, 0u8]);
            let sh = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: sh_bytes,
                ext_bytes: Vec::new(),
            };
            if write_wire_frame(
                &mut s,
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
            if read_wire_frame(&mut s, true, &mut rx).is_err() {
                continue;
            }
            let mut tx_seq = 1u64;
            while let Ok((_hdr, req)) = read_wire_frame(&mut s, false, &mut rx) {
                let body_bytes = match req.kind {
                    k if k == rpc_kind::CMD_PROXIMITY_ENABLE => {
                        br#"{"active":true,"remaining_ttl_secs":600,"transport_mode":"l2cap_coc","spool_queued":4,"spool_control":1,"spool_bulk":3,"spool_tombstones":2}"#.to_vec()
                    }
                    k if k == rpc_kind::CMD_PROXIMITY_PAIR => {
                        br#"{"paired":true,"session_id":"sess-w17","peer_short_fingerprint":"ABCD-1234","remaining_ttl_secs":590,"foreground_manual_only":true,"disclosure":"manual foreground only"}"#.to_vec()
                    }
                    k if k == rpc_kind::CMD_PROXIMITY_ENQUEUE => {
                        br#"{"active":true,"remaining_ttl_secs":580,"transport_mode":"l2cap_coc","spool_queued":3,"spool_control":1,"spool_bulk":2,"spool_tombstones":0}"#.to_vec()
                    }
                    k if k == rpc_kind::CMD_PROXIMITY_DISABLE => br#"{"active":false}"#.to_vec(),
                    _ => b"{}".to_vec(),
                };
                let resp = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: req.kind,
                    body_bytes,
                    ext_bytes: Vec::new(),
                };
                if write_wire_frame(
                    &mut s,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    tx_seq,
                    &resp,
                    false,
                )
                .is_err()
                {
                    break;
                }
                tx_seq += 1;
            }
        }
    });

    let enabled = bridge.enable_proximity(EgressTier::LanVpnMesh, Some(600))?;
    assert!(enabled.radio_active);
    assert_eq!(enabled.ttl_remaining_secs, 600);
    assert_eq!(
        enabled.dtn_spool_summary().as_deref(),
        Some("[BLE:L2CAP] q=4 ctrl=1 bulk=3 tomb=2")
    );

    let paired = bridge.pair_proximity(EgressTier::LanVpnMesh, "ABCD-1234", true)?;
    assert!(paired.paired);
    assert!(paired.foreground_manual_only);
    assert_eq!(paired.peer_short_fingerprint, "ABCD-1234");
    assert_eq!(paired.session_id, "sess-w17");

    let enqueued =
        bridge.enqueue_proximity(EgressTier::LanVpnMesh, 1_024, false, Some("chg-17"))?;
    assert!(enqueued.radio_active);
    assert_eq!(
        enqueued.dtn_spool_summary().as_deref(),
        Some("[BLE:L2CAP] q=3 ctrl=1 bulk=2 tomb=0")
    );

    let disabled = bridge.disable_proximity(Some("wave15_test"))?;
    assert!(!disabled.radio_active);

    drop(bridge);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn tui_preserves_zero_rf_optical_frontier_across_airgap_and_rejects_invalid() -> Result<(), String>
{
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
    let sheet = srx_kit::OpticalFrontierSurfaceView::try_new(
        "ws-airgap-23",
        "aaaaaaaaaaaa",
        3,
        true,
        false,
    )?;
    app.apply_optical_frontier(sheet)?;
    assert_eq!(
        app.optical_frontier_summary().as_deref(),
        Some("[QR:3/3 SIG:VERIFIED] ws-airgap-23 @ aaaaaaaaaaaa")
    );

    app.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
    assert_eq!(
        app.optical_frontier_summary().as_deref(),
        Some("[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-23 @ aaaaaaaaaaaa")
    );

    let backend = TestBackend::new(140, 24);
    let Ok(mut terminal) = Terminal::new(backend);
    let Ok(_) = terminal.draw(|frame| render_app(frame, &app));
    let buf = terminal.backend().buffer();
    let mut header = String::new();
    for y in 0..3u16 {
        for x in 0..140u16 {
            header.push_str(buf[(x, y)].symbol());
        }
        header.push('\n');
    }
    assert!(header.contains("[AIRGAP:LOCAL]"), "header was:\n{header}");
    assert!(
        header.contains("[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-23 @ aaaaaaaaaaaa"),
        "header was:\n{header}"
    );
    assert!(!header.contains("[BLE:ACTIVE]"), "header was:\n{header}");

    let bad_ws = srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "ws<script>".to_owned(),
        repo_head_short: "deadbeef".to_owned(),
        frame_count: 1,
        signature_verified: true,
        airgap_enforced: true,
    };
    assert!(app.apply_optical_frontier(bad_ws).is_err());
    let zero_frames = srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "ws-01".to_owned(),
        repo_head_short: "deadbeef".to_owned(),
        frame_count: 0,
        signature_verified: true,
        airgap_enforced: true,
    };
    assert!(app.apply_optical_frontier(zero_frames).is_err());
    assert!(app.optical_frontier.is_some());

    app.clear_optical_frontier();
    assert!(app.optical_frontier_summary().is_none());
    Ok(())
}

#[test]
fn tui_render_fails_closed_on_direct_airgap_proximity_and_forged_optical_mutation() {
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
    app.proximity_view = ProximitySurfaceView::active(1_800, None);
    app.optical_frontier = Some(srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "ws-forged<script>".to_owned(),
        repo_head_short: "deadbeef".to_owned(),
        frame_count: 1,
        signature_verified: true,
        airgap_enforced: true,
    });

    let backend = TestBackend::new(140, 24);
    let Ok(mut terminal) = Terminal::new(backend);
    let Ok(_) = terminal.draw(|frame| render_app(frame, &app));
    let buf = terminal.backend().buffer();
    let mut header = String::new();
    for y in 0..3u16 {
        for x in 0..140u16 {
            header.push_str(buf[(x, y)].symbol());
        }
        header.push('\n');
    }
    assert!(header.contains("[AIRGAP:LOCAL]"), "header was:\n{header}");
    assert!(!header.contains("[BLE:ACTIVE]"), "header was:\n{header}");
    assert!(
        !header.contains("ws-forged"),
        "forged optical frontier leaked into header:\n{header}"
    );
    assert!(app.optical_frontier_summary().is_none());
}

#[test]
fn tui_sanitizes_proximity_badges_and_fails_closed_on_invalid_posture() {
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    let mut dirty = ProximitySurfaceView::active(
        600,
        Some(srx_kit::ProximityPairingSheetView {
            peer_short_fingerprint: "-leading-dash".to_owned(),
            session_ttl_secs: 600,
            foreground_manual_only: true,
        }),
    );
    dirty.badge_label = "\x1b[31mBLE:ACTIVE\nSPOOF\u{202E}".to_owned();
    app.set_proximity_view(dirty);
    assert_eq!(app.proximity_view.badge_label, "BLE:ACTIVESPOOF");
    assert!(app.proximity_view.pairing_sheet.is_none());

    let mut zero_ttl = ProximitySurfaceView::active(600, None);
    zero_ttl.ttl_remaining_secs = 0;
    app.set_proximity_view(zero_ttl);
    assert_eq!(app.proximity_view, ProximitySurfaceView::disabled());

    let mut bad_posture = ProximitySurfaceView::active(600, None);
    bad_posture.posture = srx_proto::ProximityPosture::Disabled;
    app.set_proximity_view(bad_posture);
    assert_eq!(app.proximity_view, ProximitySurfaceView::disabled());

    let mut bad_dtn = ProximitySurfaceView::active(600, None);
    bad_dtn.transport_mode = Some("gatt".to_owned());
    bad_dtn.spool_control = 2;
    bad_dtn.spool_bulk = 2;
    bad_dtn.spool_queued = 1;
    app.set_proximity_view(bad_dtn);
    assert_eq!(app.proximity_view, ProximitySurfaceView::disabled());

    // Direct mutation of pub proximity_view still fails closed on disclosure and header render.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.ttl_remaining_secs = 0;
    assert_eq!(app.proximity_disclosure_line(), None);
    let backend = TestBackend::new(140, 24);
    let Ok(mut terminal) = Terminal::new(backend);
    let Ok(_) = terminal.draw(|frame| render_app(frame, &app));
    let buf = terminal.backend().buffer();
    let mut header = String::new();
    for y in 0..3u16 {
        for x in 0..140u16 {
            header.push_str(buf[(x, y)].symbol());
        }
        header.push('\n');
    }
    assert!(!header.contains("[BLE:ACTIVE]"), "header was:\n{header}");
}

#[test]
fn tui_normalizes_inactive_proximity_and_single_line_sanitizes_disclosures() {
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    let mut spoofed = ProximitySurfaceView::disabled();
    spoofed.posture = srx_proto::ProximityPosture::PairedTeamDtn;
    spoofed.ttl_remaining_secs = 600;
    spoofed.badge_label = "BLE:SPOOF".to_owned();
    spoofed.pairing_sheet = Some(srx_kit::ProximityPairingSheetView {
        peer_short_fingerprint: "ABCD-1234".to_owned(),
        session_ttl_secs: 600,
        foreground_manual_only: true,
    });
    app.set_proximity_view(spoofed);
    assert_eq!(app.proximity_view, ProximitySurfaceView::disabled());

    let mut multiline = ProximitySurfaceView::active(600, None);
    multiline.badge_label = "\x1b[31mBLE:\nACTIVE\r\t\u{202E}".to_owned();
    multiline.hostname_exposure_warning = "0x2A00\nwarn\r\t\u{202E}".to_owned();
    multiline.controller_power_disclosure = "ctrl\npower\r\t".to_owned();
    multiline.oversize_fallback_hint = "srx\nbundle\r\t".to_owned();
    app.set_proximity_view(multiline);
    assert_eq!(app.proximity_view.badge_label, "BLE:ACTIVE");
    assert_eq!(app.proximity_view.hostname_exposure_warning, "0x2A00warn");
    assert_eq!(app.proximity_view.controller_power_disclosure, "ctrlpower");
    assert_eq!(app.proximity_view.oversize_fallback_hint, "srxbundle");

    let mut emptied_badge = ProximitySurfaceView::active(600, None);
    emptied_badge.badge_label = "\x1b[31m\n\r\t\u{202E}".to_owned();
    app.set_proximity_view(emptied_badge);
    assert_eq!(app.proximity_view, ProximitySurfaceView::disabled());

    let mut emptied_disclosure = ProximitySurfaceView::active(600, None);
    emptied_disclosure.hostname_exposure_warning = "\x1b[31m\n\r\t".to_owned();
    app.set_proximity_view(emptied_disclosure);
    assert_eq!(app.proximity_view, ProximitySurfaceView::disabled());
}

#[test]
fn tui_disclosures_and_header_fail_closed_on_direct_dtn_and_disclosure_mutation() {
    let render_header = |app: &TuiApp| -> String {
        let backend = TestBackend::new(140, 24);
        let Ok(mut terminal) = Terminal::new(backend);
        let Ok(_) = terminal.draw(|frame| render_app(frame, app));
        let buf = terminal.backend().buffer();
        let mut header = String::new();
        for y in 0..3u16 {
            for x in 0..140u16 {
                header.push_str(buf[(x, y)].symbol());
            }
            header.push('\n');
        }
        header
    };

    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    // 1. Direct mutation of transport_mode to an unknown value fails closed.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.transport_mode = Some("mesh_spoof".to_owned());
    assert_eq!(app.proximity_disclosure_line(), None);
    assert!(!render_header(&app).contains("[BLE:ACTIVE]"));

    // 2. Direct mutation of DTN counters to queued < control + bulk fails closed.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.transport_mode = Some("gatt".to_owned());
    app.proximity_view.spool_control = 2;
    app.proximity_view.spool_bulk = 2;
    app.proximity_view.spool_queued = 1;
    assert_eq!(app.proximity_disclosure_line(), None);
    assert!(!render_header(&app).contains("[BLE:ACTIVE]"));

    // 3. Direct mutation emptying hostname_exposure_warning after sanitization fails closed.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.hostname_exposure_warning = "\x1b[31m\n\r\t\u{202E}".to_owned();
    assert_eq!(app.proximity_disclosure_line(), None);

    // 4. Direct mutation of badge_label sanitizes single-line or omits when emptied.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.badge_label = "\x1b[31mBLE:\nACTIVE\r\t\u{202E}".to_owned();
    assert!(render_header(&app).contains("[BLE:ACTIVE]"));

    app.proximity_view.badge_label = "\x1b[31m\n\r\t\u{202E}".to_owned();
    let header_empty_badge = render_header(&app);
    assert!(!header_empty_badge.contains("[BLE:ACTIVE]"));
    assert!(!header_empty_badge.contains("[]"));

    // 5. Direct mutation of disclosures with control/bidi chars yields a clean single line.
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.hostname_exposure_warning = "0x2A00\nwarn\r\t\u{202E}".to_owned();
    app.proximity_view.controller_power_disclosure = "ctrl\npower\r\t\u{202E}".to_owned();
    app.proximity_view.oversize_fallback_hint = "srx\nbundle\r\t\u{202E}".to_owned();
    let line = app.proximity_disclosure_line();
    assert!(line.is_some());
    if let Some(text) = line {
        assert!(!text.contains('\n'));
        assert!(!text.contains('\r'));
        assert!(!text.contains('\t'));
        assert!(!text.contains('\u{202E}'));
        assert!(text.contains("0x2A00warn"));
        assert!(text.contains("ctrlpower"));
        assert!(text.contains("srxbundle"));
    }
}

#[test]
fn tui_optical_frontier_read_paths_reflect_live_airgap_override()
-> Result<(), Box<dyn std::error::Error>> {
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    let sheet = srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "sharbh-main".to_owned(),
        repo_head_short: "e2bd4ded".to_owned(),
        frame_count: 2,
        signature_verified: false,
        airgap_enforced: false,
    };
    assert!(app.apply_optical_frontier(sheet).is_ok());

    let before = app.optical_frontier_summary().unwrap_or_default();
    assert!(!before.contains(" AIRGAP"));
    assert!(!render_header_text(&app)?.contains(" AIRGAP"));

    app.airgap_view.egress_tier = EgressTier::AirgapLocal;
    let after = app.optical_frontier_summary().unwrap_or_default();
    assert!(after.contains(" AIRGAP"));
    assert!(render_header_text(&app)?.contains(" AIRGAP"));
    Ok(())
}

#[test]
fn tui_header_and_identity_detail_enforce_live_airgap_override_and_trim_blank_badge()
-> Result<(), Box<dyn std::error::Error>> {
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    app.set_mesh_banner(srx_kit::MeshBannerState {
        enabled: true,
        paused_until_ns: None,
        hold_reason: None,
        peers: vec![srx_kit::MeshPeerBadge {
            peer_short_id: "deadbeef".to_owned(),
            trust_tier: srx_proto::MeshTrustTier::PersonalFleet,
            online: true,
            active_device: Some("mesh".to_owned()),
        }],
    });
    app.set_blob_view(srx_kit::BlobSurfaceView {
        egress_tier: EgressTier::LanVpnMesh,
        active_count: 1,
        seeding_count: 0,
        transferring_count: 1,
        truncated: false,
        entries: Vec::new(),
    });
    let id_status = srx_proto::IdStatusResp {
        active: true,
        srx_id: Some("srx:id:abcdef0123456789".to_owned()),
        egress_tier: EgressTier::LanVpnMesh,
        device_count: 1,
        revoked_count: 0,
        vault_epochs: Vec::new(),
    };
    let identity_view =
        srx_kit::IdentityStatusView::from_status_resp(&id_status, Some(EgressTier::LanVpnMesh));
    app.set_identity_detail(srx_kit::IdentityDetailView {
        status: identity_view,
        ..srx_kit::IdentityDetailView::default()
    });
    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.badge_label = "   ".to_owned();
    assert!(!render_header_text(&app)?.contains("[   ]"));

    app.airgap_view.egress_tier = EgressTier::AirgapLocal;
    let header = render_header_text(&app)?;
    assert!(header.contains("[AIRGAP:LOCAL]"), "header was:\n{header}");
    assert!(header.contains("[ID:LOCAL-ONLY]"), "header was:\n{header}");
    assert!(!header.contains("[MESH:"), "header was:\n{header}");
    assert!(!header.contains("[BLOB:"), "header was:\n{header}");
    assert!(!header.contains("[ID:1D]"), "header was:\n{header}");

    let detail_text = srx_tui::render::render_identity_detail_lines(&app)
        .into_iter()
        .map(|l| l.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        detail_text.contains("ID:LOCAL-ONLY"),
        "detail was:\n{detail_text}"
    );
    Ok(())
}

#[test]
fn tui_proximity_disclosure_line_rejects_whitespace_only_disclosures() {
    let mut app = TuiApp::new();
    app.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.hostname_exposure_warning = "   ".to_owned();
    assert_eq!(app.proximity_disclosure_line(), None);

    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.controller_power_disclosure = "   ".to_owned();
    assert_eq!(app.proximity_disclosure_line(), None);

    app.set_proximity_view(ProximitySurfaceView::active(600, None));
    app.proximity_view.oversize_fallback_hint = "   ".to_owned();
    assert_eq!(app.proximity_disclosure_line(), None);
}
