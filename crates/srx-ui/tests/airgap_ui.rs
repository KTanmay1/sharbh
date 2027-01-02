#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `DesktopShell` air-gap and proximity posture badges (`ADR-0017`/`ADR-0018`).

use srx_icons::theme::ThemeId;
use srx_kit::{
    AIRGAP_BADGE_LOCAL, PROXIMITY_BADGE_ACTIVE, ProximitySurfaceView, sanitize_lane_b_display,
};
use srx_proto::{EgressTier, HostRadioAdvisory};
use srx_ui::{DesktopShell, HeadlessDesktopBackend};

#[test]
fn desktop_shell_enforces_posture_badges_and_airgap_override() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert_eq!(shell.posture_badges(), vec![AIRGAP_BADGE_LOCAL.to_owned()]);

    // Proximity cannot activate under default AirgapLocal.
    shell.set_proximity_view(ProximitySurfaceView::active(1_200, None));
    assert!(!shell.proximity_view.radio_active);
    assert_eq!(shell.posture_badges(), vec![AIRGAP_BADGE_LOCAL.to_owned()]);
    assert!(shell.proximity_disclosures().is_empty());

    // Switching to LanVpnMesh allows active BLE:ACTIVE badge.
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    assert!(shell.posture_badges().is_empty());
    assert!(shell.proximity_disclosures().is_empty());
    shell.set_proximity_view(ProximitySurfaceView::active(1_200, None));
    assert_eq!(
        shell.posture_badges(),
        vec![PROXIMITY_BADGE_ACTIVE.to_owned()]
    );
    let disclosures = shell.proximity_disclosures();
    assert_eq!(disclosures.len(), 4);
    assert!(disclosures[0].contains("0x2A00"));
    assert!(disclosures[1].contains("Bluetooth controller"));
    assert!(disclosures[2].contains("1200s"));
    assert!(disclosures[3].contains("srx bundle export --change <id>"));

    shell.set_proximity_view(
        ProximitySurfaceView::active(1_200, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            4,
            1,
            3,
            2,
        ),
    );
    assert_eq!(
        shell.dtn_spool_summary().as_deref(),
        Some("[BLE:L2CAP] q=4 ctrl=1 bulk=3 tomb=2")
    );
    let tel_disclosures = shell.proximity_disclosures();
    assert_eq!(tel_disclosures.len(), 5);
    assert_eq!(tel_disclosures[4], "[BLE:L2CAP] q=4 ctrl=1 bulk=3 tomb=2");

    // Reverting to AirgapLocal clears proximity immediately.
    shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Active);
    assert!(!shell.proximity_view.radio_active);
    assert_eq!(shell.dtn_spool_summary(), None);
    assert!(shell.proximity_disclosures().is_empty());
    assert_eq!(shell.posture_badges(), vec![AIRGAP_BADGE_LOCAL.to_owned()]);

    // Lane B diff sanitization strips ANSI escapes and BiDi overrides.
    let raw = "\x1b[31m-secret\x1b[0m\u{202E}rlo\n+ok";
    assert_eq!(sanitize_lane_b_display(raw), "-secretrlo\n+ok");

    // Binary 17-byte DTN telemetry wire codec respects AirgapLocal override and rejects malformed frames.
    let wire: [u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES] =
        [2, 5, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0];
    assert!(shell.apply_dtn_telemetry_wire(&wire).is_ok());
    assert_eq!(shell.dtn_spool_summary(), None);
    assert_eq!(
        shell.dtn_telemetry_wire(),
        Ok([0u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES])
    );

    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    shell.set_proximity_view(ProximitySurfaceView::active(1_200, None));
    assert!(shell.apply_dtn_telemetry_wire(&wire).is_ok());
    assert_eq!(
        shell.dtn_spool_summary().as_deref(),
        Some("[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1")
    );
    assert_eq!(shell.dtn_telemetry_wire(), Ok(wire));
    assert!(
        shell
            .posture_badges()
            .contains(&PROXIMITY_BADGE_ACTIVE.to_owned())
    );
    assert!(
        shell
            .posture_badges()
            .contains(&"[BLE:L2CAP] q=5 ctrl=2 bulk=3 tomb=1".to_owned())
    );
    assert!(shell.apply_dtn_telemetry_wire(&wire[..16]).is_err());
    let mut bad_mode = wire;
    bad_mode[0] = 9;
    assert!(shell.apply_dtn_telemetry_wire(&bad_mode).is_err());
}

#[cfg(unix)]
#[test]
fn ui_daemon_bridge_polls_egress_and_proximity_status_live()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_proto::{
        CMD_PING, FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
        SocketPlane, StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_ui::UiDaemonBridge;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = PathBuf::from(format!(
        "/tmp/sui-{}-{}",
        std::process::id(),
        nanos % 1_000_000
    ));
    std::fs::create_dir_all(&dir)?;
    let sock = dir.join("client.sock");
    let listener = UnixListener::bind(&sock)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return;
        };
        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
        let mut rx = StreamSeqTracker::new();
        let Ok((_h, hello)) = read_wire_frame(&mut s, true, &mut rx) else {
            return;
        };
        if hello.kind != KIND_CLIENT_HELLO {
            return;
        }
        let mut sh_bytes = Vec::with_capacity(36);
        sh_bytes.extend_from_slice(&[srx_proto::PROTO_MAJOR as u8, srx_proto::PROTO_MINOR as u8]);
        sh_bytes.extend_from_slice(&[4u8; 32]);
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
            return;
        }
        if read_wire_frame(&mut s, true, &mut rx).is_err() {
            return;
        }
        let mut tx_seq = 1u64;
        while !stop_bg.load(Ordering::Acquire) {
            let Ok((_hdr, req)) = read_wire_frame(&mut s, false, &mut rx) else {
                break;
            };
            let body_bytes = match req.kind {
                CMD_PING => br#"{"egress_tier":1}"#.to_vec(),
                k if k == rpc_kind::CMD_PROXIMITY_STATUS => {
                    br#"{"active":true,"remaining_ttl_secs":450}"#.to_vec()
                }
                k if k == rpc_kind::PLUGIN_LIST => br#"{"safe_mode":false,"plugins":[]}"#.to_vec(),
                k if k == rpc_kind::PLUGIN_UI_SLOT_LIST => br#"{"slots":[]}"#.to_vec(),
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
    });

    let snap = UiDaemonBridge::new(dir.clone()).poll();
    stop.store(true, Ordering::Release);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(snap.connected);
    assert_eq!(snap.egress_tier, Some(EgressTier::LanVpnMesh));
    assert!(snap.proximity_view.radio_active);
    assert_eq!(snap.proximity_view.ttl_remaining_secs, 450);
    assert_eq!(snap.proximity_view.badge_label, PROXIMITY_BADGE_ACTIVE);

    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(
        snap.egress_tier.unwrap_or(EgressTier::AirgapLocal),
        HostRadioAdvisory::Partial,
    );
    shell.set_proximity_view(snap.proximity_view);
    assert_eq!(
        shell.posture_badges(),
        vec![
            PROXIMITY_BADGE_ACTIVE.to_owned(),
            "[BLE:GATT] q=0 ctrl=0 bulk=0 tomb=0".to_owned(),
        ]
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn ui_daemon_bridge_proximity_lifecycle_and_airgap_override() -> Result<(), String> {
    use srx_proto::{
        FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, SocketPlane,
        StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_ui::DesktopDaemonClient;
    use std::os::unix::net::UnixListener;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-ui-prox-w15-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let sock = dir.join("client.sock");
    let listener = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = std::sync::Arc::clone(&stop);

    let bridge = DesktopDaemonClient::new(dir.clone());
    // AirgapLocal fails closed without dialing the socket.
    let ag = bridge
        .query_proximity_status(EgressTier::AirgapLocal)
        .map_err(|e| format!("airgap query: {e}"))?;
    assert!(!ag.radio_active);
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
                    k if k == rpc_kind::CMD_PROXIMITY_ENABLE
                        || k == rpc_kind::CMD_PROXIMITY_STATUS =>
                    {
                        br#"{"active":true,"remaining_ttl_secs":300,"transport_mode":"l2cap_coc","spool_queued":6,"spool_control":2,"spool_bulk":4,"spool_tombstones":1}"#.to_vec()
                    }
                    k if k == rpc_kind::CMD_PROXIMITY_PAIR => {
                        br#"{"paired":true,"session_id":"sess-w17","peer_short_fingerprint":"ABCD-1234","remaining_ttl_secs":290,"foreground_manual_only":true,"disclosure":"manual foreground only"}"#.to_vec()
                    }
                    k if k == rpc_kind::CMD_PROXIMITY_ENQUEUE => {
                        br#"{"active":true,"remaining_ttl_secs":280,"transport_mode":"l2cap_coc","spool_queued":3,"spool_control":1,"spool_bulk":2,"spool_tombstones":0}"#.to_vec()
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

    let enabled = bridge
        .enable_proximity(EgressTier::LanVpnMesh, Some(300))
        .map_err(|e| format!("enable: {e}"))?;
    assert!(enabled.radio_active);
    assert_eq!(enabled.ttl_remaining_secs, 300);
    assert_eq!(
        enabled.dtn_spool_summary().as_deref(),
        Some("[BLE:L2CAP] q=6 ctrl=2 bulk=4 tomb=1")
    );

    let status = bridge
        .query_proximity_status(EgressTier::LanVpnMesh)
        .map_err(|e| format!("status: {e}"))?;
    assert!(status.radio_active);
    assert_eq!(status.spool_queued, 6);

    let paired = bridge
        .pair_proximity(EgressTier::LanVpnMesh, "ABCD-1234", true)
        .map_err(|e| format!("pair: {e}"))?;
    assert!(paired.paired);
    assert!(paired.foreground_manual_only);
    assert_eq!(paired.peer_short_fingerprint, "ABCD-1234");
    assert_eq!(paired.session_id, "sess-w17");

    let enqueued = bridge
        .enqueue_proximity(EgressTier::LanVpnMesh, 1_024, false, Some("chg-17"))
        .map_err(|e| format!("enqueue: {e}"))?;
    assert!(enqueued.radio_active);
    assert_eq!(
        enqueued.dtn_spool_summary().as_deref(),
        Some("[BLE:L2CAP] q=3 ctrl=1 bulk=2 tomb=0")
    );

    let disabled = bridge
        .disable_proximity(Some("wave15_test"))
        .map_err(|e| format!("disable: {e}"))?;
    assert!(!disabled.radio_active);

    drop(bridge);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn desktop_shell_preserves_zero_rf_optical_frontier_across_airgap_and_rejects_invalid()
-> Result<(), String> {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Partial);
    let sheet = srx_kit::OpticalFrontierSurfaceView::try_new(
        "ws-airgap-23",
        "bbbbbbbbbbbb",
        3,
        true,
        false,
    )?;
    shell.apply_optical_frontier(sheet)?;
    assert_eq!(
        shell.optical_frontier_summary().as_deref(),
        Some("[QR:3/3 SIG:VERIFIED] ws-airgap-23 @ bbbbbbbbbbbb")
    );

    shell.set_airgap_posture(EgressTier::AirgapLocal, HostRadioAdvisory::Partial);
    assert_eq!(
        shell.optical_frontier_summary().as_deref(),
        Some("[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-23 @ bbbbbbbbbbbb")
    );
    let active_badges = shell.posture_badges();
    assert!(active_badges.contains(&"AIRGAP:LOCAL".to_owned()));
    assert!(
        active_badges
            .contains(&"[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-23 @ bbbbbbbbbbbb".to_owned())
    );
    assert!(!active_badges.contains(&PROXIMITY_BADGE_ACTIVE.to_owned()));

    let bad_ws = srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "ws\u{202E}bad".to_owned(),
        repo_head_short: "deadbeef".to_owned(),
        frame_count: 1,
        signature_verified: true,
        airgap_enforced: true,
    };
    assert!(shell.apply_optical_frontier(bad_ws).is_err());
    let over_frames = srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "ws-01".to_owned(),
        repo_head_short: "deadbeef".to_owned(),
        frame_count: 9,
        signature_verified: true,
        airgap_enforced: true,
    };
    assert!(shell.apply_optical_frontier(over_frames).is_err());
    assert!(shell.optical_frontier.is_some());

    shell.clear_optical_frontier();
    assert!(shell.optical_frontier_summary().is_none());
    assert!(!shell.posture_badges().iter().any(|b| b.contains("[QR:")));

    // Direct pub-field mutation under AirgapLocal fails closed in posture_badges().
    shell.proximity_view = ProximitySurfaceView::active(1_800, None).with_dtn_telemetry(
        Some("l2cap_coc".to_owned()),
        5,
        2,
        3,
        1,
    );
    shell.optical_frontier = Some(srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "ws<script>".to_owned(),
        repo_head_short: "deadbeef".to_owned(),
        frame_count: 1,
        signature_verified: true,
        airgap_enforced: true,
    });
    shell.mesh_banner = srx_kit::MeshBannerState {
        enabled: true,
        paused_until_ns: None,
        hold_reason: None,
        peers: vec![srx_kit::MeshPeerBadge {
            peer_short_id: "peer-1".to_owned(),
            trust_tier: srx_proto::MeshTrustTier::PersonalFleet,
            online: true,
            active_device: Some("gpu".to_owned()),
        }],
    };
    assert_eq!(shell.posture_badges(), vec![AIRGAP_BADGE_LOCAL.to_owned()]);
    assert!(shell.optical_frontier_summary().is_none());
    Ok(())
}

#[test]
fn desktop_shell_sanitizes_proximity_badges_and_fails_closed_on_invalid_posture() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    let mut dirty = ProximitySurfaceView::active(
        600,
        Some(srx_kit::ProximityPairingSheetView {
            peer_short_fingerprint: "-leading-dash".to_owned(),
            session_ttl_secs: 600,
            foreground_manual_only: true,
        }),
    );
    dirty.badge_label = "\x1b[31mBLE:ACTIVE\nSPOOF\u{202E}".to_owned();
    shell.set_proximity_view(dirty);
    assert_eq!(shell.proximity_view.badge_label, "BLE:ACTIVESPOOF");
    assert!(shell.proximity_view.pairing_sheet.is_none());
    assert_eq!(shell.posture_badges(), vec!["BLE:ACTIVESPOOF".to_owned()]);

    let mut bad_manual = ProximitySurfaceView::active(600, None);
    bad_manual.pairing_sheet = Some(srx_kit::ProximityPairingSheetView {
        peer_short_fingerprint: "ABCD-1234".to_owned(),
        session_ttl_secs: 600,
        foreground_manual_only: false,
    });
    shell.set_proximity_view(bad_manual);
    assert!(shell.proximity_view.pairing_sheet.is_none());

    let mut zero_ttl = ProximitySurfaceView::active(600, None);
    zero_ttl.ttl_remaining_secs = 0;
    shell.set_proximity_view(zero_ttl);
    assert_eq!(shell.proximity_view, ProximitySurfaceView::disabled());

    let mut bad_posture = ProximitySurfaceView::active(600, None);
    bad_posture.posture = srx_proto::ProximityPosture::Disabled;
    shell.set_proximity_view(bad_posture);
    assert_eq!(shell.proximity_view, ProximitySurfaceView::disabled());

    let mut bad_dtn = ProximitySurfaceView::active(600, None);
    bad_dtn.transport_mode = Some("l2cap_coc".to_owned());
    bad_dtn.spool_control = 2;
    bad_dtn.spool_bulk = 2;
    bad_dtn.spool_queued = 1;
    shell.set_proximity_view(bad_dtn);
    assert_eq!(shell.proximity_view, ProximitySurfaceView::disabled());

    // Direct mutation of pub proximity_view still fails closed on read paths.
    shell.set_proximity_view(ProximitySurfaceView::active(600, None));
    shell.proximity_view.ttl_remaining_secs = 0;
    assert!(shell.posture_badges().is_empty());
    assert!(shell.proximity_disclosures().is_empty());
    assert_eq!(shell.dtn_spool_summary(), None);
}

#[test]
fn desktop_shell_normalizes_inactive_proximity_and_single_line_sanitizes_disclosures() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    let mut spoofed = ProximitySurfaceView::disabled();
    spoofed.posture = srx_proto::ProximityPosture::PairedTeamDtn;
    spoofed.ttl_remaining_secs = 600;
    spoofed.badge_label = "BLE:SPOOF".to_owned();
    spoofed.pairing_sheet = Some(srx_kit::ProximityPairingSheetView {
        peer_short_fingerprint: "ABCD-1234".to_owned(),
        session_ttl_secs: 600,
        foreground_manual_only: true,
    });
    shell.set_proximity_view(spoofed);
    assert_eq!(shell.proximity_view, ProximitySurfaceView::disabled());

    let mut multiline = ProximitySurfaceView::active(600, None);
    multiline.badge_label = "\x1b[31mBLE:\nACTIVE\r\t\u{202E}".to_owned();
    multiline.hostname_exposure_warning = "0x2A00\nwarn\r\t\u{202E}".to_owned();
    multiline.controller_power_disclosure = "ctrl\npower\r\t".to_owned();
    multiline.oversize_fallback_hint = "srx\nbundle\r\t".to_owned();
    shell.set_proximity_view(multiline);
    assert_eq!(shell.proximity_view.badge_label, "BLE:ACTIVE");
    assert_eq!(shell.proximity_view.hostname_exposure_warning, "0x2A00warn");
    assert_eq!(
        shell.proximity_view.controller_power_disclosure,
        "ctrlpower"
    );
    assert_eq!(shell.proximity_view.oversize_fallback_hint, "srxbundle");

    let mut emptied_badge = ProximitySurfaceView::active(600, None);
    emptied_badge.badge_label = "\x1b[31m\n\r\t\u{202E}".to_owned();
    shell.set_proximity_view(emptied_badge);
    assert_eq!(shell.proximity_view, ProximitySurfaceView::disabled());

    let mut emptied_disclosure = ProximitySurfaceView::active(600, None);
    emptied_disclosure.hostname_exposure_warning = "\x1b[31m\n\r\t".to_owned();
    shell.set_proximity_view(emptied_disclosure);
    assert_eq!(shell.proximity_view, ProximitySurfaceView::disabled());
}

#[test]
fn desktop_shell_disclosures_strip_multiline_hazards_and_fail_closed_on_direct_mutation() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    shell.set_proximity_view(ProximitySurfaceView::active(600, None).with_dtn_telemetry(
        Some("l2cap_coc".to_owned()),
        5,
        2,
        3,
        1,
    ));

    // Direct mutation injecting multiline/BiDi hazards stays single-line clean.
    shell.proximity_view.hostname_exposure_warning = "0x2A00\nwarn\r\t\u{202E}".to_owned();
    shell.proximity_view.controller_power_disclosure = "ctrl\npower\r\t".to_owned();
    shell.proximity_view.oversize_fallback_hint = "srx\nbundle\r\t".to_owned();
    let lines = shell.proximity_disclosures();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0], "0x2A00warn");
    assert_eq!(lines[1], "ctrlpower");
    assert_eq!(lines[3], "srxbundle");
    assert!(lines.iter().all(|l| !l.contains(['\n', '\r', '\t'])));

    // Emptied mandatory disclosure suppresses all disclosures fail-closed.
    shell.proximity_view.controller_power_disclosure = "\x1b[31m\n\r\t\u{202E}".to_owned();
    assert!(shell.proximity_disclosures().is_empty());

    // Restore clean disclosures, then mutate DTN counts to inconsistent / overflowing.
    shell.set_proximity_view(ProximitySurfaceView::active(600, None).with_dtn_telemetry(
        Some("l2cap_coc".to_owned()),
        5,
        2,
        3,
        1,
    ));
    shell.proximity_view.spool_queued = 1;
    assert!(shell.posture_badges().is_empty());
    assert_eq!(shell.dtn_spool_summary(), None);
    assert!(shell.proximity_disclosures().is_empty());

    shell.proximity_view.spool_control = u32::MAX;
    shell.proximity_view.spool_bulk = 1;
    shell.proximity_view.spool_queued = u32::MAX;
    assert!(shell.posture_badges().is_empty());
    assert_eq!(shell.dtn_spool_summary(), None);
    assert!(shell.proximity_disclosures().is_empty());
}

#[test]
fn desktop_dtn_overflow_and_unknown_transport_fail_closed_via_srx_kit() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    shell.set_proximity_view(ProximitySurfaceView::active(600, None).with_dtn_telemetry(
        Some("l2cap_coc".to_owned()),
        5,
        2,
        3,
        1,
    ));

    // Unknown transport_mode fails closed via srx_kit::ProximitySurfaceView::is_dtn_consistent.
    shell.proximity_view.transport_mode = Some("mesh_spoof".to_owned());
    assert!(shell.posture_badges().is_empty());
    assert_eq!(shell.dtn_spool_summary(), None);
    assert!(shell.proximity_disclosures().is_empty());

    // Counter overflow fails closed via srx_kit::ProximitySurfaceView::is_dtn_consistent.
    shell.proximity_view.transport_mode = Some("gatt".to_owned());
    shell.proximity_view.spool_control = u32::MAX;
    shell.proximity_view.spool_bulk = 1;
    shell.proximity_view.spool_queued = u32::MAX;
    assert!(shell.posture_badges().is_empty());
    assert_eq!(shell.dtn_spool_summary(), None);
    assert!(shell.proximity_disclosures().is_empty());
}

#[test]
fn desktop_optical_frontier_read_paths_reflect_live_airgap_override() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    let sheet = srx_kit::OpticalFrontierSurfaceView {
        workspace_id: "sharbh-main".to_owned(),
        repo_head_short: "e2bd4ded".to_owned(),
        frame_count: 2,
        signature_verified: false,
        airgap_enforced: false,
    };
    assert!(shell.apply_optical_frontier(sheet).is_ok());

    let before = shell.optical_frontier_summary().unwrap_or_default();
    assert!(!before.contains(" AIRGAP"));
    assert!(!shell.posture_badges().iter().any(|b| b.contains(" AIRGAP")));

    shell.airgap_view.egress_tier = EgressTier::AirgapLocal;
    let after = shell.optical_frontier_summary().unwrap_or_default();
    assert!(after.contains(" AIRGAP"));
    assert!(shell.posture_badges().iter().any(|b| b.contains(" AIRGAP")));
}

#[test]
fn desktop_posture_badges_and_identity_detail_enforce_live_airgap_override() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
    shell.set_mesh_banner(srx_kit::MeshBannerState {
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
    shell.set_blob_view(srx_kit::BlobSurfaceView {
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
    shell.set_identity_detail(srx_kit::IdentityDetailView {
        status: identity_view,
        ..srx_kit::IdentityDetailView::default()
    });
    shell.set_proximity_view(ProximitySurfaceView::active(600, None));
    shell.proximity_view.badge_label = "   ".to_owned();
    assert!(!shell.posture_badges().iter().any(|b| b.trim().is_empty()));

    shell.airgap_view.egress_tier = EgressTier::AirgapLocal;
    let badges = shell.posture_badges();
    assert!(badges.iter().any(|b| b == "AIRGAP:LOCAL"));
    assert!(badges.iter().any(|b| b == "ID:LOCAL-ONLY"));
    assert!(!badges.iter().any(|b| b.starts_with("MESH:")));
    assert!(!badges.iter().any(|b| b.starts_with("BLOB:")));
    assert!(!badges.iter().any(|b| b == "ID:1D"));

    let detail_lines = shell.identity_detail_lines().join("\n");
    assert!(
        detail_lines.contains("ID:LOCAL-ONLY"),
        "detail lines were:\n{detail_lines}"
    );
}

#[test]
fn desktop_proximity_disclosures_reject_whitespace_only_disclosures() {
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    shell.set_airgap_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);

    shell.set_proximity_view(ProximitySurfaceView::active(600, None));
    shell.proximity_view.hostname_exposure_warning = "   ".to_owned();
    assert!(shell.proximity_disclosures().is_empty());

    shell.set_proximity_view(ProximitySurfaceView::active(600, None));
    shell.proximity_view.controller_power_disclosure = "   ".to_owned();
    assert!(shell.proximity_disclosures().is_empty());

    shell.set_proximity_view(ProximitySurfaceView::active(600, None));
    shell.proximity_view.oversize_fallback_hint = "   ".to_owned();
    assert!(shell.proximity_disclosures().is_empty());
}
