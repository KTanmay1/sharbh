//! LAN opt-in, fingerprint pin, and `relay_hint` refuse tests.

use srx_pair::{
    FINGERPRINT_MISMATCH, LAN_OPT_IN_REQUIRED, cert_sha256, ensure_host_tls, pin_fingerprint,
    qr_payload,
};
use srx_proto::{
    PAIR_TICKET_VERSION, PairingTicket, PeerRole, SurfaceKind, validate_pair_ticket_v2,
};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_state(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-pair-{tag}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn sample_ticket(relay_hint: Option<String>, version: u16) -> PairingTicket {
    PairingTicket {
        ticket_version: version,
        ticket_id: [1u8; 16],
        host_node_id: [2u8; 32],
        intended_surface: SurfaceKind::Web,
        max_role: PeerRole::Operator,
        lan_hint: None,
        relay_hint,
        nonce: [3u8; 32],
        expires_ns: 60_000_000_000,
        cert_sha256: [4u8; 32],
        lan_url: "https://127.0.0.1:7443".to_owned(),
        host_sig: [0u8; 64],
    }
}

#[test]
fn loopback_default_refuses_lan_without_opt_in() {
    let bin = env!("CARGO_BIN_EXE_srx-pair");
    let output = Command::new(bin)
        .output()
        .unwrap_or_else(|e| panic!("run srx-pair: {e}"));
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains(LAN_OPT_IN_REQUIRED),
        "expected LAN opt-in refuse, got {err}"
    );
}

#[test]
fn lan_opt_in_writes_host_cert_and_pins_fingerprint() {
    let state = temp_state("lan");
    let material = ensure_host_tls(&state).unwrap_or_else(|e| panic!("ensure TLS: {e}"));
    assert!(state.join("pair").join("host.key").is_file());
    assert!(state.join("pair").join("host.crt").is_file());
    pin_fingerprint(&material.cert_sha256, &material.cert_der)
        .unwrap_or_else(|e| panic!("pin: {e}"));
    let mut wrong = material.cert_sha256;
    wrong[0] ^= 0xff;
    let err = match pin_fingerprint(&wrong, &material.cert_der) {
        Ok(()) => panic!("mismatch must fail"),
        Err(err) => err,
    };
    assert_eq!(err, FINGERPRINT_MISMATCH);
    assert_eq!(cert_sha256(&material.cert_der), material.cert_sha256);
}

#[test]
fn nonempty_relay_hint_and_ticket_version_1_fail_closed() {
    let v1 = sample_ticket(None, 1);
    assert!(validate_pair_ticket_v2(&v1).is_err());
    let hinted = sample_ticket(Some("wss://relay.example".to_owned()), PAIR_TICKET_VERSION);
    assert!(validate_pair_ticket_v2(&hinted).is_err());
    let ok = sample_ticket(None, PAIR_TICKET_VERSION);
    validate_pair_ticket_v2(&ok).unwrap_or_else(|e| panic!("v2 ticket: {e}"));
    qr_payload(&ok, "A1B2C3D4").unwrap_or_else(|e| panic!("QR: {e}"));
}
