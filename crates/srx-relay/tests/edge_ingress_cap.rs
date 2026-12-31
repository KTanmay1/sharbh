//! Tier 1 external tests for zero-SQLite `srx-relay` edge capability-URL authorization (`ADR-0046`).

use ed25519_dalek::SigningKey;
use ring::digest::{SHA256, digest};
use srx_relay::{
    EDGE_INGRESS_CONFIG_FILENAME, EdgeIngressEndpointEntry, EdgeIngressTable,
    parse_and_authorize_webhook_path, sign_relay_arrival_attestation,
    verify_relay_arrival_attestation,
};
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "srx-relay-edge-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(input: &[u8]) -> String {
    let d = digest(&SHA256, input);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn edge_ingress_json_enforces_0600_mode_and_authorizes_cap_url() -> TestResult {
    let tmp = TempDir::new("cap")?;
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let cap_token = "cap_live_secret_token_0123456789";
    let disabled_token = "cap_disabled_token_9876543210";
    let json = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![1u8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": 65536
            },
            {
                "endpoint_id": vec![2u8; 16],
                "provider": "stripe",
                "route_slug": "billing",
                "cap_token_sha256_hex": sha256_hex(disabled_token.as_bytes()),
                "enabled": false,
                "max_body_bytes": 65536
            }
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&json)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644))?;
        assert!(
            EdgeIngressTable::load_from_state_dir(&tmp.0).is_err(),
            "world-readable edge-ingress.json must be rejected"
        );
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let table = EdgeIngressTable::load_from_state_dir(&tmp.0)?;
    assert_eq!(table.len(), 2);

    let ok_path = format!("/webhooks/github/repo-pr/{cap_token}");
    let hit = parse_and_authorize_webhook_path(&ok_path, &table)
        .ok_or("expected valid cap URL to authorize")?;
    assert_eq!(hit.endpoint_id, [1u8; 16]);

    // Wrong token, disabled endpoint, extra segment, and unknown route must fail closed.
    assert!(
        parse_and_authorize_webhook_path("/webhooks/github/repo-pr/wrong_token", &table).is_none()
    );
    assert!(
        parse_and_authorize_webhook_path(
            &format!("/webhooks/stripe/billing/{disabled_token}"),
            &table
        )
        .is_none()
    );
    assert!(parse_and_authorize_webhook_path(&format!("{ok_path}/extra"), &table).is_none());
    assert!(
        parse_and_authorize_webhook_path(&format!("/webhooks/github/other/{cap_token}"), &table)
            .is_none()
    );

    // Duplicate (provider, route_slug) is rejected during table build.
    let dup = EdgeIngressTable::from_entries(vec![
        EdgeIngressEndpointEntry {
            endpoint_id: [3u8; 16],
            provider: "github".to_owned(),
            route_slug: "dup".to_owned(),
            cap_token_sha256_hex: sha256_hex(b"a"),
            enabled: true,
            max_body_bytes: 4096,
        },
        EdgeIngressEndpointEntry {
            endpoint_id: [4u8; 16],
            provider: "github".to_owned(),
            route_slug: "dup".to_owned(),
            cap_token_sha256_hex: sha256_hex(b"b"),
            enabled: true,
            max_body_bytes: 4096,
        },
    ]);
    assert!(dup.is_err());
    Ok(())
}

#[test]
fn relay_arrival_attestation_verifies_exact_body_and_rejects_tampering() -> TestResult {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wrong_pk = SigningKey::from_bytes(&[0x66; 32])
        .verifying_key()
        .to_bytes();
    let body = br#"{"action":"opened","number":42}"#;

    let att =
        sign_relay_arrival_attestation(&sk, [0x11; 16], "github", "repo-pr", 1_760_000_000, body)?;
    verify_relay_arrival_attestation(&pk, &att, body)?;

    assert!(verify_relay_arrival_attestation(&pk, &att, b"tampered body").is_err());
    assert!(verify_relay_arrival_attestation(&wrong_pk, &att, body).is_err());

    let mut bad_ts = att.clone();
    bad_ts.arrival_secs += 1;
    assert!(verify_relay_arrival_attestation(&pk, &bad_ts, body).is_err());
    Ok(())
}
