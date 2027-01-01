#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! End-to-end test pairing `srx-relay`'s zero-SQLite `SegmentedMailboxStore` with `srx-bots`'s
//! two-phase `peek`/`ack` [`RelayWebhookDrainer`] and crash-before-ack restart recovery.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use srx_bots::{
    BotStateStore, PeekedMailboxItem, RelayWebhookDrainer, RelayedWebhookPayload, WebhookConfig,
    WebhookProviderProfile, WebhookVerifier,
};
use srx_relay::{BlindMailboxEnvelope, SegmentedMailboxStore, split_webhook_chunks};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let d = std::env::temp_dir().join(format!("srx-drain-{tag}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("mkdir: {e}"));
    d
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn slack_sig(secret: &[u8], ts: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap_or_else(|e| panic!("hmac: {e}"));
    let ts_str = ts.to_string();
    mac.update(b"v0:");
    mac.update(ts_str.as_bytes());
    mac.update(b":");
    mac.update(body);
    format!("v0={}", hex_lower(&mac.finalize().into_bytes()))
}

fn github_sig(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap_or_else(|e| panic!("hmac: {e}"));
    mac.update(body);
    format!("sha256={}", hex_lower(&mac.finalize().into_bytes()))
}

#[test]
fn two_phase_peek_ack_handles_chunked_github_slack_crash_recovery_and_forged_dlq() {
    let relay_dir = temp_dir("relay");
    let bot_dir = temp_dir("bot");
    let bot_db_path = bot_dir.join("srx-bots.db");

    let secret = b"super-secret-webhook-signing-key-32b".to_vec();
    let recipient = [0x42u8; 32];
    let sender = [0x99u8; 32];
    let arrival_secs = 1_700_000_000i64;
    let arrival_ns = arrival_secs * 1_000_000_000;
    let expires_ns = arrival_ns + 14 * 24 * 3_600 * 1_000_000_000;

    // 1. Build a 130 KiB GitHub webhook payload split into 3 chunks (60 KiB net max each).
    let gh_body = vec![b'G'; 130 * 1024];
    let gh_delivery = "11111111-2222-3333-4444-555555555555";
    let gh_payload = RelayedWebhookPayload {
        provider: WebhookProviderProfile::GitHub,
        signature_header: github_sig(&secret, &gh_body),
        timestamp_secs: None,
        delivery_key: Some(gh_delivery.to_owned()),
        received_ns: arrival_ns,
        raw_body: gh_body,
        relay_pubkey_hex: None,
        relay_arrival_attestation: None,
    };
    let gh_bytes = serde_json::to_vec(&gh_payload).unwrap_or_else(|e| panic!("ser gh: {e}"));
    let (gh_chunks, gh_manifest) =
        split_webhook_chunks(&gh_bytes).unwrap_or_else(|e| panic!("split gh: {e}"));
    assert_eq!(gh_chunks.len(), 7);

    // 2. Build a single-packet Slack webhook arrived at arrival_secs.
    let slack_body = br#"{"event":{"type":"app_mention","text":"hi"}}"#.to_vec();
    let slack_payload = RelayedWebhookPayload {
        provider: WebhookProviderProfile::Slack,
        signature_header: slack_sig(&secret, arrival_secs - 5, &slack_body),
        timestamp_secs: Some(arrival_secs - 5),
        delivery_key: Some("Ev01SLACK".to_owned()),
        received_ns: arrival_ns,
        raw_body: slack_body,
        relay_pubkey_hex: None,
        relay_arrival_attestation: None,
    };
    let slack_bytes =
        serde_json::to_vec(&slack_payload).unwrap_or_else(|e| panic!("ser slack: {e}"));

    // 3. Build a forged Slack webhook (must DLQ without consuming valid replay slots).
    let forged_payload = RelayedWebhookPayload {
        provider: WebhookProviderProfile::Slack,
        signature_header: format!("v0={}", "00".repeat(32)),
        timestamp_secs: Some(arrival_secs - 5),
        delivery_key: Some("Ev01FORGED".to_owned()),
        received_ns: arrival_ns,
        raw_body: br#"{"event":"forged"}"#.to_vec(),
        relay_pubkey_hex: None,
        relay_arrival_attestation: None,
    };
    let forged_bytes =
        serde_json::to_vec(&forged_payload).unwrap_or_else(|e| panic!("ser forged: {e}"));

    type ChunkMeta = (Option<[u8; 32]>, Option<u8>, Option<u8>, Vec<u8>);
    // Deposit into zero-SQLite 0600 SegmentedMailboxStore and track chunk metadata.
    let mut chunk_meta: BTreeMap<[u8; 16], ChunkMeta> = BTreeMap::new();
    {
        let mut relay = SegmentedMailboxStore::open(&relay_dir, 64 * 1024 * 1024, arrival_ns)
            .unwrap_or_else(|e| panic!("open relay: {e}"));
        for (idx, chunk) in gh_chunks.iter().enumerate() {
            let env_id = [0x10 + idx as u8; 16];
            let env =
                BlindMailboxEnvelope::new_padded(env_id, recipient, sender, expires_ns, chunk)
                    .unwrap_or_else(|e| panic!("pad gh chunk: {e}"));
            relay
                .deposit(env, arrival_ns)
                .unwrap_or_else(|e| panic!("deposit gh chunk: {e}"));
            chunk_meta.insert(
                env_id,
                (
                    Some(gh_manifest),
                    Some(idx as u8),
                    Some(gh_chunks.len() as u8),
                    chunk.clone(),
                ),
            );
        }
        let slack_id = [0x20; 16];
        relay
            .deposit(
                BlindMailboxEnvelope::new_padded(
                    slack_id,
                    recipient,
                    sender,
                    expires_ns,
                    &slack_bytes,
                )
                .unwrap_or_else(|e| panic!("pad slack: {e}")),
                arrival_ns,
            )
            .unwrap_or_else(|e| panic!("deposit slack: {e}"));
        chunk_meta.insert(slack_id, (None, None, None, slack_bytes.clone()));

        let forged_id = [0x30; 16];
        relay
            .deposit(
                BlindMailboxEnvelope::new_padded(
                    forged_id,
                    recipient,
                    sender,
                    expires_ns,
                    &forged_bytes,
                )
                .unwrap_or_else(|e| panic!("pad forged: {e}")),
                arrival_ns,
            )
            .unwrap_or_else(|e| panic!("deposit forged: {e}"));
        chunk_meta.insert(forged_id, (None, None, None, forged_bytes.clone()));
    }

    // Drain batch #1 (host wakes up 5 days later), then simulate CRASH before calling relay.ack.
    let wake_ns = arrival_ns + 5 * 24 * 3_600 * 1_000_000_000;
    {
        let mut relay = SegmentedMailboxStore::open(&relay_dir, 64 * 1024 * 1024, wake_ns)
            .unwrap_or_else(|e| panic!("reopen relay: {e}"));
        let peeked = relay.peek(recipient, 0, 16, wake_ns);
        assert_eq!(peeked.len(), 9);
        let items: Vec<PeekedMailboxItem> = peeked
            .iter()
            .map(|p| {
                let (m, i, c, pt) = chunk_meta
                    .get(&p.envelope.envelope_id)
                    .cloned()
                    .unwrap_or_else(|| panic!("missing meta"));
                PeekedMailboxItem {
                    envelope_id: p.envelope.envelope_id,
                    seq: p.seq,
                    manifest_sha256: m,
                    chunk_index: i,
                    chunk_count: c,
                    plaintext_bytes: pt,
                }
            })
            .collect();

        let store = Arc::new(
            BotStateStore::open(&bot_db_path).unwrap_or_else(|e| panic!("open bot db: {e}")),
        );
        let mut cfg = WebhookConfig::new(secret.clone()).unwrap_or_else(|e| panic!("cfg: {e}"));
        cfg.max_body_bytes = 1024 * 1024;
        let mut drainer =
            RelayWebhookDrainer::new(WebhookVerifier::with_state_store(cfg, Arc::clone(&store)));
        let outcome = drainer
            .drain_peeked_batch(&items, wake_ns)
            .unwrap_or_else(|e| panic!("drain 1: {e}"));
        assert_eq!(outcome.verified.len(), 2);
        assert_eq!(outcome.rejected_envelope_ids, vec![[0x30; 16]]);
        assert_eq!(outcome.ackable_envelope_ids.len(), 9);
        assert_eq!(outcome.pending_incomplete_manifests, 0);
        // Simulate crash here: DO NOT call relay.ack!
        let dlq = store
            .list_webhook_dlq(10)
            .unwrap_or_else(|e| panic!("dlq: {e}"));
        assert_eq!(dlq.len(), 1);
    }

    // Drain batch #2 after crash restart: all 8 valid envelopes replay cleanly, zero dupes!
    {
        let mut relay = SegmentedMailboxStore::open(&relay_dir, 64 * 1024 * 1024, wake_ns + 1_000)
            .unwrap_or_else(|e| panic!("reopen relay 2: {e}"));
        let peeked = relay.peek(recipient, 0, 16, wake_ns + 1_000);
        assert_eq!(peeked.len(), 9);
        let items: Vec<PeekedMailboxItem> = peeked
            .iter()
            .map(|p| {
                let (m, i, c, pt) = chunk_meta
                    .get(&p.envelope.envelope_id)
                    .cloned()
                    .unwrap_or_else(|| panic!("missing meta"));
                PeekedMailboxItem {
                    envelope_id: p.envelope.envelope_id,
                    seq: p.seq,
                    manifest_sha256: m,
                    chunk_index: i,
                    chunk_count: c,
                    plaintext_bytes: pt,
                }
            })
            .collect();

        let store = Arc::new(
            BotStateStore::open(&bot_db_path).unwrap_or_else(|e| panic!("reopen bot db: {e}")),
        );
        let mut cfg = WebhookConfig::new(secret).unwrap_or_else(|e| panic!("cfg: {e}"));
        cfg.max_body_bytes = 1024 * 1024;
        let mut drainer = RelayWebhookDrainer::new(WebhookVerifier::with_state_store(cfg, store));
        let outcome = drainer
            .drain_peeked_batch(&items, wake_ns + 1_000)
            .unwrap_or_else(|e| panic!("drain 2: {e}"));
        assert!(outcome.verified.is_empty());
        assert_eq!(outcome.replayed_envelope_ids.len(), 8);
        assert_eq!(outcome.rejected_envelope_ids, vec![[0x30; 16]]);
        assert_eq!(outcome.ackable_envelope_ids.len(), 9);

        let acked = relay
            .ack(recipient, &outcome.ackable_envelope_ids, wake_ns + 2_000)
            .unwrap_or_else(|e| panic!("ack: {e}"));
        assert_eq!(acked, 9);
        assert!(relay.peek(recipient, 0, 16, wake_ns + 3_000).is_empty());
    }

    let _ = std::fs::remove_dir_all(&relay_dir);
    let _ = std::fs::remove_dir_all(&bot_dir);
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0);
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0);
        out[i] = ((hi << 4) | lo) as u8;
    }
    out
}

fn decode_hex_vec(raw: &str) -> Vec<u8> {
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).unwrap_or(0);
            let lo = (p[1] as char).to_digit(16).unwrap_or(0);
            ((hi << 4) | lo) as u8
        })
        .collect()
}

fn sha256_hex_str(bytes: &[u8]) -> String {
    hex_lower(&sha2::Sha256::digest(bytes))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_gateway_edge_webhook_drains_with_verified_arrival_attestation() {
    use srx_bots::webhook::decode_peeked_mailbox_envelope;
    use srx_relay::{EDGE_INGRESS_CONFIG_FILENAME, GatewayConfig, serve_gateway};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let relay_dir = std::env::temp_dir().join(format!("srx-eg-rly-{}-{stamp}", std::process::id()));
    let bot_dir = std::env::temp_dir().join(format!("srx-eg-bot-{}-{stamp}", std::process::id()));
    let _ = std::fs::remove_dir_all(&relay_dir);
    let _ = std::fs::remove_dir_all(&bot_dir);
    std::fs::create_dir_all(&relay_dir).unwrap_or_else(|e| panic!("mkdir relay: {e}"));
    std::fs::create_dir_all(&bot_dir).unwrap_or_else(|e| panic!("mkdir bot: {e}"));

    let cap_token = "cap_e2e_edge_secret_0123456789abcdef";
    let bearer = "tok-e2e-edge-drain";
    let recipient_hex = "42".repeat(32);
    let recipient = [0x42u8; 32];
    let cfg_path = relay_dir.join(EDGE_INGRESS_CONFIG_FILENAME);
    let edge_cfg = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![0xCCu8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex_str(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": 65536,
                "recipient_node_id_hex": recipient_hex,
            }
        ]
    });
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&edge_cfg).unwrap_or_else(|e| panic!("ser edge cfg: {e}")),
    )
    .unwrap_or_else(|e| panic!("write edge cfg: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 0600: {e}"));
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let shutdown = Arc::new(Notify::new());
    let sd_srv = Arc::clone(&shutdown);
    let mut cfg = GatewayConfig::loopback(relay_dir.clone());
    cfg.listen_addr = addr.to_string();
    cfg.bearer_token = Some(bearer.to_owned());
    let srv = tokio::spawn(async move { serve_gateway(cfg, listener, sd_srv).await });

    // Send real signed GitHub webhook directly to cap URL (no bearer token).
    let secret = b"whsec_edge_e2e_github_secret".to_vec();
    let gh_body = br#"{"action":"opened","number":7}"#;
    let sig = github_sig(&secret, gh_body);
    let delivery = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let mut post = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let req = format!(
        "POST /webhooks/github/repo-pr/{cap_token} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Hub-Signature-256: {sig}\r\nX-GitHub-Delivery: {delivery}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        gh_body.len()
    );
    post.write_all(req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write head: {e}"));
    post.write_all(gh_body)
        .await
        .unwrap_or_else(|e| panic!("write body: {e}"));
    let mut post_raw = Vec::new();
    post.read_to_end(&mut post_raw)
        .await
        .unwrap_or_else(|e| panic!("read post: {e}"));
    let post_text = String::from_utf8_lossy(&post_raw);
    assert!(post_text.starts_with("HTTP/1.1 202"), "got: {post_text}");
    let post_json: serde_json::Value = serde_json::from_str(
        post_text
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("missing body"))
            .1,
    )
    .unwrap_or_else(|e| panic!("decode 202 json: {e}"));
    assert_eq!(post_json["mailbox_enqueued"], true);
    let relay_pk: [u8; 32] = decode_hex_fixed(
        post_json["relay_pubkey_hex"]
            .as_str()
            .unwrap_or_else(|| panic!("missing relay_pubkey_hex")),
    );

    // Peek via authenticated gateway endpoint and decode padded envelopes.
    let mut peek = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect peek: {e}"));
    let peek_body = serde_json::to_vec(&serde_json::json!({
        "recipient_node_id_hex": recipient_hex,
        "after_seq": 0,
        "limit": 8,
    }))
    .unwrap_or_else(|e| panic!("ser peek: {e}"));
    let peek_req = format!(
        "POST /api/v1/identity/mailbox/peek HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        peek_body.len()
    );
    peek.write_all(peek_req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write peek head: {e}"));
    peek.write_all(&peek_body)
        .await
        .unwrap_or_else(|e| panic!("write peek body: {e}"));
    let mut peek_raw = Vec::new();
    peek.read_to_end(&mut peek_raw)
        .await
        .unwrap_or_else(|e| panic!("read peek: {e}"));
    let peek_json: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&peek_raw)
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("missing peek body"))
            .1,
    )
    .unwrap_or_else(|e| panic!("decode peek: {e}"));
    let items: Vec<PeekedMailboxItem> = peek_json["envelopes"]
        .as_array()
        .unwrap_or_else(|| panic!("missing envelopes"))
        .iter()
        .map(|e| {
            let env_id: [u8; 16] =
                decode_hex_fixed(e["envelope_id_hex"].as_str().unwrap_or_default());
            let seq = e["seq"].as_u64().unwrap_or(0);
            let ct = decode_hex_vec(e["ciphertext_hex"].as_str().unwrap_or_default());
            decode_peeked_mailbox_envelope(env_id, seq, &ct)
                .unwrap_or_else(|err| panic!("decode env: {err}"))
        })
        .collect();
    assert_eq!(items.len(), 1);

    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(1_700_000_000_000_000_000);

    // Wrong trusted relay pubkey must reject fail-closed.
    let bad_store = Arc::new(
        BotStateStore::open(&bot_dir.join("bad.db")).unwrap_or_else(|e| panic!("open bad db: {e}")),
    );
    let bad_cfg = WebhookConfig::new(secret.clone()).unwrap_or_else(|e| panic!("cfg: {e}"));
    let mut bad_drainer =
        RelayWebhookDrainer::new(WebhookVerifier::with_state_store(bad_cfg, bad_store))
            .with_trusted_relay_pubkey([0x99u8; 32]);
    let bad_out = bad_drainer
        .drain_peeked_batch(&items, now_ns)
        .unwrap_or_else(|e| panic!("bad drain: {e}"));
    assert!(bad_out.verified.is_empty());
    assert_eq!(bad_out.rejected_envelope_ids.len(), 1);

    // Matching trusted relay pubkey verifies attestation + GitHub HMAC cleanly, then acks.
    let store = Arc::new(
        BotStateStore::open(&bot_dir.join("ok.db")).unwrap_or_else(|e| panic!("open ok db: {e}")),
    );
    let ok_cfg = WebhookConfig::new(secret).unwrap_or_else(|e| panic!("cfg: {e}"));
    let mut drainer = RelayWebhookDrainer::new(WebhookVerifier::with_state_store(ok_cfg, store))
        .with_trusted_relay_pubkey(relay_pk);
    let outcome = drainer
        .drain_peeked_batch(&items, now_ns)
        .unwrap_or_else(|e| panic!("ok drain: {e}"));
    assert_eq!(outcome.verified.len(), 1);
    assert!(outcome.rejected_envelope_ids.is_empty());
    assert_eq!(outcome.ackable_envelope_ids.len(), 1);

    let ack_ids: Vec<String> = outcome
        .ackable_envelope_ids
        .iter()
        .map(|id| hex_lower(id))
        .collect();
    let mut ack = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect ack: {e}"));
    let ack_body = serde_json::to_vec(&serde_json::json!({
        "recipient_node_id_hex": hex_lower(&recipient),
        "envelope_ids_hex": ack_ids,
    }))
    .unwrap_or_else(|e| panic!("ser ack: {e}"));
    let ack_req = format!(
        "POST /api/v1/identity/mailbox/ack HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        ack_body.len()
    );
    ack.write_all(ack_req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write ack head: {e}"));
    ack.write_all(&ack_body)
        .await
        .unwrap_or_else(|e| panic!("write ack body: {e}"));
    let mut ack_raw = Vec::new();
    ack.read_to_end(&mut ack_raw)
        .await
        .unwrap_or_else(|e| panic!("read ack: {e}"));
    assert!(String::from_utf8_lossy(&ack_raw).starts_with("HTTP/1.1 200"));

    shutdown.notify_waiters();
    let _ = srv.await;
    let _ = std::fs::remove_dir_all(&relay_dir);
    let _ = std::fs::remove_dir_all(&bot_dir);
}

#[test]
fn all_nine_relay_providers_roundtrip_and_verify_with_arrival_attestation() {
    use ed25519_dalek::SigningKey;
    use srx_bots::webhook::decode_peeked_mailbox_envelope;
    use srx_relay::{build_relayed_webhook_payload_json, sign_relay_arrival_attestation};

    let bot_dir = temp_dir("all-nine-prov");
    std::fs::create_dir_all(&bot_dir).unwrap_or_else(|e| panic!("mkdir bot_dir: {e}"));
    let db_path = bot_dir.join("srx-bots.db");
    let store = Arc::new(BotStateStore::open(&db_path).unwrap_or_else(|e| panic!("open db: {e}")));

    let secret = b"whsec_all_nine_providers_key".to_vec();
    let relay_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let relay_pk = relay_sk.verifying_key().to_bytes();
    let relay_pk_hex = hex_lower(&relay_pk);
    let recipient = [0x42u8; 32];
    let now_secs = 1_760_000_000i64;
    let now_ns = now_secs * 1_000_000_000;
    let ts_str = now_secs.to_string();
    let body = br#"{"event":"ping","ok":true}"#;

    let hmac_hex = |parts: &[&[u8]]| -> String {
        let mut mac = HmacSha256::new_from_slice(&secret).unwrap_or_else(|e| panic!("hmac: {e}"));
        for p in parts {
            mac.update(p);
        }
        hex_lower(&mac.finalize().into_bytes())
    };

    let mut cfg = WebhookConfig::new(secret.clone()).unwrap_or_else(|e| panic!("cfg: {e}"));
    cfg.max_body_bytes = 1024 * 1024;
    let mut drainer = RelayWebhookDrainer::new(WebhookVerifier::with_state_store(cfg, store))
        .with_trusted_relay_pubkey(relay_pk);

    let cases: [(&str, Vec<(&str, String)>); 9] = [
        (
            "srx",
            vec![
                (
                    "x-srx-signature",
                    hmac_hex(&[ts_str.as_bytes(), b".", b"nonce-srx-1", b".", body]),
                ),
                ("x-srx-timestamp", ts_str.clone()),
                ("x-srx-nonce", "nonce-srx-1".to_owned()),
            ],
        ),
        (
            "github",
            vec![
                (
                    "x-hub-signature-256",
                    format!("sha256={}", hmac_hex(&[body])),
                ),
                (
                    "x-github-delivery",
                    "11111111-2222-3333-4444-555555555599".to_owned(),
                ),
            ],
        ),
        (
            "slack",
            vec![
                (
                    "x-slack-signature",
                    format!("v0={}", hmac_hex(&[b"v0:", ts_str.as_bytes(), b":", body])),
                ),
                ("x-slack-request-timestamp", ts_str.clone()),
                ("x-slack-delivery", "EvNineSlack1".to_owned()),
            ],
        ),
        (
            "stripe",
            vec![(
                "stripe-signature",
                format!(
                    "t={ts_str},v1={}",
                    hmac_hex(&[ts_str.as_bytes(), b".", body])
                ),
            )],
        ),
        (
            "linear",
            vec![
                (
                    "linear-signature",
                    hmac_hex(&[ts_str.as_bytes(), b".", body]),
                ),
                ("linear-timestamp", ts_str.clone()),
                ("linear-delivery", "lin-deliv-1".to_owned()),
            ],
        ),
        (
            "jira",
            vec![
                (
                    "x-hub-signature",
                    format!("sha256={}", hmac_hex(&[ts_str.as_bytes(), b".", body])),
                ),
                ("x-atlassian-webhook-timestamp", ts_str.clone()),
                ("x-atlassian-webhook-identifier", "jira-deliv-1".to_owned()),
            ],
        ),
        (
            "ci",
            vec![
                (
                    "x-ci-signature-256",
                    format!("sha256={}", hmac_hex(&[ts_str.as_bytes(), b".", body])),
                ),
                ("x-ci-timestamp", ts_str.clone()),
                ("x-ci-delivery", "ci-deliv-1".to_owned()),
            ],
        ),
        (
            "sentry",
            vec![
                (
                    "sentry-hook-signature",
                    hmac_hex(&[ts_str.as_bytes(), b".", body]),
                ),
                ("sentry-hook-timestamp", ts_str.clone()),
                ("request-id", "sentry-req-1".to_owned()),
            ],
        ),
        (
            "datadog",
            vec![
                (
                    "x-datadog-signature",
                    format!("v1={}", hmac_hex(&[ts_str.as_bytes(), b".", body])),
                ),
                ("x-datadog-timestamp", ts_str.clone()),
                ("x-datadog-delivery", "dd-deliv-1".to_owned()),
            ],
        ),
    ];

    for (idx, (provider, raw_headers)) in cases.iter().enumerate() {
        let mut headers = BTreeMap::new();
        for (k, v) in raw_headers {
            headers.insert((*k).to_owned(), v.clone());
        }
        let endpoint_id = [u8::try_from(idx + 1).unwrap_or(1); 16];
        let attestation = sign_relay_arrival_attestation(
            &relay_sk,
            endpoint_id,
            provider,
            "route-a",
            now_secs,
            body,
        )
        .unwrap_or_else(|e| panic!("attest {provider}: {e}"));
        let payload_json = build_relayed_webhook_payload_json(
            provider,
            &headers,
            now_ns,
            body,
            &relay_pk_hex,
            &attestation,
        );
        let payload_bytes =
            serde_json::to_vec(&payload_json).unwrap_or_else(|e| panic!("ser {provider}: {e}"));
        let env_id = [u8::try_from(0xA0 + idx).unwrap_or(0xA0); 16];
        let env = BlindMailboxEnvelope::new_padded(
            env_id,
            recipient,
            relay_pk,
            now_ns + 60_000_000_000,
            &payload_bytes,
        )
        .unwrap_or_else(|e| panic!("pad {provider}: {e}"));
        let item: PeekedMailboxItem =
            decode_peeked_mailbox_envelope(env_id, (idx + 1) as u64, &env.mls_ciphertext)
                .unwrap_or_else(|e| panic!("decode {provider}: {e}"));
        let outcome = drainer
            .drain_peeked_batch(&[item], now_ns)
            .unwrap_or_else(|e| panic!("drain {provider}: {e}"));
        assert_eq!(
            outcome.verified.len(),
            1,
            "provider {provider} did not verify: rejected={:?}",
            outcome.rejected_envelope_ids
        );
        assert!(
            outcome.rejected_envelope_ids.is_empty(),
            "provider {provider} unexpectedly rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&bot_dir);
}
