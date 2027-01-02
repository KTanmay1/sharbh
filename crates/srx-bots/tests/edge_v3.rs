//! External Tier 1 tests for `srx-bots.db` v3 migration, `bot_edge_endpoints`,
//! `bot_grant_consumption`, and `Ed25519WebhookVerifier` (`ADR-0046`).

use ed25519_dalek::{Signer, SigningKey};
use rusqlite::Connection;
use srx_bots::{
    BOT_STATE_SCHEMA_VERSION, BotEdgeEndpointRow, BotGrantConsumptionRow, BotStateStore,
    Ed25519WebhookConfig, Ed25519WebhookVerifier, WebhookProviderProfile,
};
use srx_proto::{EdgeAuthScheme, TrustRank};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!("srx-bots-v3-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn migrates_v2_to_v3_with_backup_and_edge_crud() -> TestResult {
    let dir = TempDir::new("migrate")?;
    let db_path = dir.0.join("srx-bots.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "CREATE TABLE bot_webhook_seen (
                provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
                delivery_key TEXT NOT NULL,
                expires_ns INTEGER NOT NULL,
                seen_ns INTEGER NOT NULL,
                PRIMARY KEY (provider, delivery_key)
            ) STRICT;
            INSERT INTO bot_webhook_seen (provider, delivery_key, expires_ns, seen_ns)
                VALUES ('github', 'legacy-delivery-1', 9000000000000000000, 100);
            CREATE TABLE bot_webhook_dlq (
                dlq_id BLOB PRIMARY KEY CHECK (length(dlq_id) = 16),
                provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
                reason TEXT NOT NULL,
                payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
                received_ns INTEGER NOT NULL
            ) STRICT;
            PRAGMA user_version = 2;",
        )?;
    }

    let store = BotStateStore::open(&db_path)?;
    assert_eq!(store.schema_version()?, BOT_STATE_SCHEMA_VERSION);
    assert_eq!(BOT_STATE_SCHEMA_VERSION, 4);
    assert!(dir.0.join("srx-bots.db.pre-v4.bak").is_file());

    // Endpoint CRUD + bounds validation.
    let ep = BotEdgeEndpointRow {
        endpoint_id: [0x11; 16],
        provider: WebhookProviderProfile::GitHub,
        auth_scheme: EdgeAuthScheme::Ed25519,
        key_ref: "keychain://edge/github".to_owned(),
        rule_id: "rule-pr-check".to_owned(),
        enabled: true,
        max_body_bytes: 65_536,
        replay_window_s: 300,
        created_ns: 1_000,
        updated_ns: 1_000,
    };
    store.upsert_edge_endpoint(&ep)?;
    assert_eq!(
        store.list_edge_endpoints(Some(WebhookProviderProfile::GitHub), true)?,
        vec![ep.clone()]
    );
    // Reject silent ed25519 -> hmac_sha256 downgrade on update.
    let mut downgrade = ep.clone();
    downgrade.auth_scheme = EdgeAuthScheme::HmacSha256;
    assert!(store.upsert_edge_endpoint(&downgrade).is_err());
    // Signed trigger rule CRUD (author_trust_rank >= 3, spend_cap >= 1, strict Ed25519).
    let rule_sk = SigningKey::from_bytes(&[0x44; 32]);
    let mut rule = srx_bots::BotTriggerRuleRow {
        rule_id: "rule-pr-check".to_owned(),
        profile_slug: "default".to_owned(),
        provider: WebhookProviderProfile::GitHub,
        author_trust_rank: 3,
        author_pubkey: [0u8; 32],
        author_signature: [0u8; 64],
        allowed_events_json: r#"["pull_request"]"#.to_owned(),
        allowed_senders_json: r#"["octocat"]"#.to_owned(),
        action_template_id: "tpl-review".to_owned(),
        max_fires_per_hour: 10,
        spend_cap_micro_usd: 500_000,
        created_ns: 1_000,
    };
    srx_bots::sign_trigger_rule(&mut rule, &rule_sk)?;
    store.upsert_trigger_rule(&rule)?;
    assert_eq!(store.get_trigger_rule("rule-pr-check")?, Some(rule.clone()));
    assert!(srx_bots::matches_trigger_rule(
        &rule,
        WebhookProviderProfile::GitHub,
        "pull_request",
        "octocat",
    )?);
    assert!(!srx_bots::matches_trigger_rule(
        &rule,
        WebhookProviderProfile::GitHub,
        "issues",
        "octocat",
    )?);
    assert!(!srx_bots::matches_trigger_rule(
        &rule,
        WebhookProviderProfile::GitHub,
        "pull_request",
        "stranger",
    )?);
    let mut tampered_spend = rule.clone();
    tampered_spend.spend_cap_micro_usd = 999_999;
    assert!(matches!(
        store.upsert_trigger_rule(&tampered_spend),
        Err(srx_bots::BotError::SignatureInvalid(_))
    ));
    assert!(matches!(
        srx_bots::matches_trigger_rule(
            &tampered_spend,
            WebhookProviderProfile::GitHub,
            "pull_request",
            "octocat",
        ),
        Err(srx_bots::BotError::SignatureInvalid(_))
    ));
    let mut tampered_sig = rule.clone();
    tampered_sig.author_signature[0] ^= 0x01;
    assert!(matches!(
        store.upsert_trigger_rule(&tampered_sig),
        Err(srx_bots::BotError::SignatureInvalid(_))
    ));
    let mut weak_pk = rule.clone();
    weak_pk.author_pubkey = [0u8; 32];
    weak_pk.author_pubkey[0] = 0x01;
    assert!(matches!(
        store.upsert_trigger_rule(&weak_pk),
        Err(srx_bots::BotError::SignatureInvalid(_))
    ));
    let mut bad_rule = rule.clone();
    bad_rule.author_trust_rank = 2;
    assert!(store.upsert_trigger_rule(&bad_rule).is_err());

    let mut zero_pk = rule.clone();
    zero_pk.author_pubkey = [0u8; 32];
    assert!(store.upsert_trigger_rule(&zero_pk).is_err());

    let mut zero_sig = rule.clone();
    zero_sig.author_signature = [0u8; 64];
    assert!(store.upsert_trigger_rule(&zero_sig).is_err());

    let mut neg_ts = rule.clone();
    neg_ts.created_ns = -1;
    assert!(store.upsert_trigger_rule(&neg_ts).is_err());

    for bad_json in [
        "",
        "{}",
        "[123]",
        r#"[" lead"]"#,
        r#"["bad\u001b"]"#,
        r#"["bad\u202e"]"#,
    ] {
        let mut bad_ev = rule.clone();
        bad_ev.allowed_events_json = bad_json.to_owned();
        assert!(store.upsert_trigger_rule(&bad_ev).is_err());
        let mut bad_sender = rule.clone();
        bad_sender.allowed_senders_json = bad_json.to_owned();
        assert!(store.upsert_trigger_rule(&bad_sender).is_err());
    }
    assert!(store.get_trigger_rule("").is_err());
    assert!(store.get_trigger_rule("bad\x1bid").is_err());
    let mut bad_secret = ep.clone();
    bad_secret.key_ref = "sk-proj-1234567890abcdefghijklmnop".to_owned();
    assert!(store.upsert_edge_endpoint(&bad_secret).is_err());
    assert!(store.delete_edge_endpoint(ep.endpoint_id)?);
    assert!(store.list_edge_endpoints(None, false)?.is_empty());

    // Grant consumption is idempotent by (provider, delivery_key).
    let row = BotGrantConsumptionRow {
        delivery_key: "deliv-1".to_owned(),
        provider: WebhookProviderProfile::GitHub,
        grant_id: [0x22; 16],
        spent_micro_usd: 250_000,
        consumed_ns: 2_000,
    };
    assert!(store.record_grant_consumption(&row)?);
    assert!(!store.record_grant_consumption(&row)?);
    assert_eq!(store.grant_spent_micro_usd([0x22; 16])?, 250_000);
    Ok(())
}

#[test]
fn ed25519_verifier_enforces_keys_replay_and_dlq_scrub() -> TestResult {
    assert!(Ed25519WebhookConfig::new([0u8; 32]).is_err());
    let mut weak = [0u8; 32];
    weak[0] = 1;
    assert!(Ed25519WebhookConfig::new(weak).is_err());

    let dir = TempDir::new("ed25519")?;
    let store = Arc::new(BotStateStore::open(&dir.0.join("srx-bots.db"))?);
    let sk = SigningKey::from_bytes(&[5u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let cfg = Ed25519WebhookConfig::new(pk)?;
    let mut verifier = Ed25519WebhookVerifier::with_state_store(cfg.clone(), Arc::clone(&store))?;

    let now = 1_700_000_000i64;
    let body = br#"{"event":"push"}"#;
    let nonce = "nonce-ed25519-1";
    let msg = Ed25519WebhookVerifier::canonical_signed_message(now, nonce, body);
    let sig_hex = hex_encode(&sk.sign(&msg).to_bytes());

    let ok = verifier.verify_for_provider(
        WebhookProviderProfile::GitHub,
        now,
        nonce,
        &sig_hex,
        body,
        now + 5,
    )?;
    assert_eq!(ok.trust_rank, TrustRank::UntrustedExternal);

    // Durable replay rejected even across a fresh verifier instance.
    let mut verifier_restarted = Ed25519WebhookVerifier::with_state_store(cfg, Arc::clone(&store))?;
    assert!(
        verifier_restarted
            .verify_for_provider(
                WebhookProviderProfile::GitHub,
                now,
                nonce,
                &sig_hex,
                body,
                now + 10,
            )
            .is_err()
    );

    // Tampered body rejected and recorded in DLQ.
    assert!(
        verifier_restarted
            .verify_for_provider(
                WebhookProviderProfile::GitHub,
                now,
                "nonce-ed25519-2",
                &sig_hex,
                br#"{"event":"tampered"}"#,
                now + 10,
            )
            .is_err()
    );
    // Secret inside DLQ reason is scrubbed by K-INV-12.
    store.record_webhook_dlq(
        "github",
        "bad token sk-proj-1234567890abcdefghijklmnop",
        body,
        now * 1_000_000_000,
    )?;
    let dlq = store.list_webhook_dlq(10)?;
    assert!(!dlq.is_empty());
    assert!(
        dlq.iter()
            .all(|r| !r.reason.contains("sk-proj-1234567890abcdefghijklmnop"))
    );
    Ok(())
}
