use rusqlite::Connection;
use srx_bots::{
    BOT_STATE_SCHEMA_VERSION, BotError, BotStateStore, InboundSdlcMetadata, MAX_SDLC_HOP_COUNT,
    MAX_SDLC_WEBHOOK_BODY_BYTES, RelayBridgeKind, SdlcCursorRow, SdlcIngestEngine,
    TrustedSdlcTriggerRule, WebhookConfig, WebhookProviderProfile, WebhookSeenOutcome,
    WebhookVerifier, http_status_for_webhook_error,
};
use srx_proto::{SdlcProviderKind, TrustRank};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_db_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "srx-bots-{tag}-{}-{nanos}/srx-bots.db",
        std::process::id()
    ))
}

fn sample_rule(
    provider: SdlcProviderKind,
    event_type: &str,
    sender_id: &str,
) -> TrustedSdlcTriggerRule {
    TrustedSdlcTriggerRule {
        rule_id: format!("rule-{}-{}", provider.as_str(), event_type),
        author_trust_rank: TrustRank::OperatorSigned,
        provider,
        allowed_event_types: vec![event_type.to_owned()],
        allowed_senders: vec![sender_id.to_owned()],
        action_template_id: "triage-issue".to_owned(),
        max_fires_per_hour: 5,
        spend_cap_usd_micros: 1_000_000,
    }
}

#[test]
fn v1_to_v2_migration_backs_up_rebuilds_check_and_preserves_rows()
-> Result<(), Box<dyn std::error::Error>> {
    let db_path = temp_db_path("v1-v2");
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)?;
    }

    // Seed a real v1 database with the original 4-provider CHECK constraint.
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "CREATE TABLE bot_webhook_seen (
                provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe')),
                delivery_key TEXT NOT NULL,
                expires_ns INTEGER NOT NULL,
                seen_ns INTEGER NOT NULL,
                PRIMARY KEY (provider, delivery_key)
            ) STRICT;
            CREATE TABLE bot_webhook_dlq (
                dlq_id BLOB PRIMARY KEY CHECK (length(dlq_id) = 16),
                provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe')),
                reason TEXT NOT NULL,
                payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
                received_ns INTEGER NOT NULL
            ) STRICT;
            INSERT INTO bot_webhook_seen (provider, delivery_key, expires_ns, seen_ns)
                VALUES ('github', 'gh-old-1', 9999999999999, 1000);
            INSERT INTO bot_webhook_dlq (dlq_id, provider, reason, payload_sha256, received_ns)
                VALUES (X'0102030405060708090A0B0C0D0E0F10', 'slack', 'legacy-err',
                        X'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 1000);
            PRAGMA user_version = 1;",
        )?;
    }

    let store = BotStateStore::open(&db_path)?;
    assert_eq!(store.schema_version()?, BOT_STATE_SCHEMA_VERSION);

    let bak_path = db_path.with_file_name("srx-bots.db.pre-v4.bak");
    assert!(bak_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&bak_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Existing v1 rows survived table rebuild.
    assert_eq!(
        store.record_webhook_seen("github", "gh-old-1", 9_999_999_999_999, 2_000, 100)?,
        WebhookSeenOutcome::Replayed
    );
    let dlq = store.list_webhook_dlq(10)?;
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].provider, "slack");
    assert_eq!(dlq[0].reason, "legacy-err");

    // All 5 new SDLC providers work in seen, dlq, and cursors.
    for provider in [
        SdlcProviderKind::Linear,
        SdlcProviderKind::Jira,
        SdlcProviderKind::Ci,
        SdlcProviderKind::Sentry,
        SdlcProviderKind::Datadog,
    ] {
        let name = provider.as_str();
        assert_eq!(
            store.record_webhook_seen(name, "dk-1", 9_999_999_999_999, 2_000, 100)?,
            WebhookSeenOutcome::Recorded
        );
        let _ = store.record_webhook_dlq(name, "probe-dlq", b"payload", 2_000)?;
        store.upsert_sdlc_cursor(&SdlcCursorRow {
            provider,
            external_id: format!("{name}-123"),
            correlation_id: "corr-1".to_owned(),
            origin_trace_id: [0x11; 16],
            hop_count: 1,
            last_event_sha256: [0x22; 32],
            updated_ns: 2_000,
        })?;
        let loaded = store.get_sdlc_cursor(provider, &format!("{name}-123"))?;
        assert!(loaded.is_some());
    }

    // Unknown provider outside the 9-name allowlist is rejected.
    assert!(matches!(
        store.record_webhook_seen("discord", "d-1", 9_999_999_999_999, 2_000, 100),
        Err(BotError::InvalidInput(_))
    ));

    if let Some(parent) = db_path.parent() {
        let _ = fs::remove_dir_all(parent);
    }
    Ok(())
}

#[test]
fn six_sdlc_profiles_verify_hmac_skew_and_log_dlq() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(BotStateStore::open_in_memory()?);
    let mut cfg = WebhookConfig::new(b"sdlc-hmac-secret".to_vec())?;
    cfg.replay_window_secs = 300;
    cfg.max_future_skew_secs = 60;
    let mut verifier = WebhookVerifier::with_state_store(cfg, Arc::clone(&store));
    let now = 1_700_000_000i64;
    let body = br#"{"event":"opened"}"#;

    let cases = [
        (
            WebhookProviderProfile::GitHub,
            verifier.compute_github_signature_header(body)?,
            None,
            Some("550e8400-e29b-41d4-a716-446655440000"),
        ),
        (
            WebhookProviderProfile::Linear,
            verifier.compute_linear_signature_header(now, body)?,
            Some(now),
            Some("lin-1"),
        ),
        (
            WebhookProviderProfile::Jira,
            verifier.compute_jira_signature_header(now, body)?,
            Some(now),
            Some("jira-1"),
        ),
        (
            WebhookProviderProfile::Ci,
            verifier.compute_ci_signature_header(now, body)?,
            Some(now),
            Some("ci-1"),
        ),
        (
            WebhookProviderProfile::Sentry,
            verifier.compute_sentry_signature_header(now, body)?,
            Some(now),
            Some("sen-1"),
        ),
        (
            WebhookProviderProfile::Datadog,
            verifier.compute_datadog_signature_header(now, body)?,
            Some(now),
            Some("dd-1"),
        ),
    ];

    for (profile, sig, ts, key) in cases {
        assert!(profile.is_sdlc_connector());
        assert_eq!(
            WebhookProviderProfile::parse_str(profile.as_str()),
            Some(profile)
        );
        let ok = verifier.verify_profile(profile, &sig, ts, key, body, now)?;
        assert_eq!(ok.trust_rank, TrustRank::UntrustedExternal);
    }

    // Tampered signature -> 401 + DLQ.
    let bad_sig = "00".repeat(32);
    let err = verifier
        .verify_profile(
            WebhookProviderProfile::Linear,
            &bad_sig,
            Some(now),
            Some("lin-bad"),
            body,
            now,
        )
        .err()
        .ok_or("expected bad signature error")?;
    assert_eq!(http_status_for_webhook_error(&err), 401);

    // Skew > 300s -> 400 + DLQ.
    let stale_ts = now - 301;
    let stale_sig = verifier.compute_linear_signature_header(stale_ts, body)?;
    let stale_err = verifier
        .verify_profile(
            WebhookProviderProfile::Linear,
            &stale_sig,
            Some(stale_ts),
            Some("lin-stale"),
            body,
            now,
        )
        .err()
        .ok_or("expected stale webhook error")?;
    assert_eq!(http_status_for_webhook_error(&stale_err), 400);
    assert_eq!(store.count_webhook_dlq()?, 2);
    Ok(())
}

#[test]
fn oversize_960k_and_cache_full_fail_closed_into_dlq() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(BotStateStore::open_in_memory()?);
    let mut cfg = WebhookConfig::new(b"cap-secret".to_vec())?;
    cfg.max_seen_nonces = 2;
    cfg.max_body_bytes = 2 * 1024 * 1024;
    let rules = vec![sample_rule(
        SdlcProviderKind::Linear,
        "issue.create",
        "alice",
    )];
    let mut engine = SdlcIngestEngine::new(Arc::clone(&store), cfg, rules)?;
    let now = 1_700_000_000i64;

    let big_body = vec![b'a'; MAX_SDLC_WEBHOOK_BODY_BYTES + 1];
    let big_sig = engine
        .verifier()
        .compute_linear_signature_header(now, &big_body)?;
    let meta = InboundSdlcMetadata {
        provider: SdlcProviderKind::Linear,
        external_id: "LIN-BIG",
        correlation_id: "corr-big",
        event_type: "issue.create",
        sender_id: "alice",
        origin_trace_id: [0x33; 16],
        hop_count: 0,
        estimated_cost_usd_micros: 100,
    };
    let (status, err) = engine
        .ingest_webhook(&meta, &big_sig, Some(now), Some("big-1"), &big_body, now)
        .err()
        .ok_or("expected 413 payload too large")?;
    assert_eq!(status, 413);
    assert!(matches!(err, BotError::PayloadTooLarge { .. }));

    // Fill max_seen_nonces = 2, then verify 3rd fails closed with CacheFull DLQ.
    let small_body = br#"{"title":"ok"}"#;
    let sig = engine
        .verifier()
        .compute_linear_signature_header(now, small_body)?;
    for idx in 0..2u8 {
        let m = InboundSdlcMetadata {
            external_id: "LIN-OK",
            correlation_id: "corr-ok",
            origin_trace_id: [idx + 1; 16],
            hop_count: 0,
            ..meta.clone()
        };
        let key = format!("ok-{idx}");
        let res = engine.ingest_webhook(&m, &sig, Some(now), Some(&key), small_body, now);
        assert!(res.is_ok());
    }
    let m3 = InboundSdlcMetadata {
        external_id: "LIN-OK-3",
        correlation_id: "corr-ok-3",
        origin_trace_id: [0x44; 16],
        hop_count: 0,
        ..meta
    };
    let (full_status, full_err) = engine
        .ingest_webhook(&m3, &sig, Some(now), Some("ok-3"), small_body, now)
        .err()
        .ok_or("expected CacheFull rejection")?;
    assert_eq!(full_status, 429);
    assert!(full_err.to_string().contains("CacheFull"));
    let dlq = store.list_webhook_dlq(10)?;
    assert!(dlq.iter().any(|r| r.reason.contains("CacheFull")));
    assert!(dlq.iter().any(|r| r.reason.contains("PayloadTooLarge")));
    Ok(())
}

#[test]
fn camel_trigger_rules_scrubbing_and_hop_count_loop_guard() -> Result<(), Box<dyn std::error::Error>>
{
    let mut bad_rank = sample_rule(SdlcProviderKind::Jira, "issue_updated", "bob");
    bad_rank.author_trust_rank = TrustRank::UntrustedExternal;
    assert!(matches!(
        bad_rank.validate(),
        Err(BotError::PolicyDenied(_))
    ));

    let mut wildcard_sender = sample_rule(SdlcProviderKind::Jira, "issue_updated", "*");
    wildcard_sender.author_trust_rank = TrustRank::VerifiedArtifact;
    assert!(matches!(
        wildcard_sender.validate(),
        Err(BotError::InvalidInput(_))
    ));

    let store = Arc::new(BotStateStore::open_in_memory()?);
    let cfg = WebhookConfig::new(b"camel-secret".to_vec())?;
    let mut rule = sample_rule(SdlcProviderKind::Sentry, "issue.alert", "sentry-bot");
    rule.max_fires_per_hour = 2;
    rule.spend_cap_usd_micros = 500;
    let mut engine = SdlcIngestEngine::new(Arc::clone(&store), cfg, vec![rule])?;
    let now = 1_700_000_000i64;
    let body = br#"{"msg":"leak ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"}"#;
    let sig = engine
        .verifier()
        .compute_sentry_signature_header(now, body)?;

    // Unauthorized sender -> 403.
    let bad_sender = InboundSdlcMetadata {
        provider: SdlcProviderKind::Sentry,
        external_id: "SEN-1",
        correlation_id: "corr-1",
        event_type: "issue.alert",
        sender_id: "stranger",
        origin_trace_id: [0x77; 16],
        hop_count: 0,
        estimated_cost_usd_micros: 100,
    };
    let (s_status, _) = engine
        .ingest_webhook(&bad_sender, &sig, Some(now), Some("sen-u1"), body, now)
        .err()
        .ok_or("expected unauthorized sender rejection")?;
    assert_eq!(s_status, 403);

    // Spend cap exceeded -> 403.
    let over_spend = InboundSdlcMetadata {
        sender_id: "sentry-bot",
        estimated_cost_usd_micros: 501,
        ..bad_sender.clone()
    };
    let (c_status, _) = engine
        .ingest_webhook(&over_spend, &sig, Some(now), Some("sen-sp1"), body, now)
        .err()
        .ok_or("expected spend cap rejection")?;
    assert_eq!(c_status, 403);

    // hop_count == 3 -> 409 LoopDetected.
    let loop_meta = InboundSdlcMetadata {
        sender_id: "sentry-bot",
        hop_count: MAX_SDLC_HOP_COUNT + 1,
        ..bad_sender.clone()
    };
    let (l_status, l_err) = engine
        .ingest_webhook(&loop_meta, &sig, Some(now), Some("sen-l1"), body, now)
        .err()
        .ok_or("expected loop detected")?;
    assert_eq!(l_status, 409);
    assert!(l_err.to_string().contains("LoopDetected"));

    // Valid hop_count == 2 succeeds, scrubs secret, keeps trust_rank == 0, persists cursor.
    let ok_meta = InboundSdlcMetadata {
        sender_id: "sentry-bot",
        hop_count: MAX_SDLC_HOP_COUNT,
        ..bad_sender
    };
    let decision = engine
        .ingest_webhook(&ok_meta, &sig, Some(now), Some("sen-ok-1"), body, now)
        .map_err(|(_, e)| e)?;
    assert_eq!(decision.http_status, 200);
    assert_eq!(decision.envelope.trust_rank, 0);
    assert!(decision.secrets_scrubbed > 0);
    assert!(!decision.redacted_body.contains("ghp_"));
    assert!(
        store
            .get_sdlc_cursor(SdlcProviderKind::Sentry, "SEN-1")?
            .is_some()
    );

    // Subsequent event on same cursor + origin_trace_id once hop_count == 2 -> LoopDetected.
    let (reloop_status, _) = engine
        .ingest_webhook(&ok_meta, &sig, Some(now), Some("sen-ok-2"), body, now)
        .err()
        .ok_or("expected cursor loop rejection")?;
    assert_eq!(reloop_status, 409);

    assert!(store.delete_sdlc_cursor(SdlcProviderKind::Sentry, "SEN-1")?);
    assert!(
        store
            .get_sdlc_cursor(SdlcProviderKind::Sentry, "SEN-1")?
            .is_none()
    );

    // Discord bridge reconciliation.
    assert_eq!(RelayBridgeKind::Discord.as_str(), "discord");
    assert_eq!(RelayBridgeKind::Discord.webhook_provider(), None);
    assert!(!RelayBridgeKind::Discord.is_sdlc_provider());
    assert_eq!(
        RelayBridgeKind::GitHub.webhook_provider(),
        Some(WebhookProviderProfile::GitHub)
    );
    assert!(RelayBridgeKind::GitHub.is_sdlc_provider());
    assert_eq!(
        RelayBridgeKind::Linear.webhook_provider(),
        Some(WebhookProviderProfile::Linear)
    );
    assert!(RelayBridgeKind::Linear.is_sdlc_provider());
    assert_eq!(
        RelayBridgeKind::Slack.webhook_provider(),
        Some(WebhookProviderProfile::Slack)
    );
    assert!(!RelayBridgeKind::Slack.is_sdlc_provider());
    Ok(())
}
