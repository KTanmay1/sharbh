//! `CaMeL`-aligned two-way SDLC webhook ingestion, human-authored trigger rules,
//! and `origin_trace_id` / `hop_count <= 2` cycle prevention (`ADR-0040`).

use crate::importer::scrub_bot_secrets;
use crate::{
    BotError, BotStateStore, MAX_AUTOMATION_BUCKETS, MAX_SDLC_WEBHOOK_BODY_BYTES, SdlcCursorRow,
    WebhookConfig, WebhookProviderProfile, WebhookVerifier, http_status_for_webhook_error,
    validate_ident,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{SdlcProviderKind, SdlcWebhookEnvelope, TrustRank};
use std::sync::Arc;

/// Maximum permitted cross-system SDLC webhook hop count before `LoopDetected` rejection.
pub const MAX_SDLC_HOP_COUNT: u8 = 2;
/// Maximum allowlisted event types or senders per [`TrustedSdlcTriggerRule`].
pub const MAX_TRIGGER_RULE_ALLOWLIST: usize = 64;
/// Maximum number of rules loaded into one [`SdlcIngestEngine`].
pub const MAX_TRIGGER_RULES: usize = 128;

/// Human-authored trigger rule controlling whether untrusted inbound SDLC webhooks may dispatch work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedSdlcTriggerRule {
    pub rule_id: String,
    pub author_trust_rank: TrustRank,
    pub provider: SdlcProviderKind,
    pub allowed_event_types: Vec<String>,
    pub allowed_senders: Vec<String>,
    pub action_template_id: String,
    pub max_fires_per_hour: u32,
    pub spend_cap_usd_micros: u64,
}

impl TrustedSdlcTriggerRule {
    /// Verifies that this rule was authored by a trusted principal and uses exact allowlists.
    pub fn validate(&self) -> Result<(), BotError> {
        if self.author_trust_rank < TrustRank::VerifiedArtifact {
            return Err(BotError::PolicyDenied(format!(
                "trusted SDLC trigger rule requires author_trust_rank >= VerifiedArtifact; got {:?}",
                self.author_trust_rank
            )));
        }
        validate_ident("rule_id", &self.rule_id, 128)?;
        validate_ident("action_template_id", &self.action_template_id, 128)?;
        if self.allowed_event_types.is_empty()
            || self.allowed_event_types.len() > MAX_TRIGGER_RULE_ALLOWLIST
        {
            return Err(BotError::InvalidInput(format!(
                "allowed_event_types count must be within 1..={MAX_TRIGGER_RULE_ALLOWLIST}"
            )));
        }
        if self.allowed_senders.is_empty()
            || self.allowed_senders.len() > MAX_TRIGGER_RULE_ALLOWLIST
        {
            return Err(BotError::InvalidInput(format!(
                "allowed_senders count must be within 1..={MAX_TRIGGER_RULE_ALLOWLIST}"
            )));
        }
        let matcher = LinearSecretMatcher::new();
        for (label, list) in [
            ("allowed_event_types", &self.allowed_event_types),
            ("allowed_senders", &self.allowed_senders),
        ] {
            for entry in list {
                validate_ident(label, entry, 128)?;
                if entry.contains('*') || entry.contains('?') {
                    return Err(BotError::InvalidInput(format!(
                        "{label} must contain exact identifiers without wildcards"
                    )));
                }
                if matches!(
                    matcher.scan(entry.as_bytes()),
                    ScrubStatus::SecretFound { .. }
                ) {
                    return Err(BotError::BrokerViolation(format!(
                        "literal secret refused in {label}"
                    )));
                }
            }
        }
        for (label, value) in [
            ("rule_id", self.rule_id.as_str()),
            ("action_template_id", self.action_template_id.as_str()),
        ] {
            if matches!(
                matcher.scan(value.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                return Err(BotError::BrokerViolation(format!(
                    "literal secret refused in {label}"
                )));
            }
        }
        if self.max_fires_per_hour == 0 {
            return Err(BotError::InvalidInput(
                "max_fires_per_hour must be >= 1".to_owned(),
            ));
        }
        if self.spend_cap_usd_micros == 0 {
            return Err(BotError::InvalidInput(
                "spend_cap_usd_micros must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Caller-supplied routing and trace metadata accompanying one inbound SDLC webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundSdlcMetadata<'a> {
    pub provider: SdlcProviderKind,
    pub external_id: &'a str,
    pub correlation_id: &'a str,
    pub event_type: &'a str,
    pub sender_id: &'a str,
    pub origin_trace_id: [u8; 16],
    pub hop_count: u8,
    pub estimated_cost_usd_micros: u64,
}

/// Verified and authorized dispatch outcome emitted by [`SdlcIngestEngine::ingest_webhook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdlcDispatchDecision {
    pub matched_rule_id: String,
    pub action_template_id: String,
    pub envelope: SdlcWebhookEnvelope,
    pub cursor: SdlcCursorRow,
    pub http_status: u16,
    pub redacted_body: String,
    pub secrets_scrubbed: u32,
}

/// Fail-closed SDLC webhook ingestion engine enforcing HMAC, skew, `960 KiB`,
/// `CacheFull` DLQ, `CaMeL` trusted trigger rules, and `hop_count <= 2` cycle prevention.
#[derive(Debug)]
pub struct SdlcIngestEngine {
    state_store: Arc<BotStateStore>,
    verifier: WebhookVerifier,
    rules: Vec<TrustedSdlcTriggerRule>,
}

impl SdlcIngestEngine {
    /// Creates an ingestion engine backed by `state_store` (`srx-bots.db` v2) and validated `rules`.
    pub fn new(
        state_store: Arc<BotStateStore>,
        mut cfg: WebhookConfig,
        rules: Vec<TrustedSdlcTriggerRule>,
    ) -> Result<Self, BotError> {
        if rules.len() > MAX_TRIGGER_RULES {
            return Err(BotError::InvalidInput(format!(
                "rule count {} exceeds {MAX_TRIGGER_RULES}",
                rules.len()
            )));
        }
        for rule in &rules {
            rule.validate()?;
        }
        cfg.max_body_bytes = cfg.max_body_bytes.min(MAX_SDLC_WEBHOOK_BODY_BYTES);
        let verifier = WebhookVerifier::with_state_store(cfg, Arc::clone(&state_store));
        Ok(Self {
            state_store,
            verifier,
            rules,
        })
    }

    /// Borrows the underlying [`WebhookVerifier`].
    pub fn verifier(&self) -> &WebhookVerifier {
        &self.verifier
    }

    /// Borrows the underlying [`BotStateStore`].
    pub fn state_store(&self) -> &BotStateStore {
        &self.state_store
    }

    /// Verifies, checks cycle/rule/budget/rate guards, scrubs secrets, and persists the cursor.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_webhook(
        &mut self,
        meta: &InboundSdlcMetadata<'_>,
        signature_header: &str,
        timestamp_secs: Option<i64>,
        delivery_key: Option<&str>,
        body: &[u8],
        now_secs: i64,
    ) -> Result<SdlcDispatchDecision, (u16, BotError)> {
        let profile = WebhookProviderProfile::from_sdlc_provider(meta.provider);
        let provider_str = profile.as_str();
        let now_ns = now_secs.saturating_mul(1_000_000_000);

        if body.len() > MAX_SDLC_WEBHOOK_BODY_BYTES {
            let err = BotError::PayloadTooLarge {
                actual_bytes: body.len(),
                max_bytes: MAX_SDLC_WEBHOOK_BODY_BYTES,
            };
            let _ = self.state_store.record_webhook_dlq(
                provider_str,
                &format!("PayloadTooLarge (413): {err}"),
                body,
                now_ns,
            );
            return Err((413, err));
        }

        for (label, value, max_len) in [
            ("external_id", meta.external_id, 256),
            ("correlation_id", meta.correlation_id, 256),
            ("event_type", meta.event_type, 128),
            ("sender_id", meta.sender_id, 128),
        ] {
            if let Err(err) = validate_ident(label, value, max_len) {
                let _ = self.state_store.record_webhook_dlq(
                    provider_str,
                    &err.to_string(),
                    body,
                    now_ns,
                );
                return Err((400, err));
            }
        }
        if meta.origin_trace_id == [0u8; 16] {
            let err = BotError::InvalidInput("origin_trace_id must not be all-zero".to_owned());
            let _ =
                self.state_store
                    .record_webhook_dlq(provider_str, &err.to_string(), body, now_ns);
            return Err((400, err));
        }

        if meta.hop_count > MAX_SDLC_HOP_COUNT {
            let err = BotError::PolicyDenied(format!(
                "LoopDetected: hop_count {} exceeds max {MAX_SDLC_HOP_COUNT}",
                meta.hop_count
            ));
            let _ =
                self.state_store
                    .record_webhook_dlq(provider_str, &err.to_string(), body, now_ns);
            return Err((409, err));
        }
        match self
            .state_store
            .find_sdlc_cursor_by_origin_trace(&meta.origin_trace_id)
        {
            Ok(Some(existing)) if existing.hop_count >= MAX_SDLC_HOP_COUNT => {
                let err = BotError::PolicyDenied(
                    "LoopDetected: origin_trace_id already reached max hop_count 2".to_owned(),
                );
                let _ = self.state_store.record_webhook_dlq(
                    provider_str,
                    &err.to_string(),
                    body,
                    now_ns,
                );
                return Err((409, err));
            }
            Ok(_) => {}
            Err(err) => return Err((500, err)),
        }

        let verified = self
            .verifier
            .verify_profile(
                profile,
                signature_header,
                timestamp_secs,
                delivery_key,
                body,
                now_secs,
            )
            .map_err(|err| (http_status_for_webhook_error(&err), err))?;

        let Some(matched_rule) = self.rules.iter().find(|rule| {
            rule.provider == meta.provider
                && rule
                    .allowed_event_types
                    .iter()
                    .any(|t| t == meta.event_type)
                && rule.allowed_senders.iter().any(|s| s == meta.sender_id)
        }) else {
            let err = BotError::PolicyDenied(format!(
                "UntrustedTriggerDenied: sender '{}' event '{}' not authorized by any trusted rule",
                meta.sender_id, meta.event_type
            ));
            let _ =
                self.state_store
                    .record_webhook_dlq(provider_str, &err.to_string(), body, now_ns);
            return Err((403, err));
        };

        if meta.estimated_cost_usd_micros > matched_rule.spend_cap_usd_micros {
            let err = BotError::PolicyDenied(format!(
                "SpendCapExceeded: estimated {} > cap {}",
                meta.estimated_cost_usd_micros, matched_rule.spend_cap_usd_micros
            ));
            let _ =
                self.state_store
                    .record_webhook_dlq(provider_str, &err.to_string(), body, now_ns);
            return Err((403, err));
        }

        let window_start_sec = now_secs.div_euclid(3_600) * 3_600;
        let bucket_id = format!("sdlc:{}", matched_rule.rule_id);
        if let Err(err) = self.state_store.check_and_increment_trigger_bucket(
            &bucket_id,
            window_start_sec,
            matched_rule.max_fires_per_hour,
            window_start_sec.saturating_sub(3_600),
            MAX_AUTOMATION_BUCKETS,
        ) {
            let _ =
                self.state_store
                    .record_webhook_dlq(provider_str, &err.to_string(), body, now_ns);
            return Err((http_status_for_webhook_error(&err), err));
        }

        let matcher = LinearSecretMatcher::new();
        let raw_text = String::from_utf8_lossy(&verified.body);
        let (redacted_body, secrets_scrubbed) = scrub_bot_secrets(&raw_text, &matcher);
        let payload_sha256: [u8; 32] = Sha256::digest(&verified.body).into();
        let body_cas_blake3: [u8; 32] = *blake3::hash(redacted_body.as_bytes()).as_bytes();

        let envelope = SdlcWebhookEnvelope {
            provider: meta.provider,
            delivery_id: verified.nonce,
            origin_trace_id: meta.origin_trace_id,
            hop_count: meta.hop_count,
            trust_rank: TrustRank::UntrustedExternal as u8,
            payload_sha256,
            body_cas_blake3,
            received_ns: now_ns,
        };
        let cursor = SdlcCursorRow {
            provider: meta.provider,
            external_id: meta.external_id.to_owned(),
            correlation_id: meta.correlation_id.to_owned(),
            origin_trace_id: meta.origin_trace_id,
            hop_count: meta.hop_count,
            last_event_sha256: payload_sha256,
            updated_ns: now_ns,
        };
        self.state_store
            .upsert_sdlc_cursor(&cursor)
            .map_err(|err| (500, err))?;

        Ok(SdlcDispatchDecision {
            matched_rule_id: matched_rule.rule_id.clone(),
            action_template_id: matched_rule.action_template_id.clone(),
            envelope,
            cursor,
            http_status: 200,
            redacted_body,
            secrets_scrubbed,
        })
    }
}
