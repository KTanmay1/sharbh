//! Constant-time HMAC-SHA256 webhook verification with provider profiles and durable replay tracking (`FF-104`, `V-AGT-24`).

use crate::{
    BotError, BotStateStore, WebhookSeenOutcome, hex_decode, hex_encode, is_invisible_format,
    validate_ident,
};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::TrustRank;
use std::collections::BTreeMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default past replay window in seconds (`5 min`).
pub const DEFAULT_REPLAY_WINDOW_SECS: i64 = 300;
/// Default future clock skew tolerance in seconds (`1 min`).
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: i64 = 60;
/// Default maximum webhook request body size (`256 KiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
/// Default maximum nonces held in the replay cache.
pub const DEFAULT_MAX_SEEN_NONCES: usize = 4096;
/// Hard ceiling for webhook request body size (`4 MiB`).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling for nonces held in the replay cache.
pub const MAX_WEBHOOK_SEEN_NONCES: usize = 65_536;
/// Hard ceiling for past replay window in seconds (`24 hours`).
pub const MAX_REPLAY_WINDOW_SECS: i64 = 86_400;
/// Hard ceiling for future clock skew tolerance in seconds (`1 hour`).
pub const MAX_FUTURE_SKEW_SECS: i64 = 3_600;
/// Default durable replay retention for relayed `14 d` `BlindMailbox` deliveries (`1_209_600 s`).
pub const MAILBOX_REPLAY_RETENTION_SECS: i64 = 1_209_600;
/// Maximum chunk count permitted when draining a chunked `BlindMailbox` webhook.
pub const MAX_DRAIN_CHUNK_COUNT: usize = 16;
/// Maximum net plaintext bytes per webhook chunk (`60 KiB`).
pub const MAX_DRAIN_CHUNK_NET_BYTES: usize = 60 * 1024;
/// Maximum assembled webhook payload bytes across `16` chunks (`960 KiB`).
pub const MAX_DRAIN_ASSEMBLED_BYTES: usize = 960 * 1024;
/// Maximum payload bytes permitted for inbound SDLC connector webhooks (`960 KiB`).
pub const MAX_SDLC_WEBHOOK_BODY_BYTES: usize = MAX_DRAIN_ASSEMBLED_BYTES;
/// TTL before evicting an incomplete chunk set (`300 s`).
pub const DRAIN_INCOMPLETE_CHUNK_TTL_NS: i64 = 300 * 1_000_000_000;
/// Maximum concurrent incomplete chunk manifests tracked per recipient.
pub const MAX_DRAIN_INFLIGHT_MANIFESTS: usize = 2;
/// Small fixed padding bucket used by `srx-relay` `BlindMailbox` envelopes (`4 KiB`).
pub const MAILBOX_PAD_SMALL_BYTES: usize = 4_096;
/// Large fixed padding bucket used by `srx-relay` `BlindMailbox` envelopes (`64 KiB`).
pub const MAILBOX_PAD_LARGE_BYTES: usize = 65_536;

/// Removes the `[len: u32 LE][raw][zero-pad]` bucket padding emitted by `srx-relay` `BlindMailbox`.
pub fn unpad_mailbox_ciphertext(padded: &[u8]) -> Result<Vec<u8>, BotError> {
    if padded.len() != MAILBOX_PAD_SMALL_BYTES && padded.len() != MAILBOX_PAD_LARGE_BYTES {
        return Err(BotError::InvalidInput(format!(
            "padded mailbox ciphertext must be {MAILBOX_PAD_SMALL_BYTES} or {MAILBOX_PAD_LARGE_BYTES} bytes, got {}",
            padded.len()
        )));
    }
    let len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len == 0 || len.checked_add(4).is_none_or(|total| total > padded.len()) {
        return Err(BotError::InvalidInput(format!(
            "padded mailbox length prefix {len} invalid for {} byte bucket",
            padded.len()
        )));
    }
    if padded.len() == MAILBOX_PAD_LARGE_BYTES && 4 + len <= MAILBOX_PAD_SMALL_BYTES {
        return Err(BotError::InvalidInput(
            "non-canonical mailbox padding bucket".to_owned(),
        ));
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(BotError::InvalidInput(
            "non-zero trailing pad bytes in mailbox ciphertext".to_owned(),
        ));
    }
    Ok(padded[4..4 + len].to_vec())
}

/// Optional chunked wrapper placed inside a `BlindMailbox` padded envelope for webhooks `> 60 KiB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayedWebhookChunkEnvelope {
    #[serde(default)]
    pub manifest_sha256_hex: Option<String>,
    #[serde(default)]
    pub chunk_index: Option<u8>,
    #[serde(default)]
    pub chunk_count: Option<u8>,
    pub payload_bytes: Vec<u8>,
}

/// Compact binary header magic (`"SRXC"`) for `60 KiB` webhook chunks inside `64 KiB` buckets.
pub const WEBHOOK_CHUNK_FRAME_MAGIC: &[u8; 4] = b"SRXC";
/// Fixed header length (`4` magic + `32` manifest SHA-256 + `1` index + `1` count).
pub const WEBHOOK_CHUNK_FRAME_HEADER_LEN: usize = 38;

/// Encodes one webhook chunk into a compact binary frame (`38 B` overhead) fitting `64 KiB` buckets.
pub fn encode_chunk_frame(
    manifest_sha256: &[u8; 32],
    chunk_index: u8,
    chunk_count: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(WEBHOOK_CHUNK_FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(WEBHOOK_CHUNK_FRAME_MAGIC);
    out.extend_from_slice(manifest_sha256);
    out.push(chunk_index);
    out.push(chunk_count);
    out.extend_from_slice(payload);
    out
}

/// Unpads and decodes a raw `srx-relay` `BlindMailbox` envelope into a [`PeekedMailboxItem`].
pub fn decode_peeked_mailbox_envelope(
    envelope_id: [u8; 16],
    seq: u64,
    padded_ciphertext: &[u8],
) -> Result<PeekedMailboxItem, BotError> {
    let unpadded = unpad_mailbox_ciphertext(padded_ciphertext)?;
    if unpadded.len() >= WEBHOOK_CHUNK_FRAME_HEADER_LEN
        && unpadded.starts_with(WEBHOOK_CHUNK_FRAME_MAGIC)
    {
        let mut manifest = [0u8; 32];
        manifest.copy_from_slice(&unpadded[4..36]);
        let chunk_index = unpadded[36];
        let chunk_count = unpadded[37];
        return Ok(PeekedMailboxItem {
            envelope_id,
            seq,
            manifest_sha256: Some(manifest),
            chunk_index: Some(chunk_index),
            chunk_count: Some(chunk_count),
            plaintext_bytes: unpadded[WEBHOOK_CHUNK_FRAME_HEADER_LEN..].to_vec(),
        });
    }
    if let Ok(chunk) = serde_json::from_slice::<RelayedWebhookChunkEnvelope>(&unpadded) {
        let manifest_sha256 = match chunk.manifest_sha256_hex {
            Some(ref hex_str) => {
                let bytes = hex_decode(hex_str)?;
                if bytes.len() != 32 {
                    return Err(BotError::InvalidInput(
                        "manifest_sha256_hex must decode to 32 bytes".to_owned(),
                    ));
                }
                let mut fixed = [0u8; 32];
                fixed.copy_from_slice(&bytes);
                Some(fixed)
            }
            None => None,
        };
        return Ok(PeekedMailboxItem {
            envelope_id,
            seq,
            manifest_sha256,
            chunk_index: chunk.chunk_index,
            chunk_count: chunk.chunk_count,
            plaintext_bytes: chunk.payload_bytes,
        });
    }
    Ok(PeekedMailboxItem {
        envelope_id,
        seq,
        manifest_sha256: None,
        chunk_index: None,
        chunk_count: None,
        plaintext_bytes: unpadded,
    })
}

const PROVIDER_MAX_SKEW_SECS: i64 = 300;
const MAX_STRIPE_HEADER_PAIRS: usize = 32;

/// Maps a webhook verification or dispatch [`BotError`] to its canonical HTTP status code.
pub fn http_status_for_webhook_error(err: &BotError) -> u16 {
    match err {
        BotError::PayloadTooLarge { .. } => 413,
        BotError::SignatureInvalid(_) => 401,
        BotError::WebhookReplayed(_) => 409,
        BotError::WebhookExpired(_) | BotError::InvalidInput(_) => 400,
        BotError::RateLimited(_) => 429,
        BotError::PolicyDenied(_) | BotError::AirgapBlocked(_) | BotError::BrokerViolation(_) => {
            403
        }
        _ => 500,
    }
}

/// Provider-specific webhook HMAC framing and replay-key profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookProviderProfile {
    /// Sharbh canonical `HMAC-SHA256("<ts>.<nonce>.<body>")`.
    Srx,
    /// GitHub `X-Hub-Signature-256: sha256=<hex>` over raw body with `X-GitHub-Delivery` UUID.
    GitHub,
    /// Slack `X-Slack-Signature: v0=<hex>` over `v0:<ts>:<body>` (`<= 300 s` skew).
    Slack,
    /// Stripe `Stripe-Signature: t=<ts>,v1=<hex>` over `<ts>.<body>` (`<= 300 s` skew).
    Stripe,
    /// Linear `Linear-Signature: <hex>` over `<ts>.<body>` (`<= 300 s` skew).
    Linear,
    /// Jira `X-Hub-Signature: sha256=<hex>` over `<ts>.<body>` (`<= 300 s` skew).
    Jira,
    /// CI `X-CI-Signature-256: sha256=<hex>` over `<ts>.<body>` (`<= 300 s` skew).
    Ci,
    /// Sentry `Sentry-Hook-Signature: <hex>` over `<ts>.<body>` (`<= 300 s` skew).
    Sentry,
    /// Datadog `X-Datadog-Signature: v1=<hex>` over `<ts>.<body>` (`<= 300 s` skew).
    Datadog,
}

impl WebhookProviderProfile {
    /// Returns the canonical lowercase provider key used in `srx-bots.db`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Srx => "srx",
            Self::GitHub => "github",
            Self::Slack => "slack",
            Self::Stripe => "stripe",
            Self::Linear => "linear",
            Self::Jira => "jira",
            Self::Ci => "ci",
            Self::Sentry => "sentry",
            Self::Datadog => "datadog",
        }
    }

    /// Parses a canonical lowercase provider key into [`Self`].
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "srx" => Some(Self::Srx),
            "github" => Some(Self::GitHub),
            "slack" => Some(Self::Slack),
            "stripe" => Some(Self::Stripe),
            "linear" => Some(Self::Linear),
            "jira" => Some(Self::Jira),
            "ci" => Some(Self::Ci),
            "sentry" => Some(Self::Sentry),
            "datadog" => Some(Self::Datadog),
            _ => None,
        }
    }

    /// Maps this webhook profile onto the canonical [`srx_proto::SdlcProviderKind`].
    pub const fn to_sdlc_provider(self) -> srx_proto::SdlcProviderKind {
        match self {
            Self::Srx => srx_proto::SdlcProviderKind::Srx,
            Self::GitHub => srx_proto::SdlcProviderKind::GitHub,
            Self::Slack => srx_proto::SdlcProviderKind::Slack,
            Self::Stripe => srx_proto::SdlcProviderKind::Stripe,
            Self::Linear => srx_proto::SdlcProviderKind::Linear,
            Self::Jira => srx_proto::SdlcProviderKind::Jira,
            Self::Ci => srx_proto::SdlcProviderKind::Ci,
            Self::Sentry => srx_proto::SdlcProviderKind::Sentry,
            Self::Datadog => srx_proto::SdlcProviderKind::Datadog,
        }
    }

    /// Maps a [`srx_proto::SdlcProviderKind`] onto its corresponding webhook profile.
    pub const fn from_sdlc_provider(provider: srx_proto::SdlcProviderKind) -> Self {
        match provider {
            srx_proto::SdlcProviderKind::Srx => Self::Srx,
            srx_proto::SdlcProviderKind::GitHub => Self::GitHub,
            srx_proto::SdlcProviderKind::Slack => Self::Slack,
            srx_proto::SdlcProviderKind::Stripe => Self::Stripe,
            srx_proto::SdlcProviderKind::Linear => Self::Linear,
            srx_proto::SdlcProviderKind::Jira => Self::Jira,
            srx_proto::SdlcProviderKind::Ci => Self::Ci,
            srx_proto::SdlcProviderKind::Sentry => Self::Sentry,
            srx_proto::SdlcProviderKind::Datadog => Self::Datadog,
        }
    }

    /// Returns `true` for the six two-way SDLC connector providers (`ADR-0040`).
    pub const fn is_sdlc_connector(self) -> bool {
        matches!(
            self,
            Self::GitHub | Self::Linear | Self::Jira | Self::Ci | Self::Sentry | Self::Datadog
        )
    }
}

fn validate_nonce(nonce: &str) -> Result<(), BotError> {
    validate_ident("nonce", nonce, 128)?;
    if nonce.contains('.') || nonce.chars().any(char::is_whitespace) {
        return Err(BotError::InvalidInput(
            "webhook nonce must not contain '.' or whitespace".to_owned(),
        ));
    }
    Ok(())
}

/// Configuration for [`WebhookVerifier`]. Secret bytes are zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct WebhookConfig {
    secret: Zeroizing<Vec<u8>>,
    pub replay_window_secs: i64,
    pub max_future_skew_secs: i64,
    pub max_body_bytes: usize,
    pub max_seen_nonces: usize,
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("secret", &"[REDACTED]")
            .field("replay_window_secs", &self.replay_window_secs)
            .field("max_future_skew_secs", &self.max_future_skew_secs)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_seen_nonces", &self.max_seen_nonces)
            .finish()
    }
}

impl WebhookConfig {
    /// Creates a webhook config with fail-closed default replay and size caps.
    pub fn new(secret: Vec<u8>) -> Result<Self, BotError> {
        if secret.is_empty() {
            return Err(BotError::InvalidInput(
                "webhook secret must be non-empty".to_owned(),
            ));
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            max_future_skew_secs: DEFAULT_MAX_FUTURE_SKEW_SECS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        })
    }

    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }
}

/// Verified webhook envelope tagged with [`TrustRank::UntrustedExternal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebhook {
    pub timestamp_secs: i64,
    pub nonce: String,
    pub body: Vec<u8>,
    pub trust_rank: TrustRank,
}

/// Stateful constant-time HMAC-SHA256 webhook verifier with optional SQLite replay/DLQ storage.
#[derive(Debug)]
pub struct WebhookVerifier {
    cfg: WebhookConfig,
    seen: BTreeMap<(String, String), i64>,
    state_store: Option<Arc<BotStateStore>>,
}

impl WebhookVerifier {
    /// Creates an in-memory webhook verifier.
    pub fn new(cfg: WebhookConfig) -> Self {
        Self {
            cfg,
            seen: BTreeMap::new(),
            state_store: None,
        }
    }

    /// Creates a webhook verifier persisting seen delivery keys and DLQ rows in `srx-bots.db`.
    pub fn with_state_store(cfg: WebhookConfig, state_store: Arc<BotStateStore>) -> Self {
        Self {
            cfg,
            seen: BTreeMap::new(),
            state_store: Some(state_store),
        }
    }

    fn compute_mac_parts(&self, parts: &[&[u8]]) -> Result<[u8; 32], BotError> {
        let mut mac = HmacSha256::new_from_slice(self.cfg.secret_bytes())
            .map_err(|_| BotError::InvalidInput("invalid HMAC key".to_owned()))?;
        for part in parts {
            mac.update(part);
        }
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    fn compute_mac(
        &self,
        timestamp_secs: i64,
        nonce: &str,
        body: &[u8],
    ) -> Result<[u8; 32], BotError> {
        let ts = timestamp_secs.to_string();
        self.compute_mac_parts(&[ts.as_bytes(), b".", nonce.as_bytes(), b".", body])
    }

    /// Computes the lowercase hex HMAC-SHA256 signature for `(timestamp_secs, nonce, body)`.
    pub fn compute_signature_hex(
        &self,
        timestamp_secs: i64,
        nonce: &str,
        body: &[u8],
    ) -> Result<String, BotError> {
        validate_nonce(nonce)?;
        let mac = self.compute_mac(timestamp_secs, nonce, body)?;
        Ok(hex_encode(&mac))
    }

    /// Computes a GitHub `X-Hub-Signature-256` header (`sha256=<hex>` over raw `body`).
    pub fn compute_github_signature_header(&self, body: &[u8]) -> Result<String, BotError> {
        let mac = self.compute_mac_parts(&[body])?;
        Ok(format!("sha256={}", hex_encode(&mac)))
    }

    /// Computes a Slack `X-Slack-Signature` header (`v0=<hex>` over `v0:<ts>:<body>`).
    pub fn compute_slack_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        let ts = timestamp_secs.to_string();
        let mac = self.compute_mac_parts(&[b"v0:", ts.as_bytes(), b":", body])?;
        Ok(format!("v0={}", hex_encode(&mac)))
    }

    /// Computes a Stripe `Stripe-Signature` header (`t=<ts>,v1=<hex>` over `<ts>.<body>`).
    pub fn compute_stripe_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        let ts = timestamp_secs.to_string();
        let mac = self.compute_mac_parts(&[ts.as_bytes(), b".", body])?;
        Ok(format!("t={ts},v1={}", hex_encode(&mac)))
    }

    fn compute_timestamped_hex(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        let ts = timestamp_secs.to_string();
        let mac = self.compute_mac_parts(&[ts.as_bytes(), b".", body])?;
        Ok(hex_encode(&mac))
    }

    /// Computes a Linear `Linear-Signature` header (`<hex>` over `<ts>.<body>`).
    pub fn compute_linear_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        self.compute_timestamped_hex(timestamp_secs, body)
    }

    /// Computes a Jira `X-Hub-Signature` header (`sha256=<hex>` over `<ts>.<body>`).
    pub fn compute_jira_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        Ok(format!(
            "sha256={}",
            self.compute_timestamped_hex(timestamp_secs, body)?
        ))
    }

    /// Computes a CI `X-CI-Signature-256` header (`sha256=<hex>` over `<ts>.<body>`).
    pub fn compute_ci_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        Ok(format!(
            "sha256={}",
            self.compute_timestamped_hex(timestamp_secs, body)?
        ))
    }

    /// Computes a Sentry `Sentry-Hook-Signature` header (`<hex>` over `<ts>.<body>`).
    pub fn compute_sentry_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        self.compute_timestamped_hex(timestamp_secs, body)
    }

    /// Computes a Datadog `X-Datadog-Signature` header (`v1=<hex>` over `<ts>.<body>`).
    pub fn compute_datadog_signature_header(
        &self,
        timestamp_secs: i64,
        body: &[u8],
    ) -> Result<String, BotError> {
        Ok(format!(
            "v1={}",
            self.compute_timestamped_hex(timestamp_secs, body)?
        ))
    }

    fn validate_config_and_body(&self, body: &[u8]) -> Result<(), BotError> {
        if self.cfg.replay_window_secs < 0 || self.cfg.replay_window_secs > MAX_REPLAY_WINDOW_SECS {
            return Err(BotError::InvalidInput(format!(
                "replay_window_secs must be within 0..={MAX_REPLAY_WINDOW_SECS}"
            )));
        }
        if self.cfg.max_future_skew_secs < 0 || self.cfg.max_future_skew_secs > MAX_FUTURE_SKEW_SECS
        {
            return Err(BotError::InvalidInput(format!(
                "max_future_skew_secs must be within 0..={MAX_FUTURE_SKEW_SECS}"
            )));
        }
        if self.cfg.max_body_bytes == 0 || self.cfg.max_body_bytes > MAX_WEBHOOK_BODY_BYTES {
            return Err(BotError::InvalidInput(format!(
                "max_body_bytes must be within 1..={MAX_WEBHOOK_BODY_BYTES}"
            )));
        }
        if self.cfg.max_seen_nonces == 0 || self.cfg.max_seen_nonces > MAX_WEBHOOK_SEEN_NONCES {
            return Err(BotError::InvalidInput(format!(
                "max_seen_nonces must be within 1..={MAX_WEBHOOK_SEEN_NONCES}"
            )));
        }
        if body.len() > self.cfg.max_body_bytes {
            return Err(BotError::PayloadTooLarge {
                actual_bytes: body.len(),
                max_bytes: self.cfg.max_body_bytes,
            });
        }
        Ok(())
    }

    fn check_timestamp_window(
        &self,
        timestamp_secs: i64,
        now_secs: i64,
        past_limit: i64,
        future_limit: i64,
    ) -> Result<(), BotError> {
        let age = now_secs.saturating_sub(timestamp_secs);
        if age > past_limit {
            return Err(BotError::WebhookExpired(format!(
                "timestamp age {age}s exceeds window {past_limit}s"
            )));
        }
        if age < -future_limit {
            return Err(BotError::WebhookExpired(format!(
                "timestamp {}s is too far in future",
                -age
            )));
        }
        Ok(())
    }

    fn record_dlq_best_effort(
        &self,
        profile: WebhookProviderProfile,
        err: &BotError,
        body: &[u8],
        now_secs: i64,
    ) {
        if let Some(ref db) = self.state_store {
            let received_ns = now_secs.saturating_mul(1_000_000_000);
            let _ = db.record_webhook_dlq(profile.as_str(), &err.to_string(), body, received_ns);
        }
    }

    fn record_seen(
        &mut self,
        profile: WebhookProviderProfile,
        delivery_key: &str,
        expires_secs: i64,
        now_secs: i64,
    ) -> Result<SeenOutcome, BotError> {
        let provider = profile.as_str();
        if let Some(ref db) = self.state_store {
            let expires_ns = expires_secs.saturating_mul(1_000_000_000);
            let seen_ns = now_secs.saturating_mul(1_000_000_000);
            return match db.record_webhook_seen(
                provider,
                delivery_key,
                expires_ns,
                seen_ns,
                self.cfg.max_seen_nonces,
            )? {
                WebhookSeenOutcome::Recorded => Ok(SeenOutcome::Recorded),
                WebhookSeenOutcome::Replayed => Ok(SeenOutcome::Replayed),
                WebhookSeenOutcome::CacheFull => Err(BotError::RateLimited(
                    "CacheFull: webhook replay cache full of unexpired nonces".to_owned(),
                )),
            };
        }
        self.seen.retain(|_, exp| *exp >= now_secs);
        let key = (provider.to_owned(), delivery_key.to_owned());
        if self.seen.contains_key(&key) {
            return Ok(SeenOutcome::Replayed);
        }
        if self.seen.len() >= self.cfg.max_seen_nonces {
            return Err(BotError::RateLimited(
                "CacheFull: webhook replay cache full of unexpired nonces".to_owned(),
            ));
        }
        self.seen.insert(key, expires_secs);
        Ok(SeenOutcome::Recorded)
    }

    /// Verifies a webhook using the specified [`WebhookProviderProfile`].
    ///
    /// Constant-time HMAC verification always executes before replay-cache checks so forged
    /// requests cannot consume replay slots. Failures record a redacted hash-only row in
    /// `bot_webhook_dlq` when a [`BotStateStore`] is attached.
    pub fn verify_profile(
        &mut self,
        profile: WebhookProviderProfile,
        signature_header: &str,
        timestamp_secs: Option<i64>,
        delivery_key: Option<&str>,
        body: &[u8],
        now_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        self.verify_profile_with_retention(
            profile,
            signature_header,
            timestamp_secs,
            delivery_key,
            body,
            now_secs,
            None,
        )
    }

    /// Verifies a webhook using `profile` with an optional durable replay-retention override
    /// (used by [`RelayWebhookDrainer`] for `14 d` `BlindMailbox` deliveries).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_profile_with_retention(
        &mut self,
        profile: WebhookProviderProfile,
        signature_header: &str,
        timestamp_secs: Option<i64>,
        delivery_key: Option<&str>,
        body: &[u8],
        now_secs: i64,
        retention_secs_override: Option<i64>,
    ) -> Result<VerifiedWebhook, BotError> {
        let res = match self.verify_profile_inner(
            profile,
            signature_header,
            timestamp_secs,
            delivery_key,
            body,
            now_secs,
            retention_secs_override,
        ) {
            Ok((verified, SeenOutcome::Recorded)) => Ok(verified),
            Ok((verified, SeenOutcome::Replayed)) => Err(BotError::WebhookReplayed(verified.nonce)),
            Err(err) => Err(err),
        };
        if let Err(ref err) = res {
            self.record_dlq_best_effort(profile, err, body, now_secs);
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_timestamped_sdlc_profile(
        &mut self,
        profile: WebhookProviderProfile,
        expected_prefix: Option<&str>,
        header: &str,
        timestamp_secs: Option<i64>,
        delivery_key: Option<&str>,
        body: &[u8],
        now_secs: i64,
        retention_secs_override: Option<i64>,
    ) -> Result<(VerifiedWebhook, SeenOutcome), BotError> {
        let ts = timestamp_secs.ok_or_else(|| {
            BotError::InvalidInput(format!("{} webhook requires timestamp", profile.as_str()))
        })?;
        let hex_part = match expected_prefix {
            Some(prefix) => header.strip_prefix(prefix).ok_or_else(|| {
                BotError::SignatureInvalid(format!(
                    "{} webhook requires {prefix} signature prefix",
                    profile.as_str()
                ))
            })?,
            None => header,
        };
        if hex_part.len() != 64 {
            return Err(BotError::SignatureInvalid(
                "HMAC-SHA256 signature must be 64 hex characters".to_owned(),
            ));
        }
        let past_limit = self.cfg.replay_window_secs.min(PROVIDER_MAX_SKEW_SECS);
        let future_limit = self.cfg.max_future_skew_secs.min(PROVIDER_MAX_SKEW_SECS);
        self.check_timestamp_window(ts, now_secs, past_limit, future_limit)?;
        let provided = hex_decode(hex_part)?;
        let ts_str = ts.to_string();
        let expected = self.compute_mac_parts(&[ts_str.as_bytes(), b".", body])?;
        if provided.len() != expected.len() || !bool::from(provided.as_slice().ct_eq(&expected)) {
            return Err(BotError::SignatureInvalid(format!(
                "{} HMAC-SHA256 signature mismatch",
                profile.as_str()
            )));
        }
        let replay_key = match delivery_key {
            Some(k) => {
                validate_ident("delivery_key", k, 128)?;
                k.to_owned()
            }
            None => format!(
                "{}:{ts}:{}",
                profile.as_str(),
                hex_encode(&Sha256::digest(body))
            ),
        };
        let retention = retention_secs_override
            .unwrap_or(past_limit)
            .max(past_limit);
        let expires_secs = ts.saturating_add(retention).max(now_secs);
        let seen = self.record_seen(profile, &replay_key, expires_secs, now_secs)?;
        Ok((
            VerifiedWebhook {
                timestamp_secs: ts,
                nonce: replay_key,
                body: body.to_vec(),
                trust_rank: TrustRank::UntrustedExternal,
            },
            seen,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_profile_inner(
        &mut self,
        profile: WebhookProviderProfile,
        signature_header: &str,
        timestamp_secs: Option<i64>,
        delivery_key: Option<&str>,
        body: &[u8],
        now_secs: i64,
        retention_secs_override: Option<i64>,
    ) -> Result<(VerifiedWebhook, SeenOutcome), BotError> {
        if profile.is_sdlc_connector() && body.len() > MAX_SDLC_WEBHOOK_BODY_BYTES {
            return Err(BotError::PayloadTooLarge {
                actual_bytes: body.len(),
                max_bytes: MAX_SDLC_WEBHOOK_BODY_BYTES,
            });
        }
        self.validate_config_and_body(body)?;
        if signature_header
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            return Err(BotError::SignatureInvalid(
                "signature header contains control or BiDi characters".to_owned(),
            ));
        }
        if let Some(dk) = delivery_key
            && dk
                .chars()
                .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            return Err(BotError::InvalidInput(
                "delivery_key contains control or BiDi characters".to_owned(),
            ));
        }
        let header = signature_header.trim();

        match profile {
            WebhookProviderProfile::Srx => {
                let ts = timestamp_secs.ok_or_else(|| {
                    BotError::InvalidInput("SRX webhook requires timestamp".to_owned())
                })?;
                let nonce = delivery_key.ok_or_else(|| {
                    BotError::InvalidInput("SRX webhook requires nonce".to_owned())
                })?;
                validate_nonce(nonce)?;
                if header.len() != 64 {
                    return Err(BotError::SignatureInvalid(
                        "HMAC-SHA256 signature must be 64 hex characters".to_owned(),
                    ));
                }
                self.check_timestamp_window(
                    ts,
                    now_secs,
                    self.cfg.replay_window_secs,
                    self.cfg.max_future_skew_secs,
                )?;
                let provided = hex_decode(header)?;
                let expected = self.compute_mac(ts, nonce, body)?;
                if provided.len() != expected.len()
                    || !bool::from(provided.as_slice().ct_eq(&expected))
                {
                    return Err(BotError::SignatureInvalid(
                        "HMAC-SHA256 signature mismatch".to_owned(),
                    ));
                }
                let retention = retention_secs_override
                    .unwrap_or(self.cfg.replay_window_secs)
                    .max(self.cfg.replay_window_secs);
                let expires_secs = ts.saturating_add(retention).max(now_secs);
                let verified = VerifiedWebhook {
                    timestamp_secs: ts,
                    nonce: nonce.to_owned(),
                    body: body.to_vec(),
                    trust_rank: TrustRank::UntrustedExternal,
                };
                let seen = self.record_seen(profile, &verified.nonce, expires_secs, now_secs)?;
                Ok((verified, seen))
            }
            WebhookProviderProfile::GitHub => {
                let hex_part = header.strip_prefix("sha256=").ok_or_else(|| {
                    BotError::SignatureInvalid(
                        "GitHub webhook requires sha256= signature prefix".to_owned(),
                    )
                })?;
                if hex_part.len() != 64 {
                    return Err(BotError::SignatureInvalid(
                        "HMAC-SHA256 signature must be 64 hex characters".to_owned(),
                    ));
                }
                let raw_uuid = delivery_key.ok_or_else(|| {
                    BotError::InvalidInput(
                        "GitHub webhook requires X-GitHub-Delivery UUID".to_owned(),
                    )
                })?;
                let parsed_uuid = Uuid::parse_str(raw_uuid.trim()).map_err(|_| {
                    BotError::InvalidInput("X-GitHub-Delivery must be a valid UUID".to_owned())
                })?;
                if parsed_uuid.is_nil() {
                    return Err(BotError::InvalidInput(
                        "X-GitHub-Delivery UUID must not be nil".to_owned(),
                    ));
                }
                let provided = hex_decode(hex_part)?;
                let expected = self.compute_mac_parts(&[body])?;
                if provided.len() != expected.len()
                    || !bool::from(provided.as_slice().ct_eq(&expected))
                {
                    return Err(BotError::SignatureInvalid(
                        "GitHub HMAC-SHA256 signature mismatch".to_owned(),
                    ));
                }
                let canonical_id = parsed_uuid.to_string();
                let retention = retention_secs_override
                    .unwrap_or(self.cfg.replay_window_secs)
                    .max(self.cfg.replay_window_secs);
                let expires_secs = now_secs.saturating_add(retention).max(now_secs);
                let verified = VerifiedWebhook {
                    timestamp_secs: now_secs,
                    nonce: canonical_id,
                    body: body.to_vec(),
                    trust_rank: TrustRank::UntrustedExternal,
                };
                let seen = self.record_seen(profile, &verified.nonce, expires_secs, now_secs)?;
                Ok((verified, seen))
            }
            WebhookProviderProfile::Slack => {
                let ts = timestamp_secs.ok_or_else(|| {
                    BotError::InvalidInput(
                        "Slack webhook requires X-Slack-Request-Timestamp".to_owned(),
                    )
                })?;
                let hex_part = header.strip_prefix("v0=").ok_or_else(|| {
                    BotError::SignatureInvalid(
                        "Slack webhook requires v0= signature prefix".to_owned(),
                    )
                })?;
                if hex_part.len() != 64 {
                    return Err(BotError::SignatureInvalid(
                        "HMAC-SHA256 signature must be 64 hex characters".to_owned(),
                    ));
                }
                let past_limit = self.cfg.replay_window_secs.min(PROVIDER_MAX_SKEW_SECS);
                let future_limit = self.cfg.max_future_skew_secs.min(PROVIDER_MAX_SKEW_SECS);
                self.check_timestamp_window(ts, now_secs, past_limit, future_limit)?;
                let provided = hex_decode(hex_part)?;
                let ts_str = ts.to_string();
                let expected = self.compute_mac_parts(&[b"v0:", ts_str.as_bytes(), b":", body])?;
                if provided.len() != expected.len()
                    || !bool::from(provided.as_slice().ct_eq(&expected))
                {
                    return Err(BotError::SignatureInvalid(
                        "Slack HMAC-SHA256 signature mismatch".to_owned(),
                    ));
                }
                let replay_key = match delivery_key {
                    Some(k) => {
                        validate_ident("delivery_key", k, 128)?;
                        k.to_owned()
                    }
                    None => format!("slack:{ts}:{}", hex_encode(&Sha256::digest(body))),
                };
                let retention = retention_secs_override
                    .unwrap_or(past_limit)
                    .max(past_limit);
                let expires_secs = ts.saturating_add(retention).max(now_secs);
                let verified = VerifiedWebhook {
                    timestamp_secs: ts,
                    nonce: replay_key,
                    body: body.to_vec(),
                    trust_rank: TrustRank::UntrustedExternal,
                };
                let seen = self.record_seen(profile, &verified.nonce, expires_secs, now_secs)?;
                Ok((verified, seen))
            }
            WebhookProviderProfile::Stripe => {
                let mut parsed_ts: Option<i64> = None;
                let mut v1_sigs: Vec<Vec<u8>> = Vec::new();
                let mut pair_count = 0usize;
                for part in header.split(',') {
                    pair_count += 1;
                    if pair_count > MAX_STRIPE_HEADER_PAIRS {
                        return Err(BotError::SignatureInvalid(
                            "Stripe-Signature exceeds maximum field count".to_owned(),
                        ));
                    }
                    let trimmed = part.trim();
                    let Some((k, v)) = trimmed.split_once('=') else {
                        return Err(BotError::SignatureInvalid(
                            "malformed Stripe-Signature entry".to_owned(),
                        ));
                    };
                    match k.trim() {
                        "t" => {
                            if parsed_ts.is_some() {
                                return Err(BotError::SignatureInvalid(
                                    "duplicate timestamp in Stripe-Signature".to_owned(),
                                ));
                            }
                            let ts = v.trim().parse::<i64>().map_err(|_| {
                                BotError::SignatureInvalid(
                                    "invalid timestamp in Stripe-Signature".to_owned(),
                                )
                            })?;
                            parsed_ts = Some(ts);
                        }
                        "v1" => {
                            let sig_hex = v.trim();
                            if sig_hex.len() != 64 {
                                return Err(BotError::SignatureInvalid(
                                    "Stripe v1 signature must be 64 hex characters".to_owned(),
                                ));
                            }
                            v1_sigs.push(hex_decode(sig_hex)?);
                        }
                        _ => {}
                    }
                }
                let ts = parsed_ts.ok_or_else(|| {
                    BotError::SignatureInvalid(
                        "missing t= timestamp in Stripe-Signature".to_owned(),
                    )
                })?;
                if v1_sigs.is_empty() {
                    return Err(BotError::SignatureInvalid(
                        "missing v1= signature in Stripe-Signature".to_owned(),
                    ));
                }
                let past_limit = self.cfg.replay_window_secs.min(PROVIDER_MAX_SKEW_SECS);
                let future_limit = self.cfg.max_future_skew_secs.min(PROVIDER_MAX_SKEW_SECS);
                self.check_timestamp_window(ts, now_secs, past_limit, future_limit)?;
                let ts_str = ts.to_string();
                let expected = self.compute_mac_parts(&[ts_str.as_bytes(), b".", body])?;
                let mut matched = 0u8;
                for sig in &v1_sigs {
                    if sig.len() == expected.len() {
                        matched |= sig.as_slice().ct_eq(&expected).unwrap_u8();
                    }
                }
                if matched == 0 {
                    return Err(BotError::SignatureInvalid(
                        "Stripe HMAC-SHA256 signature mismatch".to_owned(),
                    ));
                }
                let replay_key = match delivery_key {
                    Some(k) => {
                        validate_ident("delivery_key", k, 128)?;
                        k.to_owned()
                    }
                    None => format!("stripe:{ts}:{}", hex_encode(&Sha256::digest(body))),
                };
                let retention = retention_secs_override
                    .unwrap_or(past_limit)
                    .max(past_limit);
                let expires_secs = ts.saturating_add(retention).max(now_secs);
                let verified = VerifiedWebhook {
                    timestamp_secs: ts,
                    nonce: replay_key,
                    body: body.to_vec(),
                    trust_rank: TrustRank::UntrustedExternal,
                };
                let seen = self.record_seen(profile, &verified.nonce, expires_secs, now_secs)?;
                Ok((verified, seen))
            }
            WebhookProviderProfile::Linear => self.verify_timestamped_sdlc_profile(
                profile,
                None,
                header,
                timestamp_secs,
                delivery_key,
                body,
                now_secs,
                retention_secs_override,
            ),
            WebhookProviderProfile::Jira => self.verify_timestamped_sdlc_profile(
                profile,
                Some("sha256="),
                header,
                timestamp_secs,
                delivery_key,
                body,
                now_secs,
                retention_secs_override,
            ),
            WebhookProviderProfile::Ci => self.verify_timestamped_sdlc_profile(
                profile,
                Some("sha256="),
                header,
                timestamp_secs,
                delivery_key,
                body,
                now_secs,
                retention_secs_override,
            ),
            WebhookProviderProfile::Sentry => self.verify_timestamped_sdlc_profile(
                profile,
                None,
                header,
                timestamp_secs,
                delivery_key,
                body,
                now_secs,
                retention_secs_override,
            ),
            WebhookProviderProfile::Datadog => self.verify_timestamped_sdlc_profile(
                profile,
                Some("v1="),
                header,
                timestamp_secs,
                delivery_key,
                body,
                now_secs,
                retention_secs_override,
            ),
        }
    }

    /// Verifies a raw hex HMAC-SHA256 webhook signature in constant time (`Srx` profile).
    pub fn verify(
        &mut self,
        timestamp_secs: i64,
        nonce: &str,
        signature_hex: &str,
        body: &[u8],
        now_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        self.verify_profile(
            WebhookProviderProfile::Srx,
            signature_hex,
            Some(timestamp_secs),
            Some(nonce),
            body,
            now_secs,
        )
    }

    /// Verifies prefixed (`sha256=<hex>` or `v0=<hex>`) signatures under the `Srx` framing.
    pub fn verify_provider_header(
        &mut self,
        provider_sig: &str,
        timestamp_secs: i64,
        nonce: &str,
        body: &[u8],
        now_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        if provider_sig
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            let err = BotError::SignatureInvalid(
                "signature header contains control or BiDi characters".to_owned(),
            );
            self.record_dlq_best_effort(WebhookProviderProfile::Srx, &err, body, now_secs);
            return Err(err);
        }
        let trimmed = provider_sig.trim();
        let hex_part = trimmed
            .strip_prefix("sha256=")
            .or_else(|| trimmed.strip_prefix("v0="))
            .ok_or_else(|| {
                let err = BotError::SignatureInvalid(
                    "missing sha256= or v0= signature prefix".to_owned(),
                );
                self.record_dlq_best_effort(WebhookProviderProfile::Srx, &err, body, now_secs);
                err
            })?;
        self.verify(timestamp_secs, nonce, hex_part, body, now_secs)
    }
}

/// Domain-separation prefix for Ed25519 relay arrival attestations (`ADR-0046`).
pub const RELAY_ARRIVAL_DOMAIN: &[u8] = b"srx.relay.arrival.v1\0";

/// Signed arrival attestation attached by `srx-relay` to edge-ingested webhooks (`ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayArrivalAttestationEnvelope {
    pub endpoint_id: [u8; 16],
    pub provider: String,
    pub route_slug: String,
    pub arrival_secs: i64,
    pub body_sha256: [u8; 32],
    pub signature: Vec<u8>,
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], BotError> {
    if raw.len() != 64 {
        return Err(BotError::InvalidInput(
            "expected 64 hexadecimal characters".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| BotError::InvalidInput("invalid hex digit".to_owned()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| BotError::InvalidInput("invalid hex digit".to_owned()))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

/// Strictly verifies a [`RelayArrivalAttestationEnvelope`] against the relay Ed25519 key,
/// raw webhook body, and expected `arrival_secs` (`ADR-0046`).
pub fn verify_relay_arrival_attestation_envelope(
    pubkey: &[u8; 32],
    att: &RelayArrivalAttestationEnvelope,
    raw_body: &[u8],
    expected_arrival_secs: i64,
) -> Result<(), BotError> {
    use ed25519_dalek::{Signature, VerifyingKey};
    if bool::from(pubkey.ct_eq(&[0u8; 32]))
        || att.endpoint_id == [0u8; 16]
        || att.arrival_secs < 0
        || att.arrival_secs != expected_arrival_secs
    {
        return Err(BotError::SignatureInvalid(
            "relay arrival attestation metadata invalid".to_owned(),
        ));
    }
    if WebhookProviderProfile::parse_str(&att.provider).is_none() {
        return Err(BotError::SignatureInvalid(
            "relay arrival attestation provider invalid".to_owned(),
        ));
    }
    if att.route_slug.is_empty()
        || att.route_slug.len() > 64
        || !att
            .route_slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(BotError::SignatureInvalid(
            "relay arrival attestation route_slug invalid".to_owned(),
        ));
    }
    let provider_len = u16::try_from(att.provider.len()).map_err(|_| {
        BotError::SignatureInvalid("relay arrival attestation provider too long".to_owned())
    })?;
    let route_slug_len = u16::try_from(att.route_slug.len()).map_err(|_| {
        BotError::SignatureInvalid("relay arrival attestation route_slug too long".to_owned())
    })?;
    let body_hash = Sha256::digest(raw_body);
    if !bool::from(body_hash.as_slice().ct_eq(&att.body_sha256)) {
        return Err(BotError::SignatureInvalid(
            "relay arrival attestation body digest mismatch".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| BotError::SignatureInvalid("relay arrival pubkey invalid".to_owned()))?;
    if vk.is_weak() {
        return Err(BotError::SignatureInvalid(
            "relay arrival pubkey is weak".to_owned(),
        ));
    }
    let sig_arr: [u8; 64] = att.signature.as_slice().try_into().map_err(|_| {
        BotError::SignatureInvalid("relay arrival signature length invalid".to_owned())
    })?;
    let mut msg = Vec::with_capacity(
        RELAY_ARRIVAL_DOMAIN.len() + 16 + 8 + 32 + 4 + att.provider.len() + att.route_slug.len(),
    );
    msg.extend_from_slice(RELAY_ARRIVAL_DOMAIN);
    msg.extend_from_slice(&att.endpoint_id);
    msg.extend_from_slice(&att.arrival_secs.to_le_bytes());
    msg.extend_from_slice(&att.body_sha256);
    msg.extend_from_slice(&provider_len.to_le_bytes());
    msg.extend_from_slice(att.provider.as_bytes());
    msg.extend_from_slice(&route_slug_len.to_le_bytes());
    msg.extend_from_slice(att.route_slug.as_bytes());
    vk.verify_strict(&msg, &Signature::from_bytes(&sig_arr))
        .map_err(|_| {
            BotError::SignatureInvalid("relay arrival Ed25519 signature invalid".to_owned())
        })
}

/// Decrypted webhook body and arrival metadata delivered through `srx-relay`'s `BlindMailbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayedWebhookPayload {
    pub provider: WebhookProviderProfile,
    pub signature_header: String,
    #[serde(default)]
    pub timestamp_secs: Option<i64>,
    #[serde(default)]
    pub delivery_key: Option<String>,
    pub received_ns: i64,
    pub raw_body: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_arrival_attestation: Option<RelayArrivalAttestationEnvelope>,
}

/// One non-destructively peeked `BlindMailbox` item passed into [`RelayWebhookDrainer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeekedMailboxItem {
    pub envelope_id: [u8; 16],
    pub seq: u64,
    #[serde(default)]
    pub manifest_sha256: Option<[u8; 32]>,
    #[serde(default)]
    pub chunk_index: Option<u8>,
    #[serde(default)]
    pub chunk_count: Option<u8>,
    pub plaintext_bytes: Vec<u8>,
}

/// A verified webhook from one peeked batch with the envelope ids that carried it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainVerifiedItem {
    pub webhook: VerifiedWebhook,
    pub env_ids: Vec<[u8; 16]>,
}

/// Outcome of recording a webhook delivery key in the replay cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeenOutcome {
    Recorded,
    Replayed,
}

/// Outcome of draining a peeked batch.
///
/// `verified_items` carries every signature-valid webhook (fresh and replay) with its envelope
/// ids, so the HTTP drain can dispatch and commit per item before it acks. `deferred_envelope_ids`
/// holds envelopes held back by a transient error; the caller must not ack them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailboxDrainBatchOutcome {
    pub verified: Vec<VerifiedWebhook>,
    pub verified_items: Vec<DrainVerifiedItem>,
    pub replayed_envelope_ids: Vec<[u8; 16]>,
    pub ackable_envelope_ids: Vec<[u8; 16]>,
    pub rejected_envelope_ids: Vec<[u8; 16]>,
    pub deferred_envelope_ids: Vec<[u8; 16]>,
    pub pending_incomplete_manifests: usize,
    pub next_cursor: u64,
}

#[derive(Debug)]
struct PendingChunkManifest {
    first_seen_ns: i64,
    chunk_count: u8,
    chunks: BTreeMap<u8, ([u8; 16], Vec<u8>)>,
}

/// Two-phase `peek`/`ack` webhook consumer that verifies HMACs locally and commits replay keys
/// to `srx-bots.db` (`14 d` retention) before returning `ackable_envelope_ids` (`design/spaces.md`).
#[derive(Debug)]
pub struct RelayWebhookDrainer {
    verifier: WebhookVerifier,
    pending_chunks: BTreeMap<[u8; 32], PendingChunkManifest>,
    trusted_relay_pubkey: Option<[u8; 32]>,
}

impl RelayWebhookDrainer {
    /// Wraps a [`WebhookVerifier`] (with `BotStateStore` attached for durable replay/DLQ).
    pub fn new(verifier: WebhookVerifier) -> Self {
        Self {
            verifier,
            pending_chunks: BTreeMap::new(),
            trusted_relay_pubkey: None,
        }
    }

    /// Requires every drained webhook payload to carry a valid `srx-relay` arrival attestation
    /// signed by `pubkey` (`ADR-0046`).
    pub fn with_trusted_relay_pubkey(mut self, pubkey: [u8; 32]) -> Self {
        self.trusted_relay_pubkey = Some(pubkey);
        self
    }

    /// Borrows the underlying [`WebhookVerifier`].
    pub fn verifier(&self) -> &WebhookVerifier {
        &self.verifier
    }

    /// Processes a batch of peeked mailbox items without acknowledging until durable commit.
    pub fn drain_peeked_batch(
        &mut self,
        items: &[PeekedMailboxItem],
        now_ns: i64,
    ) -> Result<MailboxDrainBatchOutcome, BotError> {
        // Evict incomplete chunk sets exceeding the 300 s assembly TTL.
        self.pending_chunks
            .retain(|_, m| now_ns.saturating_sub(m.first_seen_ns) < DRAIN_INCOMPLETE_CHUNK_TTL_NS);

        let mut outcome = MailboxDrainBatchOutcome::default();
        for item in items {
            outcome.next_cursor = outcome.next_cursor.max(item.seq);
            match (item.manifest_sha256, item.chunk_index, item.chunk_count) {
                (None, None, None) => {
                    self.process_assembled(
                        &item.plaintext_bytes,
                        &[item.envelope_id],
                        &mut outcome,
                    );
                }
                (Some(manifest), Some(idx), Some(count)) => {
                    let count_usize = usize::from(count);
                    if count == 0
                        || count_usize > MAX_DRAIN_CHUNK_COUNT
                        || idx >= count
                        || item.plaintext_bytes.len() > MAX_DRAIN_CHUNK_NET_BYTES
                    {
                        outcome.rejected_envelope_ids.push(item.envelope_id);
                        outcome.ackable_envelope_ids.push(item.envelope_id);
                        continue;
                    }
                    if !self.pending_chunks.contains_key(&manifest)
                        && self.pending_chunks.len() >= MAX_DRAIN_INFLIGHT_MANIFESTS
                    {
                        outcome.rejected_envelope_ids.push(item.envelope_id);
                        outcome.ackable_envelope_ids.push(item.envelope_id);
                        continue;
                    }
                    let entry = self.pending_chunks.entry(manifest).or_insert_with(|| {
                        PendingChunkManifest {
                            first_seen_ns: now_ns,
                            chunk_count: count,
                            chunks: BTreeMap::new(),
                        }
                    });
                    if entry.chunk_count != count {
                        let mut ids: Vec<[u8; 16]> =
                            entry.chunks.values().map(|(id, _)| *id).collect();
                        ids.push(item.envelope_id);
                        self.pending_chunks.remove(&manifest);
                        outcome.rejected_envelope_ids.extend(ids.iter().copied());
                        outcome.ackable_envelope_ids.extend(ids);
                        continue;
                    }
                    entry
                        .chunks
                        .insert(idx, (item.envelope_id, item.plaintext_bytes.clone()));
                    if entry.chunks.len() == usize::from(entry.chunk_count) {
                        let Some(done) = self.pending_chunks.remove(&manifest) else {
                            continue;
                        };
                        let mut assembled = Vec::new();
                        let mut ids = Vec::with_capacity(done.chunks.len());
                        let mut overflow = false;
                        for (env_id, bytes) in done.chunks.into_values() {
                            ids.push(env_id);
                            if assembled.len().saturating_add(bytes.len())
                                > MAX_DRAIN_ASSEMBLED_BYTES
                            {
                                overflow = true;
                            } else {
                                assembled.extend_from_slice(&bytes);
                            }
                        }
                        if overflow {
                            outcome.rejected_envelope_ids.extend(ids.iter().copied());
                            outcome.ackable_envelope_ids.extend(ids);
                            continue;
                        }
                        let digest = Sha256::digest(&assembled);
                        if !bool::from(digest.as_slice().ct_eq(&manifest)) {
                            outcome.rejected_envelope_ids.extend(ids.iter().copied());
                            outcome.ackable_envelope_ids.extend(ids);
                            continue;
                        }
                        self.process_assembled(&assembled, &ids, &mut outcome);
                    }
                }
                _ => {
                    outcome.rejected_envelope_ids.push(item.envelope_id);
                    outcome.ackable_envelope_ids.push(item.envelope_id);
                }
            }
        }
        outcome.pending_incomplete_manifests = self.pending_chunks.len();
        Ok(outcome)
    }

    fn process_assembled(
        &mut self,
        payload_bytes: &[u8],
        env_ids: &[[u8; 16]],
        outcome: &mut MailboxDrainBatchOutcome,
    ) {
        let payload: RelayedWebhookPayload = match serde_json::from_slice(payload_bytes) {
            Ok(p) => p,
            Err(_) => {
                outcome.rejected_envelope_ids.extend_from_slice(env_ids);
                outcome.ackable_envelope_ids.extend_from_slice(env_ids);
                return;
            }
        };
        if payload.received_ns < 0 {
            let err = BotError::SignatureInvalid(
                "relay payload received_ns must be non-negative".to_owned(),
            );
            self.verifier
                .record_dlq_best_effort(payload.provider, &err, &payload.raw_body, 0);
            outcome.rejected_envelope_ids.extend_from_slice(env_ids);
            outcome.ackable_envelope_ids.extend_from_slice(env_ids);
            return;
        }
        let arrival_secs = payload.received_ns.div_euclid(1_000_000_000);
        let attest_check = match (
            self.trusted_relay_pubkey,
            payload.relay_pubkey_hex.as_deref(),
            payload.relay_arrival_attestation.as_ref(),
        ) {
            (Some(expected_pk), Some(pk_hex), Some(att)) => decode_hex_32(pk_hex).and_then(|pk| {
                if !bool::from(pk.ct_eq(&expected_pk)) {
                    return Err(BotError::SignatureInvalid(
                        "relay arrival pubkey mismatch".to_owned(),
                    ));
                }
                verify_relay_arrival_attestation_envelope(
                    &expected_pk,
                    att,
                    &payload.raw_body,
                    arrival_secs,
                )?;
                if att.provider != payload.provider.as_str() {
                    return Err(BotError::SignatureInvalid(
                        "relay arrival attestation provider mismatch".to_owned(),
                    ));
                }
                Ok(())
            }),
            (Some(_), _, _) => Err(BotError::SignatureInvalid(
                "missing required relay arrival attestation".to_owned(),
            )),
            (None, Some(pk_hex), Some(att)) => decode_hex_32(pk_hex).and_then(|pk| {
                verify_relay_arrival_attestation_envelope(
                    &pk,
                    att,
                    &payload.raw_body,
                    arrival_secs,
                )?;
                if att.provider != payload.provider.as_str() {
                    return Err(BotError::SignatureInvalid(
                        "relay arrival attestation provider mismatch".to_owned(),
                    ));
                }
                Ok(())
            }),
            (None, None, Some(_)) => Err(BotError::SignatureInvalid(
                "relay arrival attestation missing relay_pubkey_hex".to_owned(),
            )),
            (None, _, None) => Ok(()),
        };
        if let Err(err) = attest_check {
            self.verifier.record_dlq_best_effort(
                payload.provider,
                &err,
                &payload.raw_body,
                arrival_secs,
            );
            outcome.rejected_envelope_ids.extend_from_slice(env_ids);
            outcome.ackable_envelope_ids.extend_from_slice(env_ids);
            return;
        }
        // A replay returns the verified webhook instead of an error, so the drain uses the durable
        // step intent, not the replay cache, to decide completion. A DLQ row is recorded only for a
        // genuine signature or input failure.
        match self.verifier.verify_profile_inner(
            payload.provider,
            &payload.signature_header,
            payload.timestamp_secs,
            payload.delivery_key.as_deref(),
            &payload.raw_body,
            arrival_secs,
            Some(MAILBOX_REPLAY_RETENTION_SECS),
        ) {
            Ok((verified, seen)) => {
                match seen {
                    SeenOutcome::Replayed => {
                        outcome.replayed_envelope_ids.extend_from_slice(env_ids)
                    }
                    SeenOutcome::Recorded => outcome.verified.push(verified.clone()),
                }
                outcome.verified_items.push(DrainVerifiedItem {
                    webhook: verified,
                    env_ids: env_ids.to_vec(),
                });
                outcome.ackable_envelope_ids.extend_from_slice(env_ids);
            }
            Err(err) if is_transient_drain_error(&err) => {
                // A locked or full database, or a full replay cache, is not a bad webhook.
                // Leave the envelope unacked and record no DLQ row, so a later drain retries.
                outcome.deferred_envelope_ids.extend_from_slice(env_ids);
            }
            Err(err) => {
                self.verifier.record_dlq_best_effort(
                    payload.provider,
                    &err,
                    &payload.raw_body,
                    arrival_secs,
                );
                outcome.rejected_envelope_ids.extend_from_slice(env_ids);
                outcome.ackable_envelope_ids.extend_from_slice(env_ids);
            }
        }
    }
}

/// Reports whether a drain verify error is transient (retryable) rather than a bad webhook.
fn is_transient_drain_error(err: &BotError) -> bool {
    matches!(err, BotError::Storage(_) | BotError::RateLimited(_))
}

/// Domain-separation prefix for strict Ed25519 webhook signatures (`ADR-0046`).
pub const ED25519_WEBHOOK_DOMAIN: &[u8] = b"srx.webhook.ed25519.v1\0";

/// Configuration for [`Ed25519WebhookVerifier`] (`ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519WebhookConfig {
    pub verifying_key: [u8; 32],
    pub replay_window_secs: i64,
    pub max_future_skew_secs: i64,
    pub max_body_bytes: usize,
    pub max_seen_nonces: usize,
}

impl Ed25519WebhookConfig {
    /// Creates an Ed25519 webhook verifier config, rejecting all-zero or weak small-order keys.
    pub fn new(verifying_key: [u8; 32]) -> Result<Self, BotError> {
        if bool::from(verifying_key.ct_eq(&[0u8; 32])) {
            return Err(BotError::InvalidInput(
                "Ed25519 webhook verifying_key must not be all-zero".to_owned(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&verifying_key).map_err(|_| {
            BotError::InvalidInput("Ed25519 webhook verifying_key is invalid".to_owned())
        })?;
        if vk.is_weak() {
            return Err(BotError::InvalidInput(
                "Ed25519 webhook verifying_key is a weak small-order key".to_owned(),
            ));
        }
        Ok(Self {
            verifying_key,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            max_future_skew_secs: DEFAULT_MAX_FUTURE_SKEW_SECS,
            max_body_bytes: MAX_DRAIN_ASSEMBLED_BYTES,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        })
    }
}

/// Stateful strict Ed25519 webhook verifier over `timestamp || "." || nonce || "." || body` (`ADR-0046`).
#[derive(Debug)]
pub struct Ed25519WebhookVerifier {
    cfg: Ed25519WebhookConfig,
    seen: BTreeMap<(String, String), i64>,
    state_store: Option<Arc<BotStateStore>>,
}

impl Ed25519WebhookVerifier {
    /// Creates an in-memory Ed25519 webhook verifier.
    pub fn new(cfg: Ed25519WebhookConfig) -> Result<Self, BotError> {
        let _ = Ed25519WebhookConfig::new(cfg.verifying_key)?;
        Ok(Self {
            cfg,
            seen: BTreeMap::new(),
            state_store: None,
        })
    }

    /// Creates an Ed25519 webhook verifier backed by durable `srx-bots.db` replay and DLQ tables.
    pub fn with_state_store(
        cfg: Ed25519WebhookConfig,
        state_store: Arc<BotStateStore>,
    ) -> Result<Self, BotError> {
        let _ = Ed25519WebhookConfig::new(cfg.verifying_key)?;
        Ok(Self {
            cfg,
            seen: BTreeMap::new(),
            state_store: Some(state_store),
        })
    }

    /// Builds the domain-separated canonical signed message `domain || timestamp || "." || nonce || "." || body`.
    pub fn canonical_signed_message(timestamp_secs: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
        let ts = timestamp_secs.to_string();
        let mut msg = Vec::with_capacity(
            ED25519_WEBHOOK_DOMAIN.len() + ts.len() + 1 + nonce.len() + 1 + body.len(),
        );
        msg.extend_from_slice(ED25519_WEBHOOK_DOMAIN);
        msg.extend_from_slice(ts.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(nonce.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(body);
        msg
    }

    /// Verifies an Ed25519 webhook against a relay-attested arrival timestamp (`ADR-0046`),
    /// allowing `14 d` sleep delays while enforcing provider skew at relay arrival.
    pub fn verify_with_arrival_secs(
        &mut self,
        provider: WebhookProviderProfile,
        timestamp_secs: i64,
        nonce: &str,
        sig_hex: &str,
        body: &[u8],
        relay_arrival_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        self.verify_for_provider(
            provider,
            timestamp_secs,
            nonce,
            sig_hex,
            body,
            relay_arrival_secs,
        )
    }

    fn record_dlq_best_effort(
        &self,
        provider: WebhookProviderProfile,
        err: &BotError,
        body: &[u8],
        now_secs: i64,
    ) {
        if let Some(ref db) = self.state_store {
            let received_ns = now_secs.saturating_mul(1_000_000_000);
            let _ = db.record_webhook_dlq(provider.as_str(), &err.to_string(), body, received_ns);
        }
    }

    /// Verifies an Ed25519 webhook signature, replay window, body cap, and durable seen cache.
    pub fn verify_for_provider(
        &mut self,
        provider: WebhookProviderProfile,
        timestamp_secs: i64,
        nonce: &str,
        sig_hex: &str,
        body: &[u8],
        now_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        let res = (|| -> Result<VerifiedWebhook, BotError> {
            if self.cfg.replay_window_secs < 0
                || self.cfg.replay_window_secs > MAX_REPLAY_WINDOW_SECS
            {
                return Err(BotError::InvalidInput(format!(
                    "replay_window_secs must be within 0..={MAX_REPLAY_WINDOW_SECS}"
                )));
            }
            if self.cfg.max_future_skew_secs < 0
                || self.cfg.max_future_skew_secs > MAX_FUTURE_SKEW_SECS
            {
                return Err(BotError::InvalidInput(format!(
                    "max_future_skew_secs must be within 0..={MAX_FUTURE_SKEW_SECS}"
                )));
            }
            if self.cfg.max_body_bytes == 0 || self.cfg.max_body_bytes > MAX_DRAIN_ASSEMBLED_BYTES {
                return Err(BotError::InvalidInput(format!(
                    "max_body_bytes must be within 1..={MAX_DRAIN_ASSEMBLED_BYTES}"
                )));
            }
            if body.len() > self.cfg.max_body_bytes {
                return Err(BotError::PayloadTooLarge {
                    actual_bytes: body.len(),
                    max_bytes: self.cfg.max_body_bytes,
                });
            }
            validate_nonce(nonce)?;
            let age = now_secs.saturating_sub(timestamp_secs);
            if age > self.cfg.replay_window_secs {
                return Err(BotError::WebhookExpired(format!(
                    "timestamp age {age}s exceeds window {}s",
                    self.cfg.replay_window_secs
                )));
            }
            if age < -self.cfg.max_future_skew_secs {
                return Err(BotError::WebhookExpired(format!(
                    "timestamp {}s is too far in future",
                    -age
                )));
            }
            let sig_bytes = hex_decode(sig_hex)?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                BotError::SignatureInvalid("Ed25519 signature must be 64 bytes".to_owned())
            })?;
            let vk = VerifyingKey::from_bytes(&self.cfg.verifying_key).map_err(|_| {
                BotError::InvalidInput("Ed25519 webhook verifying_key is invalid".to_owned())
            })?;
            if vk.is_weak() {
                return Err(BotError::InvalidInput(
                    "Ed25519 webhook verifying_key is a weak small-order key".to_owned(),
                ));
            }
            let msg = Self::canonical_signed_message(timestamp_secs, nonce, body);
            let sig = Signature::from_bytes(&sig_arr);
            vk.verify_strict(&msg, &sig).map_err(|_| {
                BotError::SignatureInvalid("Ed25519 verification failed".to_owned())
            })?;

            let expires_secs = now_secs.saturating_add(MAILBOX_REPLAY_RETENTION_SECS);
            if let Some(ref db) = self.state_store {
                let outcome = db.record_webhook_seen(
                    provider.as_str(),
                    nonce,
                    expires_secs.saturating_mul(1_000_000_000),
                    now_secs.saturating_mul(1_000_000_000),
                    self.cfg.max_seen_nonces,
                )?;
                match outcome {
                    WebhookSeenOutcome::Recorded => {}
                    WebhookSeenOutcome::Replayed => {
                        return Err(BotError::WebhookReplayed(format!(
                            "replayed Ed25519 webhook nonce '{nonce}'"
                        )));
                    }
                    WebhookSeenOutcome::CacheFull => {
                        return Err(BotError::RateLimited(
                            "CacheFull: webhook replay cache full of unexpired nonces".to_owned(),
                        ));
                    }
                }
            } else {
                self.seen.retain(|_, exp| *exp >= now_secs);
                let key = (provider.as_str().to_owned(), nonce.to_owned());
                if self.seen.contains_key(&key) {
                    return Err(BotError::WebhookReplayed(format!(
                        "replayed Ed25519 webhook nonce '{nonce}'"
                    )));
                }
                if self.seen.len() >= self.cfg.max_seen_nonces {
                    return Err(BotError::RateLimited(
                        "CacheFull: webhook replay cache full of unexpired nonces".to_owned(),
                    ));
                }
                self.seen.insert(key, expires_secs);
            }

            Ok(VerifiedWebhook {
                timestamp_secs,
                nonce: nonce.to_owned(),
                body: body.to_vec(),
                trust_rank: TrustRank::UntrustedExternal,
            })
        })();
        if let Err(ref err) = res {
            self.record_dlq_best_effort(provider, err, body, now_secs);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn verify_checks_hmac_before_replay_cache_and_prunes_expired_nonces() {
        let Ok(cfg) = WebhookConfig::new(b"secret-key".to_vec()) else {
            panic!("failed to create WebhookConfig");
        };
        let mut verifier = WebhookVerifier::new(cfg);

        let Ok(sig1) = verifier.compute_signature_hex(1_000, "n1", b"body1") else {
            panic!("failed to sign webhook");
        };
        assert!(verifier.verify(1_000, "n1", &sig1, b"body1", 1_000).is_ok());

        let forged = "00".repeat(32);
        assert!(matches!(
            verifier.verify(1_000, "n1", &forged, b"body1", 1_010),
            Err(BotError::SignatureInvalid(_))
        ));

        assert!(matches!(
            verifier.verify(1_000, "n1", &sig1, b"body1", 1_010),
            Err(BotError::WebhookReplayed(_))
        ));

        let Ok(sig_reused) = verifier.compute_signature_hex(1_400, "n1", b"body2") else {
            panic!("failed to sign reused nonce");
        };
        assert!(
            verifier
                .verify(1_400, "n1", &sig_reused, b"body2", 1_400)
                .is_ok()
        );
    }

    #[test]
    fn provider_profiles_verify_mac_skew_and_persist_replay_and_dlq_across_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-bots-wh-{}-{nanos}", std::process::id()));
        let db_path = dir.join("srx-bots.db");
        let body = br#"{"action":"opened"}"#;
        let secret = b"whsec_test_key_material_01".to_vec();

        {
            let db = Arc::new(BotStateStore::open(&db_path)?);
            let mut v = WebhookVerifier::with_state_store(
                WebhookConfig::new(secret.clone())?,
                Arc::clone(&db),
            );

            // GitHub: raw body + UUID delivery key.
            let gh_sig = v.compute_github_signature_header(body)?;
            let gh_uuid = "11111111-2222-3333-4444-555555555555";
            assert_eq!(
                v.verify_profile(
                    WebhookProviderProfile::GitHub,
                    &gh_sig,
                    None,
                    Some(gh_uuid),
                    body,
                    1_000,
                )?
                .trust_rank,
                TrustRank::UntrustedExternal
            );
            assert!(matches!(
                v.verify_profile(
                    WebhookProviderProfile::GitHub,
                    &gh_sig,
                    None,
                    Some("00000000-0000-0000-0000-000000000000"),
                    body,
                    1_000,
                ),
                Err(BotError::InvalidInput(_))
            ));

            // Slack: v0:<ts>:<body> + <= 300s skew.
            let slack_sig = v.compute_slack_signature_header(1_000, body)?;
            assert!(
                v.verify_profile(
                    WebhookProviderProfile::Slack,
                    &slack_sig,
                    Some(1_000),
                    None,
                    body,
                    1_250,
                )
                .is_ok()
            );
            assert!(matches!(
                v.verify_profile(
                    WebhookProviderProfile::Slack,
                    &slack_sig,
                    Some(1_000),
                    None,
                    body,
                    1_301,
                ),
                Err(BotError::WebhookExpired(_))
            ));

            // Stripe: t=<ts>,v1=<hex> with rotation (old bad v1 + valid v1).
            let stripe_sig = v.compute_stripe_signature_header(1_000, body)?;
            let rotated = format!("v1={},{}", "ab".repeat(32), stripe_sig);
            assert!(
                v.verify_profile(
                    WebhookProviderProfile::Stripe,
                    &rotated,
                    None,
                    None,
                    body,
                    1_200,
                )
                .is_ok()
            );
            assert!(matches!(
                v.verify_profile(
                    WebhookProviderProfile::Stripe,
                    &format!("t=1000,v1={}", "00".repeat(32)),
                    None,
                    None,
                    body,
                    1_200,
                ),
                Err(BotError::SignatureInvalid(_))
            ));

            // DLQ recorded failures without storing raw body.
            let dlq = db.list_webhook_dlq(10)?;
            assert!(dlq.len() >= 3);
            let expected_hash: [u8; 32] = Sha256::digest(body).into();
            assert!(dlq.iter().all(|row| row.payload_sha256 == expected_hash));

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        // Reopen database to simulate process restart: GitHub delivery UUID stays rejected.
        let db2 = Arc::new(BotStateStore::open(&db_path)?);
        let mut v2 = WebhookVerifier::with_state_store(WebhookConfig::new(secret)?, db2);
        let gh_sig = v2.compute_github_signature_header(body)?;
        assert!(matches!(
            v2.verify_profile(
                WebhookProviderProfile::GitHub,
                &gh_sig,
                None,
                Some("11111111-2222-3333-4444-555555555555"),
                body,
                1_050,
            ),
            Err(BotError::WebhookReplayed(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unpad_mailbox_ciphertext_matches_le_framing_and_strict_checks() {
        let raw = b"hello mailbox";
        let mut small = vec![0u8; MAILBOX_PAD_SMALL_BYTES];
        small[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
        small[4..4 + raw.len()].copy_from_slice(raw);
        assert_eq!(unpad_mailbox_ciphertext(&small).ok(), Some(raw.to_vec()));

        // Reject len == 0.
        let zero_len = vec![0u8; MAILBOX_PAD_SMALL_BYTES];
        assert!(unpad_mailbox_ciphertext(&zero_len).is_err());

        // Reject non-zero trailing pad byte.
        let mut dirty_pad = small;
        dirty_pad[MAILBOX_PAD_SMALL_BYTES - 1] = 1;
        assert!(unpad_mailbox_ciphertext(&dirty_pad).is_err());

        // Reject non-canonical large bucket for small payload.
        let mut non_canon = vec![0u8; MAILBOX_PAD_LARGE_BYTES];
        non_canon[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
        non_canon[4..4 + raw.len()].copy_from_slice(raw);
        assert!(unpad_mailbox_ciphertext(&non_canon).is_err());
    }

    #[test]
    fn relay_arrival_attestation_rejects_bad_provider_slug_and_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let body = br#"{"action":"opened"}"#;
        let body_sha256: [u8; 32] = Sha256::digest(body).into();
        let arrival_secs = 1_700_000_000i64;
        let endpoint_id = [0x11u8; 16];

        let sign_att = |provider: &str, route_slug: &str| -> RelayArrivalAttestationEnvelope {
            let mut msg = Vec::new();
            msg.extend_from_slice(RELAY_ARRIVAL_DOMAIN);
            msg.extend_from_slice(&endpoint_id);
            msg.extend_from_slice(&arrival_secs.to_le_bytes());
            msg.extend_from_slice(&body_sha256);
            msg.extend_from_slice(&(provider.len() as u16).to_le_bytes());
            msg.extend_from_slice(provider.as_bytes());
            msg.extend_from_slice(&(route_slug.len() as u16).to_le_bytes());
            msg.extend_from_slice(route_slug.as_bytes());
            RelayArrivalAttestationEnvelope {
                endpoint_id,
                provider: provider.to_owned(),
                route_slug: route_slug.to_owned(),
                arrival_secs,
                body_sha256,
                signature: sk.sign(&msg).to_bytes().to_vec(),
            }
        };

        // Valid canonical provider & slug succeeds.
        let ok_att = sign_att("slack", "hooks-main");
        assert!(
            verify_relay_arrival_attestation_envelope(&pk, &ok_att, body, arrival_secs).is_ok()
        );

        // Non-canonical provider and oversized/invalid route_slug fail closed.
        let bad_provider = sign_att("unknown_provider", "hooks-main");
        assert!(matches!(
            verify_relay_arrival_attestation_envelope(&pk, &bad_provider, body, arrival_secs),
            Err(BotError::SignatureInvalid(_))
        ));
        let bad_slug = sign_att("slack", "bad/slug");
        assert!(matches!(
            verify_relay_arrival_attestation_envelope(&pk, &bad_slug, body, arrival_secs),
            Err(BotError::SignatureInvalid(_))
        ));
        let long_slug = "a".repeat(u16::MAX as usize + 1);
        let overflow_att = RelayArrivalAttestationEnvelope {
            route_slug: long_slug,
            ..ok_att.clone()
        };
        assert!(matches!(
            verify_relay_arrival_attestation_envelope(&pk, &overflow_att, body, arrival_secs),
            Err(BotError::SignatureInvalid(_))
        ));

        // Provider mismatch between signed slack attestation and GitHub payload is rejected.
        let cfg = WebhookConfig::new(b"whsec_provider_mismatch_test".to_vec())?;
        let mut drainer =
            RelayWebhookDrainer::new(WebhookVerifier::new(cfg)).with_trusted_relay_pubkey(pk);
        let pk_hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
        let mismatch_payload = RelayedWebhookPayload {
            provider: WebhookProviderProfile::GitHub,
            signature_header: "sha256=00".to_owned(),
            timestamp_secs: None,
            delivery_key: Some("11111111-2222-3333-4444-555555555555".to_owned()),
            received_ns: arrival_secs * 1_000_000_000,
            raw_body: body.to_vec(),
            relay_pubkey_hex: Some(pk_hex.clone()),
            relay_arrival_attestation: Some(ok_att.clone()),
        };
        let item = PeekedMailboxItem {
            envelope_id: [1u8; 16],
            seq: 1,
            plaintext_bytes: serde_json::to_vec(&mismatch_payload)?,
            manifest_sha256: None,
            chunk_index: None,
            chunk_count: None,
        };
        let out = drainer.drain_peeked_batch(&[item], arrival_secs * 1_000_000_000)?;
        assert_eq!(out.rejected_envelope_ids, vec![[1u8; 16]]);

        // Negative received_ns is rejected.
        let neg_payload = RelayedWebhookPayload {
            provider: WebhookProviderProfile::Slack,
            signature_header: "v0=00".to_owned(),
            timestamp_secs: Some(arrival_secs),
            delivery_key: None,
            received_ns: -1,
            raw_body: body.to_vec(),
            relay_pubkey_hex: Some(pk_hex),
            relay_arrival_attestation: Some(ok_att),
        };
        let neg_item = PeekedMailboxItem {
            envelope_id: [2u8; 16],
            seq: 2,
            plaintext_bytes: serde_json::to_vec(&neg_payload)?,
            manifest_sha256: None,
            chunk_index: None,
            chunk_count: None,
        };
        let neg_out = drainer.drain_peeked_batch(&[neg_item], arrival_secs * 1_000_000_000)?;
        assert_eq!(neg_out.rejected_envelope_ids, vec![[2u8; 16]]);
        Ok(())
    }
}
