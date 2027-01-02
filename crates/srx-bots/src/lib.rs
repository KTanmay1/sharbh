#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Self-hosted pure-Rust bot runtime (`srx-bots`, `FF-034`, `FF-099..FF-104`).
//!
//! Provides declarative bot templates, Ed25519-signed `@mention` group rooms with
//! monotonic taint propagation, read-only `Look Around` and zero-tool `Memory Upkeep`,
//! secret-scrubbing importers for OpenClaw/Hermes/OpenBot, constant-time HMAC webhook
//! verification, `srx-proxy --broker-stdin-json` connector isolation, opt-in iMessage `Interop`
//! guards, and an offline `bot-eval` harness.

pub mod connector;
pub mod drain;
pub mod eval;
pub mod importer;
pub mod memory;
pub mod profile_space;
pub mod room;
pub mod routine;
pub mod sdlc;
pub mod templates;
pub mod webhook;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;
use uuid::Uuid;

pub(crate) fn map_sys_error(err: srx_sys::SysError) -> BotError {
    match err {
        srx_sys::SysError::PathTraversal(msg) => BotError::InvalidInput(msg),
        srx_sys::SysError::Io(msg)
        | srx_sys::SysError::Unsupported(msg)
        | srx_sys::SysError::NotFound(msg) => BotError::Io(msg),
    }
}

pub(crate) use srx_proto::is_invisible_format;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim();
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}
pub(crate) fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

pub(crate) fn validate_no_symlink_ancestors(path: &Path) -> Result<(), BotError> {
    if path.as_os_str().is_empty() {
        return Err(BotError::InvalidInput("path must not be empty".to_owned()));
    }
    if path
        .to_string_lossy()
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(BotError::InvalidInput(
            "path contains control or BiDi characters".to_owned(),
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(BotError::InvalidInput(format!(
                    "unsafe parent traversal in path '{}'",
                    path.display()
                )));
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if is_windows_reserved_name(&seg_str)
                    || seg_str.ends_with('.')
                    || seg_str.ends_with(' ')
                {
                    return Err(BotError::InvalidInput(format!(
                        "unsafe path component '{}' in '{}'",
                        seg_str,
                        path.display()
                    )));
                }
            }
            _ => {}
        }
    }
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(BotError::InvalidInput(format!(
                    "refusing symlink in path '{}'",
                    ancestor.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(BotError::Io(format!(
                    "failed to inspect ancestor '{}': {e}",
                    ancestor.display()
                )));
            }
        }
    }
    Ok(())
}

pub use connector::{
    AutomationDecision, AutomationTriggerGate, BrokerTokenRef, IMessageInteropConfig,
    IMessageTransport, LocalConnectorKind, MAX_AUTOMATION_BUCKETS, RelayBridgeCodec,
    RelayBridgeKind, VerifiedBridgeEvent, validate_imessage_access,
};
pub use eval::{
    BotEvalCase, BotEvalCaseKind, BotEvalCaseResult, BotEvalReport, BotEvalSuite, MAX_EVAL_CASES,
    MAX_EVAL_SUITE_BYTES, default_offline_eval_suite, load_eval_suite, run_offline_eval_suite,
};
pub use importer::{
    ImportFormat, ImportReport, MAX_IMPORT_DEPTH, MAX_IMPORT_FILE_BYTES, MAX_IMPORT_FILES,
    RefusedImportFile, import_bot_dir, scrub_bot_secrets, validate_import_file,
};
/// Current schema version for `srx-bots.db` (`ADR-0046`).
pub const BOT_STATE_SCHEMA_VERSION: i64 = 4;
/// Canonical nine-provider webhook allowlist enforced by `srx-bots.db` v2/v3 `CHECK` constraints.
pub const ALLOWED_WEBHOOK_PROVIDERS: [&str; 9] = [
    "srx", "github", "slack", "stripe", "linear", "jira", "ci", "sentry", "datadog",
];

/// Additive `srx-bots.db` v2 -> v3 DDL (`ADR-0046`, intentionally omits `IF NOT EXISTS`).
const BOT_STATE_V3_DDL: &str = r#"
CREATE TABLE bot_edge_endpoints (
    endpoint_id      BLOB PRIMARY KEY CHECK (length(endpoint_id) = 16),
    provider         TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    auth_scheme      TEXT NOT NULL CHECK (auth_scheme IN ('hmac_sha256','ed25519')),
    key_ref          TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    enabled          INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    max_body_bytes   INTEGER NOT NULL CHECK (max_body_bytes BETWEEN 1024 AND 983040),
    replay_window_s  INTEGER NOT NULL CHECK (replay_window_s BETWEEN 60 AND 86400),
    created_ns       INTEGER NOT NULL,
    updated_ns       INTEGER NOT NULL
) STRICT;

CREATE TABLE bot_grant_consumption (
    delivery_key     TEXT NOT NULL,
    provider         TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    grant_id         BLOB NOT NULL CHECK (length(grant_id) = 16),
    spent_micro_usd  INTEGER NOT NULL CHECK (spent_micro_usd >= 0),
    consumed_ns      INTEGER NOT NULL,
    PRIMARY KEY (provider, delivery_key)
) STRICT;

CREATE INDEX idx_bot_edge_endpoints_provider ON bot_edge_endpoints (provider, enabled);
CREATE INDEX idx_bot_grant_consumption_grant ON bot_grant_consumption (grant_id);
"#;

/// Additive `srx-bots.db` v3 -> v4 DDL (`ADR-0046`): signed `bot_trigger_rules` and extended
/// `bot_edge_endpoints` columns. Retains `bot_profile_spend` unchanged; `srx-kernel.db` is the
/// sole scheduled grant ledger.
const BOT_STATE_V4_DDL: &str = r#"
CREATE TABLE bot_trigger_rules (
    rule_id               TEXT PRIMARY KEY CHECK (length(rule_id) BETWEEN 1 AND 128),
    profile_slug          TEXT NOT NULL CHECK (length(profile_slug) BETWEEN 1 AND 64),
    provider              TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    author_trust_rank     INTEGER NOT NULL CHECK (author_trust_rank >= 3),
    author_pubkey         BLOB NOT NULL CHECK (length(author_pubkey) = 32),
    author_signature      BLOB NOT NULL CHECK (length(author_signature) = 64),
    allowed_events_json   TEXT NOT NULL,
    allowed_senders_json  TEXT NOT NULL,
    action_template_id    TEXT NOT NULL CHECK (length(action_template_id) BETWEEN 1 AND 128),
    max_fires_per_hour    INTEGER NOT NULL CHECK (max_fires_per_hour BETWEEN 1 AND 1000),
    spend_cap_micro_usd   INTEGER NOT NULL CHECK (spend_cap_micro_usd >= 1),
    created_ns            INTEGER NOT NULL
) STRICT;

ALTER TABLE bot_edge_endpoints ADD COLUMN profile_slug TEXT NOT NULL DEFAULT 'default';
ALTER TABLE bot_edge_endpoints ADD COLUMN route_slug TEXT NOT NULL DEFAULT 'default';
ALTER TABLE bot_edge_endpoints ADD COLUMN ed25519_pubkey BLOB NULL CHECK (ed25519_pubkey IS NULL OR length(ed25519_pubkey) = 32);
ALTER TABLE bot_edge_endpoints ADD COLUMN grant_id BLOB NULL CHECK (grant_id IS NULL OR length(grant_id) = 16);
ALTER TABLE bot_edge_endpoints ADD COLUMN max_future_skew_s INTEGER NOT NULL DEFAULT 60 CHECK (max_future_skew_s BETWEEN 0 AND 300);

CREATE INDEX idx_bot_edge_endpoints_active ON bot_edge_endpoints (provider, route_slug, enabled);
"#;

/// Domain-separation prefix for Ed25519 signatures on `bot_trigger_rules` rows (`ADR-0046`).
pub const BOT_TRIGGER_RULE_DOMAIN: &[u8] = b"srx.bot.trigger_rule.v1\0";

/// Signed trigger rule row inside `bot_trigger_rules` (`srx-bots.db` v4, `ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotTriggerRuleRow {
    pub rule_id: String,
    pub profile_slug: String,
    pub provider: WebhookProviderProfile,
    pub author_trust_rank: u8,
    pub author_pubkey: [u8; 32],
    pub author_signature: [u8; 64],
    pub allowed_events_json: String,
    pub allowed_senders_json: String,
    pub action_template_id: String,
    pub max_fires_per_hour: u32,
    pub spend_cap_micro_usd: u64,
    pub created_ns: i64,
}

/// Builds the canonical length-prefixed signing payload for a [`BotTriggerRuleRow`].
pub fn trigger_rule_signing_bytes(row: &BotTriggerRuleRow) -> Result<Vec<u8>, BotError> {
    fn push_lp(buf: &mut Vec<u8>, field: &str, bytes: &[u8]) -> Result<(), BotError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| BotError::InvalidInput(format!("{field} length overflow")))?;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(bytes);
        Ok(())
    }
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(BOT_TRIGGER_RULE_DOMAIN);
    push_lp(&mut out, "rule_id", row.rule_id.as_bytes())?;
    push_lp(&mut out, "profile_slug", row.profile_slug.as_bytes())?;
    push_lp(&mut out, "provider", row.provider.as_str().as_bytes())?;
    out.push(row.author_trust_rank);
    out.extend_from_slice(&row.author_pubkey);
    push_lp(
        &mut out,
        "allowed_events_json",
        row.allowed_events_json.as_bytes(),
    )?;
    push_lp(
        &mut out,
        "allowed_senders_json",
        row.allowed_senders_json.as_bytes(),
    )?;
    push_lp(
        &mut out,
        "action_template_id",
        row.action_template_id.as_bytes(),
    )?;
    out.extend_from_slice(&row.max_fires_per_hour.to_le_bytes());
    out.extend_from_slice(&row.spend_cap_micro_usd.to_le_bytes());
    out.extend_from_slice(&row.created_ns.to_le_bytes());
    Ok(out)
}

/// Signs a [`BotTriggerRuleRow`] in place with an Ed25519 signing key (`ADR-0046`).
pub fn sign_trigger_rule(
    row: &mut BotTriggerRuleRow,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<(), BotError> {
    use ed25519_dalek::Signer;
    row.author_pubkey = signing_key.verifying_key().to_bytes();
    let msg = trigger_rule_signing_bytes(row)?;
    row.author_signature = signing_key.sign(&msg).to_bytes();
    Ok(())
}

/// Strictly verifies a [`BotTriggerRuleRow`]'s trust rank, non-weak Ed25519 key, and signature.
pub fn verify_trigger_rule_signature(row: &BotTriggerRuleRow) -> Result<(), BotError> {
    use ed25519_dalek::{Signature, VerifyingKey};
    if row.author_trust_rank < 3 {
        return Err(BotError::InvalidInput(
            "trigger rule author_trust_rank must be >= 3 (VerifiedArtifact)".to_owned(),
        ));
    }
    if row.author_pubkey == [0u8; 32] {
        return Err(BotError::InvalidInput(
            "trigger rule author_pubkey must not be all-zero".to_owned(),
        ));
    }
    if row.author_signature == [0u8; 64] {
        return Err(BotError::InvalidInput(
            "trigger rule author_signature must not be all-zero".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&row.author_pubkey)
        .map_err(|_| BotError::SignatureInvalid("trigger rule author_pubkey invalid".to_owned()))?;
    if vk.is_weak() {
        return Err(BotError::SignatureInvalid(
            "trigger rule author_pubkey is weak".to_owned(),
        ));
    }
    let msg = trigger_rule_signing_bytes(row)?;
    vk.verify_strict(&msg, &Signature::from_bytes(&row.author_signature))
        .map_err(|_| {
            BotError::SignatureInvalid("trigger rule Ed25519 signature invalid".to_owned())
        })
}

/// Verifies `row`'s Ed25519 signature and returns whether `(provider, event_name, sender)` matches.
pub fn matches_trigger_rule(
    row: &BotTriggerRuleRow,
    provider: WebhookProviderProfile,
    event_name: &str,
    sender: &str,
) -> Result<bool, BotError> {
    verify_trigger_rule_signature(row)?;
    if row.provider != provider {
        return Ok(false);
    }
    let events: Vec<String> = serde_json::from_str(&row.allowed_events_json)
        .map_err(|e| BotError::InvalidInput(format!("invalid allowed_events_json: {e}")))?;
    let senders: Vec<String> = serde_json::from_str(&row.allowed_senders_json)
        .map_err(|e| BotError::InvalidInput(format!("invalid allowed_senders_json: {e}")))?;
    Ok(events.iter().any(|e| e == event_name) && senders.iter().any(|s| s == sender))
}

const BOT_STATE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS bot_webhook_seen (
    provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    delivery_key TEXT NOT NULL,
    expires_ns INTEGER NOT NULL,
    seen_ns INTEGER NOT NULL,
    PRIMARY KEY (provider, delivery_key)
) STRICT;

CREATE TABLE IF NOT EXISTS bot_webhook_dlq (
    dlq_id BLOB PRIMARY KEY CHECK (length(dlq_id) = 16),
    provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    reason TEXT NOT NULL,
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    received_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bot_sdlc_cursors (
    provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    external_id TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    origin_trace_id BLOB NOT NULL CHECK (length(origin_trace_id) = 16),
    hop_count INTEGER NOT NULL CHECK (hop_count >= 0 AND hop_count <= 2),
    last_event_sha256 BLOB NOT NULL CHECK (length(last_event_sha256) = 32),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (provider, external_id)
) STRICT;

CREATE TABLE IF NOT EXISTS bot_trigger_buckets (
    trigger_id TEXT NOT NULL,
    window_start_sec INTEGER NOT NULL,
    fire_count INTEGER NOT NULL CHECK (fire_count >= 0),
    PRIMARY KEY (trigger_id, window_start_sec)
) STRICT;

CREATE TABLE IF NOT EXISTS bot_step_intents (
    intent_id BLOB PRIMARY KEY CHECK (length(intent_id) = 16),
    run_id BLOB NOT NULL CHECK (length(run_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 32),
    phase TEXT NOT NULL CHECK (phase IN ('Pending','Dispatching','AmbiguousInFlight','Committed','Aborted')),
    non_idempotent INTEGER NOT NULL CHECK (non_idempotent IN (0, 1)),
    payload_ref BLOB NOT NULL CHECK (length(payload_ref) = 32),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bot_gate_preconditions (
    gate_id BLOB PRIMARY KEY CHECK (length(gate_id) = 16),
    dep_class TEXT NOT NULL CHECK (dep_class IN ('ExternalOnly','RepoScoped')),
    step_input_digest BLOB NOT NULL CHECK (length(step_input_digest) = 32),
    route_digest BLOB NULL CHECK (route_digest IS NULL OR length(route_digest) = 32),
    profile_policy_epoch INTEGER NOT NULL CHECK (profile_policy_epoch >= 0),
    head_oid BLOB NULL CHECK (head_oid IS NULL OR length(head_oid) = 20 OR length(head_oid) = 32),
    expires_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bot_memory_entries (
    entry_id TEXT PRIMARY KEY,
    text TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    source_id TEXT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bot_profile_spend (
    day_utc INTEGER PRIMARY KEY,
    spent_micro_usd INTEGER NOT NULL CHECK (spent_micro_usd >= 0)
) STRICT;
"#;

const MAX_DLQ_REASON_BYTES: usize = 512;

/// Persisted SDLC sync cursor row inside `bot_sdlc_cursors` (`srx-bots.db` v2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdlcCursorRow {
    pub provider: srx_proto::SdlcProviderKind,
    pub external_id: String,
    pub correlation_id: String,
    pub origin_trace_id: [u8; 16],
    pub hop_count: u8,
    pub last_event_sha256: [u8; 32],
    pub updated_ns: i64,
}

/// Persisted edge webhook endpoint row inside `bot_edge_endpoints` (`srx-bots.db` v3, `ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotEdgeEndpointRow {
    pub endpoint_id: [u8; 16],
    pub provider: WebhookProviderProfile,
    pub auth_scheme: srx_proto::EdgeAuthScheme,
    pub key_ref: String,
    pub rule_id: String,
    pub enabled: bool,
    pub max_body_bytes: u32,
    pub replay_window_s: i64,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Persisted webhook-to-grant spend row inside `bot_grant_consumption` (`srx-bots.db` v3, `ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotGrantConsumptionRow {
    pub delivery_key: String,
    pub provider: WebhookProviderProfile,
    pub grant_id: [u8; 16],
    pub spent_micro_usd: u64,
    pub consumed_ns: i64,
}

/// Outcome of checking and recording a webhook delivery key in [`BotStateStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookSeenOutcome {
    Recorded,
    Replayed,
    CacheFull,
}

/// Redacted dead-letter entry recorded when webhook verification fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookDlqRecord {
    pub dlq_id: [u8; 16],
    pub provider: String,
    pub reason: String,
    pub payload_sha256: [u8; 32],
    pub received_ns: i64,
}

/// Per-profile `0600` `STRICT` SQLite WAL store (`srx-bots.db`) for replay keys, DLQ, and trigger buckets.
pub struct BotStateStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for BotStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotStateStore").finish_non_exhaustive()
    }
}

fn sqlite_sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_symlink_if_exists(path: &Path) -> Result<(), BotError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(BotError::InvalidInput(format!(
            "refusing symlink database path '{}'",
            path.display()
        ))),
        Ok(meta) if !meta.file_type().is_file() => Err(BotError::InvalidInput(format!(
            "database path '{}' must be a regular file",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(BotError::Io(format!("stat {}: {e}", path.display()))),
    }
}

fn set_owner_only_file_mode(path: &Path) -> Result<(), BotError> {
    srx_sys::harden_regular_file_mode_0600(path, "bot state file").map_err(map_sys_error)
}

fn validate_provider_name(provider: &str) -> Result<(), BotError> {
    if ALLOWED_WEBHOOK_PROVIDERS.contains(&provider) {
        Ok(())
    } else {
        Err(BotError::InvalidInput(format!(
            "unsupported webhook provider '{provider}'"
        )))
    }
}

fn create_pre_version_backup(
    conn: &Connection,
    db_path: &Path,
    suffix: &str,
) -> Result<(), BotError> {
    let bak_path = sqlite_sidecar_path(db_path, suffix);
    reject_symlink_if_exists(&bak_path)?;
    if bak_path.exists() {
        set_owner_only_file_mode(&bak_path)?;
        return Ok(());
    }
    let tmp_file = srx_sys::open_new_private_file(&bak_path, "bots-pre-migration-backup")
        .map_err(|e| BotError::Io(format!("create {}: {e}", bak_path.display())))?;
    drop(tmp_file);
    let mut dst = Connection::open(&bak_path)
        .map_err(|e| BotError::Storage(format!("open backup {}: {e}", bak_path.display())))?;
    {
        let backup = rusqlite::backup::Backup::new(conn, &mut dst)
            .map_err(|e| BotError::Storage(format!("init backup {suffix}: {e}")))?;
        backup
            .run_to_completion(32, std::time::Duration::from_millis(5), None)
            .map_err(|e| BotError::Storage(format!("run backup {suffix}: {e}")))?;
    }
    drop(dst);
    set_owner_only_file_mode(&bak_path)?;
    Ok(())
}

fn read_edge_endpoint_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BotEdgeEndpointRow> {
    let id_vec: Vec<u8> = row.get(0)?;
    let endpoint_id: [u8; 16] = id_vec.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "endpoint_id".to_owned(), rusqlite::types::Type::Blob)
    })?;
    let provider_str: String = row.get(1)?;
    let provider = WebhookProviderProfile::parse_str(&provider_str).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(1, "provider".to_owned(), rusqlite::types::Type::Text)
    })?;
    let scheme_str: String = row.get(2)?;
    let auth_scheme = srx_proto::EdgeAuthScheme::parse_str(&scheme_str).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(2, "auth_scheme".to_owned(), rusqlite::types::Type::Text)
    })?;
    let enabled_i64: i64 = row.get(5)?;
    let max_body_i64: i64 = row.get(6)?;
    let max_body_bytes = u32::try_from(max_body_i64).map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            6,
            "max_body_bytes".to_owned(),
            rusqlite::types::Type::Integer,
        )
    })?;
    Ok(BotEdgeEndpointRow {
        endpoint_id,
        provider,
        auth_scheme,
        key_ref: row.get(3)?,
        rule_id: row.get(4)?,
        enabled: enabled_i64 != 0,
        max_body_bytes,
        replay_window_s: row.get(7)?,
        created_ns: row.get(8)?,
        updated_ns: row.get(9)?,
    })
}

fn read_sdlc_cursor_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SdlcCursorRow> {
    let provider_str: String = row.get(0)?;
    let provider = srx_proto::SdlcProviderKind::parse_str(&provider_str).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(0, "provider".to_owned(), rusqlite::types::Type::Text)
    })?;
    let trace_vec: Vec<u8> = row.get(3)?;
    let origin_trace_id: [u8; 16] = trace_vec.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            3,
            "origin_trace_id".to_owned(),
            rusqlite::types::Type::Blob,
        )
    })?;
    let hop_i64: i64 = row.get(4)?;
    let hop_count = u8::try_from(hop_i64).map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            4,
            "hop_count".to_owned(),
            rusqlite::types::Type::Integer,
        )
    })?;
    let hash_vec: Vec<u8> = row.get(5)?;
    let last_event_sha256: [u8; 32] = hash_vec.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            5,
            "last_event_sha256".to_owned(),
            rusqlite::types::Type::Blob,
        )
    })?;
    Ok(SdlcCursorRow {
        provider,
        external_id: row.get(1)?,
        correlation_id: row.get(2)?,
        origin_trace_id,
        hop_count,
        last_event_sha256,
        updated_ns: row.get(6)?,
    })
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl BotStateStore {
    /// Opens or creates a per-profile `0600` `STRICT` SQLite WAL database at `path`.
    pub fn open(path: &Path) -> Result<Self, BotError> {
        validate_no_symlink_ancestors(path)?;
        let wal_path = sqlite_sidecar_path(path, "-wal");
        let shm_path = sqlite_sidecar_path(path, "-shm");
        for candidate in [path, &wal_path, &shm_path] {
            reject_symlink_if_exists(candidate)?;
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            srx_sys::ensure_private_dir(parent, "bot state directory").map_err(map_sys_error)?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| BotError::Storage(format!("open {}: {e}", path.display())))?;
        set_owner_only_file_mode(path)?;
        let store = Self::init_conn(conn, Some(path))?;
        for candidate in [path, &wal_path, &shm_path] {
            set_owner_only_file_mode(candidate)?;
        }
        Ok(store)
    }

    /// Opens an in-memory `STRICT` SQLite store for unit and integration tests.
    pub fn open_in_memory() -> Result<Self, BotError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| BotError::Storage(format!("open mem: {e}")))?;
        Self::init_conn(conn, None)
    }

    fn init_conn(mut conn: Connection, db_path: Option<&Path>) -> Result<Self, BotError> {
        if db_path.is_some() {
            let mut last_err = None;
            for attempt in 0..100u32 {
                match conn.execute_batch("PRAGMA journal_mode = WAL;") {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        let is_busy = matches!(
                            e,
                            rusqlite::Error::SqliteFailure(ref err, _)
                                if err.code == rusqlite::ErrorCode::DatabaseBusy
                                    || err.code == rusqlite::ErrorCode::DatabaseLocked
                        );
                        if !is_busy || attempt == 99 {
                            last_err = Some(e);
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(BotError::Storage(format!("enable WAL: {err}")));
            }
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA synchronous = FULL;",
        )
        .map_err(|e| BotError::Storage(format!("configure bot state pragmas: {e}")))?;

        let user_version: i64 = conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))
            .map_err(|e| BotError::Storage(format!("read user_version: {e}")))?;
        match user_version {
            0 => {
                conn.execute_batch(&format!(
                    "{BOT_STATE_DDL}\n{BOT_STATE_V3_DDL}\n{BOT_STATE_V4_DDL}\nPRAGMA user_version = {BOT_STATE_SCHEMA_VERSION};"
                ))
                .map_err(|e| BotError::Storage(format!("init bot state schema v4: {e}")))?;
            }
            1 => {
                if let Some(path) = db_path {
                    create_pre_version_backup(&conn, path, ".pre-v4.bak")?;
                }
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| BotError::Storage(format!("begin v1->v4 migration tx: {e}")))?;
                tx.execute_batch(&format!(
                    "CREATE TABLE bot_webhook_seen_v2 (\n\
                         provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),\n\
                         delivery_key TEXT NOT NULL,\n\
                         expires_ns INTEGER NOT NULL,\n\
                         seen_ns INTEGER NOT NULL,\n\
                         PRIMARY KEY (provider, delivery_key)\n\
                     ) STRICT;\n\
                     INSERT INTO bot_webhook_seen_v2 (provider, delivery_key, expires_ns, seen_ns)\n\
                         SELECT provider, delivery_key, expires_ns, seen_ns FROM bot_webhook_seen;\n\
                     DROP TABLE bot_webhook_seen;\n\
                     ALTER TABLE bot_webhook_seen_v2 RENAME TO bot_webhook_seen;\n\
                     CREATE TABLE bot_webhook_dlq_v2 (\n\
                         dlq_id BLOB PRIMARY KEY CHECK (length(dlq_id) = 16),\n\
                         provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),\n\
                         reason TEXT NOT NULL,\n\
                         payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),\n\
                         received_ns INTEGER NOT NULL\n\
                     ) STRICT;\n\
                     INSERT INTO bot_webhook_dlq_v2 (dlq_id, provider, reason, payload_sha256, received_ns)\n\
                         SELECT dlq_id, provider, reason, payload_sha256, received_ns FROM bot_webhook_dlq;\n\
                     DROP TABLE bot_webhook_dlq;\n\
                     ALTER TABLE bot_webhook_dlq_v2 RENAME TO bot_webhook_dlq;\n\
                     {BOT_STATE_DDL}\n\
                     {BOT_STATE_V3_DDL}\n\
                     {BOT_STATE_V4_DDL}\n\
                     PRAGMA user_version = {BOT_STATE_SCHEMA_VERSION};"
                ))
                .map_err(|e| BotError::Storage(format!("migrate srx-bots.db v1->v4: {e}")))?;
                tx.commit()
                    .map_err(|e| BotError::Storage(format!("commit v1->v4 migration tx: {e}")))?;
            }
            2 => {
                if let Some(path) = db_path {
                    create_pre_version_backup(&conn, path, ".pre-v4.bak")?;
                }
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| BotError::Storage(format!("begin v2->v4 migration tx: {e}")))?;
                tx.execute_batch(&format!(
                    "{BOT_STATE_V3_DDL}\n{BOT_STATE_V4_DDL}\nPRAGMA user_version = {BOT_STATE_SCHEMA_VERSION};"
                ))
                .map_err(|e| BotError::Storage(format!("migrate srx-bots.db v2->v4: {e}")))?;
                tx.commit()
                    .map_err(|e| BotError::Storage(format!("commit v2->v4 migration tx: {e}")))?;
            }
            3 => {
                if let Some(path) = db_path {
                    create_pre_version_backup(&conn, path, ".pre-v4.bak")?;
                }
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| BotError::Storage(format!("begin v3->v4 migration tx: {e}")))?;
                tx.execute_batch(&format!(
                    "{BOT_STATE_V4_DDL}\nPRAGMA user_version = {BOT_STATE_SCHEMA_VERSION};"
                ))
                .map_err(|e| BotError::Storage(format!("migrate srx-bots.db v3->v4: {e}")))?;
                tx.commit()
                    .map_err(|e| BotError::Storage(format!("commit v3->v4 migration tx: {e}")))?;
            }
            BOT_STATE_SCHEMA_VERSION => {
                conn.execute_batch(BOT_STATE_DDL)
                    .map_err(|e| BotError::Storage(format!("verify bot state schema v2: {e}")))?;
                let v4_tables: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('bot_edge_endpoints','bot_grant_consumption','bot_trigger_rules')",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|e| BotError::Storage(format!("verify bot state schema v4: {e}")))?;
                if v4_tables != 3 {
                    return Err(BotError::Storage(format!(
                        "srx-bots.db v4 missing required edge tables (found {v4_tables}/3)"
                    )));
                }
            }
            other => {
                return Err(BotError::Storage(format!(
                    "unsupported srx-bots.db schema version {other}"
                )));
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Returns the persisted SQLite `PRAGMA user_version` for this store.
    pub fn schema_version(&self) -> Result<i64, BotError> {
        self.with_conn_mut(|conn| {
            conn.query_row("PRAGMA user_version;", [], |row| row.get(0))
                .map_err(|e| BotError::Storage(format!("read user_version: {e}")))
        })
    }

    /// Inserts or updates a row in `bot_edge_endpoints` (`srx-bots.db` v3, `ADR-0046`).
    pub fn upsert_edge_endpoint(&self, row: &BotEdgeEndpointRow) -> Result<(), BotError> {
        if row.endpoint_id == [0u8; 16] {
            return Err(BotError::InvalidInput(
                "endpoint_id must not be all-zero".to_owned(),
            ));
        }
        validate_ident("key_ref", &row.key_ref, 256)?;
        validate_ident("rule_id", &row.rule_id, 128)?;
        let matcher = LinearSecretMatcher::new();
        if !matcher.find_matches(row.key_ref.as_bytes()).is_empty()
            || !matcher.find_matches(row.rule_id.as_bytes()).is_empty()
        {
            return Err(BotError::InvalidInput(
                "edge endpoint key_ref and rule_id must not contain secret material".to_owned(),
            ));
        }
        if !(srx_proto::MIN_EDGE_ENDPOINT_BODY_BYTES..=srx_proto::MAX_EDGE_ENDPOINT_BODY_BYTES)
            .contains(&row.max_body_bytes)
        {
            return Err(BotError::InvalidInput(format!(
                "max_body_bytes must be within {}..={}",
                srx_proto::MIN_EDGE_ENDPOINT_BODY_BYTES,
                srx_proto::MAX_EDGE_ENDPOINT_BODY_BYTES
            )));
        }
        if !(srx_proto::MIN_EDGE_REPLAY_WINDOW_SECS..=srx_proto::MAX_EDGE_REPLAY_WINDOW_SECS)
            .contains(&row.replay_window_s)
        {
            return Err(BotError::InvalidInput(format!(
                "replay_window_s must be within {}..={}",
                srx_proto::MIN_EDGE_REPLAY_WINDOW_SECS,
                srx_proto::MAX_EDGE_REPLAY_WINDOW_SECS
            )));
        }
        let provider = row.provider.as_str();
        validate_provider_name(provider)?;
        self.with_conn_mut(|conn| {
            // Forbid silent ed25519 -> hmac_sha256 downgrade on update.
            let existing_scheme: Option<String> = conn
                .query_row(
                    "SELECT auth_scheme FROM bot_edge_endpoints WHERE endpoint_id = ?1",
                    params![row.endpoint_id.as_slice()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| BotError::Storage(format!("check existing edge scheme: {e}")))?;
            if existing_scheme.as_deref() == Some("ed25519")
                && row.auth_scheme == srx_proto::EdgeAuthScheme::HmacSha256
            {
                return Err(BotError::PolicyDenied(
                    "cannot downgrade edge endpoint auth_scheme from ed25519 to hmac_sha256"
                        .to_owned(),
                ));
            }
            conn.execute(
                "INSERT INTO bot_edge_endpoints (
                    endpoint_id, provider, auth_scheme, key_ref, rule_id,
                    enabled, max_body_bytes, replay_window_s, created_ns, updated_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    provider = excluded.provider,
                    auth_scheme = excluded.auth_scheme,
                    key_ref = excluded.key_ref,
                    rule_id = excluded.rule_id,
                    enabled = excluded.enabled,
                    max_body_bytes = excluded.max_body_bytes,
                    replay_window_s = excluded.replay_window_s,
                    updated_ns = excluded.updated_ns",
                params![
                    row.endpoint_id.as_slice(),
                    provider,
                    row.auth_scheme.as_str(),
                    row.key_ref,
                    row.rule_id,
                    i64::from(row.enabled),
                    i64::from(row.max_body_bytes),
                    row.replay_window_s,
                    row.created_ns,
                    row.updated_ns,
                ],
            )
            .map_err(|e| BotError::Storage(format!("upsert edge endpoint: {e}")))?;
            Ok(())
        })
    }

    /// Lists persisted `bot_edge_endpoints` rows, optionally filtered by provider and enabled flag.
    pub fn list_edge_endpoints(
        &self,
        provider: Option<WebhookProviderProfile>,
        only_enabled: bool,
    ) -> Result<Vec<BotEdgeEndpointRow>, BotError> {
        self.with_conn_mut(|conn| {
            let mut out = Vec::new();
            match (provider, only_enabled) {
                (Some(p), true) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                    max_body_bytes, replay_window_s, created_ns, updated_ns
                             FROM bot_edge_endpoints
                             WHERE provider = ?1 AND enabled = 1
                             ORDER BY created_ns ASC",
                        )
                        .map_err(|e| {
                            BotError::Storage(format!("prepare list edge endpoints: {e}"))
                        })?;
                    let rows = stmt
                        .query_map(params![p.as_str()], read_edge_endpoint_row)
                        .map_err(|e| {
                            BotError::Storage(format!("query list edge endpoints: {e}"))
                        })?;
                    for r in rows {
                        out.push(
                            r.map_err(|e| BotError::Storage(format!("read edge endpoint: {e}")))?,
                        );
                    }
                }
                (Some(p), false) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                    max_body_bytes, replay_window_s, created_ns, updated_ns
                             FROM bot_edge_endpoints
                             WHERE provider = ?1
                             ORDER BY created_ns ASC",
                        )
                        .map_err(|e| {
                            BotError::Storage(format!("prepare list edge endpoints: {e}"))
                        })?;
                    let rows = stmt
                        .query_map(params![p.as_str()], read_edge_endpoint_row)
                        .map_err(|e| {
                            BotError::Storage(format!("query list edge endpoints: {e}"))
                        })?;
                    for r in rows {
                        out.push(
                            r.map_err(|e| BotError::Storage(format!("read edge endpoint: {e}")))?,
                        );
                    }
                }
                (None, true) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                    max_body_bytes, replay_window_s, created_ns, updated_ns
                             FROM bot_edge_endpoints
                             WHERE enabled = 1
                             ORDER BY created_ns ASC",
                        )
                        .map_err(|e| {
                            BotError::Storage(format!("prepare list edge endpoints: {e}"))
                        })?;
                    let rows = stmt.query_map([], read_edge_endpoint_row).map_err(|e| {
                        BotError::Storage(format!("query list edge endpoints: {e}"))
                    })?;
                    for r in rows {
                        out.push(
                            r.map_err(|e| BotError::Storage(format!("read edge endpoint: {e}")))?,
                        );
                    }
                }
                (None, false) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                    max_body_bytes, replay_window_s, created_ns, updated_ns
                             FROM bot_edge_endpoints
                             ORDER BY created_ns ASC",
                        )
                        .map_err(|e| {
                            BotError::Storage(format!("prepare list edge endpoints: {e}"))
                        })?;
                    let rows = stmt.query_map([], read_edge_endpoint_row).map_err(|e| {
                        BotError::Storage(format!("query list edge endpoints: {e}"))
                    })?;
                    for r in rows {
                        out.push(
                            r.map_err(|e| BotError::Storage(format!("read edge endpoint: {e}")))?,
                        );
                    }
                }
            }
            Ok(out)
        })
    }

    /// Inserts or updates a signed `bot_trigger_rules` row (`srx-bots.db` v4, `ADR-0046`).
    pub fn upsert_trigger_rule(&self, row: &BotTriggerRuleRow) -> Result<(), BotError> {
        const MAX_TRIGGER_JSON_BYTES: usize = 8_192;
        const MAX_TRIGGER_LIST_ITEMS: usize = 128;
        const MAX_TRIGGER_ITEM_BYTES: usize = 128;

        fn validate_trigger_json_list(label: &str, raw: &str) -> Result<(), BotError> {
            if raw.is_empty()
                || raw.len() > MAX_TRIGGER_JSON_BYTES
                || raw.chars().any(srx_proto::is_invisible_or_control)
            {
                return Err(BotError::InvalidInput(format!(
                    "{label} must be 1..={MAX_TRIGGER_JSON_BYTES} bytes without control or invisible chars"
                )));
            }
            let val: serde_json::Value = serde_json::from_str(raw)
                .map_err(|e| BotError::InvalidInput(format!("{label} is invalid JSON: {e}")))?;
            let Some(items) = val.as_array() else {
                return Err(BotError::InvalidInput(format!(
                    "{label} must be a JSON string array"
                )));
            };
            if items.len() > MAX_TRIGGER_LIST_ITEMS {
                return Err(BotError::InvalidInput(format!(
                    "{label} exceeds {MAX_TRIGGER_LIST_ITEMS} items"
                )));
            }
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(BotError::InvalidInput(format!(
                        "{label} entries must be strings"
                    )));
                };
                if s.is_empty()
                    || s.len() > MAX_TRIGGER_ITEM_BYTES
                    || s != s.trim()
                    || s.chars()
                        .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
                {
                    return Err(BotError::InvalidInput(format!(
                        "{label} entry is empty, untrimmed, oversized, or contains forbidden chars"
                    )));
                }
            }
            Ok(())
        }

        validate_ident("rule_id", &row.rule_id, 128)?;
        validate_ident("profile_slug", &row.profile_slug, 64)?;
        validate_ident("action_template_id", &row.action_template_id, 128)?;
        if row.author_trust_rank < 3 {
            return Err(BotError::InvalidInput(
                "trigger rule author_trust_rank must be >= 3 (VerifiedArtifact)".to_owned(),
            ));
        }
        if row.author_pubkey == [0u8; 32] {
            return Err(BotError::InvalidInput(
                "trigger rule author_pubkey must not be all-zero".to_owned(),
            ));
        }
        if row.author_signature == [0u8; 64] {
            return Err(BotError::InvalidInput(
                "trigger rule author_signature must not be all-zero".to_owned(),
            ));
        }
        if row.created_ns < 0 {
            return Err(BotError::InvalidInput(
                "trigger rule created_ns must be non-negative".to_owned(),
            ));
        }
        validate_trigger_json_list("allowed_events_json", &row.allowed_events_json)?;
        validate_trigger_json_list("allowed_senders_json", &row.allowed_senders_json)?;
        if !(1..=1_000).contains(&row.max_fires_per_hour) {
            return Err(BotError::InvalidInput(
                "trigger rule max_fires_per_hour must be within 1..=1000".to_owned(),
            ));
        }
        if row.spend_cap_micro_usd < 1 {
            return Err(BotError::InvalidInput(
                "trigger rule spend_cap_micro_usd must be >= 1".to_owned(),
            ));
        }
        verify_trigger_rule_signature(row)?;
        let spend_i64 = i64::try_from(row.spend_cap_micro_usd)
            .map_err(|_| BotError::InvalidInput("spend_cap_micro_usd overflow".to_owned()))?;
        let provider = row.provider.as_str();
        validate_provider_name(provider)?;
        self.with_conn_mut(|conn| {
            conn.execute(
                "INSERT INTO bot_trigger_rules (
                    rule_id, profile_slug, provider, author_trust_rank, author_pubkey,
                    author_signature, allowed_events_json, allowed_senders_json,
                    action_template_id, max_fires_per_hour, spend_cap_micro_usd, created_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(rule_id) DO UPDATE SET
                    profile_slug = excluded.profile_slug,
                    provider = excluded.provider,
                    author_trust_rank = excluded.author_trust_rank,
                    author_pubkey = excluded.author_pubkey,
                    author_signature = excluded.author_signature,
                    allowed_events_json = excluded.allowed_events_json,
                    allowed_senders_json = excluded.allowed_senders_json,
                    action_template_id = excluded.action_template_id,
                    max_fires_per_hour = excluded.max_fires_per_hour,
                    spend_cap_micro_usd = excluded.spend_cap_micro_usd",
                params![
                    row.rule_id,
                    row.profile_slug,
                    provider,
                    i64::from(row.author_trust_rank),
                    row.author_pubkey.as_slice(),
                    row.author_signature.as_slice(),
                    row.allowed_events_json,
                    row.allowed_senders_json,
                    row.action_template_id,
                    i64::from(row.max_fires_per_hour),
                    spend_i64,
                    row.created_ns,
                ],
            )
            .map_err(|e| BotError::Storage(format!("upsert trigger rule: {e}")))?;
            Ok(())
        })
    }

    /// Reads one `bot_trigger_rules` row by `rule_id`.
    pub fn get_trigger_rule(&self, rule_id: &str) -> Result<Option<BotTriggerRuleRow>, BotError> {
        validate_ident("rule_id", rule_id, 128)?;
        self.with_conn_mut(|conn| {
            conn.query_row(
                "SELECT rule_id, profile_slug, provider, author_trust_rank, author_pubkey,
                        author_signature, allowed_events_json, allowed_senders_json,
                        action_template_id, max_fires_per_hour, spend_cap_micro_usd, created_ns
                 FROM bot_trigger_rules WHERE rule_id = ?1",
                params![rule_id],
                |row| {
                    let provider_str: String = row.get(2)?;
                    let provider =
                        WebhookProviderProfile::parse_str(&provider_str).ok_or_else(|| {
                            rusqlite::Error::InvalidColumnType(
                                2,
                                "provider".to_owned(),
                                rusqlite::types::Type::Text,
                            )
                        })?;
                    let rank_i64: i64 = row.get(3)?;
                    let author_trust_rank = u8::try_from(rank_i64)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, rank_i64))?;
                    let pk_vec: Vec<u8> = row.get(4)?;
                    let pk: [u8; 32] = pk_vec.try_into().map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            4,
                            "author_pubkey".to_owned(),
                            rusqlite::types::Type::Blob,
                        )
                    })?;
                    let sig_vec: Vec<u8> = row.get(5)?;
                    let sig: [u8; 64] = sig_vec.try_into().map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            5,
                            "author_signature".to_owned(),
                            rusqlite::types::Type::Blob,
                        )
                    })?;
                    let max_fires_i64: i64 = row.get(9)?;
                    let max_fires_per_hour = u32::try_from(max_fires_i64)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(9, max_fires_i64))?;
                    let spend_i64: i64 = row.get(10)?;
                    let spend_cap_micro_usd = u64::try_from(spend_i64)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(10, spend_i64))?;
                    Ok(BotTriggerRuleRow {
                        rule_id: row.get(0)?,
                        profile_slug: row.get(1)?,
                        provider,
                        author_trust_rank,
                        author_pubkey: pk,
                        author_signature: sig,
                        allowed_events_json: row.get(6)?,
                        allowed_senders_json: row.get(7)?,
                        action_template_id: row.get(8)?,
                        max_fires_per_hour,
                        spend_cap_micro_usd,
                        created_ns: row.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("get trigger rule: {e}")))
        })
    }

    /// Deletes one `bot_edge_endpoints` row by `endpoint_id`.
    pub fn delete_edge_endpoint(&self, endpoint_id: [u8; 16]) -> Result<bool, BotError> {
        self.with_conn_mut(|conn| {
            let changed = conn
                .execute(
                    "DELETE FROM bot_edge_endpoints WHERE endpoint_id = ?1",
                    params![endpoint_id.as_slice()],
                )
                .map_err(|e| BotError::Storage(format!("delete edge endpoint: {e}")))?;
            Ok(changed > 0)
        })
    }

    /// Records webhook-driven spend against a `grant_id` idempotently by `(provider, delivery_key)`.
    ///
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if this delivery was already recorded.
    pub fn record_grant_consumption(&self, row: &BotGrantConsumptionRow) -> Result<bool, BotError> {
        validate_ident("delivery_key", &row.delivery_key, 256)?;
        if row.grant_id == [0u8; 16] {
            return Err(BotError::InvalidInput(
                "grant_id must not be all-zero".to_owned(),
            ));
        }
        let provider = row.provider.as_str();
        validate_provider_name(provider)?;
        let spent_i64 = i64::try_from(row.spent_micro_usd)
            .map_err(|_| BotError::InvalidInput("spent_micro_usd overflow".to_owned()))?;
        self.with_conn_mut(|conn| {
            let changed = conn
                .execute(
                    "INSERT OR IGNORE INTO bot_grant_consumption (
                        delivery_key, provider, grant_id, spent_micro_usd, consumed_ns
                    ) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        row.delivery_key,
                        provider,
                        row.grant_id.as_slice(),
                        spent_i64,
                        row.consumed_ns,
                    ],
                )
                .map_err(|e| BotError::Storage(format!("insert grant consumption: {e}")))?;
            Ok(changed > 0)
        })
    }

    /// Returns total recorded `spent_micro_usd` for one `grant_id` across all deliveries.
    pub fn grant_spent_micro_usd(&self, grant_id: [u8; 16]) -> Result<u64, BotError> {
        self.with_conn_mut(|conn| {
            let sum_i64: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(spent_micro_usd), 0) FROM bot_grant_consumption WHERE grant_id = ?1",
                    params![grant_id.as_slice()],
                    |row| row.get(0),
                )
                .map_err(|e| BotError::Storage(format!("sum grant consumption: {e}")))?;
            u64::try_from(sum_i64)
                .map_err(|_| BotError::Storage("grant consumption sum overflow".to_owned()))
        })
    }

    /// Inserts or updates a row in `bot_sdlc_cursors` after validating bounds and `hop_count <= 2`.
    pub fn upsert_sdlc_cursor(&self, row: &SdlcCursorRow) -> Result<(), BotError> {
        validate_ident("external_id", &row.external_id, 256)?;
        validate_ident("correlation_id", &row.correlation_id, 256)?;
        if row.origin_trace_id == [0u8; 16] {
            return Err(BotError::InvalidInput(
                "origin_trace_id must not be all-zero".to_owned(),
            ));
        }
        if row.hop_count > sdlc::MAX_SDLC_HOP_COUNT {
            return Err(BotError::PolicyDenied(format!(
                "LoopDetected: hop_count {} exceeds max {}",
                row.hop_count,
                sdlc::MAX_SDLC_HOP_COUNT
            )));
        }
        let provider = row.provider.as_str();
        self.with_conn_mut(|conn| {
            conn.execute(
                "INSERT INTO bot_sdlc_cursors \
                 (provider, external_id, correlation_id, origin_trace_id, hop_count, last_event_sha256, updated_ns) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(provider, external_id) DO UPDATE SET \
                     correlation_id = excluded.correlation_id, \
                     origin_trace_id = excluded.origin_trace_id, \
                     hop_count = excluded.hop_count, \
                     last_event_sha256 = excluded.last_event_sha256, \
                     updated_ns = excluded.updated_ns",
                params![
                    provider,
                    row.external_id,
                    row.correlation_id,
                    row.origin_trace_id.as_slice(),
                    i64::from(row.hop_count),
                    row.last_event_sha256.as_slice(),
                    row.updated_ns,
                ],
            )
            .map_err(|e| BotError::Storage(format!("upsert sdlc cursor: {e}")))?;
            Ok(())
        })
    }

    /// Loads one row from `bot_sdlc_cursors` by `(provider, external_id)`.
    pub fn get_sdlc_cursor(
        &self,
        provider: srx_proto::SdlcProviderKind,
        external_id: &str,
    ) -> Result<Option<SdlcCursorRow>, BotError> {
        validate_ident("external_id", external_id, 256)?;
        self.with_conn_mut(|conn| {
            conn.query_row(
                "SELECT provider, external_id, correlation_id, origin_trace_id, hop_count, last_event_sha256, updated_ns \
                 FROM bot_sdlc_cursors WHERE provider = ?1 AND external_id = ?2",
                params![provider.as_str(), external_id],
                read_sdlc_cursor_row,
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("get sdlc cursor: {e}")))
        })
    }

    /// Deletes one row from `bot_sdlc_cursors`, returning `true` when a row was removed.
    pub fn delete_sdlc_cursor(
        &self,
        provider: srx_proto::SdlcProviderKind,
        external_id: &str,
    ) -> Result<bool, BotError> {
        validate_ident("external_id", external_id, 256)?;
        self.with_conn_mut(|conn| {
            let removed = conn
                .execute(
                    "DELETE FROM bot_sdlc_cursors WHERE provider = ?1 AND external_id = ?2",
                    params![provider.as_str(), external_id],
                )
                .map_err(|e| BotError::Storage(format!("delete sdlc cursor: {e}")))?;
            Ok(removed > 0)
        })
    }

    /// Returns the cursor with the highest `hop_count` matching `origin_trace_id`, if any.
    pub fn find_sdlc_cursor_by_origin_trace(
        &self,
        origin_trace_id: &[u8; 16],
    ) -> Result<Option<SdlcCursorRow>, BotError> {
        self.with_conn_mut(|conn| {
            conn.query_row(
                "SELECT provider, external_id, correlation_id, origin_trace_id, hop_count, last_event_sha256, updated_ns \
                 FROM bot_sdlc_cursors WHERE origin_trace_id = ?1 ORDER BY hop_count DESC, updated_ns DESC LIMIT 1",
                params![origin_trace_id.as_slice()],
                read_sdlc_cursor_row,
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("find sdlc cursor by origin_trace: {e}")))
        })
    }

    /// Prunes expired delivery keys for `provider`, checks replay, enforces `max_seen`, and records.
    pub fn record_webhook_seen(
        &self,
        provider: &str,
        delivery_key: &str,
        expires_ns: i64,
        seen_ns: i64,
        max_seen: usize,
    ) -> Result<WebhookSeenOutcome, BotError> {
        validate_provider_name(provider)?;
        validate_ident("delivery_key", delivery_key, 256)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BotError::Storage("bot state lock poisoned".to_owned()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BotError::Storage(format!("begin tx: {e}")))?;
        tx.execute(
            "DELETE FROM bot_webhook_seen WHERE provider = ?1 AND expires_ns < ?2",
            params![provider, seen_ns],
        )
        .map_err(|e| BotError::Storage(format!("prune webhook seen: {e}")))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM bot_webhook_seen WHERE provider = ?1 AND delivery_key = ?2",
                params![provider, delivery_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("check webhook seen: {e}")))?;
        if exists.is_some() {
            tx.commit()
                .map_err(|e| BotError::Storage(format!("commit tx: {e}")))?;
            return Ok(WebhookSeenOutcome::Replayed);
        }
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM bot_webhook_seen WHERE provider = ?1",
                params![provider],
                |row| row.get(0),
            )
            .map_err(|e| BotError::Storage(format!("count webhook seen: {e}")))?;
        let cap = i64::try_from(max_seen).unwrap_or(i64::MAX);
        if count >= cap {
            tx.commit()
                .map_err(|e| BotError::Storage(format!("commit tx: {e}")))?;
            return Ok(WebhookSeenOutcome::CacheFull);
        }
        tx.execute(
            "INSERT INTO bot_webhook_seen (provider, delivery_key, expires_ns, seen_ns) VALUES (?1, ?2, ?3, ?4)",
            params![provider, delivery_key, expires_ns, seen_ns],
        )
        .map_err(|e| BotError::Storage(format!("insert webhook seen: {e}")))?;
        tx.commit()
            .map_err(|e| BotError::Storage(format!("commit tx: {e}")))?;
        Ok(WebhookSeenOutcome::Recorded)
    }

    /// Inserts a secret-scrubbed failure record storing only SHA-256 of the raw payload.
    pub fn record_webhook_dlq(
        &self,
        provider: &str,
        reason: &str,
        payload: &[u8],
        received_ns: i64,
    ) -> Result<[u8; 16], BotError> {
        validate_provider_name(provider)?;
        let matcher = LinearSecretMatcher::new();
        let (scrubbed, _) = matcher.redact(reason);
        let bounded_reason = truncate_utf8_bytes(&scrubbed, MAX_DLQ_REASON_BYTES);
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let dlq_id = Uuid::now_v7().into_bytes();
        let conn = self
            .conn
            .lock()
            .map_err(|_| BotError::Storage("bot state lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO bot_webhook_dlq (dlq_id, provider, reason, payload_sha256, received_ns) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![dlq_id.as_slice(), provider, bounded_reason, digest.as_slice(), received_ns],
        )
        .map_err(|e| BotError::Storage(format!("insert webhook dlq: {e}")))?;
        Ok(dlq_id)
    }

    /// Returns up to `limit` most recent dead-letter records.
    pub fn list_webhook_dlq(&self, limit: usize) -> Result<Vec<WebhookDlqRecord>, BotError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| BotError::Storage("bot state lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT dlq_id, provider, reason, payload_sha256, received_ns \
                 FROM bot_webhook_dlq ORDER BY received_ns DESC, dlq_id DESC LIMIT ?1",
            )
            .map_err(|e| BotError::Storage(format!("prepare list dlq: {e}")))?;
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(params![lim], |row| {
                let id_vec: Vec<u8> = row.get(0)?;
                let hash_vec: Vec<u8> = row.get(3)?;
                let dlq_id: [u8; 16] = id_vec.try_into().map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        0,
                        "dlq_id".to_owned(),
                        rusqlite::types::Type::Blob,
                    )
                })?;
                let payload_sha256: [u8; 32] = hash_vec.try_into().map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        3,
                        "payload_sha256".to_owned(),
                        rusqlite::types::Type::Blob,
                    )
                })?;
                Ok(WebhookDlqRecord {
                    dlq_id,
                    provider: row.get(1)?,
                    reason: row.get(2)?,
                    payload_sha256,
                    received_ns: row.get(4)?,
                })
            })
            .map_err(|e| BotError::Storage(format!("query list dlq: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| BotError::Storage(format!("read dlq row: {e}")))?);
        }
        Ok(out)
    }

    /// Atomically prunes stale windows, enforces per-hour and total bucket caps, and increments `fire_count`.
    pub fn check_and_increment_trigger_bucket(
        &self,
        trigger_id: &str,
        window_start_sec: i64,
        max_fires_per_hour: u32,
        min_active_window_sec: i64,
        max_buckets: usize,
    ) -> Result<u32, BotError> {
        validate_ident("trigger_id", trigger_id, 128)?;
        if max_fires_per_hour == 0 {
            return Err(BotError::InvalidInput(
                "max_fires_per_hour must be >= 1".to_owned(),
            ));
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BotError::Storage("bot state lock poisoned".to_owned()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BotError::Storage(format!("begin tx: {e}")))?;
        tx.execute(
            "DELETE FROM bot_trigger_buckets WHERE window_start_sec < ?1",
            params![min_active_window_sec],
        )
        .map_err(|e| BotError::Storage(format!("prune trigger buckets: {e}")))?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT fire_count FROM bot_trigger_buckets WHERE trigger_id = ?1 AND window_start_sec = ?2",
                params![trigger_id, window_start_sec],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("query trigger bucket: {e}")))?;
        let next_count = if let Some(current) = existing {
            let current_u32 = u32::try_from(current.max(0)).unwrap_or(u32::MAX);
            if current_u32 >= max_fires_per_hour {
                tx.commit()
                    .map_err(|e| BotError::Storage(format!("commit tx: {e}")))?;
                return Err(BotError::RateLimited(format!(
                    "automation exceeded {max_fires_per_hour} fires/hour"
                )));
            }
            let updated = current_u32.saturating_add(1);
            tx.execute(
                "UPDATE bot_trigger_buckets SET fire_count = ?1 WHERE trigger_id = ?2 AND window_start_sec = ?3",
                params![i64::from(updated), trigger_id, window_start_sec],
            )
            .map_err(|e| BotError::Storage(format!("update trigger bucket: {e}")))?;
            updated
        } else {
            let total: i64 = tx
                .query_row("SELECT COUNT(*) FROM bot_trigger_buckets", [], |row| {
                    row.get(0)
                })
                .map_err(|e| BotError::Storage(format!("count trigger buckets: {e}")))?;
            if total >= i64::try_from(max_buckets).unwrap_or(i64::MAX) {
                tx.commit()
                    .map_err(|e| BotError::Storage(format!("commit tx: {e}")))?;
                return Err(BotError::RateLimited(format!(
                    "automation rate-limit bucket capacity ({max_buckets}) reached"
                )));
            }
            tx.execute(
                "INSERT INTO bot_trigger_buckets (trigger_id, window_start_sec, fire_count) VALUES (?1, ?2, 1)",
                params![trigger_id, window_start_sec],
            )
            .map_err(|e| BotError::Storage(format!("insert trigger bucket: {e}")))?;
            1
        };
        tx.commit()
            .map_err(|e| BotError::Storage(format!("commit tx: {e}")))?;
        Ok(next_count)
    }

    pub(crate) fn with_conn_mut<T, F>(&self, f: F) -> Result<T, BotError>
    where
        F: FnOnce(&mut Connection) -> Result<T, BotError>,
    {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BotError::Storage("bot state lock poisoned".to_owned()))?;
        f(&mut conn)
    }

    /// Counts rows currently stored in `bot_webhook_dlq`.
    pub fn count_webhook_dlq(&self) -> Result<usize, BotError> {
        self.with_conn_mut(|conn| {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM bot_webhook_dlq", [], |row| row.get(0))
                .map_err(|e| BotError::Storage(format!("count webhook dlq: {e}")))?;
            Ok(usize::try_from(count.max(0)).unwrap_or(0))
        })
    }

    /// Counts active rows currently stored in `bot_trigger_buckets`.
    pub fn count_trigger_buckets(&self) -> Result<usize, BotError> {
        self.with_conn_mut(|conn| {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM bot_trigger_buckets", [], |row| {
                    row.get(0)
                })
                .map_err(|e| BotError::Storage(format!("count trigger buckets: {e}")))?;
            Ok(usize::try_from(count.max(0)).unwrap_or(0))
        })
    }
}

pub use drain::{
    DEFAULT_DRAIN_BATCH_LIMIT, DRAIN_DISPATCH_LEASE_NS, DispatchedRoutineRecord, LiveDrainReport,
    MAX_DRAIN_BATCHES, MAX_DRAIN_HTTP_RESPONSE_BYTES, RelayHttpDrainConfig, drain_relay_to_profile,
};
pub use memory::{
    BotFileOrigin, DEFAULT_UPKEEP_MAX_TOKENS, HARD_UPKEEP_MAX_TOKENS, LoadedBotDoc,
    LookAroundReport, LookAroundRequest, MAX_EXTERNAL_ENTRIES_PER_SOURCE,
    MAX_EXTERNAL_LANE_ENTRIES, MAX_LOOK_AROUND_FILES, MAX_LOOK_AROUND_TOOLS, MAX_MEMORY_BYTES,
    MAX_SOUL_BYTES, MAX_TOOL_LANE_ENTRIES, MAX_UPKEEP_ENTRY_BYTES, MAX_UPKEEP_INPUT_ENTRIES,
    MAX_VERIFIED_LANE_ENTRIES, MemoryEntry, MemoryUpkeepConfig, MemoryUpkeepResult,
    load_bot_markdown, run_look_around, run_memory_upkeep, run_memory_upkeep_checked,
    trust_rank_for_origin,
};
pub use profile_space::{
    DEFAULT_MEMORY_READ_FLOOR, MAX_ACTIVE_PROFILES_PER_HOST, MAX_PROXY_SESSIONS_PER_HOST,
    MAX_PROXY_SESSIONS_PER_PROFILE, MAX_TRIGGER_BUCKETS_PER_HOST, MAX_TRIGGER_BUCKETS_PER_PROFILE,
    MemoryLaneView, ProfileMemoryRecord, ProfileQuotaLedger, ProfileSpaceHandle,
    ProfileSpaceSummary, create_profile_space, derive_profile_subkey_hkdf, insert_profile_memory,
    list_profile_spaces, promote_memory_entry, read_profile_memory_filtered, transfer_profile_file,
};
pub use room::{
    BotIdentity, GroupRoom, MAX_ROOM_MEMBERS, MAX_ROOM_MENTIONS, MAX_ROOM_MESSAGES,
    MAX_ROOM_SEEN_IDS, RecordedRoomMessage, SignedRoomMessage, extract_mentions,
    propagate_taint_rank, sign_room_message, verify_room_message,
};
pub use routine::{
    CAS_OFFLOAD_THRESHOLD_BYTES, EXTERNAL_GATE_MAX_TTL_NS, GateDepClass, GatePreconditionRecord,
    HOLD_EXIT_CODE, MAX_MENTION_HOP_DEPTH, MissedSchedulePolicy, RoutineStatusReport,
    StepIntentPhase, StepIntentRecord, begin_step_intent, charge_daily_spend,
    check_mention_hop_cap, coalesce_missed_runs, emit_bot_audit, list_step_intents,
    mark_step_dispatching, read_cas_payload, reconcile_ambiguous_intent, record_gate_precondition,
    recover_crashed_intents, routine_status_report, verify_gate_precondition,
};
pub use sdlc::{
    InboundSdlcMetadata, MAX_SDLC_HOP_COUNT, MAX_TRIGGER_RULE_ALLOWLIST, MAX_TRIGGER_RULES,
    SdlcDispatchDecision, SdlcIngestEngine, TrustedSdlcTriggerRule,
};
pub use templates::{
    BOT_TEMPLATE_COUNT, BotTemplate, BotTemplateView, builtin_templates, find_template,
};
pub use webhook::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FUTURE_SKEW_SECS, DEFAULT_MAX_SEEN_NONCES,
    DEFAULT_REPLAY_WINDOW_SECS, DRAIN_INCOMPLETE_CHUNK_TTL_NS, DrainVerifiedItem,
    Ed25519WebhookConfig, Ed25519WebhookVerifier, MAILBOX_PAD_LARGE_BYTES, MAILBOX_PAD_SMALL_BYTES,
    MAILBOX_REPLAY_RETENTION_SECS, MAX_DRAIN_ASSEMBLED_BYTES, MAX_DRAIN_CHUNK_COUNT,
    MAX_DRAIN_CHUNK_NET_BYTES, MAX_DRAIN_INFLIGHT_MANIFESTS, MAX_FUTURE_SKEW_SECS,
    MAX_REPLAY_WINDOW_SECS, MAX_SDLC_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_BODY_BYTES,
    MAX_WEBHOOK_SEEN_NONCES, MailboxDrainBatchOutcome, PeekedMailboxItem, RELAY_ARRIVAL_DOMAIN,
    RelayArrivalAttestationEnvelope, RelayWebhookDrainer, RelayedWebhookChunkEnvelope,
    RelayedWebhookPayload, VerifiedWebhook, WEBHOOK_CHUNK_FRAME_HEADER_LEN,
    WEBHOOK_CHUNK_FRAME_MAGIC, WebhookConfig, WebhookProviderProfile, WebhookVerifier,
    decode_peeked_mailbox_envelope, encode_chunk_frame, http_status_for_webhook_error,
    unpad_mailbox_ciphertext, verify_relay_arrival_attestation_envelope,
};

/// Typed errors returned by `srx-bots`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BotError {
    #[error("invalid bot input: {0}")]
    InvalidInput(String),
    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("replayed webhook nonce rejected: {0}")]
    WebhookReplayed(String),
    #[error("webhook timestamp outside replay window: {0}")]
    WebhookExpired(String),
    #[error("payload exceeds {max_bytes} bytes: {actual_bytes}")]
    PayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    #[error("refused forbidden import artifact '{path}': {reason}")]
    ForbiddenImportArtifact { path: String, reason: String },
    #[error("chat.db and Full Disk Access are forbidden: {0}")]
    ForbiddenChatDb(String),
    #[error("Look Around mode is read-only; tool '{0}' rejected")]
    ReadOnlyViolation(String),
    #[error("Memory Upkeep requires zero tools: {0}")]
    ZeroToolUpkeepRequired(String),
    #[error("broker token isolation violation: {0}")]
    BrokerViolation(String),
    #[error("automation trigger rate-limited: {0}")]
    RateLimited(String),
    #[error("airgap policy blocked network trigger or bridge: {0}")]
    AirgapBlocked(String),
    #[error("availability hold (exit {code}): {0}", code = HOLD_EXIT_CODE)]
    AvailabilityHold(String),
    #[error("policy denied bot operation: {0}")]
    PolicyDenied(String),
    #[error("srxd daemon unreachable: {0}")]
    DaemonUnreachable(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("io error: {0}")]
    Io(String),
}

/// Encodes bytes as lowercase hexadecimal.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a strict hexadecimal string into raw bytes.
pub(crate) fn hex_decode(input: &str) -> Result<Vec<u8>, BotError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(BotError::SignatureInvalid(
            "hex string must be non-empty with even length".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0usize;
    while idx < bytes.len() {
        let hi = hex_nibble(bytes[idx])?;
        let lo = hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, BotError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BotError::SignatureInvalid("invalid hex digit".to_owned())),
    }
}

/// Reads a regular, non-symlink file with a hard byte ceiling.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, BotError> {
    validate_no_symlink_ancestors(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| BotError::Io(format!("stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BotError::InvalidInput(format!(
            "path '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    let file = srx_sys::open_regular_read_nofollow(path).map_err(map_sys_error)?;
    let open_meta = file
        .metadata()
        .map_err(|e| BotError::Io(format!("stat {}: {e}", path.display())))?;
    if !open_meta.file_type().is_file() {
        return Err(BotError::InvalidInput(format!(
            "opened target '{}' is not a regular file",
            path.display()
        )));
    }
    if open_meta.len() > max_bytes as u64 {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: usize::try_from(open_meta.len()).unwrap_or(usize::MAX),
            max_bytes,
        });
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| BotError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: buf.len(),
            max_bytes,
        });
    }
    Ok(buf)
}

/// Validates a short identifier (bot ID, room ID, sender ID, nonce) against control chars and bounds.
pub(crate) fn validate_ident(label: &str, value: &str, max_len: usize) -> Result<(), BotError> {
    if value
        .chars()
        .any(|c| char::is_control(c) || is_invisible_format(c))
        || value.trim().is_empty()
        || value.trim() != value
        || value.len() > max_len
    {
        return Err(BotError::InvalidInput(format!(
            "{label} must be 1..={max_len} trimmed bytes without control or invisible chars"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod lib_hardening_tests {
    use super::*;

    #[test]
    fn rejects_untrimmed_idents_unicode_tags_and_reserved_windows_paths() {
        assert!(validate_ident("nonce", " nonce-1 ", 64).is_err());
        assert!(validate_ident("bot_id", "bot\u{E0001}1", 64).is_err());
        assert!(validate_ident("bot_id", "bot\u{3164}1", 64).is_err());
        assert!(validate_ident("bot_id", "bot-1", 64).is_ok());

        assert!(validate_no_symlink_ancestors(Path::new("dir/CON.md")).is_err());
        assert!(validate_no_symlink_ancestors(Path::new("dir/file.")).is_err());
        assert!(validate_no_symlink_ancestors(Path::new("dir/a\u{E0041}.md")).is_err());
    }
}
