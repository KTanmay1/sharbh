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
        srx_sys::SysError::Io(msg) | srx_sys::SysError::Unsupported(msg) => BotError::Io(msg),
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
const BOT_STATE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS bot_webhook_seen (
    provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe')),
    delivery_key TEXT NOT NULL,
    expires_ns INTEGER NOT NULL,
    seen_ns INTEGER NOT NULL,
    PRIMARY KEY (provider, delivery_key)
) STRICT;

CREATE TABLE IF NOT EXISTS bot_webhook_dlq (
    dlq_id BLOB PRIMARY KEY CHECK (length(dlq_id) = 16),
    provider TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe')),
    reason TEXT NOT NULL,
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    received_ns INTEGER NOT NULL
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
    if matches!(provider, "srx" | "github" | "slack" | "stripe") {
        Ok(())
    } else {
        Err(BotError::InvalidInput(format!(
            "unsupported webhook provider '{provider}'"
        )))
    }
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
        let store = Self::init_conn(conn, false)?;
        for candidate in [path, &wal_path, &shm_path] {
            set_owner_only_file_mode(candidate)?;
        }
        Ok(store)
    }

    /// Opens an in-memory `STRICT` SQLite store for unit and integration tests.
    pub fn open_in_memory() -> Result<Self, BotError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| BotError::Storage(format!("open mem: {e}")))?;
        Self::init_conn(conn, true)
    }

    fn init_conn(conn: Connection, is_memory: bool) -> Result<Self, BotError> {
        if !is_memory {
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
        conn.execute_batch(&format!(
            "PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA synchronous = FULL;\n\
             {BOT_STATE_DDL}\n\
             PRAGMA user_version = 1;"
        ))
        .map_err(|e| BotError::Storage(format!("init bot state schema: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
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
    load_bot_markdown, run_look_around, run_memory_upkeep, trust_rank_for_origin,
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
pub use templates::{
    BOT_TEMPLATE_COUNT, BotTemplate, BotTemplateView, builtin_templates, find_template,
};
pub use webhook::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FUTURE_SKEW_SECS, DEFAULT_MAX_SEEN_NONCES,
    DEFAULT_REPLAY_WINDOW_SECS, DRAIN_INCOMPLETE_CHUNK_TTL_NS, DrainVerifiedItem,
    MAILBOX_PAD_LARGE_BYTES, MAILBOX_PAD_SMALL_BYTES, MAILBOX_REPLAY_RETENTION_SECS,
    MAX_DRAIN_ASSEMBLED_BYTES, MAX_DRAIN_CHUNK_COUNT, MAX_DRAIN_CHUNK_NET_BYTES,
    MAX_DRAIN_INFLIGHT_MANIFESTS, MAX_FUTURE_SKEW_SECS, MAX_REPLAY_WINDOW_SECS,
    MAX_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_SEEN_NONCES, MailboxDrainBatchOutcome, PeekedMailboxItem,
    RelayWebhookDrainer, RelayedWebhookChunkEnvelope, RelayedWebhookPayload, VerifiedWebhook,
    WEBHOOK_CHUNK_FRAME_HEADER_LEN, WEBHOOK_CHUNK_FRAME_MAGIC, WebhookConfig,
    WebhookProviderProfile, WebhookVerifier, decode_peeked_mailbox_envelope, encode_chunk_frame,
    unpad_mailbox_ciphertext,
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
