//! Durable approval-gated automations over `srx-bots.db` (`design/bots.md` Phase 1).

use crate::{
    BotError, BotStateStore, hex_encode, read_regular_file_bounded, validate_no_symlink_ancestors,
};
use hmac::{Hmac, Mac};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use srx_kernel::{AuditCategory, AuditEvent, AuditOutboxEntry, OutboxSeq};
use srx_store::AuditStore;
use std::fs;
use std::path::Path;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Standard exit code (`EX_TEMPFAIL`) returned on locked keychain or credential availability hold.
pub const HOLD_EXIT_CODE: u8 = 75;
/// Payloads larger than `16 KiB` spill from SQLite WAL into encrypted CAS blobs.
pub const CAS_OFFLOAD_THRESHOLD_BYTES: usize = 16 * 1024;
/// Maximum TTL permitted for `ExternalOnly` gate preconditions (`24 hours`).
pub const EXTERNAL_GATE_MAX_TTL_NS: i64 = 24 * 3_600 * 1_000_000_000;
/// Maximum TTL permitted for `RepoScoped` gate preconditions (`7 days`).
pub const REPO_GATE_MAX_TTL_NS: i64 = 7 * EXTERNAL_GATE_MAX_TTL_NS;
/// Maximum `@mention` hop depth allowed in `GroupRoom` automation chains.
pub const MAX_MENTION_HOP_DEPTH: u8 = 6;
const MAX_AUDIT_JSON_DEPTH: usize = 32;
const CAS_SEAL_NONCE_BYTES: usize = 24;
const CAS_SEAL_TAG_BYTES: usize = 32;
const CAS_SEAL_DOMAIN: &[u8] = b"SRX-BOT-CAS-SEAL-V1\0";

/// Policy controlling missed cron executions after host sleep or downtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissedSchedulePolicy {
    CoalesceToOne,
}

/// Phase of a two-phase durable step intent stored in `bot_step_intents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepIntentPhase {
    Pending,
    Dispatching,
    AmbiguousInFlight,
    Committed,
    Aborted,
}

impl StepIntentPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Dispatching => "Dispatching",
            Self::AmbiguousInFlight => "AmbiguousInFlight",
            Self::Committed => "Committed",
            Self::Aborted => "Aborted",
        }
    }

    fn parse(raw: &str) -> Result<Self, BotError> {
        match raw {
            "Pending" => Ok(Self::Pending),
            "Dispatching" => Ok(Self::Dispatching),
            "AmbiguousInFlight" => Ok(Self::AmbiguousInFlight),
            "Committed" => Ok(Self::Committed),
            "Aborted" => Ok(Self::Aborted),
            other => Err(BotError::Storage(format!(
                "invalid bot_step_intents phase '{other}'"
            ))),
        }
    }
}

/// Dependency class governing approval-gate precondition invalidation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateDepClass {
    ExternalOnly,
    RepoScoped,
}

impl GateDepClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalOnly => "ExternalOnly",
            Self::RepoScoped => "RepoScoped",
        }
    }

    fn parse(raw: &str) -> Result<Self, BotError> {
        match raw {
            "ExternalOnly" => Ok(Self::ExternalOnly),
            "RepoScoped" => Ok(Self::RepoScoped),
            other => Err(BotError::Storage(format!(
                "invalid bot_gate_preconditions dep_class '{other}'"
            ))),
        }
    }
}

/// Persisted row inside `bot_step_intents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepIntentRecord {
    pub intent_id: [u8; 16],
    pub run_id: [u8; 16],
    pub idempotency_key: [u8; 32],
    pub phase: StepIntentPhase,
    pub non_idempotent: bool,
    pub payload_ref: [u8; 32],
    pub updated_ns: i64,
}

/// Persisted row inside `bot_gate_preconditions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatePreconditionRecord {
    pub gate_id: [u8; 16],
    pub dep_class: GateDepClass,
    pub step_input_digest: [u8; 32],
    pub route_digest: Option<[u8; 32]>,
    pub profile_policy_epoch: i64,
    pub head_oid: Option<Vec<u8>>,
    pub expires_ns: i64,
}

/// Summary report returned by `srx bots routine status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutineStatusReport {
    pub total_intents: usize,
    pub pending_count: usize,
    pub dispatching_count: usize,
    pub ambiguous_count: usize,
    pub committed_count: usize,
    pub aborted_count: usize,
    pub intents: Vec<StepIntentRecord>,
}

/// Applies `MissedSchedulePolicy` to a count of missed runs after host sleep.
pub const fn coalesce_missed_runs(policy: MissedSchedulePolicy, missed_count: u32) -> u32 {
    match policy {
        MissedSchedulePolicy::CoalesceToOne => {
            if missed_count == 0 {
                0
            } else {
                1
            }
        }
    }
}

/// Enforces the `GroupRoom` `@mention` hop cap (`<= 6`).
pub fn check_mention_hop_cap(hop_depth: u8) -> Result<(), BotError> {
    if hop_depth > MAX_MENTION_HOP_DEPTH {
        return Err(BotError::RateLimited(format!(
            "group room @mention hop depth {hop_depth} exceeds {MAX_MENTION_HOP_DEPTH}"
        )));
    }
    Ok(())
}

fn cas_blob_path(cas_dir: &Path, payload_ref: &[u8; 32]) -> PathBuf {
    cas_dir.join(format!("{}.enc", hex_encode(payload_ref)))
}

fn keystream_xor(subkey: &[u8; 32], nonce: &[u8; CAS_SEAL_NONCE_BYTES], data: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_keyed(subkey);
    hasher.update(CAS_SEAL_DOMAIN);
    hasher.update(nonce);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; data.len()];
    reader.fill(&mut out);
    for (b, &p) in out.iter_mut().zip(data.iter()) {
        *b ^= p;
    }
    out
}

fn compute_cas_mac(
    subkey: &[u8; 32],
    nonce: &[u8; CAS_SEAL_NONCE_BYTES],
    payload_ref: &[u8; 32],
    ciphertext: &[u8],
) -> Result<[u8; CAS_SEAL_TAG_BYTES], BotError> {
    let mut mac = HmacSha256::new_from_slice(subkey)
        .map_err(|_| BotError::InvalidInput("invalid CAS HMAC key".to_owned()))?;
    mac.update(CAS_SEAL_DOMAIN);
    mac.update(nonce);
    mac.update(payload_ref);
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(ciphertext);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; CAS_SEAL_TAG_BYTES];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn derive_cas_nonce(intent_id: &[u8; 16], payload_ref: &[u8; 32]) -> [u8; CAS_SEAL_NONCE_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CAS_SEAL_DOMAIN);
    hasher.update(intent_id);
    hasher.update(payload_ref);
    let hash = hasher.finalize();
    let mut nonce = [0u8; CAS_SEAL_NONCE_BYTES];
    nonce.copy_from_slice(&hash.as_bytes()[..CAS_SEAL_NONCE_BYTES]);
    nonce
}

fn seal_and_write_cas(
    cas_dir: &Path,
    intent_id: &[u8; 16],
    payload_ref: &[u8; 32],
    payload: &[u8],
    subkey: &[u8; 32],
) -> Result<(), BotError> {
    if subkey == &[0u8; 32] {
        return Err(BotError::InvalidInput(
            "CAS subkey must not be all-zero".to_owned(),
        ));
    }
    validate_no_symlink_ancestors(cas_dir)?;
    let confined_cas =
        srx_sys::ensure_private_dir(cas_dir, "CAS directory").map_err(crate::map_sys_error)?;
    let path = cas_blob_path(cas_dir, payload_ref);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(BotError::InvalidInput(
                    "CAS target must be a regular non-symlink file".to_owned(),
                ));
            }
            let existing = read_cas_payload(cas_dir, payload_ref, subkey)?;
            if existing != payload {
                return Err(BotError::SignatureInvalid(
                    "existing CAS blob payload mismatch".to_owned(),
                ));
            }
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(BotError::Io(format!(
                "stat CAS blob {}: {e}",
                path.display()
            )));
        }
    }
    let nonce = derive_cas_nonce(intent_id, payload_ref);
    let ciphertext = keystream_xor(subkey, &nonce, payload);
    let tag = compute_cas_mac(subkey, &nonce, payload_ref, &ciphertext)?;
    let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len() + tag.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&tag);
    let file_name = format!("{}.enc", hex_encode(payload_ref));
    srx_sys::OsFs::write_atomic_under(&srx_sys::NativeFs, &confined_cas, &file_name, &blob)
        .map_err(crate::map_sys_error)?;
    Ok(())
}

/// Reads, authenticates, and decrypts an offloaded CAS blob referenced by `payload_ref`.
pub fn read_cas_payload(
    cas_dir: &Path,
    payload_ref: &[u8; 32],
    subkey: &[u8; 32],
) -> Result<Vec<u8>, BotError> {
    if subkey == &[0u8; 32] {
        return Err(BotError::InvalidInput(
            "CAS subkey must not be all-zero".to_owned(),
        ));
    }
    let path = cas_blob_path(cas_dir, payload_ref);
    let raw = read_regular_file_bounded(&path, 16 * 1024 * 1024)?;
    if raw.len() < CAS_SEAL_NONCE_BYTES + CAS_SEAL_TAG_BYTES {
        return Err(BotError::SignatureInvalid(
            "CAS blob shorter than nonce + tag".to_owned(),
        ));
    }
    let nonce: [u8; CAS_SEAL_NONCE_BYTES] = raw[..CAS_SEAL_NONCE_BYTES]
        .try_into()
        .map_err(|_| BotError::SignatureInvalid("invalid CAS nonce".to_owned()))?;
    let tag_start = raw.len() - CAS_SEAL_TAG_BYTES;
    let ciphertext = &raw[CAS_SEAL_NONCE_BYTES..tag_start];
    let stored_tag = &raw[tag_start..];
    let expected_tag = compute_cas_mac(subkey, &nonce, payload_ref, ciphertext)?;
    if !bool::from(stored_tag.ct_eq(&expected_tag)) {
        return Err(BotError::SignatureInvalid(
            "CAS blob MAC verification failed".to_owned(),
        ));
    }
    let plaintext = keystream_xor(subkey, &nonce, ciphertext);
    let digest = blake3::hash(&plaintext);
    if !bool::from(digest.as_bytes().ct_eq(payload_ref)) {
        return Err(BotError::SignatureInvalid(
            "CAS blob BLAKE3 digest mismatch".to_owned(),
        ));
    }
    Ok(plaintext)
}

/// Creates a `Pending` step intent and spills payloads `> 16 KiB` into encrypted CAS storage.
#[allow(clippy::too_many_arguments)]
pub fn begin_step_intent(
    db: &BotStateStore,
    run_id: [u8; 16],
    idempotency_key: [u8; 32],
    non_idempotent: bool,
    payload: &[u8],
    cas_dir: &Path,
    subkey: &[u8; 32],
    now_ns: i64,
) -> Result<StepIntentRecord, BotError> {
    let intent_id = Uuid::now_v7().into_bytes();
    let payload_ref: [u8; 32] = *blake3::hash(payload).as_bytes();
    if payload.len() > CAS_OFFLOAD_THRESHOLD_BYTES {
        seal_and_write_cas(cas_dir, &intent_id, &payload_ref, payload, subkey)?;
    }
    db.with_conn_mut(|conn| {
        conn.execute(
            "INSERT INTO bot_step_intents \
             (intent_id, run_id, idempotency_key, phase, non_idempotent, payload_ref, updated_ns) \
             VALUES (?1, ?2, ?3, 'Pending', ?4, ?5, ?6)",
            params![
                intent_id.as_slice(),
                run_id.as_slice(),
                idempotency_key.as_slice(),
                i64::from(non_idempotent),
                payload_ref.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| BotError::Storage(format!("insert step intent: {e}")))?;
        Ok(StepIntentRecord {
            intent_id,
            run_id,
            idempotency_key,
            phase: StepIntentPhase::Pending,
            non_idempotent,
            payload_ref,
            updated_ns: now_ns,
        })
    })
}

/// Transitions a `Pending` intent to `Dispatching`.
pub fn mark_step_dispatching(
    db: &BotStateStore,
    intent_id: [u8; 16],
    now_ns: i64,
) -> Result<(), BotError> {
    db.with_conn_mut(|conn| {
        let changed = conn
            .execute(
                "UPDATE bot_step_intents SET phase = 'Dispatching', updated_ns = ?1 \
                 WHERE intent_id = ?2 AND phase = 'Pending'",
                params![now_ns, intent_id.as_slice()],
            )
            .map_err(|e| BotError::Storage(format!("mark dispatching: {e}")))?;
        if changed == 0 {
            return Err(BotError::InvalidInput(
                "step intent must exist in Pending phase to dispatch".to_owned(),
            ));
        }
        Ok(())
    })
}

/// Column tuple selected for every `bot_step_intents` row.
type StepIntentRow = (Vec<u8>, Vec<u8>, Vec<u8>, String, i64, Vec<u8>, i64);

/// Decodes one `bot_step_intents` row tuple into a [`StepIntentRecord`].
fn decode_step_intent_row(row: StepIntentRow) -> Result<StepIntentRecord, BotError> {
    let (id_v, run_v, idem_v, phase_s, non_idem, ref_v, updated_ns) = row;
    Ok(StepIntentRecord {
        intent_id: id_v
            .try_into()
            .map_err(|_| BotError::Storage("bad intent_id len".to_owned()))?,
        run_id: run_v
            .try_into()
            .map_err(|_| BotError::Storage("bad run_id len".to_owned()))?,
        idempotency_key: idem_v
            .try_into()
            .map_err(|_| BotError::Storage("bad idempotency_key len".to_owned()))?,
        phase: StepIntentPhase::parse(&phase_s)?,
        non_idempotent: non_idem != 0,
        payload_ref: ref_v
            .try_into()
            .map_err(|_| BotError::Storage("bad payload_ref len".to_owned()))?,
        updated_ns,
    })
}

/// Looks up a step intent by its idempotency key, the completion source of truth for a replay.
pub(crate) fn find_step_intent_by_idempotency(
    db: &BotStateStore,
    idempotency_key: &[u8; 32],
) -> Result<Option<StepIntentRecord>, BotError> {
    db.with_conn_mut(|conn| {
        let row = conn
            .query_row(
                "SELECT intent_id, run_id, idempotency_key, phase, non_idempotent, payload_ref, updated_ns \
                 FROM bot_step_intents WHERE idempotency_key = ?1",
                params![idempotency_key.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("find step intent: {e}")))?;
        match row {
            Some(tuple) => Ok(Some(decode_step_intent_row(tuple)?)),
            None => Ok(None),
        }
    })
}

/// Transitions a non-aborted step intent to `Committed` after its routine dispatch succeeds.
pub(crate) fn mark_step_committed(
    db: &BotStateStore,
    intent_id: [u8; 16],
    now_ns: i64,
) -> Result<(), BotError> {
    db.with_conn_mut(|conn| {
        let changed = conn
            .execute(
                "UPDATE bot_step_intents SET phase = 'Committed', updated_ns = ?1 \
                 WHERE intent_id = ?2 \
                 AND phase IN ('Pending', 'Dispatching', 'AmbiguousInFlight', 'Committed')",
                params![now_ns, intent_id.as_slice()],
            )
            .map_err(|e| BotError::Storage(format!("mark committed: {e}")))?;
        if changed == 0 {
            return Err(BotError::InvalidInput(
                "step intent must exist in a non-aborted phase to commit".to_owned(),
            ));
        }
        Ok(())
    })
}

/// Inserts a `Pending` step intent for `idempotency_key` when none exists, and returns the
/// current row with a flag that reports whether this call created it. The CAS payload is written
/// only for a large body, keyed by its content hash, so two drains of the same webhook store one
/// copy. A caller uses the flag to count a webhook once.
pub(crate) fn upsert_pending_step_intent(
    db: &BotStateStore,
    idempotency_key: [u8; 32],
    payload: &[u8],
    cas_dir: &Path,
    subkey: &[u8; 32],
    now_ns: i64,
) -> Result<(StepIntentRecord, bool), BotError> {
    let payload_ref: [u8; 32] = *blake3::hash(payload).as_bytes();
    let large = payload.len() > CAS_OFFLOAD_THRESHOLD_BYTES;
    let intent_id = Uuid::now_v7().into_bytes();
    let run_id = Uuid::now_v7().into_bytes();

    // Insert a Pending row, or do nothing when a concurrent drain inserted one for this key first.
    let created = db.with_conn_mut(|conn| {
        let changed = conn
            .execute(
                "INSERT INTO bot_step_intents \
                 (intent_id, run_id, idempotency_key, phase, non_idempotent, payload_ref, updated_ns) \
                 VALUES (?1, ?2, ?3, 'Pending', 0, ?4, ?5) \
                 ON CONFLICT(idempotency_key) DO NOTHING",
                params![
                    intent_id.as_slice(),
                    run_id.as_slice(),
                    idempotency_key.as_slice(),
                    payload_ref.as_slice(),
                    now_ns,
                ],
            )
            .map_err(|e| BotError::Storage(format!("upsert step intent: {e}")))?;
        Ok(changed == 1)
    })?;

    // One lookup returns the row this drain created or adopted. Seal the CAS blob under that row's
    // id before any dispatch or ack: always for a new row, and for an adopted row whose blob a
    // crash left missing. The payload is content-addressed, so two drains store one copy.
    let record = find_step_intent_by_idempotency(db, &idempotency_key)?.ok_or_else(|| {
        BotError::Storage("step intent missing immediately after upsert".to_owned())
    })?;
    if large && (created || !cas_blob_path(cas_dir, &payload_ref).is_file()) {
        seal_and_write_cas(cas_dir, &record.intent_id, &payload_ref, payload, subkey)?;
    }
    Ok((record, created))
}

/// Claims a `Pending` intent for dispatch by moving it to `Dispatching`, or re-takes a
/// `Dispatching` intent whose lease expired at or before `now_ns - lease_ns`. Returns `true`
/// only when this call won the claim, so one drain dispatches while a concurrent drain steps back.
pub(crate) fn claim_step_intent_for_dispatch(
    db: &BotStateStore,
    intent_id: [u8; 16],
    now_ns: i64,
    lease_ns: i64,
) -> Result<bool, BotError> {
    let stale_before = now_ns.saturating_sub(lease_ns);
    db.with_conn_mut(|conn| {
        let changed = conn
            .execute(
                "UPDATE bot_step_intents SET phase = 'Dispatching', updated_ns = ?1 \
                 WHERE intent_id = ?2 \
                 AND (phase = 'Pending' OR (phase = 'Dispatching' AND updated_ns <= ?3))",
                params![now_ns, intent_id.as_slice(), stale_before],
            )
            .map_err(|e| BotError::Storage(format!("claim step intent: {e}")))?;
        Ok(changed == 1)
    })
}

/// Releases the claim that `claim_step_intent_for_dispatch` made at `claim_ns`, so the next drain
/// retries at once. A claim that another drain took over stays in place.
pub(crate) fn release_step_intent(
    db: &BotStateStore,
    intent_id: [u8; 16],
    claim_ns: i64,
) -> Result<(), BotError> {
    db.with_conn_mut(|conn| {
        conn.execute(
            "UPDATE bot_step_intents SET phase = 'Pending' \
             WHERE intent_id = ?1 AND phase = 'Dispatching' AND updated_ns = ?2",
            params![intent_id.as_slice(), claim_ns],
        )
        .map_err(|e| BotError::Storage(format!("release step intent: {e}")))?;
        Ok(())
    })
}

/// Recovers crashed `Dispatching` intents whose lease expired: non-idempotent rows move to
/// `AmbiguousInFlight`, and idempotent rows reset to `Pending`. A row claimed inside the lease
/// (`updated_ns > now_ns - lease_ns`) is a live claim, so a concurrent drain keeps it.
pub fn recover_crashed_intents(
    db: &BotStateStore,
    now_ns: i64,
    lease_ns: i64,
) -> Result<(usize, usize), BotError> {
    let stale_before = now_ns.saturating_sub(lease_ns);
    db.with_conn_mut(|conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BotError::Storage(format!("begin recover tx: {e}")))?;
        let ambiguous = tx
            .execute(
                "UPDATE bot_step_intents SET phase = 'AmbiguousInFlight', updated_ns = ?1 \
                 WHERE phase = 'Dispatching' AND non_idempotent = 1 AND updated_ns <= ?2",
                params![now_ns, stale_before],
            )
            .map_err(|e| BotError::Storage(format!("recover ambiguous intents: {e}")))?;
        let reset = tx
            .execute(
                "UPDATE bot_step_intents SET phase = 'Pending', updated_ns = ?1 \
                 WHERE phase = 'Dispatching' AND non_idempotent = 0 AND updated_ns <= ?2",
                params![now_ns, stale_before],
            )
            .map_err(|e| BotError::Storage(format!("recover idempotent intents: {e}")))?;
        tx.commit()
            .map_err(|e| BotError::Storage(format!("commit recover tx: {e}")))?;
        Ok((ambiguous, reset))
    })
}

/// Reconciles an `AmbiguousInFlight` intent to `Committed` or `Aborted`.
pub fn reconcile_ambiguous_intent(
    db: &BotStateStore,
    intent_id: [u8; 16],
    outcome_committed: bool,
    now_ns: i64,
) -> Result<StepIntentPhase, BotError> {
    let target = if outcome_committed {
        StepIntentPhase::Committed
    } else {
        StepIntentPhase::Aborted
    };
    db.with_conn_mut(|conn| {
        let changed = conn
            .execute(
                "UPDATE bot_step_intents SET phase = ?1, updated_ns = ?2 \
                 WHERE intent_id = ?3 AND phase = 'AmbiguousInFlight'",
                params![target.as_str(), now_ns, intent_id.as_slice()],
            )
            .map_err(|e| BotError::Storage(format!("reconcile intent: {e}")))?;
        if changed == 0 {
            return Err(BotError::InvalidInput(
                "step intent must exist in AmbiguousInFlight phase to reconcile".to_owned(),
            ));
        }
        Ok(target)
    })
}

/// Counts intents currently halted in `AmbiguousInFlight`.
pub fn count_ambiguous_intents(db: &BotStateStore) -> Result<usize, BotError> {
    db.with_conn_mut(|conn| {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM bot_step_intents WHERE phase = 'AmbiguousInFlight'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| BotError::Storage(format!("count ambiguous intents: {e}")))?;
        Ok(usize::try_from(count.max(0)).unwrap_or(0))
    })
}

/// Lists all persisted step intents ordered by newest update first.
pub fn list_step_intents(db: &BotStateStore) -> Result<Vec<StepIntentRecord>, BotError> {
    db.with_conn_mut(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT intent_id, run_id, idempotency_key, phase, non_idempotent, payload_ref, updated_ns \
                 FROM bot_step_intents ORDER BY updated_ns DESC, intent_id DESC",
            )
            .map_err(|e| BotError::Storage(format!("prepare list intents: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| BotError::Storage(format!("query list intents: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let tuple = row.map_err(|e| BotError::Storage(format!("read intent row: {e}")))?;
            out.push(decode_step_intent_row(tuple)?);
        }
        Ok(out)
    })
}

/// Builds a [`RoutineStatusReport`] over `bot_step_intents`.
pub fn routine_status_report(db: &BotStateStore) -> Result<RoutineStatusReport, BotError> {
    let intents = list_step_intents(db)?;
    let mut pending_count = 0usize;
    let mut dispatching_count = 0usize;
    let mut ambiguous_count = 0usize;
    let mut committed_count = 0usize;
    let mut aborted_count = 0usize;
    for rec in &intents {
        match rec.phase {
            StepIntentPhase::Pending => pending_count += 1,
            StepIntentPhase::Dispatching => dispatching_count += 1,
            StepIntentPhase::AmbiguousInFlight => ambiguous_count += 1,
            StepIntentPhase::Committed => committed_count += 1,
            StepIntentPhase::Aborted => aborted_count += 1,
        }
    }
    Ok(RoutineStatusReport {
        total_intents: intents.len(),
        pending_count,
        dispatching_count,
        ambiguous_count,
        committed_count,
        aborted_count,
        intents,
    })
}

/// Records a dependency-scoped gate precondition snapshot inside `bot_gate_preconditions`.
pub fn record_gate_precondition(
    db: &BotStateStore,
    rec: &GatePreconditionRecord,
    now_ns: i64,
) -> Result<(), BotError> {
    if rec.profile_policy_epoch < 0 {
        return Err(BotError::InvalidInput(
            "profile_policy_epoch must be >= 0".to_owned(),
        ));
    }
    if rec.expires_ns <= now_ns {
        return Err(BotError::InvalidInput(
            "gate expires_ns must be in the future".to_owned(),
        ));
    }
    if rec.dep_class == GateDepClass::ExternalOnly
        && rec.expires_ns.saturating_sub(now_ns) > EXTERNAL_GATE_MAX_TTL_NS
    {
        return Err(BotError::InvalidInput(
            "ExternalOnly gate TTL exceeds 24 hours".to_owned(),
        ));
    }
    if rec.dep_class == GateDepClass::RepoScoped {
        if rec.head_oid.is_none() {
            return Err(BotError::InvalidInput(
                "RepoScoped gate requires head_oid".to_owned(),
            ));
        }
        if rec.expires_ns.saturating_sub(now_ns) > REPO_GATE_MAX_TTL_NS {
            return Err(BotError::InvalidInput(
                "RepoScoped gate TTL exceeds 7 days".to_owned(),
            ));
        }
    }
    if let Some(ref oid) = rec.head_oid
        && oid.len() != 20
        && oid.len() != 32
    {
        return Err(BotError::InvalidInput(
            "head_oid must be 20 or 32 bytes".to_owned(),
        ));
    }
    db.with_conn_mut(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO bot_gate_preconditions \
             (gate_id, dep_class, step_input_digest, route_digest, profile_policy_epoch, head_oid, expires_ns) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.gate_id.as_slice(),
                rec.dep_class.as_str(),
                rec.step_input_digest.as_slice(),
                rec.route_digest.as_ref().map(|d| d.as_slice()),
                rec.profile_policy_epoch,
                rec.head_oid.as_deref(),
                rec.expires_ns,
            ],
        )
        .map_err(|e| BotError::Storage(format!("insert gate precondition: {e}")))?;
        Ok(())
    })
}

/// Verifies a stored gate precondition snapshot on routine resume.
///
/// `ExternalOnly` gates ignore `current_head_oid` so unrelated Git commits do not invalidate
/// approvals; `RepoScoped` gates require an exact `head_oid` match.
pub fn verify_gate_precondition(
    db: &BotStateStore,
    gate_id: [u8; 16],
    current_input_digest: &[u8; 32],
    current_route_digest: Option<&[u8; 32]>,
    current_policy_epoch: i64,
    current_head_oid: Option<&[u8]>,
    now_ns: i64,
) -> Result<(), BotError> {
    let row = db.with_conn_mut(|conn| {
        conn.query_row(
            "SELECT dep_class, step_input_digest, route_digest, profile_policy_epoch, head_oid, expires_ns \
             FROM bot_gate_preconditions WHERE gate_id = ?1",
            params![gate_id.as_slice()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| BotError::Storage(format!("query gate precondition: {e}")))
    })?;
    let Some((dep_s, input_v, route_v, policy_epoch, stored_head, expires_ns)) = row else {
        return Err(BotError::PolicyDenied(
            "gate precondition snapshot not found".to_owned(),
        ));
    };
    if now_ns >= expires_ns {
        return Err(BotError::PolicyDenied(
            "gate precondition snapshot expired".to_owned(),
        ));
    }
    if !bool::from(input_v.as_slice().ct_eq(current_input_digest)) {
        return Err(BotError::PolicyDenied(
            "gate step_input_digest changed".to_owned(),
        ));
    }
    if policy_epoch != current_policy_epoch {
        return Err(BotError::PolicyDenied(
            "gate profile_policy_epoch changed".to_owned(),
        ));
    }
    match (route_v.as_deref(), current_route_digest) {
        (Some(a), Some(b)) if bool::from(a.ct_eq(b)) => {}
        (None, None) => {}
        _ => {
            return Err(BotError::PolicyDenied(
                "gate route_digest changed".to_owned(),
            ));
        }
    }
    if GateDepClass::parse(&dep_s)? == GateDepClass::RepoScoped {
        match (stored_head.as_deref(), current_head_oid) {
            (Some(a), Some(b)) if bool::from(a.ct_eq(b)) => {}
            _ => {
                return Err(BotError::PolicyDenied(
                    "RepoScoped gate head_oid changed or missing".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Atomically charges `delta_micro_usd` against `bot_profile_spend` for `day_utc`.
pub fn charge_daily_spend(
    db: &BotStateStore,
    day_utc: i64,
    delta_micro_usd: u64,
    daily_limit_micro_usd: u64,
) -> Result<u64, BotError> {
    if day_utc <= 0 {
        return Err(BotError::InvalidInput(
            "day_utc must be positive".to_owned(),
        ));
    }
    if daily_limit_micro_usd > i64::MAX as u64 {
        return Err(BotError::InvalidInput(
            "daily_limit_micro_usd exceeds i64::MAX".to_owned(),
        ));
    }
    db.with_conn_mut(|conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BotError::Storage(format!("begin spend tx: {e}")))?;
        let current: i64 = tx
            .query_row(
                "SELECT spent_micro_usd FROM bot_profile_spend WHERE day_utc = ?1",
                params![day_utc],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BotError::Storage(format!("query spend: {e}")))?
            .unwrap_or(0);
        let current_u64 = u64::try_from(current.max(0)).unwrap_or(u64::MAX);
        let next = match current_u64.checked_add(delta_micro_usd) {
            Some(v) if v <= daily_limit_micro_usd => v,
            _ => {
                tx.commit()
                    .map_err(|e| BotError::Storage(format!("commit spend tx: {e}")))?;
                return Err(BotError::RateLimited(format!(
                    "daily spend limit exceeded (current={current_u64}, delta={delta_micro_usd}, limit={daily_limit_micro_usd} micro-USD)"
                )));
            }
        };
        let next_i64 = i64::try_from(next).map_err(|_| {
            BotError::InvalidInput("daily spend exceeds i64::MAX".to_owned())
        })?;
        tx.execute(
            "INSERT INTO bot_profile_spend (day_utc, spent_micro_usd) VALUES (?1, ?2) \
             ON CONFLICT(day_utc) DO UPDATE SET spent_micro_usd = excluded.spent_micro_usd",
            params![day_utc, next_i64],
        )
        .map_err(|e| BotError::Storage(format!("update spend: {e}")))?;
        tx.commit()
            .map_err(|e| BotError::Storage(format!("commit spend tx: {e}")))?;
        Ok(next)
    })
}

fn sanitize_audit_text(raw: &str) -> String {
    use srx_policy::{LinearSecretMatcher, SecretMatcher as _};
    let mut clean = String::with_capacity(raw.len());
    for c in raw.chars() {
        if crate::is_invisible_format(c) {
            continue;
        }
        if c == '\r' {
            clean.push(' ');
            continue;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        clean.push(c);
    }
    LinearSecretMatcher::new().redact(&clean).0
}

fn scrub_audit_json(value: &mut serde_json::Value, depth: usize) -> Result<(), BotError> {
    if depth > MAX_AUDIT_JSON_DEPTH {
        return Err(BotError::InvalidInput(format!(
            "audit JSON nesting exceeds depth {MAX_AUDIT_JSON_DEPTH}"
        )));
    }
    match value {
        serde_json::Value::String(s) => {
            *s = sanitize_audit_text(s);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_audit_json(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut v) in old {
                scrub_audit_json(&mut v, depth + 1)?;
                map.insert(sanitize_audit_text(&k), v);
            }
        }
        _ => {}
    }
    Ok(())
}

/// Emits a bot audit event into frozen `srx-audit.db` (`v1`) using `ext_jcs`.
pub fn emit_bot_audit(
    audit: &AuditStore,
    category: AuditCategory,
    ext_key: &str,
    actor: &str,
    payload: &serde_json::Value,
    ext_value: &serde_json::Value,
    now_ns: i64,
) -> Result<AuditEvent, BotError> {
    if actor.is_empty()
        || actor.len() > 128
        || actor
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(BotError::InvalidInput("invalid bot audit actor".to_owned()));
    }
    if !matches!(
        ext_key,
        "srx_profile_v1" | "srx_routine_v1" | "srx_trigger_v1"
    ) {
        return Err(BotError::InvalidInput(format!(
            "unsupported bot audit ext_jcs key '{ext_key}'"
        )));
    }
    let mut clean_payload = payload.clone();
    scrub_audit_json(&mut clean_payload, 0)?;
    let mut clean_ext = ext_value.clone();
    scrub_audit_json(&mut clean_ext, 0)?;
    let mut ext_map = serde_json::Map::new();
    ext_map.insert(ext_key.to_owned(), clean_ext);
    let ext_jcs = serde_json::Value::Object(ext_map).to_string();
    let entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(0),
        event_id: Uuid::now_v7(),
        category,
        actor: actor.to_owned(),
        payload_jcs: clean_payload.to_string(),
        created_ns: now_ns,
    };
    audit
        .append_event_with_ext(&entry, &ext_jcs)
        .map_err(|e| BotError::Storage(format!("append bot audit event: {e}")))
}

use std::path::PathBuf;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn step_intents_cas_offload_crash_recovery_gates_spend_and_audit()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-routine-{}-{nanos}", std::process::id()));
        let cas_dir = dir.join("cas");
        let db = BotStateStore::open(&dir.join("srx-bots.db"))?;
        let subkey = [0x61u8; 32];

        // > 16 KiB payload offloads to encrypted CAS and round-trips cleanly.
        let big_payload = vec![0x42u8; CAS_OFFLOAD_THRESHOLD_BYTES + 256];
        let intent = begin_step_intent(
            &db,
            [0x10; 16],
            [0x20; 32],
            true,
            &big_payload,
            &cas_dir,
            &subkey,
            1_000,
        )?;
        assert!(cas_blob_path(&cas_dir, &intent.payload_ref).is_file());
        let recovered = read_cas_payload(&cas_dir, &intent.payload_ref, &subkey)?;
        assert_eq!(recovered, big_payload);
        assert!(read_cas_payload(&cas_dir, &intent.payload_ref, &[0x99; 32]).is_err());

        // A non-idempotent Dispatching row whose lease expired enters AmbiguousInFlight. The lease
        // boundary itself is covered by upsert_claim_lease_and_release_step_intent.
        let lease_ns = crate::drain::DRAIN_DISPATCH_LEASE_NS;
        mark_step_dispatching(&db, intent.intent_id, 1_100)?;
        let (ambig, reset) = recover_crashed_intents(&db, 1_100 + lease_ns + 1, lease_ns)?;
        assert_eq!((ambig, reset), (1, 0));
        assert_eq!(count_ambiguous_intents(&db)?, 1);
        assert_eq!(
            reconcile_ambiguous_intent(&db, intent.intent_id, true, 1_300)?,
            StepIntentPhase::Committed
        );
        assert_eq!(count_ambiguous_intents(&db)?, 0);

        // ExternalOnly gate survives unrelated Git HEAD commit; RepoScoped does not.
        let ext_gate = GatePreconditionRecord {
            gate_id: [0x31; 16],
            dep_class: GateDepClass::ExternalOnly,
            step_input_digest: [0x41; 32],
            route_digest: Some([0x51; 32]),
            profile_policy_epoch: 3,
            head_oid: None,
            expires_ns: 1_000 + EXTERNAL_GATE_MAX_TTL_NS,
        };
        record_gate_precondition(&db, &ext_gate, 1_000)?;
        assert!(
            verify_gate_precondition(
                &db,
                ext_gate.gate_id,
                &[0x41; 32],
                Some(&[0x51; 32]),
                3,
                Some(&[0xff; 20]),
                2_000,
            )
            .is_ok()
        );

        let repo_gate = GatePreconditionRecord {
            gate_id: [0x32; 16],
            dep_class: GateDepClass::RepoScoped,
            head_oid: Some(vec![0xaa; 20]),
            ..ext_gate
        };
        record_gate_precondition(&db, &repo_gate, 1_000)?;
        assert!(matches!(
            verify_gate_precondition(
                &db,
                repo_gate.gate_id,
                &[0x41; 32],
                Some(&[0x51; 32]),
                3,
                Some(&[0xbb; 20]),
                2_000,
            ),
            Err(BotError::PolicyDenied(_))
        ));

        // Coalesce missed runs, hop cap, daily spend limit, and frozen audit ext_jcs.
        assert_eq!(
            coalesce_missed_runs(MissedSchedulePolicy::CoalesceToOne, 5),
            1
        );
        assert!(check_mention_hop_cap(MAX_MENTION_HOP_DEPTH).is_ok());
        assert!(matches!(
            check_mention_hop_cap(MAX_MENTION_HOP_DEPTH + 1),
            Err(BotError::RateLimited(_))
        ));
        assert_eq!(charge_daily_spend(&db, 20_261_228, 700, 1_000)?, 700);
        assert!(matches!(
            charge_daily_spend(&db, 20_261_228, 400, 1_000),
            Err(BotError::RateLimited(_))
        ));

        let audit = AuditStore::open_in_memory(srx_kernel::BreakerConfig::default())?;
        emit_bot_audit(
            &audit,
            AuditCategory::TaskLifecycle,
            "srx_routine_v1",
            "srx-bots",
            &serde_json::json!({"op":"resume"}),
            &serde_json::json!({"profile":"client-a","phase":"Committed"}),
            2_500,
        )?;
        assert_eq!(audit.recent_events(5, None)?.len(), 1);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn routine_hardening_guards_cas_gates_spend_and_audit() -> Result<(), Box<dyn std::error::Error>>
    {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir =
            std::env::temp_dir().join(format!("srx-routine-harden-{}-{nanos}", std::process::id()));
        let cas_dir = dir.join("cas");
        let db = BotStateStore::open(&dir.join("srx-bots.db"))?;
        let payload = vec![0x55u8; CAS_OFFLOAD_THRESHOLD_BYTES + 64];
        let payload_ref: [u8; 32] = *blake3::hash(&payload).as_bytes();
        let subkey = [0x61u8; 32];

        // All-zero CAS subkey rejected on write and read.
        assert!(
            begin_step_intent(
                &db, [1; 16], [1; 32], false, &payload, &cas_dir, &[0; 32], 10
            )
            .is_err()
        );
        assert!(read_cas_payload(&cas_dir, &payload_ref, &[0; 32]).is_err());

        // Write valid CAS blob, tamper with it, and verify subsequent write fails closed.
        let _ = begin_step_intent(
            &db, [2; 16], [2; 32], false, &payload, &cas_dir, &subkey, 20,
        )?;
        let blob_path = cas_blob_path(&cas_dir, &payload_ref);
        fs::write(&blob_path, b"corrupted")?;
        assert!(
            begin_step_intent(
                &db, [3; 16], [3; 32], false, &payload, &cas_dir, &subkey, 30
            )
            .is_err()
        );

        #[cfg(unix)]
        {
            fs::remove_file(&blob_path)?;
            let decoy = dir.join("decoy.enc");
            fs::write(&decoy, b"decoy")?;
            std::os::unix::fs::symlink(&decoy, &blob_path)?;
            assert!(
                begin_step_intent(
                    &db, [4; 16], [4; 32], false, &payload, &cas_dir, &subkey, 40
                )
                .is_err()
            );
        }

        // Gate preconditions reject past expiry, missing RepoScoped head_oid, and excessive RepoScoped TTL.
        let expired_gate = GatePreconditionRecord {
            gate_id: [0x11; 16],
            dep_class: GateDepClass::ExternalOnly,
            step_input_digest: [0x22; 32],
            route_digest: None,
            profile_policy_epoch: 0,
            head_oid: None,
            expires_ns: 100,
        };
        assert!(record_gate_precondition(&db, &expired_gate, 100).is_err());
        let missing_oid_gate = GatePreconditionRecord {
            dep_class: GateDepClass::RepoScoped,
            expires_ns: 10_000,
            ..expired_gate.clone()
        };
        assert!(record_gate_precondition(&db, &missing_oid_gate, 100).is_err());
        let long_repo_gate = GatePreconditionRecord {
            dep_class: GateDepClass::RepoScoped,
            head_oid: Some(vec![0xaa; 20]),
            expires_ns: 100 + REPO_GATE_MAX_TTL_NS + 1,
            ..expired_gate
        };
        assert!(record_gate_precondition(&db, &long_repo_gate, 100).is_err());

        // Daily spend rejects invalid day_utc, limit > i64::MAX, and u64 overflow.
        assert!(charge_daily_spend(&db, 0, 10, 100).is_err());
        assert!(charge_daily_spend(&db, -1, 10, 100).is_err());
        assert!(charge_daily_spend(&db, 20_261_228, 10, u64::MAX).is_err());
        assert!(matches!(
            charge_daily_spend(&db, 20_261_228, u64::MAX, i64::MAX as u64),
            Err(BotError::RateLimited(_))
        ));

        // Audit rejects control/BiDi actors and scrubs BiDi-split secrets in payload & ext.
        let audit = AuditStore::open_in_memory(srx_kernel::BreakerConfig::default())?;
        assert!(
            emit_bot_audit(
                &audit,
                AuditCategory::TaskLifecycle,
                "srx_routine_v1",
                "bad\u{202E}actor",
                &serde_json::json!({}),
                &serde_json::json!({}),
                500,
            )
            .is_err()
        );
        let secret = format!("{}ghp_\u{200B}1234567890abcdefghijklmnop", "tok=");
        emit_bot_audit(
            &audit,
            AuditCategory::TaskLifecycle,
            "srx_routine_v1",
            "srx-bots",
            &serde_json::json!({ "note": secret }),
            &serde_json::json!({ "detail": secret }),
            600,
        )?;
        let recent = audit.recent_events(1, None)?;
        assert!(!recent[0].payload_jcs.contains("1234567890abcdefghijklmnop"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn upsert_claim_lease_and_release_step_intent() -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-claim-{}-{nanos}", std::process::id()));
        let cas_dir = dir.join("cas");
        let db = BotStateStore::open(&dir.join("srx-bots.db"))?;
        let subkey = [0x61u8; 32];
        let idem = [0x7au8; 32];
        let lease_ns = 120_000_000_000i64;

        // First upsert creates the Pending row; a second upsert of the same key does not.
        let (first, created_first) =
            upsert_pending_step_intent(&db, idem, b"body", &cas_dir, &subkey, 1_000)?;
        assert!(created_first);
        assert_eq!(first.phase, StepIntentPhase::Pending);
        let (again, created_again) =
            upsert_pending_step_intent(&db, idem, b"body", &cas_dir, &subkey, 1_050)?;
        assert!(!created_again);
        assert_eq!(again.intent_id, first.intent_id);

        // One drain wins the claim; a concurrent drain inside the lease loses it.
        assert!(claim_step_intent_for_dispatch(
            &db,
            first.intent_id,
            2_000,
            lease_ns
        )?);
        assert!(!claim_step_intent_for_dispatch(
            &db,
            first.intent_id,
            2_050,
            lease_ns
        )?);

        // A failed dispatch releases the claim, so the next drain retries at once.
        release_step_intent(&db, first.intent_id, 2_000)?;
        assert!(claim_step_intent_for_dispatch(
            &db,
            first.intent_id,
            2_200,
            lease_ns
        )?);

        // A live claim inside the lease is not reclaimed; a stale one is taken over.
        assert!(!claim_step_intent_for_dispatch(
            &db,
            first.intent_id,
            2_300,
            lease_ns
        )?);
        let stale_now = 2_200 + lease_ns + 1;
        assert!(claim_step_intent_for_dispatch(
            &db,
            first.intent_id,
            stale_now,
            lease_ns
        )?);

        // A committed intent is never reclaimed by a later drain.
        mark_step_committed(&db, first.intent_id, stale_now + 10)?;
        assert!(!claim_step_intent_for_dispatch(
            &db,
            first.intent_id,
            stale_now + lease_ns + 100,
            lease_ns,
        )?);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn upsert_offloads_large_body_once_and_recovers_a_missing_blob()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir =
            std::env::temp_dir().join(format!("srx-upsert-cas-{}-{nanos}", std::process::id()));
        let cas_dir = dir.join("cas");
        let db = BotStateStore::open(&dir.join("srx-bots.db"))?;
        let subkey = [0x62u8; 32];
        let idem = [0x7bu8; 32];
        let body = vec![0x5au8; CAS_OFFLOAD_THRESHOLD_BYTES + 4096];

        // First upsert creates the row and seals the blob; a second one reuses the stored row id.
        let (first, created) =
            upsert_pending_step_intent(&db, idem, &body, &cas_dir, &subkey, 1_000)?;
        assert!(created);
        let (again, created_again) =
            upsert_pending_step_intent(&db, idem, &body, &cas_dir, &subkey, 1_050)?;
        assert!(!created_again);
        assert_eq!(again.intent_id, first.intent_id);
        assert_eq!(
            read_cas_payload(&cas_dir, &again.payload_ref, &subkey)?,
            body
        );

        // Delete the blob to model a crash between the insert and the seal, then upsert again. The
        // row is kept and the blob is re-sealed under the stored row id, so the read succeeds.
        fs::remove_file(cas_blob_path(&cas_dir, &first.payload_ref))?;
        let (recovered, created_r) =
            upsert_pending_step_intent(&db, idem, &body, &cas_dir, &subkey, 1_100)?;
        assert!(!created_r);
        assert_eq!(recovered.intent_id, first.intent_id);
        assert_eq!(
            read_cas_payload(&cas_dir, &recovered.payload_ref, &subkey)?,
            body
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn claims_have_one_winner_and_release_only_their_own() -> Result<(), Box<dyn std::error::Error>>
    {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-race-{}-{nanos}", std::process::id()));
        let path = dir.join("srx-bots.db");
        let db = BotStateStore::open(&path)?;
        let (intent, _) =
            upsert_pending_step_intent(&db, [0x7bu8; 32], b"body", &dir, &[0x61u8; 32], 1_000)?;

        let gate = std::sync::Barrier::new(8);
        let winners: usize = std::thread::scope(|s| {
            let claims: Vec<_> = (0..8i64)
                .map(|i| {
                    let (gate, path) = (&gate, &path);
                    s.spawn(move || {
                        let own = BotStateStore::open(path);
                        gate.wait();
                        own.and_then(|own| {
                            claim_step_intent_for_dispatch(&own, intent.intent_id, 2_000 + i, 500)
                        })
                    })
                })
                .collect();
            claims
                .into_iter()
                .map(|h| matches!(h.join(), Ok(Ok(true))))
                .filter(|won| *won)
                .count()
        });
        assert_eq!(winners, 1);

        // A second drain takes over the expired claim. The late release of the first drain must
        // not free the claim of the second drain.
        assert!(claim_step_intent_for_dispatch(
            &db,
            intent.intent_id,
            9_000,
            500
        )?);
        release_step_intent(&db, intent.intent_id, 2_000)?;
        assert!(!claim_step_intent_for_dispatch(
            &db,
            intent.intent_id,
            9_100,
            500
        )?);
        release_step_intent(&db, intent.intent_id, 9_000)?;
        assert!(claim_step_intent_for_dispatch(
            &db,
            intent.intent_id,
            9_200,
            500
        )?);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
