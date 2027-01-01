//! Deterministic `ReplayTapeV2` with canonical env, prefix stub replay, and tamper checks (`ADR-0038`).

use crate::VerifyError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_kernel::WorkspaceTrustDecision;
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    ReplayExecMode, ShadowOutboxEntry, ShadowOutboxState, TrustRank, is_invisible_or_control,
};
use std::collections::BTreeMap;
use std::time::Instant;

/// Domain-separated magic header for `ReplayTapeV2` artifacts (`ADR-0038`).
pub const REPLAY_TAPE_V2_MAGIC: &[u8] = b"srx.verify.replay/v2\0";
/// Content-addressed verification cache prefix paired with `ReplayTapeV2` (`ADR-0038`).
pub const VERIFY_CACHE_V2_PREFIX: &str = "verify_cache/v2";
/// Schema version for [`ReplayTapeV2`].
pub const REPLAY_TAPE_V2_SCHEMA_VERSION: u32 = 2;
/// Maximum number of turns permitted inside one [`ReplayTapeV2`].
pub const MAX_REPLAY_V2_TURNS: usize = 256;
/// Maximum stdout or stderr byte length per turn.
pub const MAX_REPLAY_V2_OUTPUT_BYTES: usize = 256 * 1024;
/// Maximum number of pre-injection `shadow_outbox` entries accepted inside one [`ReplayTapeV2`].
pub const MAX_SHADOW_OUTBOX_ENTRIES: usize = 512;
/// Default deterministic `TZ` value for canonical replay environments.
pub const CANONICAL_TZ: &str = "UTC";
/// Default deterministic `LC_ALL` value for canonical replay environments.
pub const CANONICAL_LC_ALL: &str = "C.UTF-8";

const MAX_TAPE_ID_BYTES: usize = 256;
const MAX_OUTBOX_TOOL_NAME_BYTES: usize = 256;
const MAX_CRYPTO_SHRED_KEY_ID_BYTES: usize = 128;
const MAX_ENV_ENTRIES: usize = 32;
const MAX_ENV_KEY_BYTES: usize = 128;
const MAX_ENV_VALUE_BYTES: usize = 4_096;
const CANARY_REDACTION_TOKEN: &str = "[REDACTED:CANARY]";

const fn default_source_trust_rank() -> TrustRank {
    TrustRank::RepoUnverified
}

/// Validates pre-injection `shadow_outbox` records under fail-closed airgap and receipt rules.
pub fn validate_shadow_outbox_entries(
    shadow_outbox: &[ShadowOutboxEntry],
    airgap_local: bool,
) -> Result<(), VerifyError> {
    if shadow_outbox.len() > MAX_SHADOW_OUTBOX_ENTRIES {
        return Err(VerifyError::InvalidInput(format!(
            "shadow_outbox count {} exceeds {MAX_SHADOW_OUTBOX_ENTRIES}",
            shadow_outbox.len()
        )));
    }
    let matcher = LinearSecretMatcher::default();
    for entry in shadow_outbox {
        if entry.outbox_id == [0u8; 16] {
            return Err(VerifyError::InvalidInput(
                "shadow_outbox outbox_id must not be all-zero".to_owned(),
            ));
        }
        if entry.session_id == [0u8; 16] {
            return Err(VerifyError::InvalidInput(
                "shadow_outbox session_id must not be all-zero".to_owned(),
            ));
        }
        if entry.tool_name.trim().is_empty()
            || entry.tool_name.len() > MAX_OUTBOX_TOOL_NAME_BYTES
            || entry.tool_name.chars().any(is_invisible_or_control)
        {
            return Err(VerifyError::InvalidInput(
                "shadow_outbox tool_name invalid (empty, oversize, or control char)".to_owned(),
            ));
        }
        if matches!(
            matcher.scan(entry.tool_name.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(VerifyError::SandboxViolation(
                "shadow_outbox tool_name contains secret material".to_owned(),
            ));
        }
        if !entry.mcp_read_only_hint_ignored {
            return Err(VerifyError::PolicyDenied(
                "shadow_outbox entry must ignore mcp readOnlyHint".to_owned(),
            ));
        }
        if matches!(
            entry.state,
            ShadowOutboxState::Promoted | ShadowOutboxState::Promoting
        ) {
            if airgap_local {
                return Err(VerifyError::PolicyDenied(
                    "promoted shadow_outbox entry forbidden under AirgapLocal".to_owned(),
                ));
            }
            if entry.approval_receipt_id.is_none() {
                return Err(VerifyError::PolicyDenied(
                    "promoted shadow_outbox entry requires approval_receipt_id".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_crypto_shred_key_id(key_id: Option<&str>) -> Result<(), VerifyError> {
    if let Some(raw) = key_id {
        validate_safe_text(raw, "crypto_shred_key_id", MAX_CRYPTO_SHRED_KEY_ID_BYTES)?;
        let matcher = LinearSecretMatcher::default();
        if matches!(
            matcher.scan(raw.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(VerifyError::SandboxViolation(
                "replay v2 crypto_shred_key_id contains secret material".to_owned(),
            ));
        }
    }
    Ok(())
}

const fn trust_rank_byte(rank: TrustRank) -> u8 {
    match rank {
        TrustRank::UntrustedExternal => 0,
        TrustRank::RepoUnverified => 1,
        TrustRank::ToolOutput => 2,
        TrustRank::VerifiedArtifact => 3,
        TrustRank::OperatorSigned => 4,
    }
}

const fn workspace_trust_byte(trust: WorkspaceTrustDecision) -> u8 {
    match trust {
        WorkspaceTrustDecision::Untrusted => 0,
        WorkspaceTrustDecision::Restricted => 1,
        WorkspaceTrustDecision::Trusted => 2,
    }
}

/// Metadata defining identity, fork boundary, and canonical environment for a [`ReplayTapeV2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTapeV2Meta {
    pub tape_id: String,
    pub session_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub fork_turn_seq: u64,
    pub canonical_env: BTreeMap<String, String>,
    pub airgap_only: bool,
    pub shadow_outbox: Vec<ShadowOutboxEntry>,
    pub source_trust_rank: TrustRank,
    pub workspace_trust: WorkspaceTrustDecision,
    pub parent_turn_id: Option<[u8; 16]>,
    pub crypto_shred_key_id: Option<String>,
}

/// Unredacted turn input supplied during [`record_replay_tape_v2`] or live append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTurnV2Input {
    pub turn_seq: u64,
    pub parent_turn_seq: Option<u64>,
    pub exec_mode: ReplayExecMode,
    pub worktree_oid: [u8; 32],
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

/// Redacted immutable turn persisted inside a [`ReplayTapeV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayTurnV2 {
    pub turn_seq: u64,
    pub parent_turn_seq: Option<u64>,
    pub exec_mode: ReplayExecMode,
    pub worktree_oid: [u8; 32],
    pub exit_code: i32,
    pub stdout_redacted: String,
    pub stderr_redacted: String,
    pub normalized_output_sha256: [u8; 32],
    pub duration_ms: u64,
}

/// Tamper-evident `ReplayTapeV2` separating `StubReplayed` prefix turns (`0..=k`) from
/// normalized `ReExecutedLive` steps (`> k`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayTapeV2 {
    pub magic: Vec<u8>,
    pub schema_version: u32,
    pub cache_prefix: String,
    pub tape_id: String,
    pub session_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub fork_turn_seq: u64,
    pub canonical_env: BTreeMap<String, String>,
    pub env_canon_sha256: [u8; 32],
    pub airgap_only: bool,
    #[serde(default)]
    pub shadow_outbox: Vec<ShadowOutboxEntry>,
    #[serde(default = "default_source_trust_rank")]
    pub source_trust_rank: TrustRank,
    #[serde(default)]
    pub workspace_trust: WorkspaceTrustDecision,
    #[serde(default)]
    pub parent_turn_id: Option<[u8; 16]>,
    #[serde(default)]
    pub crypto_shred_key_id: Option<String>,
    pub turns: Vec<ReplayTurnV2>,
    pub tape_sha256: [u8; 32],
}

/// Outcome returned by [`replay_tape_v2_offline`] and [`verify_replay_tape_v2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayV2Outcome {
    pub stub_replayed_seqs: Vec<u64>,
    pub re_executed_live_seqs: Vec<u64>,
    pub reproduced_worktree_oids: Vec<[u8; 32]>,
    pub reproduced_exit_codes: Vec<i32>,
    pub normalized_digests: Vec<[u8; 32]>,
    pub cache_keys: Vec<String>,
    #[serde(default)]
    pub trapped_outbox_count: usize,
    pub live_upstream_calls: u32,
    pub canary_matches: u32,
    pub elapsed_ms: u64,
}

fn validate_safe_text(value: &str, label: &str, max_bytes: usize) -> Result<(), VerifyError> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > max_bytes
        || value.chars().any(is_invisible_or_control)
    {
        return Err(VerifyError::InvalidInput(format!(
            "replay v2 {label} invalid (empty, untrimmed, oversize, or control char)"
        )));
    }
    Ok(())
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn hex_lower_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Builds a canonical deterministic environment map for `ReplayTapeV2` execution.
pub fn build_canonical_replay_env(
    source_date_epoch: u64,
    python_hash_seed: u64,
    isolated_tmp_dir: Option<&str>,
) -> Result<BTreeMap<String, String>, VerifyError> {
    let mut env = BTreeMap::new();
    env.insert(
        "SOURCE_DATE_EPOCH".to_owned(),
        source_date_epoch.to_string(),
    );
    env.insert("TZ".to_owned(), CANONICAL_TZ.to_owned());
    env.insert("LC_ALL".to_owned(), CANONICAL_LC_ALL.to_owned());
    env.insert("PYTHONHASHSEED".to_owned(), python_hash_seed.to_string());
    if let Some(tmp_dir) = isolated_tmp_dir {
        validate_safe_text(tmp_dir, "TMPDIR", MAX_ENV_VALUE_BYTES)?;
        env.insert("TMPDIR".to_owned(), tmp_dir.to_owned());
    }
    Ok(env)
}

/// Validates that a replay environment holds all required deterministic keys and safe values.
pub fn validate_canonical_replay_env(env: &BTreeMap<String, String>) -> Result<(), VerifyError> {
    if env.len() > MAX_ENV_ENTRIES {
        return Err(VerifyError::InvalidInput(format!(
            "canonical env entry count {} exceeds {MAX_ENV_ENTRIES}",
            env.len()
        )));
    }
    for (k, v) in env {
        validate_safe_text(k, "env key", MAX_ENV_KEY_BYTES)?;
        validate_safe_text(v, "env value", MAX_ENV_VALUE_BYTES)?;
    }
    let sde = env.get("SOURCE_DATE_EPOCH").ok_or_else(|| {
        VerifyError::InvalidInput("canonical env missing SOURCE_DATE_EPOCH".to_owned())
    })?;
    if sde.parse::<u64>().is_err() {
        return Err(VerifyError::InvalidInput(
            "SOURCE_DATE_EPOCH must be an unsigned integer".to_owned(),
        ));
    }
    match env.get("TZ").map(String::as_str) {
        Some(CANONICAL_TZ) => {}
        _ => {
            return Err(VerifyError::InvalidInput(
                "canonical env TZ must equal UTC".to_owned(),
            ));
        }
    }
    match env.get("LC_ALL").map(String::as_str) {
        Some(CANONICAL_LC_ALL) => {}
        _ => {
            return Err(VerifyError::InvalidInput(
                "canonical env LC_ALL must equal C.UTF-8".to_owned(),
            ));
        }
    }
    let py_seed = env.get("PYTHONHASHSEED").ok_or_else(|| {
        VerifyError::InvalidInput("canonical env missing PYTHONHASHSEED".to_owned())
    })?;
    if py_seed.parse::<u64>().is_err() {
        return Err(VerifyError::InvalidInput(
            "PYTHONHASHSEED must be an unsigned integer".to_owned(),
        ));
    }
    Ok(())
}

/// Computes the domain-separated SHA-256 digest of a sorted canonical replay environment.
pub fn compute_env_canon_sha256(env: &BTreeMap<String, String>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REPLAY_TAPE_V2_MAGIC);
    hasher.update(b"env\0");
    hasher.update((env.len() as u32).to_be_bytes());
    for (k, v) in env {
        hasher.update((k.len() as u32).to_be_bytes());
        hasher.update(k.as_bytes());
        hasher.update((v.len() as u32).to_be_bytes());
        hasher.update(v.as_bytes());
    }
    hasher.finalize().into()
}

/// Normalizes line endings, trailing whitespace, and optional isolated `TMPDIR` paths.
pub fn normalize_live_output(raw: &str, tmp_dir: Option<&str>) -> String {
    let lf = raw.replace("\r\n", "\n").replace('\r', "\n");
    let replaced = match tmp_dir.filter(|d| !d.is_empty()) {
        Some(dir) => lf.replace(dir, "<TMPDIR>"),
        None => lf,
    };
    let lines: Vec<&str> = replaced.lines().map(str::trim_end).collect();
    let mut out = lines.join("\n");
    if replaced.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Computes the normalized SHA-256 digest of redacted stdout and stderr streams.
pub fn compute_normalized_output_sha256(
    stdout_redacted: &str,
    stderr_redacted: &str,
    tmp_dir: Option<&str>,
) -> [u8; 32] {
    let norm_out = normalize_live_output(stdout_redacted, tmp_dir);
    let norm_err = normalize_live_output(stderr_redacted, tmp_dir);
    let mut hasher = Sha256::new();
    hasher.update(REPLAY_TAPE_V2_MAGIC);
    hasher.update(b"turn_output\0");
    hasher.update((norm_out.len() as u32).to_be_bytes());
    hasher.update(norm_out.as_bytes());
    hasher.update((norm_err.len() as u32).to_be_bytes());
    hasher.update(norm_err.as_bytes());
    hasher.finalize().into()
}

/// Builds a content-addressed `verify_cache/v2` lookup key for one tape turn.
pub fn verify_cache_v2_key(
    tape_sha256: [u8; 32],
    env_canon_sha256: [u8; 32],
    worktree_oid: [u8; 32],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(VERIFY_CACHE_V2_PREFIX.as_bytes());
    hasher.update(b"\0");
    hasher.update(tape_sha256);
    hasher.update(env_canon_sha256);
    hasher.update(worktree_oid);
    let digest: [u8; 32] = hasher.finalize().into();
    format!("{VERIFY_CACHE_V2_PREFIX}/{}", hex_lower_32(&digest))
}

fn redact_text_and_canaries(input: &str, matcher: &dyn SecretMatcher, canaries: &[&str]) -> String {
    let (mut scrubbed, _) = matcher.redact(input);
    for canary in canaries {
        if !canary.is_empty() {
            scrubbed = scrubbed.replace(canary, CANARY_REDACTION_TOKEN);
        }
    }
    scrubbed
}

fn build_redacted_turn(
    raw: &RawTurnV2Input,
    matcher: &dyn SecretMatcher,
    tmp_dir: Option<&str>,
    planted_canaries: &[&str],
) -> Result<ReplayTurnV2, VerifyError> {
    if raw.stdout.len() > MAX_REPLAY_V2_OUTPUT_BYTES
        || raw.stderr.len() > MAX_REPLAY_V2_OUTPUT_BYTES
    {
        return Err(VerifyError::InvalidInput(format!(
            "replay v2 turn {} output exceeds {MAX_REPLAY_V2_OUTPUT_BYTES} bytes",
            raw.turn_seq
        )));
    }
    let stdout_redacted = redact_text_and_canaries(&raw.stdout, matcher, planted_canaries);
    let stderr_redacted = redact_text_and_canaries(&raw.stderr, matcher, planted_canaries);
    let normalized_output_sha256 =
        compute_normalized_output_sha256(&stdout_redacted, &stderr_redacted, tmp_dir);
    Ok(ReplayTurnV2 {
        turn_seq: raw.turn_seq,
        parent_turn_seq: raw.parent_turn_seq,
        exec_mode: raw.exec_mode,
        worktree_oid: raw.worktree_oid,
        exit_code: raw.exit_code,
        stdout_redacted,
        stderr_redacted,
        normalized_output_sha256,
        duration_ms: raw.duration_ms,
    })
}

fn validate_turns_structure(turns: &[ReplayTurnV2], fork_turn_seq: u64) -> Result<(), VerifyError> {
    if turns.is_empty() || turns.len() > MAX_REPLAY_V2_TURNS {
        return Err(VerifyError::InvalidInput(format!(
            "replay v2 turn count {} out of bounds (1..={MAX_REPLAY_V2_TURNS})",
            turns.len()
        )));
    }
    if fork_turn_seq >= turns.len() as u64 {
        return Err(VerifyError::InvalidInput(format!(
            "fork_turn_seq {fork_turn_seq} out of bounds for {} turns",
            turns.len()
        )));
    }
    for (idx, turn) in turns.iter().enumerate() {
        let expected_seq = idx as u64;
        if turn.turn_seq != expected_seq {
            return Err(VerifyError::InvalidInput(format!(
                "expected turn_seq {expected_seq}, got {}",
                turn.turn_seq
            )));
        }
        let expected_parent = idx.checked_sub(1).map(|p| p as u64);
        if turn.parent_turn_seq != expected_parent {
            return Err(VerifyError::InvalidInput(format!(
                "turn {expected_seq} parent mismatch: expected {expected_parent:?}, got {:?}",
                turn.parent_turn_seq
            )));
        }
        let expected_mode = if expected_seq <= fork_turn_seq {
            ReplayExecMode::StubReplayed
        } else {
            ReplayExecMode::ReExecutedLive
        };
        if turn.exec_mode != expected_mode {
            return Err(VerifyError::InvalidInput(format!(
                "turn {expected_seq} exec_mode mismatch: expected {:?}, got {:?}",
                expected_mode, turn.exec_mode
            )));
        }
        if turn.stdout_redacted.len() > MAX_REPLAY_V2_OUTPUT_BYTES
            || turn.stderr_redacted.len() > MAX_REPLAY_V2_OUTPUT_BYTES
        {
            return Err(VerifyError::InvalidInput(format!(
                "replay v2 turn {expected_seq} output exceeds {MAX_REPLAY_V2_OUTPUT_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

impl ReplayTapeV2 {
    /// Computes the canonical SHA-256 digest covering header, environment, and all turns.
    pub fn compute_sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(REPLAY_TAPE_V2_MAGIC);
        hasher.update(self.schema_version.to_be_bytes());
        hasher.update((self.cache_prefix.len() as u32).to_be_bytes());
        hasher.update(self.cache_prefix.as_bytes());
        hasher.update((self.tape_id.len() as u32).to_be_bytes());
        hasher.update(self.tape_id.as_bytes());
        hasher.update(self.session_id);
        hasher.update(self.branch_id);
        hasher.update(self.fork_turn_seq.to_be_bytes());
        hasher.update(self.env_canon_sha256);
        hasher.update([u8::from(self.airgap_only)]);
        hasher.update([trust_rank_byte(self.source_trust_rank)]);
        hasher.update([workspace_trust_byte(self.workspace_trust)]);
        match self.parent_turn_id {
            Some(pid) => {
                hasher.update([1u8]);
                hasher.update(pid);
            }
            None => hasher.update([0u8]),
        }
        match self.crypto_shred_key_id.as_deref() {
            Some(kid) => {
                hasher.update([1u8]);
                hasher.update((kid.len() as u32).to_be_bytes());
                hasher.update(kid.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update((self.shadow_outbox.len() as u32).to_be_bytes());
        for entry in &self.shadow_outbox {
            hasher.update(entry.outbox_id);
            hasher.update(entry.session_id);
            hasher.update(entry.branch_id);
            hasher.update(entry.idempotency_key);
            hasher.update((entry.tool_name.len() as u32).to_be_bytes());
            hasher.update(entry.tool_name.as_bytes());
            hasher.update([u8::from(entry.mcp_read_only_hint_ignored)]);
            hasher.update(entry.payload_cas_digest);
            hasher.update(entry.payload_blake3);
            let state = entry.state.as_str();
            hasher.update((state.len() as u32).to_be_bytes());
            hasher.update(state.as_bytes());
            match entry.approval_receipt_id {
                Some(aid) => {
                    hasher.update([1u8]);
                    hasher.update(aid);
                }
                None => hasher.update([0u8]),
            }
            hasher.update(entry.created_ns.to_be_bytes());
            hasher.update(entry.updated_ns.to_be_bytes());
        }
        hasher.update((self.turns.len() as u32).to_be_bytes());
        for turn in &self.turns {
            hasher.update(turn.turn_seq.to_be_bytes());
            match turn.parent_turn_seq {
                Some(parent) => {
                    hasher.update([1u8]);
                    hasher.update(parent.to_be_bytes());
                }
                None => hasher.update([0u8]),
            }
            let mode = turn.exec_mode.as_str();
            hasher.update((mode.len() as u32).to_be_bytes());
            hasher.update(mode.as_bytes());
            hasher.update(turn.worktree_oid);
            hasher.update(turn.exit_code.to_be_bytes());
            hasher.update((turn.stdout_redacted.len() as u32).to_be_bytes());
            hasher.update(turn.stdout_redacted.as_bytes());
            hasher.update((turn.stderr_redacted.len() as u32).to_be_bytes());
            hasher.update(turn.stderr_redacted.as_bytes());
            hasher.update(turn.normalized_output_sha256);
            hasher.update(turn.duration_ms.to_be_bytes());
        }
        hasher.finalize().into()
    }

    /// Validates magic, cache prefix, canonical env digest, turn invariants, and SHA-256 integrity.
    pub fn verify_integrity(&self) -> Result<(), VerifyError> {
        if self.magic.as_slice() != REPLAY_TAPE_V2_MAGIC {
            return Err(VerifyError::InvalidInput(
                "invalid ReplayTapeV2 magic header".to_owned(),
            ));
        }
        if self.schema_version != REPLAY_TAPE_V2_SCHEMA_VERSION {
            return Err(VerifyError::InvalidInput(format!(
                "unsupported ReplayTapeV2 schema_version {}",
                self.schema_version
            )));
        }
        if self.cache_prefix != VERIFY_CACHE_V2_PREFIX {
            return Err(VerifyError::InvalidInput(format!(
                "invalid ReplayTapeV2 cache_prefix {:?}",
                self.cache_prefix
            )));
        }
        validate_safe_text(&self.tape_id, "tape_id", MAX_TAPE_ID_BYTES)?;
        validate_canonical_replay_env(&self.canonical_env)?;
        validate_crypto_shred_key_id(self.crypto_shred_key_id.as_deref())?;
        validate_shadow_outbox_entries(&self.shadow_outbox, self.airgap_only)?;
        let expected_env_digest = compute_env_canon_sha256(&self.canonical_env);
        if !constant_time_eq_32(&expected_env_digest, &self.env_canon_sha256) {
            return Err(VerifyError::InvalidInput(
                "replay v2 env_canon_sha256 mismatch (tampering detected)".to_owned(),
            ));
        }
        validate_turns_structure(&self.turns, self.fork_turn_seq)?;
        let tmp_dir = self.canonical_env.get("TMPDIR").map(String::as_str);
        for turn in &self.turns {
            let expected_norm = compute_normalized_output_sha256(
                &turn.stdout_redacted,
                &turn.stderr_redacted,
                tmp_dir,
            );
            if !constant_time_eq_32(&expected_norm, &turn.normalized_output_sha256) {
                return Err(VerifyError::InvalidInput(format!(
                    "replay v2 turn {} normalized_output_sha256 mismatch",
                    turn.turn_seq
                )));
            }
        }
        let expected_tape_digest = self.compute_sha256();
        if !constant_time_eq_32(&expected_tape_digest, &self.tape_sha256) {
            return Err(VerifyError::InvalidInput(
                "replay v2 tape_sha256 mismatch (tampering detected)".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns a new [`ReplayTapeV2`] with one normalized `ReExecutedLive` turn appended.
    pub fn append_reexecuted_live(
        &self,
        input: &RawTurnV2Input,
        planted_canaries: &[&str],
    ) -> Result<Self, VerifyError> {
        self.verify_integrity()?;
        if input.exec_mode != ReplayExecMode::ReExecutedLive {
            return Err(VerifyError::InvalidInput(
                "appended post-fork turn must use ReExecutedLive".to_owned(),
            ));
        }
        let next_seq = self.turns.len() as u64;
        if input.turn_seq != next_seq {
            return Err(VerifyError::InvalidInput(format!(
                "expected appended turn_seq {next_seq}, got {}",
                input.turn_seq
            )));
        }
        let expected_parent = next_seq.checked_sub(1);
        if input.parent_turn_seq != expected_parent {
            return Err(VerifyError::InvalidInput(format!(
                "expected appended parent_turn_seq {expected_parent:?}, got {:?}",
                input.parent_turn_seq
            )));
        }
        if self.turns.len() >= MAX_REPLAY_V2_TURNS {
            return Err(VerifyError::InvalidInput(format!(
                "replay v2 turn count exceeds {MAX_REPLAY_V2_TURNS}"
            )));
        }
        let matcher = LinearSecretMatcher::default();
        let tmp_dir = self.canonical_env.get("TMPDIR").map(String::as_str);
        let turn = build_redacted_turn(input, &matcher, tmp_dir, planted_canaries)?;
        let mut turns = self.turns.clone();
        turns.push(turn);
        let mut next = Self {
            magic: self.magic.clone(),
            schema_version: self.schema_version,
            cache_prefix: self.cache_prefix.clone(),
            tape_id: self.tape_id.clone(),
            session_id: self.session_id,
            branch_id: self.branch_id,
            fork_turn_seq: self.fork_turn_seq,
            canonical_env: self.canonical_env.clone(),
            env_canon_sha256: self.env_canon_sha256,
            airgap_only: self.airgap_only,
            shadow_outbox: self.shadow_outbox.clone(),
            source_trust_rank: self.source_trust_rank,
            workspace_trust: self.workspace_trust,
            parent_turn_id: self.parent_turn_id,
            crypto_shred_key_id: self.crypto_shred_key_id.clone(),
            turns,
            tape_sha256: [0u8; 32],
        };
        next.tape_sha256 = next.compute_sha256();
        Ok(next)
    }
}

/// Records a tamper-evident [`ReplayTapeV2`], redacting secrets and normalizing outputs.
pub fn record_replay_tape_v2(
    meta: &ReplayTapeV2Meta,
    turns: &[RawTurnV2Input],
    planted_canaries: &[&str],
) -> Result<ReplayTapeV2, VerifyError> {
    validate_safe_text(&meta.tape_id, "tape_id", MAX_TAPE_ID_BYTES)?;
    validate_canonical_replay_env(&meta.canonical_env)?;
    validate_crypto_shred_key_id(meta.crypto_shred_key_id.as_deref())?;
    validate_shadow_outbox_entries(&meta.shadow_outbox, meta.airgap_only)?;
    let matcher = LinearSecretMatcher::default();
    let tmp_dir = meta.canonical_env.get("TMPDIR").map(String::as_str);
    let mut redacted_turns = Vec::with_capacity(turns.len());
    for raw in turns {
        redacted_turns.push(build_redacted_turn(
            raw,
            &matcher,
            tmp_dir,
            planted_canaries,
        )?);
    }
    validate_turns_structure(&redacted_turns, meta.fork_turn_seq)?;
    let env_canon_sha256 = compute_env_canon_sha256(&meta.canonical_env);
    let mut tape = ReplayTapeV2 {
        magic: REPLAY_TAPE_V2_MAGIC.to_vec(),
        schema_version: REPLAY_TAPE_V2_SCHEMA_VERSION,
        cache_prefix: VERIFY_CACHE_V2_PREFIX.to_owned(),
        tape_id: meta.tape_id.clone(),
        session_id: meta.session_id,
        branch_id: meta.branch_id,
        fork_turn_seq: meta.fork_turn_seq,
        canonical_env: meta.canonical_env.clone(),
        env_canon_sha256,
        airgap_only: meta.airgap_only,
        shadow_outbox: meta.shadow_outbox.clone(),
        source_trust_rank: meta.source_trust_rank,
        workspace_trust: meta.workspace_trust,
        parent_turn_id: meta.parent_turn_id,
        crypto_shred_key_id: meta.crypto_shred_key_id.clone(),
        turns: redacted_turns,
        tape_sha256: [0u8; 32],
    };
    tape.tape_sha256 = tape.compute_sha256();
    Ok(tape)
}

/// Forks a verified [`ReplayTapeV2`] at `fork_at_seq`, labeling prefix `0..=fork_at_seq`
/// as `StubReplayed` for offline `/branch` replay (`FRT-CUJ-1`).
pub fn fork_replay_tape_v2(
    parent: &ReplayTapeV2,
    new_branch_id: [u8; 16],
    fork_at_seq: u64,
) -> Result<ReplayTapeV2, VerifyError> {
    parent.verify_integrity()?;
    if fork_at_seq >= parent.turns.len() as u64 {
        return Err(VerifyError::InvalidInput(format!(
            "fork_at_seq {fork_at_seq} out of bounds for {} turns",
            parent.turns.len()
        )));
    }
    let end = (fork_at_seq + 1) as usize;
    let mut prefix: Vec<ReplayTurnV2> = parent.turns[..end].to_vec();
    for turn in &mut prefix {
        turn.exec_mode = ReplayExecMode::StubReplayed;
    }
    let mut forked = ReplayTapeV2 {
        magic: REPLAY_TAPE_V2_MAGIC.to_vec(),
        schema_version: REPLAY_TAPE_V2_SCHEMA_VERSION,
        cache_prefix: VERIFY_CACHE_V2_PREFIX.to_owned(),
        tape_id: parent.tape_id.clone(),
        session_id: parent.session_id,
        branch_id: new_branch_id,
        fork_turn_seq: fork_at_seq,
        canonical_env: parent.canonical_env.clone(),
        env_canon_sha256: parent.env_canon_sha256,
        airgap_only: parent.airgap_only,
        shadow_outbox: parent.shadow_outbox.clone(),
        source_trust_rank: parent.source_trust_rank,
        workspace_trust: parent.workspace_trust,
        parent_turn_id: parent.parent_turn_id,
        crypto_shred_key_id: parent.crypto_shred_key_id.clone(),
        turns: prefix,
        tape_sha256: [0u8; 32],
    };
    forked.tape_sha256 = forked.compute_sha256();
    Ok(forked)
}

/// Verifies a canonical [`ReplayTapeV2`] offline without planted canary lists.
pub fn verify_replay_tape_v2(
    tape: &ReplayTapeV2,
    airgap_local: bool,
) -> Result<ReplayV2Outcome, VerifyError> {
    replay_tape_v2_offline(tape, airgap_local, &[])
}

/// Replays a [`ReplayTapeV2`] offline with zero upstream calls and canary-leak detection.
pub fn replay_tape_v2_offline(
    tape: &ReplayTapeV2,
    airgap_local: bool,
    planted_canaries: &[&str],
) -> Result<ReplayV2Outcome, VerifyError> {
    let start = Instant::now();
    tape.verify_integrity()?;
    validate_shadow_outbox_entries(&tape.shadow_outbox, airgap_local)?;
    if airgap_local && !tape.airgap_only {
        return Err(VerifyError::PolicyDenied(
            "non-airgap ReplayTapeV2 forbidden under AirgapLocal".to_owned(),
        ));
    }

    let matcher = LinearSecretMatcher::default();
    let mut stub_replayed_seqs = Vec::new();
    let mut re_executed_live_seqs = Vec::new();
    let mut reproduced_worktree_oids = Vec::with_capacity(tape.turns.len());
    let mut reproduced_exit_codes = Vec::with_capacity(tape.turns.len());
    let mut normalized_digests = Vec::with_capacity(tape.turns.len());
    let mut cache_keys = Vec::with_capacity(tape.turns.len());
    let mut canary_matches = 0u32;

    for turn in &tape.turns {
        for text in [turn.stdout_redacted.as_str(), turn.stderr_redacted.as_str()] {
            if matches!(
                matcher.scan(text.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                canary_matches = canary_matches.saturating_add(1);
            }
            for canary in planted_canaries {
                if !canary.is_empty() && text.contains(canary) {
                    canary_matches = canary_matches.saturating_add(1);
                }
            }
        }
        match turn.exec_mode {
            ReplayExecMode::StubReplayed => stub_replayed_seqs.push(turn.turn_seq),
            ReplayExecMode::ReExecutedLive => re_executed_live_seqs.push(turn.turn_seq),
        }
        reproduced_worktree_oids.push(turn.worktree_oid);
        reproduced_exit_codes.push(turn.exit_code);
        normalized_digests.push(turn.normalized_output_sha256);
        cache_keys.push(verify_cache_v2_key(
            tape.tape_sha256,
            tape.env_canon_sha256,
            turn.worktree_oid,
        ));
    }

    if canary_matches > 0 {
        return Err(VerifyError::SandboxViolation(format!(
            "ReplayTapeV2 leaked {canary_matches} secret or canary match(es)"
        )));
    }

    let trapped_outbox_count = tape
        .shadow_outbox
        .iter()
        .filter(|e| e.state == ShadowOutboxState::Trapped)
        .count();
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ReplayV2Outcome {
        stub_replayed_seqs,
        re_executed_live_seqs,
        reproduced_worktree_oids,
        reproduced_exit_codes,
        normalized_digests,
        cache_keys,
        trapped_outbox_count,
        live_upstream_calls: 0,
        canary_matches: 0,
        elapsed_ms,
    })
}
