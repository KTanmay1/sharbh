//! Causal `trace_id` slicing, ephemeral FPP scrubbing, offline `ReplayTapeV2` reproduction,
//! and Pillar 4 counterfactual shadow-corpus diffing (`RFC-C1`, `design/repro.md`).

use crate::VerifyError;
use crate::replay_tape::{
    CANONICAL_LC_ALL, CANONICAL_TZ, RawTurnV2Input, ReplayTapeV2, ReplayTapeV2Meta,
    build_canonical_replay_env, record_replay_tape_v2, replay_tape_v2_offline,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_policy::{
    LinearSecretMatcher, ScrubStatus, SecretMatcher, verify_declassification_receipt,
};
use srx_proto::{
    ContentDigest, DeclassificationReceipt, DivergencePoint, FidelityBadge, MAX_REPRO_REPEAT_COUNT,
    MAX_REPRO_SLICE_BYTES, MAX_REPRO_SUMMARY_BYTES, MAX_SHADOW_CORPUS_TAPES, ReplayExecMode,
    ReproOutcome, ReproShadowReplayResp, ScrubMode, TrustRank, is_invisible_or_control,
};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical magic tag stored inside sealed [`IncidentBundleV1`] artifacts.
pub const INCIDENT_BUNDLE_V1_MAGIC: &str = "srx.repro.bundle/v1";
/// Maximum number of JSON/NDJSON spans kept in one causal slice.
pub const MAX_CAUSAL_SLICE_SPANS: usize = 512;
const MAX_REPRO_ID_BYTES: usize = 256;
const MAX_SCRUB_DEPTH: usize = 64;
const MAX_NDJSON_SCAN_LINES: usize = 16_384;

/// Ephemeral 256-bit key used for one incident's format-preserving pseudonymization.
///
/// Zeroized in RAM on drop; never persisted to disk or logged.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralFppKey([u8; 32]);

impl EphemeralFppKey {
    /// Generates a fresh 256-bit key from OS randomness (`Uuid::now_v7`).
    pub fn generate() -> Self {
        let mut seed = [0u8; 64];
        for chunk in seed.as_chunks_mut::<16>().0 {
            chunk.copy_from_slice(Uuid::now_v7().as_bytes());
        }
        let key = blake3::derive_key("srx.repro.fpp/v1", &seed);
        seed.zeroize();
        Self(key)
    }

    /// Creates an ephemeral key from caller-supplied bytes (tests / deterministic vectors).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows raw key bytes without cloning.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn derive_tag(&self, domain: &str, value: &str) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        hasher.update(domain.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(value.as_bytes());
        *hasher.finalize().as_bytes()
    }
}

/// Detects forbidden raw binary dump, crash dump, or database snapshot headers.
pub fn detect_raw_dump_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x7fELF") {
        return Some("elf_binary_or_core");
    }
    if bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        return Some("macho_binary_or_core");
    }
    if bytes.starts_with(b"MZ") {
        return Some("pe_binary");
    }
    if bytes.starts_with(b"MDMP") {
        return Some("windows_minidump");
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return Some("sqlite_database_snapshot");
    }
    if bytes.starts_with(b"PGDMP") {
        return Some("postgres_custom_dump");
    }
    None
}

fn lower_hex_slice(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sanitize_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !is_invisible_or_control(c) || c == '\n' || c == '\t')
        .collect()
}

fn looks_like_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn looks_like_email(s: &str) -> bool {
    if let Some((local, domain)) = s.split_once('@') {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && !s.chars().any(char::is_whitespace)
    } else {
        false
    }
}

fn looks_like_ipv4(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        count += 1;
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

fn format_uuid_from_bytes(b: &[u8; 32]) -> String {
    let hex = lower_hex_slice(&b[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Applies secret redaction, invisible/BiDi stripping, and keyed format-preserving
/// pseudonymization to one string value. Returns `(scrubbed, redacted_count)`.
pub fn pseudonymize_value(key: &EphemeralFppKey, raw: &str) -> (String, u32) {
    let cleaned = sanitize_text(raw);
    let matcher = LinearSecretMatcher::default();
    let (redacted, secret_hits) = matcher.redact(&cleaned);
    let mut hits = secret_hits;
    let trimmed = redacted.trim();
    if looks_like_email(trimmed) {
        let tag = key.derive_tag("email", trimmed);
        hits = hits.saturating_add(1);
        return (
            format!("user-{}@example.invalid", lower_hex_slice(&tag[..6])),
            hits,
        );
    }
    if looks_like_uuid(trimmed) {
        let tag = key.derive_tag("uuid", trimmed);
        hits = hits.saturating_add(1);
        return (format_uuid_from_bytes(&tag), hits);
    }
    if looks_like_ipv4(trimmed) {
        let tag = key.derive_tag("ipv4", trimmed);
        hits = hits.saturating_add(1);
        return (
            format!("192.0.2.{}", (tag[0] % 250).saturating_add(1)),
            hits,
        );
    }
    if trimmed.len() >= 20
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && trimmed.bytes().any(|b| b.is_ascii_digit())
        && trimmed.bytes().any(|b| b.is_ascii_alphabetic())
    {
        let tag = key.derive_tag("token", trimmed);
        hits = hits.saturating_add(1);
        return (format!("tok_{}", lower_hex_slice(&tag[..10])), hits);
    }
    (redacted, hits)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s[..end].to_owned()
}

fn scrub_json_value(
    key: &EphemeralFppKey,
    val: &mut Value,
    dropped_fields: &mut u32,
    depth: usize,
) {
    if depth >= MAX_SCRUB_DEPTH {
        *val = Value::String("[TRUNCATED:DEPTH]".to_owned());
        *dropped_fields = dropped_fields.saturating_add(1);
        return;
    }
    match val {
        Value::String(s) => {
            let (scrubbed, hits) = pseudonymize_value(key, s);
            *dropped_fields = dropped_fields.saturating_add(hits);
            *s = scrubbed;
        }
        Value::Array(items) => {
            for item in items {
                scrub_json_value(key, item, dropped_fields, depth + 1);
            }
        }
        Value::Object(map) => {
            let mut keys_to_redact = Vec::new();
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if lower.contains("password")
                    || lower.contains("secret")
                    || lower.contains("authorization")
                    || lower.contains("api_key")
                    || lower.contains("apikey")
                    || lower.contains("token")
                    || lower.contains("cookie")
                    || lower.contains("private_key")
                    || lower.contains("credential")
                    || lower.contains("access_key")
                    || lower.contains("secret_key")
                    || lower.contains("bearer")
                {
                    keys_to_redact.push(k.clone());
                } else {
                    scrub_json_value(key, v, dropped_fields, depth + 1);
                }
            }
            for k in keys_to_redact {
                if let Some(slot) = map.get_mut(&k) {
                    *slot = Value::String("[REDACTED:FPP]".to_owned());
                    *dropped_fields = dropped_fields.saturating_add(1);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Sealed, scrubbed causal incident bundle persisted in `CAS` (`<= 4 KiB` summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentBundleV1 {
    pub magic: String,
    pub trace_id: String,
    pub repo_id: String,
    pub trust_rank: TrustRank,
    pub scrub_mode: ScrubMode,
    pub declassification_receipt_id: Option<[u8; 16]>,
    pub span_count: u32,
    pub distilled_summary: String,
    pub fidelity: FidelityBadge,
    pub tape_blake3: [u8; 32],
    pub env_canon_sha256: [u8; 32],
}

/// Input supplied to [`slice_causal_trace_bundle`].
pub struct SliceTraceInput<'a> {
    pub trace_id: &'a str,
    pub repo_id: &'a str,
    pub session_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub raw_slice_bytes: &'a [u8],
    pub scrub_mode: ScrubMode,
    pub declassification_receipt: Option<&'a DeclassificationReceipt>,
    pub receipt_verifying_key: &'a [u8; 32],
    pub now_ns: i64,
    pub source_date_epoch: u64,
    pub canary_tokens: &'a [&'a str],
    pub expected_exit_code: i32,
    pub worktree_oid: [u8; 32],
}

/// Output of [`slice_causal_trace_bundle`], containing only scrubbed artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedReproBundle {
    pub bundle: IncidentBundleV1,
    pub bundle_blake3: [u8; 32],
    pub tape: ReplayTapeV2,
    pub tape_blake3: [u8; 32],
}

fn parse_trace_records(raw_slice: &[u8], target_trace_id: &str) -> Result<Vec<Value>, VerifyError> {
    let text = std::str::from_utf8(raw_slice).map_err(|_| {
        VerifyError::InvalidInput("raw causal slice must be valid UTF-8 JSON/NDJSON".to_owned())
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(VerifyError::InvalidInput(
            "raw causal slice is empty".to_owned(),
        ));
    }
    let mut matched = Vec::new();
    let candidates: Vec<Value> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| {
            VerifyError::InvalidInput(format!("invalid JSON array causal slice: {e}"))
        })?
    } else if let Ok(single) = serde_json::from_str::<Value>(trimmed) {
        if let Some(arr) = single.get("spans").and_then(Value::as_array) {
            arr.clone()
        } else {
            vec![single]
        }
    } else {
        let mut scanned = 0usize;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if scanned >= MAX_NDJSON_SCAN_LINES {
                return Err(VerifyError::InvalidInput(format!(
                    "NDJSON causal slice exceeds {MAX_NDJSON_SCAN_LINES} lines"
                )));
            }
            scanned = scanned.saturating_add(1);
            let rec = serde_json::from_str::<Value>(l).map_err(|e| {
                VerifyError::InvalidInput(format!("invalid NDJSON causal slice line: {e}"))
            })?;
            let tid = rec
                .get("trace_id")
                .or_else(|| rec.get("traceId"))
                .and_then(Value::as_str);
            if tid == Some(target_trace_id) {
                matched.push(rec);
                if matched.len() >= MAX_CAUSAL_SLICE_SPANS {
                    break;
                }
            }
        }
        if matched.is_empty() {
            return Err(VerifyError::InvalidInput(format!(
                "no spans matched trace_id '{target_trace_id}'"
            )));
        }
        return Ok(matched);
    };
    for rec in candidates {
        let tid = rec
            .get("trace_id")
            .or_else(|| rec.get("traceId"))
            .and_then(Value::as_str);
        if tid == Some(target_trace_id) {
            matched.push(rec);
            if matched.len() >= MAX_CAUSAL_SLICE_SPANS {
                break;
            }
        }
    }
    if matched.is_empty() {
        return Err(VerifyError::InvalidInput(format!(
            "no spans matched trace_id '{target_trace_id}'"
        )));
    }
    Ok(matched)
}

fn contains_canary(text: &str, canaries: &[&str]) -> bool {
    canaries.iter().any(|c| !c.is_empty() && text.contains(c))
}

fn build_distilled_summary(trace_id: &str, span_count: usize, spans: &[Value]) -> String {
    let clean_trace = sanitize_text(trace_id);
    let mut summary = format!("trace={clean_trace} spans={span_count}");
    for span in spans.iter().take(4) {
        if let Some(name) = span.get("name").and_then(Value::as_str) {
            let clean = sanitize_text(name);
            let next = format!(" span={clean}");
            if summary.len().saturating_add(next.len()) > MAX_REPRO_SUMMARY_BYTES {
                break;
            }
            summary.push_str(&next);
        }
    }
    truncate_utf8_bytes(&summary, MAX_REPRO_SUMMARY_BYTES)
}

/// Slices only spans matching `trace_id`, rejects raw binary dumps, runs ephemeral FPP
/// scrubbing (or verifies a pinned `DeclassificationReceipt`), and seals an air-gapped
/// [`IncidentBundleV1`] paired with [`ReplayTapeV2`].
pub fn slice_causal_trace_bundle(
    input: &SliceTraceInput<'_>,
) -> Result<SealedReproBundle, VerifyError> {
    let clean_trace_id = sanitize_text(input.trace_id);
    let clean_repo_id = sanitize_text(input.repo_id);
    if clean_trace_id.is_empty()
        || clean_trace_id.len() > MAX_REPRO_ID_BYTES
        || clean_repo_id.is_empty()
        || clean_repo_id.len() > MAX_REPRO_ID_BYTES
    {
        return Err(VerifyError::InvalidInput(format!(
            "trace_id and repo_id must be 1..={MAX_REPRO_ID_BYTES} bytes after sanitization"
        )));
    }
    if input.raw_slice_bytes.is_empty() || input.raw_slice_bytes.len() > MAX_REPRO_SLICE_BYTES {
        return Err(VerifyError::InvalidInput(format!(
            "raw slice size must be 1..={MAX_REPRO_SLICE_BYTES} bytes"
        )));
    }
    if let Some(kind) = detect_raw_dump_magic(input.raw_slice_bytes) {
        return Err(VerifyError::PolicyDenied(format!(
            "raw binary dump rejected by magic-byte check: {kind}"
        )));
    }

    let mut spans = parse_trace_records(input.raw_slice_bytes, input.trace_id)?;
    let slice_json = serde_json::to_vec(&spans)
        .map_err(|e| VerifyError::InvalidInput(format!("encode causal slice: {e}")))?;
    let slice_digest = ContentDigest::compute(&slice_json);
    let scope = format!("repro:{clean_repo_id}");

    let mut dropped_fields = 0u32;
    let declass_id = match input.scrub_mode {
        ScrubMode::PseudonymizedEphemeral => {
            let fpp_key = EphemeralFppKey::generate();
            for span in &mut spans {
                scrub_json_value(&fpp_key, span, &mut dropped_fields, 0);
            }
            drop(fpp_key);
            None
        }
        ScrubMode::DeclassifiedPinned => {
            let receipt = input.declassification_receipt.ok_or_else(|| {
                VerifyError::PolicyDenied(
                    "DeclassifiedPinned requires a signed DeclassificationReceipt".to_owned(),
                )
            })?;
            verify_declassification_receipt(
                receipt,
                input.receipt_verifying_key,
                &slice_digest,
                &scope,
                input.now_ns,
            )
            .map_err(|e| {
                VerifyError::PolicyDenied(format!("DeclassificationReceipt rejected: {e}"))
            })?;
            Some(receipt.receipt_id)
        }
    };

    let mut captured_boundaries = Vec::new();
    for span in &spans {
        if let Some(kind) = span.get("boundary").and_then(Value::as_str) {
            let clean = sanitize_text(kind);
            if !clean.is_empty()
                && clean.len() <= 256
                && !captured_boundaries.contains(&clean)
                && captured_boundaries.len() < 32
            {
                captured_boundaries.push(clean);
            }
        }
    }
    let scrubbed_payload = serde_json::to_string(&spans)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize scrubbed spans: {e}")))?;

    if input.scrub_mode == ScrubMode::PseudonymizedEphemeral {
        if matches!(
            LinearSecretMatcher::default().scan(scrubbed_payload.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(VerifyError::SandboxViolation(
                "scrubbed incident bundle failed secret scan".to_owned(),
            ));
        }
        if contains_canary(&scrubbed_payload, input.canary_tokens) {
            return Err(VerifyError::SandboxViolation(
                "scrubbed incident bundle leaked planted canary token".to_owned(),
            ));
        }
    }

    let env = build_canonical_replay_env(input.source_date_epoch, 0, None)?;
    let turn = RawTurnV2Input {
        turn_seq: 0,
        parent_turn_seq: None,
        exec_mode: ReplayExecMode::StubReplayed,
        worktree_oid: input.worktree_oid,
        exit_code: input.expected_exit_code,
        stdout: scrubbed_payload.clone(),
        stderr: String::new(),
        duration_ms: 0,
    };
    let meta = ReplayTapeV2Meta {
        tape_id: format!("repro-{clean_trace_id}"),
        session_id: input.session_id,
        branch_id: input.branch_id,
        fork_turn_seq: 0,
        canonical_env: env,
        airgap_only: true,
        shadow_outbox: Vec::new(),
        source_trust_rank: srx_proto::TrustRank::UntrustedExternal,
        workspace_trust: srx_kernel::WorkspaceTrustDecision::Restricted,
        parent_turn_id: None,
        crypto_shred_key_id: None,
    };
    let tape = record_replay_tape_v2(
        &meta,
        &[turn],
        if input.scrub_mode == ScrubMode::PseudonymizedEphemeral {
            input.canary_tokens
        } else {
            &[]
        },
    )?;
    let tape_bytes = serde_json::to_vec(&tape)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize ReplayTapeV2: {e}")))?;
    let tape_blake3 = *blake3::hash(&tape_bytes).as_bytes();

    let bundle = IncidentBundleV1 {
        magic: INCIDENT_BUNDLE_V1_MAGIC.to_owned(),
        trace_id: sanitize_text(input.trace_id),
        repo_id: sanitize_text(input.repo_id),
        trust_rank: TrustRank::UntrustedExternal,
        scrub_mode: input.scrub_mode,
        declassification_receipt_id: declass_id,
        span_count: spans.len() as u32,
        distilled_summary: build_distilled_summary(input.trace_id, spans.len(), &spans),
        fidelity: FidelityBadge {
            captured_boundaries,
            stubbed_boundaries: vec![
                format!("tz:{CANONICAL_TZ}"),
                format!("lc_all:{CANONICAL_LC_ALL}"),
                format!("source_date_epoch:{}", input.source_date_epoch),
            ],
            dropped_fields,
            airgap_only: true,
        },
        tape_blake3,
        env_canon_sha256: tape.env_canon_sha256,
    };
    let bundle_bytes = serde_json::to_vec(&bundle)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize IncidentBundleV1: {e}")))?;
    let bundle_blake3 = *blake3::hash(&bundle_bytes).as_bytes();

    Ok(SealedReproBundle {
        bundle,
        bundle_blake3,
        tape,
        tape_blake3,
    })
}

/// Observation returned by a single candidate execution inside [`run_repro_offline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateRunObservation {
    /// Target failure reproduced with matching exit code and optional output digest.
    Failure {
        exit_code: i32,
        normalized_digest: [u8; 32],
    },
    /// Clean exit with matching stub sequence and zero broken invariants.
    Clean { normalized_digest: [u8; 32] },
    /// Prefix turn or boundary stub diverged from the recorded tape.
    TapeMismatch(DivergencePoint),
    /// Scrubbing broke a syntactic constraint, fixture missing, or worker timed out.
    InfraBroken { span_key: String, reason: String },
}

/// Result produced by [`run_repro_offline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproRunResult {
    pub outcome: ReproOutcome,
    pub divergence: Option<DivergencePoint>,
    pub live_upstream_calls: u32,
    pub runs_executed: u8,
    pub normalized_digest: Option<[u8; 32]>,
}

/// Runs deterministic offline `ReplayTapeV2` reproduction across `repeat_count` iterations.
///
/// Guarantees scrub-broken or missing-stub traces classify as [`ReproOutcome::TwinInfraDiverged`]
/// and NEVER report false [`ReproOutcome::FixedGreen`].
pub fn run_repro_offline<F>(
    tape: &ReplayTapeV2,
    repeat_count: u8,
    planted_canaries: &[&str],
    mut run_candidate: F,
) -> Result<ReproRunResult, VerifyError>
where
    F: FnMut(u8, &ReplayTapeV2) -> CandidateRunObservation,
{
    if repeat_count == 0 || repeat_count > MAX_REPRO_REPEAT_COUNT {
        return Err(VerifyError::InvalidInput(format!(
            "repeat_count must be 1..={MAX_REPRO_REPEAT_COUNT}"
        )));
    }
    let replay = replay_tape_v2_offline(tape, true, planted_canaries)?;
    if replay.live_upstream_calls != 0 || replay.canary_matches != 0 {
        return Err(VerifyError::SandboxViolation(
            "offline replay violated airgap or canary invariant".to_owned(),
        ));
    }

    let mut first_outcome: Option<ReproOutcome> = None;
    let mut first_divergence: Option<DivergencePoint> = None;
    let mut first_digest: Option<[u8; 32]> = None;

    for iter in 0..repeat_count {
        let obs = run_candidate(iter, tape);
        let (outcome, div, digest) = match obs {
            CandidateRunObservation::Failure {
                exit_code: _,
                normalized_digest,
            } => (ReproOutcome::ReproducedRed, None, Some(normalized_digest)),
            CandidateRunObservation::Clean { normalized_digest } => {
                (ReproOutcome::FixedGreen, None, Some(normalized_digest))
            }
            CandidateRunObservation::TapeMismatch(point) => {
                (ReproOutcome::TapeDiverged, Some(point), None)
            }
            CandidateRunObservation::InfraBroken { span_key, reason } => (
                ReproOutcome::TwinInfraDiverged,
                Some(DivergencePoint {
                    turn_seq: tape.fork_turn_seq,
                    span_key,
                    reason,
                }),
                None,
            ),
        };
        if let Some(prev) = first_outcome {
            if prev != outcome || first_digest != digest {
                return Ok(ReproRunResult {
                    outcome: ReproOutcome::NonDeterministicFlaky,
                    divergence: Some(DivergencePoint {
                        turn_seq: tape.fork_turn_seq,
                        span_key: "repeat_consistency".to_owned(),
                        reason: format!(
                            "outcome flipped from {} to {} on run {iter}",
                            prev.as_str(),
                            outcome.as_str()
                        ),
                    }),
                    live_upstream_calls: 0,
                    runs_executed: iter.saturating_add(1),
                    normalized_digest: None,
                });
            }
        } else {
            first_outcome = Some(outcome);
            first_divergence = div;
            first_digest = digest;
        }
    }

    Ok(ReproRunResult {
        outcome: first_outcome.unwrap_or(ReproOutcome::TwinInfraDiverged),
        divergence: first_divergence,
        live_upstream_calls: 0,
        runs_executed: repeat_count,
        normalized_digest: first_digest,
    })
}

/// One historical shadow-corpus replay entry comparing `base_oid` vs. `head_oid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowCaseResult {
    pub repro_id: [u8; 16],
    pub tape_sha256: [u8; 32],
    pub base_outcome: ReproOutcome,
    pub head_outcome: ReproOutcome,
    pub norm_digest_equal: bool,
}

/// Computes the deterministic Pillar 4 `counterfactual_diff_digest` across up to 64 tapes.
pub fn compute_shadow_corpus_diff(
    review_id: [u8; 16],
    cases: &[ShadowCaseResult],
    intentional_delta_mask: Option<[u8; 32]>,
) -> Result<ReproShadowReplayResp, VerifyError> {
    if cases.len() > MAX_SHADOW_CORPUS_TAPES {
        return Err(VerifyError::InvalidInput(format!(
            "shadow corpus exceeds {MAX_SHADOW_CORPUS_TAPES} tapes"
        )));
    }
    let mut sorted = cases.to_vec();
    sorted.sort_by_key(|c| (c.tape_sha256, c.repro_id));

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.shadow.diff/v1\0");
    if let Some(mask) = intentional_delta_mask {
        hasher.update(&[1u8]);
        hasher.update(&mask);
    } else {
        hasher.update(&[0u8]);
    }

    let mut identical_count = 0u32;
    let mut diverged_count = 0u32;
    let mut infra_error_count = 0u32;
    let mut diverged_repro_ids = Vec::new();

    for case in &sorted {
        hasher.update(&case.tape_sha256);
        let b = case.base_outcome.as_str();
        let h = case.head_outcome.as_str();
        hasher.update(&(b.len() as u32).to_be_bytes());
        hasher.update(b.as_bytes());
        hasher.update(&(h.len() as u32).to_be_bytes());
        hasher.update(h.as_bytes());
        hasher.update(&[u8::from(case.norm_digest_equal)]);

        if case.base_outcome == ReproOutcome::TwinInfraDiverged
            || case.head_outcome == ReproOutcome::TwinInfraDiverged
        {
            infra_error_count = infra_error_count.saturating_add(1);
        } else if case.base_outcome == case.head_outcome && case.norm_digest_equal {
            identical_count = identical_count.saturating_add(1);
        } else {
            diverged_count = diverged_count.saturating_add(1);
            diverged_repro_ids.push(case.repro_id);
        }
    }

    Ok(ReproShadowReplayResp {
        review_id,
        identical_count,
        diverged_count,
        infra_error_count,
        counterfactual_diff_digest: *hasher.finalize().as_bytes(),
        diverged_repro_ids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distilled_summary_truncates_utf8_safely_and_strips_bidi_and_controls() {
        let trace = "t\u{202E}1\x1b";
        let mut long_name = "é".repeat(MAX_REPRO_SUMMARY_BYTES);
        long_name.push('\u{202E}');
        let spans = vec![serde_json::json!({ "name": long_name })];
        let summary = build_distilled_summary(trace, 1, &spans);
        assert!(summary.len() <= MAX_REPRO_SUMMARY_BYTES);
        assert!(summary.starts_with("trace=t1 spans=1"));
        assert!(!summary.contains('\u{202E}'));
        assert!(!summary.contains('\x1b'));

        let direct = truncate_utf8_bytes(&"é".repeat(3000), MAX_REPRO_SUMMARY_BYTES);
        assert!(direct.len() <= MAX_REPRO_SUMMARY_BYTES);
        assert!(direct.chars().all(|c| c == 'é'));
    }

    #[test]
    fn scrub_json_value_bounds_depth_and_redacts_extra_sensitive_keys() {
        let key = EphemeralFppKey::from_bytes([0x5a; 32]);
        let mut val = serde_json::json!("leaf");
        for _ in 0..80 {
            val = serde_json::json!([val]);
        }
        let mut dropped = 0u32;
        scrub_json_value(&key, &mut val, &mut dropped, 0);
        assert!(dropped >= 1);

        let mut secrets = serde_json::json!({
            "session_cookie": "sid=abc",
            "ssh_private_key": "pem-data",
            "apikey": "k123",
            "user_credential": "pw",
        });
        let mut redactions = 0u32;
        scrub_json_value(&key, &mut secrets, &mut redactions, 0);
        assert_eq!(redactions, 4);
        assert_eq!(secrets["session_cookie"], "[REDACTED:FPP]");
        assert_eq!(secrets["ssh_private_key"], "[REDACTED:FPP]");
        assert_eq!(secrets["apikey"], "[REDACTED:FPP]");
        assert_eq!(secrets["user_credential"], "[REDACTED:FPP]");
    }

    #[test]
    fn shadow_corpus_diff_is_order_independent_on_duplicate_tape_sha256() {
        let a = ShadowCaseResult {
            repro_id: [1u8; 16],
            tape_sha256: [0xaa; 32],
            base_outcome: ReproOutcome::ReproducedRed,
            head_outcome: ReproOutcome::FixedGreen,
            norm_digest_equal: false,
        };
        let b = ShadowCaseResult {
            repro_id: [2u8; 16],
            tape_sha256: [0xaa; 32],
            base_outcome: ReproOutcome::ReproducedRed,
            head_outcome: ReproOutcome::ReproducedRed,
            norm_digest_equal: true,
        };
        let d1 = compute_shadow_corpus_diff([9u8; 16], &[a.clone(), b.clone()], None)
            .unwrap_or_else(|e| panic!("d1: {e}"));
        let d2 = compute_shadow_corpus_diff([9u8; 16], &[b, a], None)
            .unwrap_or_else(|e| panic!("d2: {e}"));
        assert_eq!(d1.counterfactual_diff_digest, d2.counterfactual_diff_digest);
        assert_eq!(d1.diverged_repro_ids, d2.diverged_repro_ids);
    }

    #[test]
    fn slice_causal_trace_bundle_rejects_empty_or_oversized_ids() {
        let vk = [0u8; 32];
        let oversized = "x".repeat(MAX_REPRO_ID_BYTES + 1);
        for (trace_id, repo_id) in [
            ("", "sharbh"),
            ("trace-1", ""),
            (oversized.as_str(), "sharbh"),
            ("trace-1", oversized.as_str()),
        ] {
            let err = slice_causal_trace_bundle(&SliceTraceInput {
                trace_id,
                repo_id,
                session_id: [1u8; 16],
                branch_id: [2u8; 16],
                raw_slice_bytes: br#"[{"trace_id":"trace-1"}]"#,
                scrub_mode: ScrubMode::PseudonymizedEphemeral,
                declassification_receipt: None,
                receipt_verifying_key: &vk,
                now_ns: 1,
                source_date_epoch: 1_700_000_000,
                canary_tokens: &[],
                expected_exit_code: 1,
                worktree_oid: [3u8; 32],
            });
            assert!(matches!(err, Err(VerifyError::InvalidInput(_))));
        }
    }
}
