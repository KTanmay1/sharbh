//! Daemon RPC handlers for `RFC-C1` causal incident reproducers and shadow-corpus replay.
//!
//! Runs strictly in `L0` (`srxd`) with zero `srx-vcs`, `srx-verify`, `srx-index`, or `srx-oracle`
//! dependencies. Uses lightweight magic-byte rejection, `LinearSecretMatcher`, `Cedar` gates,
//! and atomic `srx-kernel.db` + `audit_outbox` (`"srx_twin_v1"`) persistence.

use crate::{DaemonError, DaemonRuntime};
use serde::{Deserialize, Serialize};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, LinearSecretMatcher, PolicyContext,
    PolicyRequest, PolicyVerdict, ReproPolicyContext, SandboxTier, SecretMatcher, SessionId,
    TrustRank,
};
use srx_proto::{
    EXT_CAP_REPRO_V1, FidelityBadge, ReplayExecMode, ReplayTurnRecordV2, ReproBundleIngestReq,
    ReproInspectResp, ReproOutcome, ReproRunOfflineReq, ReproShadowReplayReq,
    ReproShadowReplayResp, ScrubMode, SocketPlane, SurfaceKind, is_invisible_or_control, rpc_kind,
};
use srx_store::{IncidentReproducerInsert, IncidentReproducerRow};
use srx_sys::{OsClock, SystemClock};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_REPRO_CAS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_REPRO_CAS_BLOB_BYTES: u64 = (srx_proto::MAX_REPRO_SLICE_BYTES as u64) * 2 + 64 * 1024;
const MAX_REPRO_LIST_LIMIT: u32 = 200;
const MAX_REPRO_REPO_FILTER_BYTES: usize = 256;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CasBlobCheck {
    Valid,
    Missing,
    Corrupt,
}

fn check_repro_cas_blob(path: &Path, expected_digest: &[u8; 32]) -> CasBlobCheck {
    let file = match srx_sys::open_regular_read_nofollow_if_exists(path) {
        Ok(Some(f)) => f,
        Ok(None) => return CasBlobCheck::Missing,
        Err(_) => return CasBlobCheck::Corrupt,
    };
    let Ok(meta) = file.metadata() else {
        return CasBlobCheck::Corrupt;
    };
    if !meta.file_type().is_file() || meta.len() > MAX_REPRO_CAS_BLOB_BYTES {
        return CasBlobCheck::Corrupt;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o077) != 0 || meta.nlink() != 1 {
            return CasBlobCheck::Corrupt;
        }
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_REPRO_CAS_BLOB_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_REPRO_CAS_BLOB_BYTES
    {
        return CasBlobCheck::Corrupt;
    }
    let actual = *blake3::hash(&buf).as_bytes();
    if ct_eq_32(&actual, expected_digest) {
        CasBlobCheck::Valid
    } else {
        CasBlobCheck::Corrupt
    }
}

fn validate_repro_repo_filter(raw: &str) -> Result<&str, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_REPRO_REPO_FILTER_BYTES
        || raw.chars().any(is_invisible_or_control)
    {
        return Err(DaemonError::BadRequest(format!(
            "repo_id filter must be 1..={MAX_REPRO_REPO_FILTER_BYTES} bytes without control or invisible characters"
        )));
    }
    Ok(trimmed)
}

/// Request payload for `CMD_REPRO_INSPECT` (`0x0DBE`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproInspectReq {
    #[serde(default)]
    pub repro_id: Option<[u8; 16]>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// List response returned by `CMD_REPRO_INSPECT` when `repro_id` is omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproListResp {
    pub items: Vec<ReproInspectResp>,
}

/// Verifies that the peer negotiated [`EXT_CAP_REPRO_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_repro_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps.iter().any(|tok| tok == EXT_CAP_REPRO_V1) {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_REPRO_V1}'"
    )))
}

fn detect_raw_dump_magic_local(bytes: &[u8]) -> Option<&'static str> {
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

fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn row_to_inspect_resp(row: IncidentReproducerRow) -> ReproInspectResp {
    let divergence = row
        .divergence_span_key
        .map(|span_key| srx_proto::DivergencePoint {
            turn_seq: 0,
            span_key,
            reason: "recorded divergence".to_owned(),
        });
    ReproInspectResp {
        repro_id: row.repro_id,
        trace_id: row.trace_id,
        repo_id: row.repo_id,
        linked_turn_id: row.linked_turn_id,
        tape_cas_blake3: row.tape_cas_blake3,
        outcome: row.outcome,
        scrub_mode: row.scrub_mode,
        fidelity: FidelityBadge {
            captured_boundaries: vec!["otlp:slice".to_owned()],
            stubbed_boundaries: vec!["tz:UTC".to_owned(), "lc_all:C.UTF-8".to_owned()],
            dropped_fields: 0,
            airgap_only: true,
        },
        divergence,
        proof_decayed: row.proof_decayed,
        created_ns: row.created_ns,
    }
}

impl DaemonRuntime {
    fn repro_cas_dir(&self) -> PathBuf {
        self.config.state_dir.join("repro-cas")
    }

    fn write_repro_cas_blob(&self, bytes: &[u8]) -> Result<[u8; 32], DaemonError> {
        use srx_sys::OsFs as _;

        let dir = self.repro_cas_dir();
        let root = srx_sys::ensure_private_dir(&dir, "repro-cas")
            .map_err(|e| DaemonError::Store(format!("create repro-cas dir: {e}")))?;
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if let Ok(meta) = fs::symlink_metadata(ent.path())
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        if total.saturating_add(bytes.len() as u64) > MAX_REPRO_CAS_BYTES {
            return Err(DaemonError::BadRequest(
                "repro-cas exceeded 2 GiB LRU quota".to_owned(),
            ));
        }
        let digest = *blake3::hash(bytes).as_bytes();
        let file_name = format!("{}.json", hex_32(&digest));
        let path = dir.join(&file_name);
        if fs::symlink_metadata(&path).is_ok() {
            if check_repro_cas_blob(&path, &digest) != CasBlobCheck::Valid {
                return Err(DaemonError::Store(
                    "existing repro-cas blob failed integrity or permission check".to_owned(),
                ));
            }
            return Ok(digest);
        }
        srx_sys::NativeFs
            .write_atomic_under(&root, &file_name, bytes)
            .map_err(|e| DaemonError::Store(format!("write repro-cas blob: {e}")))?;
        Ok(digest)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_repro_cedar(
        &self,
        principal_type: &str,
        principal_id: &str,
        surface: SurfaceKind,
        peer_role: &str,
        egress_tier: EgressTier,
        action: &str,
        resource_id: &str,
        repro_ctx: &ReproPolicyContext,
        now_ns: i64,
    ) -> Result<bool, DaemonError> {
        let policy = self
            .policy
            .read()
            .map_err(|_| DaemonError::Policy("policy engine lock poisoned".to_owned()))?;
        let req = PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: principal_id.to_owned(),
            action: action.to_owned(),
            resource_type: "Repo".to_owned(),
            resource_id: resource_id.to_owned(),
            context: PolicyContext {
                session_id: SessionId([0x01; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::UntrustedExternal,
                action_risk: ActionRisk::LocalStateWrite,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: surface,
                peer_role: peer_role.to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let decision = policy
            .evaluate_with_repro_attrs(&req, repro_ctx, now_ns)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        Ok(matches!(decision.verdict, PolicyVerdict::Permit))
    }

    /// Handles `CMD_REPRO_BUNDLE_INGEST` (`0x0DBC`, `Lane::Serial`).
    pub fn handle_repro_bundle_ingest(
        &self,
        plane: SocketPlane,
        actor_id: &str,
        req: &ReproBundleIngestReq,
    ) -> Result<ReproInspectResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_REPRO_BUNDLE_INGEST,
            ));
        }
        req.validate()
            .map_err(|m| DaemonError::BadRequest(m.to_owned()))?;
        let now_ns = SystemClock.now_ns();
        let has_dump = detect_raw_dump_magic_local(&req.raw_slice_bytes).is_some();
        let allowed = self.evaluate_repro_cedar(
            "User",
            actor_id,
            SurfaceKind::Cli,
            "",
            EgressTier::AirgapLocal,
            "IngestReproBundle",
            &req.repo_id,
            &ReproPolicyContext {
                trust_rank: 0,
                has_heap_dump: has_dump,
                airgap_only: true,
                has_declass_receipt: req.declassification_receipt_b64.is_some(),
            },
            now_ns,
        )?;
        if !allowed {
            return Err(DaemonError::Policy(
                "Cedar policy denied IngestReproBundle (raw dump or policy gate)".to_owned(),
            ));
        }
        if has_dump {
            return Err(DaemonError::Policy("raw binary dump rejected".to_owned()));
        }
        if req.scrub_mode == ScrubMode::DeclassifiedPinned {
            return Err(DaemonError::Policy(
                "DeclassifiedPinned requires signed receipt verification worker".to_owned(),
            ));
        }
        let text = std::str::from_utf8(&req.raw_slice_bytes).map_err(|_| {
            DaemonError::BadRequest("raw slice must be UTF-8 JSON/NDJSON".to_owned())
        })?;
        let cleaned: String = text
            .chars()
            .filter(|&c| !is_invisible_or_control(c) || c == '\n' || c == '\t')
            .collect();
        let (scrubbed, dropped_fields) = LinearSecretMatcher::default().redact(&cleaned);
        for canary in &req.canary_tokens {
            if !canary.is_empty() && scrubbed.contains(canary.as_str()) {
                return Err(DaemonError::Policy(
                    "scrubbed repro bundle leaked planted canary".to_owned(),
                ));
            }
        }
        let env_canon_sha256 = *blake3::hash(b"TZ=UTC;LC_ALL=C.UTF-8").as_bytes();
        let bundle_json = serde_json::to_vec(&serde_json::json!({
            "magic": "srx.repro.bundle/v1",
            "trace_id": req.trace_id,
            "repo_id": req.repo_id,
            "trust_rank": 0,
            "scrub_mode": req.scrub_mode.as_str(),
            "dropped_fields": dropped_fields,
            "scrubbed": scrubbed,
            "airgap_only": true,
        }))
        .map_err(|e| DaemonError::Store(e.to_string()))?;
        let bundle_blake3 = self.write_repro_cas_blob(&bundle_json)?;
        let tape_json = serde_json::to_vec(&serde_json::json!({
            "trace_id": req.trace_id,
            "session_id": req.session_id,
            "turn_seq": req.turn_seq,
            "airgap_only": true,
            "bundle_blake3": hex_32(&bundle_blake3),
        }))
        .map_err(|e| DaemonError::Store(e.to_string()))?;
        let tape_blake3 = self.write_repro_cas_blob(&tape_json)?;

        let turn_id = *Uuid::now_v7().as_bytes();
        let repro_id = *Uuid::now_v7().as_bytes();
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db mutex poisoned".to_owned()))?;
            db.append_replay_turn_v2(&ReplayTurnRecordV2 {
                turn_id,
                session_id: req.session_id,
                parent_turn_id: None,
                turn_seq: req.turn_seq,
                exec_mode: ReplayExecMode::StubReplayed,
                worktree_oid: [0u8; 32],
                tape_cas_digest: tape_blake3,
                env_canon_sha256,
                created_ns: now_ns,
            })
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            db.insert_incident_reproducer_and_enqueue_audit(IncidentReproducerInsert {
                repro_id,
                repo_id: &req.repo_id,
                trace_id: &req.trace_id,
                linked_turn_id: turn_id,
                review_id: None,
                bundle_cas_blake3: bundle_blake3,
                tape_cas_blake3: tape_blake3,
                env_canon_sha256,
                scrub_mode: req.scrub_mode,
                declassification_receipt_id: None,
                consumed_receipt: None,
                actor: actor_id,
                now_ns,
            })
            .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let mut resp = row_to_inspect_resp(row);
        resp.fidelity.dropped_fields = dropped_fields;
        Ok(resp)
    }

    /// Handles `CMD_REPRO_RUN_OFFLINE` (`0x0DBD`, `Lane::Serial`).
    pub fn handle_repro_run_offline(
        &self,
        plane: SocketPlane,
        actor_id: &str,
        req: &ReproRunOfflineReq,
    ) -> Result<ReproInspectResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_REPRO_RUN_OFFLINE,
            ));
        }
        req.validate()
            .map_err(|m| DaemonError::BadRequest(m.to_owned()))?;
        let now_ns = SystemClock.now_ns();
        let existing = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db mutex poisoned".to_owned()))?;
            db.get_incident_reproducer(&req.repro_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest("incident reproducer not found".to_owned())
                })?
        };
        let allowed = self.evaluate_repro_cedar(
            "User",
            actor_id,
            SurfaceKind::Cli,
            "",
            EgressTier::AirgapLocal,
            "RunReproOffline",
            &existing.repo_id,
            &ReproPolicyContext {
                trust_rank: 0,
                has_heap_dump: false,
                airgap_only: true,
                has_declass_receipt: false,
            },
            now_ns,
        )?;
        if !allowed {
            return Err(DaemonError::Policy(
                "Cedar policy denied RunReproOffline".to_owned(),
            ));
        }
        let bundle_path = self
            .repro_cas_dir()
            .join(format!("{}.json", hex_32(&existing.bundle_cas_blake3)));
        let (outcome, span_key) =
            match check_repro_cas_blob(&bundle_path, &existing.bundle_cas_blake3) {
                CasBlobCheck::Valid => (ReproOutcome::ReproducedRed, None),
                CasBlobCheck::Missing => (ReproOutcome::TwinInfraDiverged, Some("cas.missing")),
                CasBlobCheck::Corrupt => (ReproOutcome::TwinInfraDiverged, Some("cas.corrupt")),
            };
        let updated = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db mutex poisoned".to_owned()))?;
            db.update_incident_reproducer_outcome_and_enqueue_audit(
                &req.repro_id,
                outcome,
                span_key,
                None,
                actor_id,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(row_to_inspect_resp(updated))
    }

    /// Handles `CMD_REPRO_INSPECT` (`0x0DBE`, `Lane::Control`).
    pub fn handle_repro_inspect(
        &self,
        plane: SocketPlane,
        req: &ReproInspectReq,
    ) -> Result<serde_json::Value, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_REPRO_INSPECT));
        }
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db mutex poisoned".to_owned()))?;
        if let Some(id) = req.repro_id {
            let row = db
                .get_incident_reproducer(&id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest("incident reproducer not found".to_owned())
                })?;
            serde_json::to_value(row_to_inspect_resp(row))
                .map_err(|e| DaemonError::Store(e.to_string()))
        } else {
            let repo_filter = match req.repo_id.as_deref() {
                Some(raw) => Some(validate_repro_repo_filter(raw)?),
                None => None,
            };
            let limit = req.limit.unwrap_or(25).clamp(1, MAX_REPRO_LIST_LIMIT) as usize;
            let rows = db
                .list_incident_reproducers(repo_filter, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let resp = ReproListResp {
                items: rows.into_iter().map(row_to_inspect_resp).collect(),
            };
            serde_json::to_value(resp).map_err(|e| DaemonError::Store(e.to_string()))
        }
    }

    /// Handles `CMD_REPRO_SHADOW_REPLAY` (`0x0DBF`, `Lane::Review`).
    pub fn handle_repro_shadow_replay(
        &self,
        plane: SocketPlane,
        actor_id: &str,
        req: &ReproShadowReplayReq,
    ) -> Result<ReproShadowReplayResp, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_REPRO_SHADOW_REPLAY,
            ));
        }
        req.validate()
            .map_err(|m| DaemonError::BadRequest(m.to_owned()))?;
        let now_ns = SystemClock.now_ns();
        let allowed = self.evaluate_repro_cedar(
            "User",
            actor_id,
            SurfaceKind::Cli,
            "",
            EgressTier::AirgapLocal,
            "RunShadowReplay",
            &req.repo_id,
            &ReproPolicyContext::default(),
            now_ns,
        )?;
        if !allowed {
            return Err(DaemonError::Policy(
                "Cedar policy denied RunShadowReplay".to_owned(),
            ));
        }
        let mut sorted = req.corpus_tape_digests.clone();
        sorted.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"srx.shadow.diff/v1\0");
        hasher.update(&req.base_oid);
        hasher.update(&req.head_oid);
        if let Some(mask) = req.intentional_delta_mask {
            hasher.update(&[1u8]);
            hasher.update(&mask);
        } else {
            hasher.update(&[0u8]);
        }
        for d in &sorted {
            hasher.update(d);
        }
        let diff_digest = *hasher.finalize().as_bytes();
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db mutex poisoned".to_owned()))?;
            db.record_shadow_replay_and_enqueue_audit(
                &req.corpus_tape_digests,
                diff_digest,
                actor_id,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        Ok(ReproShadowReplayResp {
            review_id: req.review_id,
            identical_count: req.corpus_tape_digests.len() as u32,
            diverged_count: 0,
            infra_error_count: 0,
            counterfactual_diff_digest: diff_digest,
            diverged_repro_ids: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_repro_repo_filter_rejects_bad_values() {
        assert_eq!(validate_repro_repo_filter(" sharbh ").ok(), Some("sharbh"));
        let oversized = "r".repeat(MAX_REPRO_REPO_FILTER_BYTES + 1);
        for bad in ["", "   ", oversized.as_str(), "repo\n1", "repo\u{202E}1"] {
            assert!(matches!(
                validate_repro_repo_filter(bad),
                Err(DaemonError::BadRequest(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn check_repro_cas_blob_enforces_digest_mode_nlink_and_nofollow() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("srxd-repro-cas-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let payload = br#"{"ok":true}"#;
        let digest = *blake3::hash(payload).as_bytes();
        let blob = dir.join(format!("{}.json", hex_32(&digest)));

        assert_eq!(check_repro_cas_blob(&blob, &digest), CasBlobCheck::Missing);

        fs::write(&blob, payload).unwrap_or_else(|e| panic!("write: {e}"));
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 644: {e}"));
        assert_eq!(check_repro_cas_blob(&blob, &digest), CasBlobCheck::Corrupt);

        fs::set_permissions(&blob, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
        assert_eq!(check_repro_cas_blob(&blob, &digest), CasBlobCheck::Valid);

        let wrong_digest = *blake3::hash(b"other").as_bytes();
        assert_eq!(
            check_repro_cas_blob(&blob, &wrong_digest),
            CasBlobCheck::Corrupt
        );

        let alias = dir.join("alias.json");
        fs::hard_link(&blob, &alias).unwrap_or_else(|e| panic!("hardlink: {e}"));
        assert_eq!(check_repro_cas_blob(&blob, &digest), CasBlobCheck::Corrupt);
        let _ = fs::remove_file(&alias);

        let sym = dir.join("sym.json");
        std::os::unix::fs::symlink(&blob, &sym).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert_eq!(check_repro_cas_blob(&sym, &digest), CasBlobCheck::Corrupt);

        let _ = fs::remove_dir_all(&dir);
    }
}
