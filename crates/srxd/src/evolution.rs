//! Daemon RPC handlers for `RFC-H3` off-box GPU LoRA and evolution gates (`0x0BE4..=0x0BE9`).
//!
//! Enforces `EXT_CAP_EVOLUTION_V1`, Cedar `inv-evolution-1..5`, `>= 64 GiB` VRAM,
//! disallowed `SelfHostedIrohRelay` transport, blind canary + `+5 pp` `pass^3` +
//! declassification receipt gates, `Zone 0/1` constant-time lock, monotonic
//! `'evolution:global'` freeze on `Lane::Control`, and `"srx_evolution_v1"` audit rows
//! inside frozen `v1` `srx-audit.db`.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, EVOLUTION_EXT_SCHEMA_VER, EvolutionExtV1, OutboxSeq,
};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, EvolutionPolicyContext, PolicyContext,
    PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_proto::{
    EVOLUTION_ORG_SCOPE, EXT_CAP_EVOLUTION_V1, EvolutionCandidateListReqV1,
    EvolutionCandidateListRespV1, EvolutionCandidatePromoteReqV1, EvolutionCandidatePromoteRespV1,
    EvolutionFreezeReqV1, EvolutionFreezeRespV1, LoraAdapterListReqV1, LoraAdapterListRespV1,
    LoraAdapterPromoteReqV1, LoraAdapterPromoteRespV1, LoraAdapterRecordV1, LoraAdapterState,
    LoraJobSpecV1, LoraJobSubmitRespV1, MAX_EVOLUTION_LIST, MAX_EVOLUTION_TEXT_BYTES,
    MIN_LORA_CANARY_CORPUS_SIZE, MIN_LORA_EVAL_PASS3_DELTA_BP, MIN_LORA_HOST_VRAM_GIB, SocketPlane,
    validate_evolution_text,
};
use srx_sys::{OsClock, SystemClock};
use std::sync::atomic::Ordering;
use uuid::Uuid;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

fn hex_lower_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn safe_mode_active(runtime: &DaemonRuntime) -> bool {
    runtime.config.safe_mode || std::env::var_os("SRX_SAFE_MODE").is_some_and(|v| v == "1")
}

/// Verifies that the peer negotiated [`EXT_CAP_EVOLUTION_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_evolution_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_EVOLUTION_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_EVOLUTION_V1}'"
    )))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_evolution_policy(
    runtime: &DaemonRuntime,
    plane: SocketPlane,
    actor: &str,
    action: &str,
    egress_tier: EgressTier,
    action_risk: ActionRisk,
    ctx: &EvolutionPolicyContext,
    now_ns: i64,
) -> Result<(), DaemonError> {
    let principal_type = match plane {
        SocketPlane::Worker => "Worker",
        SocketPlane::Client | SocketPlane::Admin => "User",
    };
    let req = PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: actor.to_owned(),
        action: action.to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: if plane == SocketPlane::Worker {
                TrustRank::ToolOutput
            } else {
                TrustRank::OperatorSigned
            },
            action_risk,
            human_approved: plane != SocketPlane::Worker,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: true,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Cli,
            peer_role: "Operator".to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    };
    let engine = runtime
        .policy
        .read()
        .map_err(|_| DaemonError::Store("policy lock poisoned".to_owned()))?;
    let decision = engine
        .evaluate_with_evolution_attrs(&req, ctx, now_ns)
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        PolicyVerdict::Forbid { rule_id } => {
            Err(DaemonError::Policy(format!("{action} denied by {rule_id}")))
        }
        PolicyVerdict::RequireApproval { advice_reason, .. } => Err(DaemonError::Policy(format!(
            "{action} requires approval: {advice_reason}"
        ))),
        PolicyVerdict::RequireDeclassification { .. } => Err(DaemonError::Policy(format!(
            "{action} requires declassification"
        ))),
    }
}

fn append_evolution_audit(
    runtime: &DaemonRuntime,
    ext: &EvolutionExtV1,
    actor: &str,
    now_ns: i64,
) -> Result<u64, DaemonError> {
    let payload_jcs = ext
        .merge_into_ext_jcs("{}")
        .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
    let mut entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(0),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: actor.to_owned(),
        payload_jcs,
        created_ns: now_ns,
    };
    let seq = {
        let db = runtime
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        db.enqueue_audit_outbox(&entry)
            .map_err(|e| DaemonError::Store(e.to_string()))?
    };
    entry.outbox_seq = seq;
    let audit = runtime
        .audit_db
        .lock()
        .map_err(|_| DaemonError::Store("audit_db lock poisoned".to_owned()))?;
    srx_kernel::AuditLedger::append_idempotent(&*audit, &entry)
        .map_err(|e| DaemonError::Store(e.to_string()))?;
    Ok(seq.0)
}

impl DaemonRuntime {
    /// Handles `CMD_LORA_JOB_SUBMIT` (`0x0BE4`, `Lane::Serial`).
    pub fn handle_lora_job_submit(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &LoraJobSpecV1,
    ) -> Result<LoraJobSubmitRespV1, DaemonError> {
        if safe_mode_active(self) {
            return Err(DaemonError::Policy(
                "Safe mode pauses LoRA job submit".to_owned(),
            ));
        }
        if let Some(reason) = req.reason.as_deref() {
            validate_evolution_text(reason, MAX_EVOLUTION_TEXT_BYTES, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        if req.min_host_vram_gib < MIN_LORA_HOST_VRAM_GIB {
            return Err(DaemonError::BadRequest(format!(
                "LoRA host VRAM {} GiB < required {MIN_LORA_HOST_VRAM_GIB} GiB",
                req.min_host_vram_gib
            )));
        }
        if !req.transport.is_allowed_for_weights() {
            return Err(DaemonError::Policy(format!(
                "disallowed LoRA weight transport {:?}",
                req.transport
            )));
        }
        if req.adapter_id == [0u8; 16]
            || req.base_model_sha256 == [0u8; 32]
            || req.weights_blake3 == [0u8; 32]
            || req.training_manifest_blake3 == [0u8; 32]
        {
            return Err(DaemonError::BadRequest(
                "LoRA job IDs and digests must be non-zero".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let egress_tier = if req.airgap_local {
            EgressTier::AirgapLocal
        } else {
            self.axes.egress
        };
        let ctx = EvolutionPolicyContext {
            source_min_trust_rank: i64::from(req.source_min_trust_rank as u8),
            canary_pass: false,
            eval_pass3_delta_bp: 0,
            has_declass_receipt: false,
            ranker_emits_verified: false,
            ranker_reads_holdout: false,
            has_cedar_smt_proof: false,
            zone01_hash_match: false,
            scope_frozen: self.evolution_frozen.load(Ordering::SeqCst),
        };
        evaluate_evolution_policy(
            self,
            plane,
            actor,
            "LoraJobSubmit",
            egress_tier,
            ActionRisk::ExternalMutation,
            &ctx,
            now_ns,
        )?;
        let adapter = LoraAdapterRecordV1 {
            adapter_id: req.adapter_id,
            workspace_id: req.workspace_id,
            base_model_sha256: req.base_model_sha256,
            weights_blake3: req.weights_blake3,
            training_manifest_blake3: req.training_manifest_blake3,
            declassification_receipt_blake3: None,
            min_host_vram_gib: req.min_host_vram_gib,
            canary_pass: false,
            eval_pass3_delta_bp: 0,
            state: LoraAdapterState::Queued,
            created_ns: now_ns,
        };
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.insert_lora_adapter(&adapter)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        self.lora_adapters_total.fetch_add(1, Ordering::Relaxed);
        let ext = EvolutionExtV1 {
            schema_ver: EVOLUTION_EXT_SCHEMA_VER,
            action: "lora_submit".to_owned(),
            adapter_id_hex: Some(hex_lower_bytes(&adapter.adapter_id)),
            candidate_id_hex: None,
            digest_blake3: Some(hex_lower_bytes(&adapter.weights_blake3)),
            state: Some(adapter.state.as_str().to_owned()),
            freeze_epoch: None,
            reason: req.reason.clone(),
        };
        let audit_event_seq = append_evolution_audit(self, &ext, actor, now_ns)?;
        Ok(LoraJobSubmitRespV1 {
            adapter,
            audit_event_seq,
        })
    }

    /// Handles `CMD_LORA_ADAPTER_LIST` (`0x0BE5`, `Lane::Review`).
    pub fn handle_lora_adapter_list(
        &self,
        _plane: SocketPlane,
        req: &LoraAdapterListReqV1,
    ) -> Result<LoraAdapterListRespV1, DaemonError> {
        let limit = usize::try_from(req.limit.unwrap_or(64))
            .unwrap_or(64)
            .clamp(1, MAX_EVOLUTION_LIST);
        let items = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_lora_adapters(req.workspace_id, req.state_filter, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(LoraAdapterListRespV1 {
            items,
            frozen: self.evolution_frozen.load(Ordering::SeqCst),
            total_count: self.lora_adapters_total.load(Ordering::Relaxed),
        })
    }

    /// Handles `CMD_LORA_ADAPTER_PROMOTE` (`0x0BE6`, `Lane::Serial`).
    pub fn handle_lora_adapter_promote(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &LoraAdapterPromoteReqV1,
    ) -> Result<LoraAdapterPromoteRespV1, DaemonError> {
        if safe_mode_active(self) {
            return Err(DaemonError::Policy(
                "Safe mode pauses LoRA adapter promotion".to_owned(),
            ));
        }
        if let Some(reason) = req.reason.as_deref() {
            validate_evolution_text(reason, MAX_EVOLUTION_TEXT_BYTES, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let canary_pass =
            req.canaries_tested >= MIN_LORA_CANARY_CORPUS_SIZE && req.leaks_found == 0;
        let has_declass_receipt = req.declassification_receipt_blake3 != [0u8; 32];
        let now_ns = SystemClock.now_ns();
        let ctx = EvolutionPolicyContext {
            source_min_trust_rank: i64::from(TrustRank::VerifiedArtifact as u8),
            canary_pass,
            eval_pass3_delta_bp: i64::from(req.eval_pass3_delta_bp),
            has_declass_receipt,
            ranker_emits_verified: false,
            ranker_reads_holdout: false,
            has_cedar_smt_proof: false,
            zone01_hash_match: false,
            scope_frozen: self.evolution_frozen.load(Ordering::SeqCst),
        };
        evaluate_evolution_policy(
            self,
            plane,
            actor,
            "PromoteLoraAdapter",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;
        if req.eval_pass3_delta_bp < MIN_LORA_EVAL_PASS3_DELTA_BP {
            return Err(DaemonError::Policy(format!(
                "LoRA eval_pass3_delta_bp {} < required {MIN_LORA_EVAL_PASS3_DELTA_BP}",
                req.eval_pass3_delta_bp
            )));
        }
        let adapter = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.promote_lora_adapter(
                req.adapter_id,
                req.declassification_receipt_blake3,
                req.eval_pass3_delta_bp,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let ext = EvolutionExtV1 {
            schema_ver: EVOLUTION_EXT_SCHEMA_VER,
            action: "lora_promote".to_owned(),
            adapter_id_hex: Some(hex_lower_bytes(&adapter.adapter_id)),
            candidate_id_hex: None,
            digest_blake3: Some(hex_lower_bytes(&req.declassification_receipt_blake3)),
            state: Some(adapter.state.as_str().to_owned()),
            freeze_epoch: None,
            reason: req.reason.clone(),
        };
        let audit_event_seq = append_evolution_audit(self, &ext, actor, now_ns)?;
        Ok(LoraAdapterPromoteRespV1 {
            adapter,
            audit_event_seq,
        })
    }

    /// Handles `CMD_EVOLUTION_CANDIDATE_LIST` (`0x0BE7`, `Lane::Review`).
    pub fn handle_evolution_candidate_list(
        &self,
        _plane: SocketPlane,
        req: &EvolutionCandidateListReqV1,
    ) -> Result<EvolutionCandidateListRespV1, DaemonError> {
        let limit = usize::try_from(req.limit.unwrap_or(64))
            .unwrap_or(64)
            .clamp(1, MAX_EVOLUTION_LIST);
        let items = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_evolution_candidates(req.workspace_id, req.state_filter, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(EvolutionCandidateListRespV1 {
            items,
            frozen: self.evolution_frozen.load(Ordering::SeqCst),
        })
    }

    /// Handles `CMD_EVOLUTION_CANDIDATE_PROMOTE` (`0x0BE8`, `Lane::Serial`).
    pub fn handle_evolution_candidate_promote(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &EvolutionCandidatePromoteReqV1,
    ) -> Result<EvolutionCandidatePromoteRespV1, DaemonError> {
        if safe_mode_active(self) {
            return Err(DaemonError::Policy(
                "Safe mode pauses evolution candidate promotion".to_owned(),
            ));
        }
        if let Some(reason) = req.reason.as_deref() {
            validate_evolution_text(reason, MAX_EVOLUTION_TEXT_BYTES, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let existing = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_evolution_candidate(req.candidate_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        }
        .ok_or_else(|| DaemonError::BadRequest("evolution_candidate not found".to_owned()))?;
        let zone01_hash_match = req.expected_zone01_hash_sha256 != [0u8; 32]
            && ct_eq_32(
                &existing.zone01_hash_sha256,
                &req.expected_zone01_hash_sha256,
            );
        let has_proof =
            req.has_cedar_smt_proof && existing.cedar_non_widening_proof_blake3 != [0u8; 32];
        let now_ns = SystemClock.now_ns();
        let ctx = EvolutionPolicyContext {
            source_min_trust_rank: i64::from(existing.source_min_trust_rank),
            canary_pass: false,
            eval_pass3_delta_bp: 0,
            has_declass_receipt: false,
            ranker_emits_verified: false,
            ranker_reads_holdout: false,
            has_cedar_smt_proof: has_proof,
            zone01_hash_match,
            scope_frozen: self.evolution_frozen.load(Ordering::SeqCst),
        };
        evaluate_evolution_policy(
            self,
            plane,
            actor,
            "PromoteEvolutionCandidate",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;
        let candidate = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.promote_evolution_candidate(req.candidate_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let ext = EvolutionExtV1 {
            schema_ver: EVOLUTION_EXT_SCHEMA_VER,
            action: "candidate_promote".to_owned(),
            adapter_id_hex: None,
            candidate_id_hex: Some(hex_lower_bytes(&candidate.candidate_id)),
            digest_blake3: Some(hex_lower_bytes(&candidate.cedar_non_widening_proof_blake3)),
            state: Some(candidate.state.as_str().to_owned()),
            freeze_epoch: None,
            reason: req.reason.clone(),
        };
        let audit_event_seq = append_evolution_audit(self, &ext, actor, now_ns)?;
        Ok(EvolutionCandidatePromoteRespV1 {
            candidate,
            audit_event_seq,
        })
    }

    /// Handles `CMD_EVOLUTION_FREEZE` (`0x0BE9`, `Lane::Control`).
    pub fn handle_evolution_freeze(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &EvolutionFreezeReqV1,
    ) -> Result<EvolutionFreezeRespV1, DaemonError> {
        if let Some(reason) = req.reason.as_deref() {
            validate_evolution_text(reason, MAX_EVOLUTION_TEXT_BYTES, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let now_ns = SystemClock.now_ns();
        let ctx = EvolutionPolicyContext {
            source_min_trust_rank: i64::from(TrustRank::OperatorSigned as u8),
            canary_pass: false,
            eval_pass3_delta_bp: 0,
            has_declass_receipt: false,
            ranker_emits_verified: false,
            ranker_reads_holdout: false,
            has_cedar_smt_proof: false,
            zone01_hash_match: false,
            scope_frozen: false,
        };
        evaluate_evolution_policy(
            self,
            plane,
            actor,
            "EvolutionFreeze",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;
        let freeze_epoch = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.set_evolution_scope_frozen(req.freeze, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        self.evolution_frozen.store(req.freeze, Ordering::SeqCst);
        let ext = EvolutionExtV1 {
            schema_ver: EVOLUTION_EXT_SCHEMA_VER,
            action: if req.freeze {
                "freeze_scope"
            } else {
                "freeze_clear"
            }
            .to_owned(),
            adapter_id_hex: None,
            candidate_id_hex: None,
            digest_blake3: None,
            state: Some(if req.freeze { "Frozen" } else { "Active" }.to_owned()),
            freeze_epoch: Some(freeze_epoch),
            reason: req
                .reason
                .clone()
                .or_else(|| Some(format!("scope={EVOLUTION_ORG_SCOPE}"))),
        };
        let audit_event_seq = append_evolution_audit(self, &ext, actor, now_ns)?;
        Ok(EvolutionFreezeRespV1 {
            frozen: req.freeze,
            freeze_epoch,
            audit_event_seq,
        })
    }
}
