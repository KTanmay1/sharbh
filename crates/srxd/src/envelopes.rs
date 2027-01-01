//! Daemon RPC handlers and tighten-only overlay checks for `RFC-H2` (`0x0DF9..=0x0DFF`).
//!
//! Enforces `EXT_CAP_DELEGATED_POLICY_V1` and `EXT_CAP_A2A_CONTRACT_V1`, Cedar
//! `inv-envelope-1..5`, tighten-only `forbid` overlay verification via `srx-policy`
//! (without linking `srx-verify`), monotonic `'delegated:*'` freezes on `Lane::Control`,
//! and `"srx_envelope_v1"` audit entries into frozen `v1` `srx-audit.db`.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, ENVELOPE_EXT_SCHEMA_VER, EnvelopeExtV1, OutboxSeq,
};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, EnvelopePolicyContext,
    PolicyContext, PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
    inspect_cedar_policies,
};
use srx_proto::{
    A2aNegotiationState, A2aNegotiationStateV1, A2aNegotiationStepReqV1, A2aNegotiationStepRespV1,
    DELEGATED_ORG_SCOPE_ALL, DelegatedPolicyEnvelopeV1, EXT_CAP_A2A_CONTRACT_V1,
    EXT_CAP_DELEGATED_POLICY_V1, EnvelopeDryRunReqV1, EnvelopeDryRunRespV1, EnvelopeListReqV1,
    EnvelopeListRespV1, EnvelopeMintReqV1, EnvelopeRevokeReqV1, EnvelopeRevokeRespV1,
    EnvelopeTemplateId, MAX_ENVELOPE_CEDAR_BYTES, MAX_ENVELOPE_LIST, MAX_ENVELOPE_TEXT_BYTES,
    MAX_RATIFY_PROPOSAL_LIST, RatifyProposalDecideReqV1, RatifyProposalDecideRespV1,
    RatifyProposalListReqV1, RatifyProposalListRespV1, SocketPlane, validate_envelope_text,
};
use srx_sys::{OsClock, SystemClock};
use std::sync::atomic::Ordering;
use uuid::Uuid;

/// `P-03` irreversible or root-authority actions always blocked inside delegated envelopes.
pub const FORBIDDEN_P03_ACTIONS: &[&str] =
    &["ForcePush", "DeclassificationReceipt", "OrgMdmRotate"];

/// Verifies that the peer negotiated [`EXT_CAP_DELEGATED_POLICY_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_envelope_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_DELEGATED_POLICY_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_DELEGATED_POLICY_V1}'"
    )))
}

/// Verifies that the peer negotiated [`EXT_CAP_A2A_CONTRACT_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_a2a_contract_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_A2A_CONTRACT_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_A2A_CONTRACT_V1}'"
    )))
}

/// Proves `overlay_src` is a strict, non-empty, `forbid`-only Cedar overlay via `srx-policy`.
///
/// Returns the BLAKE3 digest of `overlay_src` on success.
pub fn verify_tighten_only_overlay(overlay_src: &str) -> Result<[u8; 32], DaemonError> {
    if overlay_src.trim().is_empty() || overlay_src.len() > MAX_ENVELOPE_CEDAR_BYTES {
        return Err(DaemonError::Policy(
            "custom envelope Cedar overlay must be non-empty and <= 64 KiB".to_owned(),
        ));
    }
    let metas = inspect_cedar_policies(overlay_src)
        .map_err(|e| DaemonError::Policy(format!("invalid custom envelope Cedar overlay: {e}")))?;
    if metas.is_empty() {
        return Err(DaemonError::Policy(
            "custom envelope Cedar overlay contains zero policies".to_owned(),
        ));
    }
    if metas.iter().any(|m| !m.is_forbid) {
        return Err(DaemonError::Policy(
            "custom envelope Cedar overlay must contain forbid rules only".to_owned(),
        ));
    }
    CedarPolicyEngine::with_forbid_overlays([0u8; 32], &[overlay_src.to_owned()])
        .map_err(|e| DaemonError::Policy(format!("tighten-only overlay rejected: {e}")))?;
    Ok(*blake3::hash(overlay_src.as_bytes()).as_bytes())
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

#[allow(clippy::too_many_arguments)]
fn evaluate_envelope_policy(
    runtime: &DaemonRuntime,
    plane: SocketPlane,
    actor: &str,
    action: &str,
    egress_tier: EgressTier,
    action_risk: ActionRisk,
    ctx: &EnvelopePolicyContext,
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
        .evaluate_with_envelope_attrs(&req, ctx, now_ns)
        .map_err(|e| {
            runtime
                .delegated_envelope_denials_total
                .fetch_add(1, Ordering::Relaxed);
            DaemonError::Policy(e.to_string())
        })?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        PolicyVerdict::Forbid { rule_id } => {
            runtime
                .delegated_envelope_denials_total
                .fetch_add(1, Ordering::Relaxed);
            Err(DaemonError::Policy(format!("{action} denied by {rule_id}")))
        }
        PolicyVerdict::RequireApproval { advice_reason, .. } => {
            runtime
                .delegated_envelope_denials_total
                .fetch_add(1, Ordering::Relaxed);
            Err(DaemonError::Policy(format!(
                "{action} requires approval: {advice_reason}"
            )))
        }
        PolicyVerdict::RequireDeclassification { .. } => {
            runtime
                .delegated_envelope_denials_total
                .fetch_add(1, Ordering::Relaxed);
            Err(DaemonError::Policy(format!(
                "{action} requires declassification"
            )))
        }
    }
}

fn append_envelope_audit(
    runtime: &DaemonRuntime,
    ext: &EnvelopeExtV1,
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
    /// Handles `CMD_DELEGATED_ENVELOPE_MINT` (`0x0DF9`, `Lane::Serial`).
    pub fn handle_delegated_envelope_mint(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &EnvelopeMintReqV1,
    ) -> Result<DelegatedPolicyEnvelopeV1, DaemonError> {
        if safe_mode_active(self) {
            return Err(DaemonError::Policy(
                "Safe mode pauses delegated envelope mint".to_owned(),
            ));
        }
        if req.ttl_ns <= 0 {
            return Err(DaemonError::BadRequest(
                "envelope ttl_ns must be positive".to_owned(),
            ));
        }
        if req.max_usd_total_micro == 0 {
            return Err(DaemonError::BadRequest(
                "envelope max_usd_total_micro must be positive".to_owned(),
            ));
        }
        if req.signature.len() != 64 {
            return Err(DaemonError::BadRequest(
                "envelope signature must be 64 bytes".to_owned(),
            ));
        }

        let is_custom =
            req.template_id == EnvelopeTemplateId::Custom || req.custom_cedar_overlay.is_some();
        let (tighten_cedar_blake3, overlay_tighten_only) = if is_custom {
            match req.custom_cedar_overlay.as_deref() {
                Some(src) => match verify_tighten_only_overlay(src) {
                    Ok(digest) => (digest, true),
                    Err(err) => {
                        self.delegated_envelope_denials_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(err);
                    }
                },
                None => ([0u8; 32], false),
            }
        } else {
            let tag = format!("srx.envelope.template/v1:{}", req.template_id.as_str());
            (*blake3::hash(tag.as_bytes()).as_bytes(), true)
        };

        let now_ns = SystemClock.now_ns();
        let ctx = EnvelopePolicyContext {
            revoked: false,
            expired: false,
            budget_exhausted: false,
            scope_frozen: self.delegated_frozen.load(Ordering::SeqCst),
            overlay_tighten_only,
            custom_overlay: is_custom,
            has_ratify_receipt: false,
            target_action: "WriteFile".to_owned(),
            a2a_next_state: String::new(),
        };
        evaluate_envelope_policy(
            self,
            plane,
            actor,
            "MintDelegatedEnvelope",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;

        let envelope = DelegatedPolicyEnvelopeV1 {
            envelope_id: *Uuid::now_v7().as_bytes(),
            workspace_id: req.workspace_id,
            template_id: req.template_id,
            tighten_cedar_blake3,
            issuer_pubkey: req.issuer_pubkey,
            signature: req.signature.clone(),
            revocation_epoch: 0,
            revoked_ns: None,
            max_usd_total_micro: req.max_usd_total_micro,
            spent_micro_usd: 0,
            not_before_ns: now_ns,
            expires_ns: now_ns.saturating_add(req.ttl_ns),
            created_ns: now_ns,
        };
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.insert_delegated_envelope(&envelope)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let ext = EnvelopeExtV1 {
            schema_ver: ENVELOPE_EXT_SCHEMA_VER,
            action: "mint".to_owned(),
            envelope_id_hex: Some(hex_lower_bytes(&envelope.envelope_id)),
            proposal_id_hex: None,
            negotiation_id_hex: None,
            template_id: Some(envelope.template_id.as_str().to_owned()),
            state: Some("Active".to_owned()),
            digest_blake3: Some(hex_lower_bytes(&envelope.tighten_cedar_blake3)),
            reason: None,
        };
        append_envelope_audit(self, &ext, actor, now_ns)?;
        Ok(envelope)
    }

    /// Handles `CMD_DELEGATED_ENVELOPE_LIST` (`0x0DFA`, `Lane::Review`).
    pub fn handle_delegated_envelope_list(
        &self,
        _plane: SocketPlane,
        req: &EnvelopeListReqV1,
    ) -> Result<EnvelopeListRespV1, DaemonError> {
        let limit = usize::try_from(req.limit.unwrap_or(64))
            .unwrap_or(64)
            .clamp(1, MAX_ENVELOPE_LIST);
        let envelopes = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_delegated_envelopes(req.workspace_id, req.include_revoked, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(EnvelopeListRespV1 {
            envelopes,
            frozen: self.delegated_frozen.load(Ordering::SeqCst),
            denials_total: self
                .delegated_envelope_denials_total
                .load(Ordering::Relaxed),
        })
    }

    /// Handles `CMD_DELEGATED_ENVELOPE_DRY_RUN` (`0x0DFB`, `Lane::Review`).
    pub fn handle_delegated_envelope_dry_run(
        &self,
        _plane: SocketPlane,
        req: &EnvelopeDryRunReqV1,
    ) -> Result<EnvelopeDryRunRespV1, DaemonError> {
        let tighten_only_verified = match req.custom_cedar_overlay.as_deref() {
            Some(src) => verify_tighten_only_overlay(src).is_ok(),
            None => req.template_id != EnvelopeTemplateId::Custom,
        };
        Ok(EnvelopeDryRunRespV1 {
            template_id: req.template_id,
            summary: req.template_id.summary().to_owned(),
            tighten_only_verified,
            forbidden_p03_actions: FORBIDDEN_P03_ACTIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            max_usd_total_micro: req.max_usd_total_micro,
            ttl_ns: req.ttl_ns,
        })
    }

    /// Handles `CMD_DELEGATED_ENVELOPE_REVOKE` (`0x0DFC`, `Lane::Control`).
    pub fn handle_delegated_envelope_revoke(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &EnvelopeRevokeReqV1,
    ) -> Result<EnvelopeRevokeRespV1, DaemonError> {
        if let Some(reason) = req.reason.as_deref() {
            validate_envelope_text(reason, MAX_ENVELOPE_TEXT_BYTES, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        if !req.revoke_all && req.envelope_id.is_none() {
            return Err(DaemonError::BadRequest(
                "revoke requires envelope_id or revoke_all = true".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let ctx = EnvelopePolicyContext {
            revoked: false,
            expired: false,
            budget_exhausted: false,
            scope_frozen: false,
            overlay_tighten_only: true,
            custom_overlay: false,
            has_ratify_receipt: false,
            target_action: "Revoke".to_owned(),
            a2a_next_state: String::new(),
        };
        evaluate_envelope_policy(
            self,
            plane,
            actor,
            "RevokeDelegatedEnvelope",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;
        let (revoked_count, policy_epoch, freeze_epoch) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.revoke_delegated_envelopes(req.envelope_id, req.revoke_all, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if req.revoke_all {
            self.delegated_frozen.store(true, Ordering::SeqCst);
        }
        let action = if req.revoke_all {
            "revoke_all"
        } else {
            "revoke"
        };
        let ext = EnvelopeExtV1 {
            schema_ver: ENVELOPE_EXT_SCHEMA_VER,
            action: action.to_owned(),
            envelope_id_hex: req.envelope_id.as_ref().map(|b| hex_lower_bytes(b)),
            proposal_id_hex: None,
            negotiation_id_hex: None,
            template_id: None,
            state: Some("Revoked".to_owned()),
            digest_blake3: None,
            reason: req.reason.clone(),
        };
        append_envelope_audit(self, &ext, actor, now_ns)?;
        Ok(EnvelopeRevokeRespV1 {
            revoked_count,
            policy_epoch,
            freeze_epoch,
            scope: DELEGATED_ORG_SCOPE_ALL.to_owned(),
        })
    }

    /// Handles `CMD_RATIFY_PROPOSAL_LIST` (`0x0DFD`, `Lane::Review`).
    pub fn handle_ratify_proposal_list(
        &self,
        _plane: SocketPlane,
        req: &RatifyProposalListReqV1,
    ) -> Result<RatifyProposalListRespV1, DaemonError> {
        let limit = usize::try_from(req.limit.unwrap_or(64))
            .unwrap_or(64)
            .clamp(1, MAX_RATIFY_PROPOSAL_LIST);
        let proposals = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_ratification_proposals(req.status_filter, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(RatifyProposalListRespV1 { proposals })
    }

    /// Handles `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`, `Lane::Serial`).
    pub fn handle_ratify_proposal_decide(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &RatifyProposalDecideReqV1,
    ) -> Result<RatifyProposalDecideRespV1, DaemonError> {
        if let Some(reason) = req.reason.as_deref() {
            validate_envelope_text(reason, MAX_ENVELOPE_TEXT_BYTES, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let now_ns = SystemClock.now_ns();
        let ctx = EnvelopePolicyContext {
            revoked: false,
            expired: false,
            budget_exhausted: false,
            scope_frozen: req.ratify && self.delegated_frozen.load(Ordering::SeqCst),
            overlay_tighten_only: true,
            custom_overlay: false,
            has_ratify_receipt: req.decision_receipt_blake3 != [0u8; 32],
            target_action: "WriteFile".to_owned(),
            a2a_next_state: String::new(),
        };
        evaluate_envelope_policy(
            self,
            plane,
            actor,
            "RatifyProposal",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;
        let proposal = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.decide_ratification_proposal(
                req.proposal_id,
                req.ratify,
                req.decision_receipt_blake3,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
        }
        .ok_or_else(|| DaemonError::BadRequest("proposal not found or not Pending".to_owned()))?;

        let ext = EnvelopeExtV1 {
            schema_ver: ENVELOPE_EXT_SCHEMA_VER,
            action: if req.ratify { "ratify" } else { "reject" }.to_owned(),
            envelope_id_hex: Some(hex_lower_bytes(&proposal.envelope_id)),
            proposal_id_hex: Some(hex_lower_bytes(&proposal.proposal_id)),
            negotiation_id_hex: None,
            template_id: None,
            state: Some(proposal.status.as_str().to_owned()),
            digest_blake3: Some(hex_lower_bytes(&req.decision_receipt_blake3)),
            reason: req.reason.clone(),
        };
        append_envelope_audit(self, &ext, actor, now_ns)?;
        Ok(RatifyProposalDecideRespV1 { proposal })
    }

    /// Handles `CMD_A2A_NEGOTIATION_STEP` (`0x0DFF`, `Lane::Serial`).
    pub fn handle_a2a_negotiation_step(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &A2aNegotiationStepReqV1,
    ) -> Result<A2aNegotiationStepRespV1, DaemonError> {
        if safe_mode_active(self) {
            return Err(DaemonError::Policy(
                "Safe mode pauses A2A negotiation step".to_owned(),
            ));
        }
        if req.peer_card_blake3 == [0u8; 32] || req.payload_cas_blake3 == [0u8; 32] {
            return Err(DaemonError::BadRequest(
                "A2A negotiation digests must be non-zero".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let has_ratify_receipt = req.ratify_receipt_blake3.is_some_and(|d| d != [0u8; 32]);
        let ctx = EnvelopePolicyContext {
            revoked: false,
            expired: false,
            budget_exhausted: false,
            scope_frozen: self.delegated_frozen.load(Ordering::SeqCst)
                && req.next_state != A2aNegotiationState::Rejected,
            overlay_tighten_only: true,
            custom_overlay: false,
            has_ratify_receipt,
            target_action: "WriteFile".to_owned(),
            a2a_next_state: req.next_state.as_str().to_owned(),
        };
        evaluate_envelope_policy(
            self,
            plane,
            actor,
            "StepA2aNegotiation",
            self.axes.egress,
            ActionRisk::LocalReversible,
            &ctx,
            now_ns,
        )?;
        let negotiation = A2aNegotiationStateV1 {
            negotiation_id: req.negotiation_id,
            peer_card_blake3: req.peer_card_blake3,
            peer_trust_rank: 0,
            state: req.next_state,
            contract_batch_id: req.contract_batch_id,
            payload_cas_blake3: req.payload_cas_blake3,
            updated_ns: now_ns,
        };
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_a2a_contract_negotiation(&negotiation)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let ext = EnvelopeExtV1 {
            schema_ver: ENVELOPE_EXT_SCHEMA_VER,
            action: "a2a_step".to_owned(),
            envelope_id_hex: None,
            proposal_id_hex: None,
            negotiation_id_hex: Some(hex_lower_bytes(&negotiation.negotiation_id)),
            template_id: None,
            state: Some(negotiation.state.as_str().to_owned()),
            digest_blake3: Some(hex_lower_bytes(&negotiation.payload_cas_blake3)),
            reason: None,
        };
        append_envelope_audit(self, &ext, actor, now_ns)?;
        Ok(A2aNegotiationStepRespV1 { negotiation })
    }
}
