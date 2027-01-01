//! Daemon RPC handlers for `RFC-H1B` speculative drafts (`0x0BE0..=0x0BE3`).
//!
//! Enforces `EXT_CAP_SPECULATE_V1`, Cedar `inv-speculate-4`, `HEAD`-drift silent eviction,
//! monotonic `org_policy_state` freeze (`'speculate:drafts'`), and `"srx_speculate_v1"` audits.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{SPECULATE_EXT_SCHEMA_VER, SPECULATE_ORG_SCOPE, SpeculateExtV1};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, PolicyContext, PolicyRequest, PolicyVerdict,
    SandboxTier, SessionId, SpeculatePolicyContext, SurfaceKind, TrustRank,
};
use srx_proto::{
    EXT_CAP_SPECULATE_V1, MAX_SPECULATE_DRAFT_LIST, SocketPlane, SpeculateDraftDiscardReqV1,
    SpeculateDraftDiscardRespV1, SpeculateDraftListReqV1, SpeculateDraftListRespV1,
    SpeculateDraftOpenReqV1, SpeculateDraftOpenRespV1, SpeculateDraftState, SpeculateFreezeReqV1,
    SpeculateFreezeRespV1, rpc_kind, validate_speculate_text,
};
use srx_store::OrgPolicyStateRow;
use srx_sys::{OsClock, SystemClock};
use std::sync::atomic::Ordering;

/// Verifies that the peer negotiated [`EXT_CAP_SPECULATE_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_speculate_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_SPECULATE_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_SPECULATE_V1}'"
    )))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn validate_oid(raw: &[u8], label: &str) -> Result<(), DaemonError> {
    if raw.len() != 20 && raw.len() != 32 {
        return Err(DaemonError::BadRequest(format!(
            "{label} must be 20 or 32 bytes"
        )));
    }
    if raw.iter().all(|&b| b == 0) {
        return Err(DaemonError::BadRequest(format!(
            "{label} must not be all-zero"
        )));
    }
    Ok(())
}

fn validate_draft_id(draft_id: &[u8; 16]) -> Result<(), DaemonError> {
    if *draft_id == [0u8; 16] {
        return Err(DaemonError::BadRequest(
            "draft_id must not be all-zero".to_owned(),
        ));
    }
    Ok(())
}

fn validate_actor(actor: &str) -> Result<(), DaemonError> {
    validate_speculate_text(actor, 128, "actor").map_err(|e| DaemonError::BadRequest(e.to_string()))
}

fn evaluate_speculate_human_action(
    runtime: &DaemonRuntime,
    plane: SocketPlane,
    actor: &str,
    action: &str,
    frozen: bool,
    now_ns: i64,
) -> Result<(), DaemonError> {
    validate_actor(actor)?;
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
            egress_tier: EgressTier::AirgapLocal,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::LocalReversible,
            human_approved: true,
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
    let ctx = SpeculatePolicyContext {
        opt_in: true,
        power_admitted: true,
        scope_frozen: frozen,
        plan_digest_signed: true,
        projected_cloud_spend_micro_usd: 0,
        cap_cloud_spend_micro_usd: 0,
    };
    let decision = runtime
        .policy
        .read()
        .map_err(|_| DaemonError::Store("policy lock poisoned".to_owned()))?
        .evaluate_with_speculate_attrs(&req, &ctx, now_ns)
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        PolicyVerdict::Forbid { rule_id } => Err(DaemonError::Policy(rule_id)),
        PolicyVerdict::RequireApproval { advice_reason } => Err(DaemonError::Policy(advice_reason)),
        PolicyVerdict::RequireDeclassification { rule_id, .. } => Err(DaemonError::Policy(rule_id)),
    }
}

fn enqueue_audit(
    runtime: &DaemonRuntime,
    ext: &SpeculateExtV1,
    actor: &str,
    now_ns: i64,
) -> Result<(), DaemonError> {
    let db = runtime
        .kernel_db
        .lock()
        .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
    db.enqueue_speculate_audit(ext, actor, now_ns)
        .map_err(|e| DaemonError::Store(e.to_string()))
}

impl DaemonRuntime {
    /// Handles `CMD_SPECULATE_DRAFT_LIST` (`0x0BE0`, `Lane::Review`).
    pub fn handle_speculate_draft_list(
        &self,
        plane: SocketPlane,
        req: &SpeculateDraftListReqV1,
    ) -> Result<SpeculateDraftListRespV1, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_SPECULATE_DRAFT_LIST,
            ));
        }
        let workspace_id = req.workspace_id.unwrap_or([0u8; 16]);
        let limit = usize::from(req.limit.max(1)).min(MAX_SPECULATE_DRAFT_LIST);
        let now_ns = SystemClock.now_ns();
        let evicted_ids = if let Some(head_oid) = req.current_head_oid.as_deref() {
            validate_oid(head_oid, "current_head_oid")?;
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.evict_drifted_speculative_prebuilds(workspace_id, head_oid, "head_drift")
                .map_err(|e| DaemonError::Store(e.to_string()))?
        } else {
            Vec::new()
        };
        if !evicted_ids.is_empty() {
            self.speculative_evictions_total
                .fetch_add(evicted_ids.len() as u64, Ordering::Relaxed);
            for draft_id in &evicted_ids {
                let ext = SpeculateExtV1 {
                    schema_ver: SPECULATE_EXT_SCHEMA_VER,
                    action: "draft_evicted".to_owned(),
                    draft_id_hex: Some(hex_lower(draft_id)),
                    workspace_id_hex: Some(hex_lower(&workspace_id)),
                    plan_digest_blake3: None,
                    state: Some(SpeculateDraftState::Evicted.as_str().to_owned()),
                    cloud_spend_micro_usd: None,
                    freeze_scope: None,
                    reason: Some("head_drift".to_owned()),
                };
                enqueue_audit(self, &ext, "srxd", now_ns)?;
            }
        }
        let rows = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_speculative_prebuilds(workspace_id, None, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(SpeculateDraftListRespV1 {
            drafts: rows.into_iter().map(|r| r.to_wire()).collect(),
            frozen: self.speculate_frozen.load(Ordering::SeqCst),
            speculative_evictions_total: self.speculative_evictions_total.load(Ordering::Relaxed),
            ac_power_skips_total: self.ac_power_skips_total.load(Ordering::Relaxed),
        })
    }

    /// Handles `CMD_SPECULATE_DRAFT_OPEN` (`0x0BE1`, `Lane::Serial`).
    pub fn handle_speculate_draft_open(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &SpeculateDraftOpenReqV1,
    ) -> Result<SpeculateDraftOpenRespV1, DaemonError> {
        validate_draft_id(&req.draft_id)?;
        validate_oid(&req.current_head_oid, "current_head_oid")?;
        let now_ns = SystemClock.now_ns();
        let frozen = self.speculate_frozen.load(Ordering::SeqCst);
        evaluate_speculate_human_action(self, plane, actor, "SpeculateDraftOpen", frozen, now_ns)?;
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
            ));
        }
        if frozen {
            return Err(DaemonError::Policy(
                "speculate scope 'speculate:drafts' is frozen".to_owned(),
            ));
        }
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_speculative_prebuild(req.draft_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        }
        .ok_or_else(|| DaemonError::BadRequest("speculative draft not found".to_owned()))?;

        if row.base_head_oid != req.current_head_oid {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.transition_speculative_prebuild(
                req.draft_id,
                SpeculateDraftState::Evicted,
                None,
                None,
                None,
                Some("head_drift"),
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            drop(db);
            self.speculative_evictions_total
                .fetch_add(1, Ordering::Relaxed);
            let ext = SpeculateExtV1 {
                schema_ver: SPECULATE_EXT_SCHEMA_VER,
                action: "draft_evicted".to_owned(),
                draft_id_hex: Some(hex_lower(&req.draft_id)),
                workspace_id_hex: Some(hex_lower(&row.workspace_id)),
                plan_digest_blake3: Some(hex_lower(&row.plan_digest_blake3)),
                state: Some(SpeculateDraftState::Evicted.as_str().to_owned()),
                cloud_spend_micro_usd: Some(row.cloud_spend_micro_usd),
                freeze_scope: None,
                reason: Some("head_drift".to_owned()),
            };
            enqueue_audit(self, &ext, actor, now_ns)?;
            return Ok(SpeculateDraftOpenRespV1 {
                draft_id: req.draft_id,
                state: SpeculateDraftState::Evicted,
                ghost_commit_oid: None,
                evicted_reason: Some("head_drift".to_owned()),
            });
        }

        if row.state != SpeculateDraftState::Ready {
            return Err(DaemonError::BadRequest(format!(
                "draft must be Ready to open, found {}",
                row.state.as_str()
            )));
        }

        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.transition_speculative_prebuild(
                req.draft_id,
                SpeculateDraftState::Opened,
                None,
                None,
                None,
                None,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let ext = SpeculateExtV1 {
            schema_ver: SPECULATE_EXT_SCHEMA_VER,
            action: "draft_open".to_owned(),
            draft_id_hex: Some(hex_lower(&req.draft_id)),
            workspace_id_hex: Some(hex_lower(&row.workspace_id)),
            plan_digest_blake3: Some(hex_lower(&row.plan_digest_blake3)),
            state: Some(SpeculateDraftState::Opened.as_str().to_owned()),
            cloud_spend_micro_usd: Some(row.cloud_spend_micro_usd),
            freeze_scope: None,
            reason: None,
        };
        enqueue_audit(self, &ext, actor, now_ns)?;
        Ok(SpeculateDraftOpenRespV1 {
            draft_id: req.draft_id,
            state: SpeculateDraftState::Opened,
            ghost_commit_oid: row.ghost_commit_oid,
            evicted_reason: None,
        })
    }

    /// Handles `CMD_SPECULATE_DRAFT_DISCARD` (`0x0BE2`, `Lane::Serial`).
    pub fn handle_speculate_draft_discard(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &SpeculateDraftDiscardReqV1,
    ) -> Result<SpeculateDraftDiscardRespV1, DaemonError> {
        validate_draft_id(&req.draft_id)?;
        let now_ns = SystemClock.now_ns();
        let frozen = self.speculate_frozen.load(Ordering::SeqCst);
        evaluate_speculate_human_action(
            self,
            plane,
            actor,
            "SpeculateDraftDiscard",
            frozen,
            now_ns,
        )?;
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
            ));
        }
        let reason = match req.reason.as_deref() {
            Some(raw) => {
                validate_speculate_text(raw, 256, "discard reason")
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                raw.to_owned()
            }
            None => "operator_discard".to_owned(),
        };
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_speculative_prebuild(req.draft_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        }
        .ok_or_else(|| DaemonError::BadRequest("speculative draft not found".to_owned()))?;

        if matches!(
            row.state,
            SpeculateDraftState::Evicted | SpeculateDraftState::Opened
        ) {
            return Err(DaemonError::BadRequest(format!(
                "draft in terminal state {} cannot be discarded",
                row.state.as_str()
            )));
        }

        let cas_unpinned = u32::from(row.evidence_cas_blake3.is_some());
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.transition_speculative_prebuild(
                req.draft_id,
                SpeculateDraftState::Evicted,
                None,
                None,
                None,
                Some(&reason),
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        self.speculative_evictions_total
            .fetch_add(1, Ordering::Relaxed);
        let ext = SpeculateExtV1 {
            schema_ver: SPECULATE_EXT_SCHEMA_VER,
            action: "draft_discard".to_owned(),
            draft_id_hex: Some(hex_lower(&req.draft_id)),
            workspace_id_hex: Some(hex_lower(&row.workspace_id)),
            plan_digest_blake3: Some(hex_lower(&row.plan_digest_blake3)),
            state: Some(SpeculateDraftState::Evicted.as_str().to_owned()),
            cloud_spend_micro_usd: Some(row.cloud_spend_micro_usd),
            freeze_scope: None,
            reason: Some(reason),
        };
        enqueue_audit(self, &ext, actor, now_ns)?;
        Ok(SpeculateDraftDiscardRespV1 {
            draft_id: req.draft_id,
            state: SpeculateDraftState::Evicted,
            cas_unpinned,
        })
    }

    /// Handles `CMD_SPECULATE_FREEZE` (`0x0BE3`, `Lane::Control`).
    pub fn handle_speculate_freeze(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &SpeculateFreezeReqV1,
    ) -> Result<SpeculateFreezeRespV1, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let current_frozen = self.speculate_frozen.load(Ordering::SeqCst);
        evaluate_speculate_human_action(
            self,
            plane,
            actor,
            "SpeculateFreeze",
            current_frozen,
            now_ns,
        )?;
        if plane == SocketPlane::Worker {
            return Err(DaemonError::UnauthorizedPlane(
                rpc_kind::CMD_SPECULATE_FREEZE,
            ));
        }
        let reason = match req.reason.as_deref() {
            Some(raw) => {
                validate_speculate_text(raw, 256, "freeze reason")
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                Some(raw.to_owned())
            }
            None => None,
        };
        let (policy_epoch, freeze_epoch) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let prev = db
                .get_org_policy_state(SPECULATE_ORG_SCOPE)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let next_policy_epoch = prev
                .as_ref()
                .map_or(1, |r| r.policy_epoch.saturating_add(1));
            let next_freeze_epoch = prev
                .as_ref()
                .map_or(1, |r| r.freeze_epoch.saturating_add(1));
            let row = OrgPolicyStateRow {
                org_scope: SPECULATE_ORG_SCOPE.to_owned(),
                signer_set_epoch: prev.as_ref().map_or(0, |r| r.signer_set_epoch),
                policy_epoch: next_policy_epoch,
                not_after_ns: i64::MAX,
                max_wall_ns: 0,
                elapsed_wall_ns: 0,
                freeze_active: req.freeze,
                freeze_epoch: next_freeze_epoch,
                updated_ns: now_ns,
            };
            db.upsert_org_policy_state(&row)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            (next_policy_epoch, next_freeze_epoch)
        };
        self.speculate_frozen.store(req.freeze, Ordering::SeqCst);
        let ext = SpeculateExtV1 {
            schema_ver: SPECULATE_EXT_SCHEMA_VER,
            action: if req.freeze {
                "freeze_scope"
            } else {
                "freeze_clear"
            }
            .to_owned(),
            draft_id_hex: None,
            workspace_id_hex: None,
            plan_digest_blake3: None,
            state: None,
            cloud_spend_micro_usd: None,
            freeze_scope: Some(SPECULATE_ORG_SCOPE.to_owned()),
            reason,
        };
        enqueue_audit(self, &ext, actor, now_ns)?;
        Ok(SpeculateFreezeRespV1 {
            scope: SPECULATE_ORG_SCOPE.to_owned(),
            frozen: req.freeze,
            policy_epoch,
            freeze_epoch,
        })
    }
}
