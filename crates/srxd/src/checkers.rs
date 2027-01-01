//! Daemon RPC handlers and pure broker helpers for `RFC-H1C` (`0x0DF6..=0x0DF8`).
//!
//! Enforces `EXT_CAP_CHECKER_LIB_V1`, Cedar `inv-checker-1..3`, `TwoHalvesLivenessReceipt`
//! promotion gates, quarantine-first anti-eviction tombstones under `"srx_checker_lib_v1"`,
//! and contention-gated `Exact`-only symbol edit leases.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, CHECKER_LIB_EXT_SCHEMA_VER, CheckerLibExtV1, OutboxSeq,
};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CheckerPolicyContext, EgressTier, PolicyContext,
    PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_proto::{
    CheckerLibListReqV1, CheckerLibListRespV1, CheckerLibraryStatV1, CheckerLifecycleState,
    CheckerMutateOp, CheckerMutateReqV1, CheckerMutateRespV1, EXT_CAP_CHECKER_LIB_V1,
    GraphCompleteness, MAX_CHECKER_LIB_LIST, MAX_SYMBOL_LEASE_LIST, MIN_OCC_LEAF_CONFLICTS,
    OCC_MERGE_WINDOW, SocketPlane, SymbolLeaseStatusReqV1, SymbolLeaseStatusRespV1,
    validate_checker_text,
};
use srx_sys::{OsClock, SystemClock};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use uuid::Uuid;

/// Verifies that the peer negotiated [`EXT_CAP_CHECKER_LIB_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_checker_lib_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_CHECKER_LIB_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_CHECKER_LIB_V1}'"
    )))
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns `true` when `file_path` or `symbol_id` disqualifies optimistic symbol-level locking.
pub fn is_occ_disqualified_path_or_symbol(file_path: &str, symbol_id: &str) -> bool {
    let lower_path = file_path.to_ascii_lowercase();
    let file_name = lower_path.rsplit('/').next().unwrap_or(lower_path.as_str());
    if matches!(file_name, "cargo.toml" | "cargo.lock") {
        return true;
    }
    let lower_sym = symbol_id.to_ascii_lowercase();
    lower_sym.contains("proc_macro")
        || lower_sym.contains("macro_rules")
        || lower_sym.contains("blanket_impl")
        || lower_sym.contains("#macro")
}

/// Evaluates the contention and precision gate for symbol-level OCC brokering.
///
/// Returns `Ok(())` only when contention crosses `>= 3` conflicts per `100` merges,
/// `completeness == GraphCompleteness::Exact`, and the target is not disqualified.
pub fn evaluate_occ_gate(
    leaf_conflicts_in_window: u64,
    merges_in_window: u64,
    completeness: GraphCompleteness,
    file_path: &str,
    symbol_id: &str,
) -> Result<(), &'static str> {
    if completeness != GraphCompleteness::Exact {
        return Err("Partial code index");
    }
    if is_occ_disqualified_path_or_symbol(file_path, symbol_id) {
        return Err("Disqualified target for symbol OCC");
    }
    let effective_window = merges_in_window.max(OCC_MERGE_WINDOW);
    let crossed = leaf_conflicts_in_window.saturating_mul(OCC_MERGE_WINDOW)
        >= MIN_OCC_LEAF_CONFLICTS.saturating_mul(effective_window);
    if !crossed {
        return Err("Contention threshold not met");
    }
    Ok(())
}

/// Selects only `Active` checkers whose declared symbol cone intersects `changed_symbols`.
pub fn select_symbol_cone_checkers<'a>(
    active: &'a [CheckerLibraryStatV1],
    changed_symbols: &[String],
    checker_cones: &BTreeMap<String, Vec<String>>,
) -> Vec<&'a CheckerLibraryStatV1> {
    if changed_symbols.is_empty() {
        return Vec::new();
    }
    active
        .iter()
        .filter(|chk| chk.state == CheckerLifecycleState::Active)
        .filter(|chk| {
            checker_cones
                .get(&chk.checker_id)
                .is_some_and(|cone| cone.iter().any(|sym| changed_symbols.contains(sym)))
        })
        .collect()
}

fn trust_rank_to_i64(rank: TrustRank) -> i64 {
    match rank {
        TrustRank::UntrustedExternal => 0,
        TrustRank::RepoUnverified => 1,
        TrustRank::ToolOutput => 2,
        TrustRank::VerifiedArtifact => 3,
        TrustRank::OperatorSigned => 4,
    }
}

fn evaluate_checker_policy(
    runtime: &DaemonRuntime,
    plane: SocketPlane,
    actor: &str,
    ctx: &CheckerPolicyContext,
    now_ns: i64,
) -> Result<(), DaemonError> {
    let principal_type = match plane {
        SocketPlane::Worker => "Worker",
        SocketPlane::Client | SocketPlane::Admin => "User",
    };
    let req = PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: actor.to_owned(),
        action: "CheckerMutate".to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: ctx.session_tainted,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: match ctx.source_trust_rank {
                4 => TrustRank::OperatorSigned,
                3 => TrustRank::VerifiedArtifact,
                2 => TrustRank::ToolOutput,
                1 => TrustRank::RepoUnverified,
                _ => TrustRank::UntrustedExternal,
            },
            action_risk: ActionRisk::LocalReversible,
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
        .evaluate_with_checker_attrs(&req, ctx, now_ns)
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
    match decision.verdict {
        PolicyVerdict::Permit => Ok(()),
        PolicyVerdict::Forbid { rule_id } => Err(DaemonError::Policy(format!(
            "CheckerMutate denied by {rule_id}"
        ))),
        PolicyVerdict::RequireApproval { advice_reason, .. } => Err(DaemonError::Policy(format!(
            "CheckerMutate requires approval: {advice_reason}"
        ))),
        PolicyVerdict::RequireDeclassification { .. } => Err(DaemonError::Policy(
            "CheckerMutate requires declassification".to_owned(),
        )),
    }
}

fn append_checker_audit(
    runtime: &DaemonRuntime,
    ext: &CheckerLibExtV1,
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
    /// Handles `CMD_CHECKER_LIB_LIST` (`0x0DF6`, `Lane::Review`).
    pub fn handle_checker_lib_list(
        &self,
        _plane: SocketPlane,
        req: &CheckerLibListReqV1,
    ) -> Result<CheckerLibListRespV1, DaemonError> {
        let limit = usize::try_from(req.limit.unwrap_or(64))
            .unwrap_or(64)
            .clamp(1, MAX_CHECKER_LIB_LIST);
        let (items, quarantined_count) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let list = db
                .list_checker_library_stats(req.state_filter, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let quarantined = db
                .list_checker_library_stats(
                    Some(CheckerLifecycleState::Quarantined),
                    MAX_CHECKER_LIB_LIST,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .len() as u64;
            (list, quarantined)
        };
        Ok(CheckerLibListRespV1 {
            items,
            quarantined_count,
            pruned_total: self.checker_pruned_total.load(Ordering::Relaxed),
        })
    }

    /// Handles `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`, `Lane::Serial`).
    pub fn handle_checker_lib_mutate(
        &self,
        plane: SocketPlane,
        actor: &str,
        req: &CheckerMutateReqV1,
    ) -> Result<CheckerMutateRespV1, DaemonError> {
        validate_checker_text(&req.checker_id, 128, "checker_id")
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if let Some(reason) = req.reason.as_deref() {
            validate_checker_text(reason, 256, "reason")
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let now_ns = SystemClock.now_ns();
        let has_liveness_receipt = req.liveness_receipt_blake3.is_some_and(|d| d != [0u8; 32])
            && req.liveness_clean_passed
            && req.liveness_planted_caught
            && req.wasm_blake3 != req.liveness_receipt_blake3;
        let has_approval_receipt = req.retired_approval_blake3.is_some_and(|d| d != [0u8; 32]);
        let policy_ctx = CheckerPolicyContext {
            op: req.op.as_str().to_owned(),
            has_approval_receipt,
            source_trust_rank: req.source_trust_rank.map_or(0, trust_rank_to_i64),
            session_tainted: req.session_tainted,
            has_liveness_receipt,
        };
        evaluate_checker_policy(self, plane, actor, &policy_ctx, now_ns)?;

        let existing = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_checker_library_stat(&req.checker_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };

        let (next_stat, audit_action, walkthrough_required) = match req.op {
            CheckerMutateOp::Promote => {
                let wasm_blake3 = req.wasm_blake3.ok_or_else(|| {
                    DaemonError::BadRequest("Promote requires wasm_blake3".to_owned())
                })?;
                let liveness_receipt_blake3 = req.liveness_receipt_blake3.ok_or_else(|| {
                    DaemonError::BadRequest("Promote requires liveness_receipt_blake3".to_owned())
                })?;
                if wasm_blake3 == [0u8; 32] || liveness_receipt_blake3 == [0u8; 32] {
                    return Err(DaemonError::BadRequest(
                        "Promote digests must be non-zero".to_owned(),
                    ));
                }
                if wasm_blake3 == liveness_receipt_blake3 {
                    return Err(DaemonError::BadRequest(
                        "liveness_receipt_blake3 must differ from wasm_blake3".to_owned(),
                    ));
                }
                let stat = CheckerLibraryStatV1 {
                    checker_id: req.checker_id.clone(),
                    wasm_blake3,
                    liveness_receipt_blake3,
                    retired_approval_blake3: None,
                    state: CheckerLifecycleState::Active,
                    runs_total: existing.as_ref().map_or(0, |r| r.runs_total),
                    catches_total: existing.as_ref().map_or(0, |r| r.catches_total),
                    false_positives_total: existing.as_ref().map_or(0, |r| r.false_positives_total),
                    p95_ms: existing.as_ref().map_or(0, |r| r.p95_ms),
                    updated_ns: now_ns,
                };
                (stat, "promote", false)
            }
            CheckerMutateOp::Quarantine => {
                let mut stat = existing.ok_or_else(|| {
                    DaemonError::BadRequest(format!("checker '{}' not found", req.checker_id))
                })?;
                if stat.state == CheckerLifecycleState::Retired {
                    return Err(DaemonError::BadRequest(
                        "cannot quarantine a Retired checker".to_owned(),
                    ));
                }
                stat.state = CheckerLifecycleState::Quarantined;
                stat.updated_ns = now_ns;
                self.checker_pruned_total.fetch_add(1, Ordering::Relaxed);
                (stat, "quarantine_tombstone", true)
            }
            CheckerMutateOp::Restore => {
                let mut stat = existing.ok_or_else(|| {
                    DaemonError::BadRequest(format!("checker '{}' not found", req.checker_id))
                })?;
                if stat.state == CheckerLifecycleState::Retired {
                    return Err(DaemonError::BadRequest(
                        "cannot restore a Retired checker".to_owned(),
                    ));
                }
                stat.state = CheckerLifecycleState::Active;
                stat.updated_ns = now_ns;
                (stat, "restore", false)
            }
            CheckerMutateOp::Retire => {
                let mut stat = existing.ok_or_else(|| {
                    DaemonError::BadRequest(format!("checker '{}' not found", req.checker_id))
                })?;
                let approval = req.retired_approval_blake3.ok_or_else(|| {
                    DaemonError::BadRequest("Retire requires retired_approval_blake3".to_owned())
                })?;
                stat.retired_approval_blake3 = Some(approval);
                stat.state = CheckerLifecycleState::Retired;
                stat.updated_ns = now_ns;
                self.checker_pruned_total.fetch_add(1, Ordering::Relaxed);
                (stat, "retire", false)
            }
        };

        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_checker_library_stat(&next_stat)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }

        let ext = CheckerLibExtV1 {
            schema_ver: CHECKER_LIB_EXT_SCHEMA_VER,
            action: audit_action.to_owned(),
            checker_id: next_stat.checker_id.clone(),
            wasm_blake3: hex_lower(&next_stat.wasm_blake3),
            liveness_receipt_blake3: hex_lower(&next_stat.liveness_receipt_blake3),
            retired_approval_blake3: next_stat.retired_approval_blake3.as_ref().map(hex_lower),
            state: next_stat.state.as_str().to_owned(),
            walkthrough_required,
            reason: req.reason.clone(),
        };
        let audit_event_seq = append_checker_audit(self, &ext, actor, now_ns)?;
        Ok(CheckerMutateRespV1 {
            stat: next_stat,
            walkthrough_required,
            audit_event_seq,
        })
    }

    /// Handles `CMD_SYMBOL_LEASE_STATUS` (`0x0DF8`, `Lane::Review`).
    pub fn handle_symbol_lease_status(
        &self,
        _plane: SocketPlane,
        req: &SymbolLeaseStatusReqV1,
    ) -> Result<SymbolLeaseStatusRespV1, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let limit = usize::try_from(req.limit.unwrap_or(64))
            .unwrap_or(64)
            .clamp(1, MAX_SYMBOL_LEASE_LIST);
        let leases = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_active_symbol_edit_leases(req.workspace_id, now_ns, limit)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let leaf_conflicts_in_window = self.occ_leaf_conflicts_in_window.load(Ordering::Relaxed);
        let merges_in_window = self.occ_merges_in_window.load(Ordering::Relaxed);
        let completeness = if self.occ_graph_exact.load(Ordering::Relaxed) {
            GraphCompleteness::Exact
        } else {
            GraphCompleteness::Partial
        };
        let occ_enabled = evaluate_occ_gate(
            leaf_conflicts_in_window,
            merges_in_window,
            completeness,
            "src/lib.rs",
            "crate::leaf",
        )
        .is_ok();
        Ok(SymbolLeaseStatusRespV1 {
            occ_enabled,
            leaf_conflicts_in_window,
            merges_in_window,
            graph_completeness: completeness,
            partial_index_badge: completeness != GraphCompleteness::Exact,
            tier2_fallback_count: self.occ_tier2_fallbacks_total.load(Ordering::Relaxed),
            leases,
        })
    }
}
