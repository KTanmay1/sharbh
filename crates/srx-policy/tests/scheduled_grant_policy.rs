//! External Tier 1 tests for converged `ADR-0046` scheduled grant and MCP reverse-RPC invariants.

use ed25519_dalek::SigningKey;
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext, PolicyError,
    PolicyRequest, PolicyVerdict, SandboxTier, ScheduledGrantPolicyContext, SessionId, SurfaceKind,
    TrustRank,
};

fn base_req(
    action: &str,
    principal_type: &str,
    principal_id: &str,
    resource_type: &str,
    egress_tier: EgressTier,
) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: principal_id.to_owned(),
        action: action.to_owned(),
        resource_type: resource_type.to_owned(),
        resource_id: "repo-1".to_owned(),
        context: PolicyContext {
            session_id: SessionId([1u8; 16]),
            autonomy_mode: AutonomyMode::SupervisedWave,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::LocalStateWrite,
            target_is_pinned_llm_provider: false,
            has_verified_tier3_override: false,
            human_approved: true,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            pinned_allowlist_match: true,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Cli,
            peer_role: String::new(),
            peer_verified: false,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    }
}

fn engine() -> Result<CedarPolicyEngine, PolicyError> {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    CedarPolicyEngine::new(sk.verifying_key().to_bytes())
}

#[test]
fn permit_worker_and_inv_sched_1_through_5_fail_closed() -> Result<(), PolicyError> {
    let eng = engine()?;
    let now = 1_700_000_000_000_000_000i64;
    let valid = ScheduledGrantPolicyContext {
        valid: true,
        revoked: false,
        budget_ok: true,
        airgap_safe: true,
    };

    // ScheduledGrantRunner permits in both AirgapLocal (when airgap_safe) and LanVpnMesh.
    let ok_airgap = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "ExecuteScheduledAutomation",
            "Worker",
            "ScheduledGrantRunner",
            "Repo",
            EgressTier::AirgapLocal,
        ),
        &valid,
        now,
    )?;
    assert_eq!(ok_airgap.verdict, PolicyVerdict::Permit);

    // inv-sched-1: non-Worker or wrong workerKind forbidden.
    let wrong_worker = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "ExecuteScheduledAutomation",
            "Worker",
            "OtherWorker",
            "Repo",
            EgressTier::LanVpnMesh,
        ),
        &valid,
        now,
    )?;
    assert!(matches!(wrong_worker.verdict, PolicyVerdict::Forbid { .. }));
    assert!(
        wrong_worker
            .determining_policy_ids
            .iter()
            .any(|id| id == "inv-sched-1-deny-non-worker-exec")
    );

    // inv-sched-4: AirgapLocal requires airgap_safe == true.
    let mut bad_airgap = valid.clone();
    bad_airgap.airgap_safe = false;
    let d4 = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "ExecuteScheduledAutomation",
            "Worker",
            "ScheduledGrantRunner",
            "Repo",
            EgressTier::AirgapLocal,
        ),
        &bad_airgap,
        now,
    )?;
    assert!(
        d4.determining_policy_ids
            .iter()
            .any(|id| id == "inv-sched-4-airgap-egress")
    );

    // inv-sched-5: invalid, revoked, or over-budget MUST be forbidden even outside AirgapLocal.
    let cases = [
        ScheduledGrantPolicyContext {
            valid: false,
            ..valid.clone()
        },
        ScheduledGrantPolicyContext {
            revoked: true,
            ..valid.clone()
        },
        ScheduledGrantPolicyContext {
            budget_ok: false,
            ..valid.clone()
        },
    ];
    for bad in &cases {
        let d = eng.evaluate_with_scheduled_grant_attrs(
            &base_req(
                "ExecuteScheduledAutomation",
                "Worker",
                "ScheduledGrantRunner",
                "Repo",
                EgressTier::LanVpnMesh,
            ),
            bad,
            now,
        )?;
        assert!(matches!(d.verdict, PolicyVerdict::Forbid { .. }));
        assert!(
            d.determining_policy_ids
                .iter()
                .any(|id| id == "inv-sched-5-grant-state-valid")
        );
    }

    // Default context MUST fail closed (revoked = true, valid = false, budget_ok = false).
    let def = ScheduledGrantPolicyContext::default();
    assert!(!def.valid && def.revoked && !def.budget_ok && !def.airgap_safe);
    let default_deny = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "ExecuteScheduledAutomation",
            "Worker",
            "ScheduledGrantRunner",
            "Repo",
            EgressTier::LanVpnMesh,
        ),
        &def,
        now,
    )?;
    assert!(matches!(default_deny.verdict, PolicyVerdict::Forbid { .. }));
    Ok(())
}

#[test]
fn mint_biometric_only_and_frictionless_revoke_and_mcp_reverse() -> Result<(), PolicyError> {
    let eng = engine()?;
    let now = 1_700_000_000_000_000_000i64;
    let valid = ScheduledGrantPolicyContext {
        valid: true,
        revoked: false,
        budget_ok: true,
        airgap_safe: true,
    };

    // Agent cannot mint or revoke.
    let agent_mint = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "MintScheduledGrant",
            "Agent",
            "agent-1",
            "File",
            EgressTier::LanVpnMesh,
        ),
        &valid,
        now,
    )?;
    assert!(
        agent_mint
            .determining_policy_ids
            .iter()
            .any(|id| id == "inv-sched-2-mint-human-only")
    );
    let agent_revoke = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "RevokeScheduledGrant",
            "Agent",
            "agent-1",
            "File",
            EgressTier::LanVpnMesh,
        ),
        &valid,
        now,
    )?;
    assert!(
        agent_revoke
            .determining_policy_ids
            .iter()
            .any(|id| id == "inv-sched-3-revoke-no-agent")
    );

    // Peer without biometric is forbidden by inv-8 on Mint, NOT on Revoke.
    let mut peer_mint = base_req(
        "MintScheduledGrant",
        "Peer",
        "phone-1",
        "File",
        EgressTier::LanVpnMesh,
    );
    peer_mint.context.peer_verified = true;
    peer_mint.context.peer_role = "Operator".to_owned();
    peer_mint.context.surface_kind = SurfaceKind::Mobile;
    peer_mint.context.hardware_biometric_verified = false;
    let pm = eng.evaluate_with_scheduled_grant_attrs(&peer_mint, &valid, now)?;
    assert!(
        pm.determining_policy_ids
            .iter()
            .any(|id| id == "inv-8-peer-biometric-required")
    );

    let mut peer_revoke = peer_mint;
    peer_revoke.action = "RevokeScheduledGrant".to_owned();
    let pr = eng.evaluate_with_scheduled_grant_attrs(&peer_revoke, &valid, now)?;
    assert!(
        !pr.determining_policy_ids
            .iter()
            .any(|id| id == "inv-8-peer-biometric-required")
    );

    // McpSampling / McpElicitation default-deny without human approval or in AirgapLocal.
    let mut mcp_unapproved = base_req(
        "McpSampling",
        "Agent",
        "agent-1",
        "File",
        EgressTier::LanVpnMesh,
    );
    mcp_unapproved.context.human_approved = false;
    let md = eng.evaluate_with_scheduled_grant_attrs(&mcp_unapproved, &valid, now)?;
    assert!(
        md.determining_policy_ids
            .iter()
            .any(|id| id == "inv-mcp-reverse-default-deny")
    );
    let mcp_airgap = base_req(
        "McpElicitation",
        "Agent",
        "agent-1",
        "File",
        EgressTier::AirgapLocal,
    );
    let ma = eng.evaluate_with_scheduled_grant_attrs(&mcp_airgap, &valid, now)?;
    assert!(
        ma.determining_policy_ids
            .iter()
            .any(|id| id == "inv-mcp-reverse-default-deny")
    );
    Ok(())
}

#[test]
fn inv_3e_stays_intact_on_dispatch_plan_task() -> Result<(), PolicyError> {
    let eng = engine()?;
    let now = 1_700_000_000_000_000_000i64;
    let valid = ScheduledGrantPolicyContext {
        valid: true,
        revoked: false,
        budget_ok: true,
        airgap_safe: true,
    };
    let d = eng.evaluate_with_scheduled_grant_attrs(
        &base_req(
            "DispatchPlanTask",
            "Agent",
            "actor-1",
            "Repo",
            EgressTier::AirgapLocal,
        ),
        &valid,
        now,
    )?;
    assert!(matches!(d.verdict, PolicyVerdict::Forbid { .. }));
    assert!(
        d.determining_policy_ids.iter().any(
            |id| id == "inv-3e-plan-dispatch-non-human" || id == "inv-3e-plan-dispatch-receipt"
        )
    );
    Ok(())
}
