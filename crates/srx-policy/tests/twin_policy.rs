//! Cedar policy invariant tests for `RFC-C2` stateful runtime twins (`inv-twin-*`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext,
    PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
    TwinPolicyContext,
};

fn base_req(
    principal_type: &str,
    principal_id: &str,
    action: &str,
    egress: EgressTier,
) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: principal_id.to_owned(),
        action: action.to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([1; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier1MicroVm,
            egress_tier: egress,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::LocalReversible,
            human_approved: true,
            hardware_biometric_verified: true,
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
    }
}

#[test]
fn twin_allows_airgap_mandrh_and_tier1_microvm() -> Result<(), Box<dyn std::error::Error>> {
    let engine = CedarPolicyEngine::new([0u8; 32])?;
    for backend in ["Mandrh", "Tier1MicroVm"] {
        let twin = TwinPolicyContext {
            egress_policy: "AirgapLocal".to_owned(),
            backend: backend.to_owned(),
            downgrade_attempted: false,
            active_count: 0,
            is_worker_plane: false,
            is_readonly_peer: false,
            memory_mib: 1_536,
        };
        let req = base_req(
            "User",
            "operator",
            "SpawnRuntimeTwin",
            EgressTier::AirgapLocal,
        );
        let dec = engine.evaluate_with_twin_attrs(&req, &twin, 1_000)?;
        assert_eq!(dec.verdict, PolicyVerdict::Permit, "backend={backend}");
    }
    Ok(())
}

#[test]
fn twin_forbids_non_airgap_and_silent_downgrade() -> Result<(), Box<dyn std::error::Error>> {
    let engine = CedarPolicyEngine::new([0u8; 32])?;

    let req_egress = base_req(
        "User",
        "operator",
        "SpawnRuntimeTwin",
        EgressTier::InternetRelay,
    );
    let dec = engine.evaluate_with_twin_attrs(&req_egress, &TwinPolicyContext::default(), 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-airgap".to_owned()
        }
    );

    let bad_policy = TwinPolicyContext {
        egress_policy: "InternetRelay".to_owned(),
        ..TwinPolicyContext::default()
    };
    let req_step = base_req(
        "User",
        "operator",
        "StepRuntimeTwin",
        EgressTier::AirgapLocal,
    );
    let dec = engine.evaluate_with_twin_attrs(&req_step, &bad_policy, 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-airgap".to_owned()
        }
    );

    let downgrade = TwinPolicyContext {
        downgrade_attempted: true,
        backend: "Tier2OsSandbox".to_owned(),
        ..TwinPolicyContext::default()
    };
    let dec = engine.evaluate_with_twin_attrs(&req_step, &downgrade, 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-no-downgrade".to_owned()
        }
    );
    Ok(())
}

#[test]
fn twin_forbids_worker_readonly_and_single_vm_violation() -> Result<(), Box<dyn std::error::Error>>
{
    let engine = CedarPolicyEngine::new([0u8; 32])?;

    let req_worker = base_req(
        "Worker",
        "w1",
        "TeardownRuntimeTwin",
        EgressTier::AirgapLocal,
    );
    let dec = engine.evaluate_with_twin_attrs(&req_worker, &TwinPolicyContext::default(), 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-worker-deny".to_owned()
        }
    );

    let ro = TwinPolicyContext {
        is_readonly_peer: true,
        ..TwinPolicyContext::default()
    };
    let req_user = base_req(
        "User",
        "viewer",
        "SpawnRuntimeTwin",
        EgressTier::AirgapLocal,
    );
    let dec = engine.evaluate_with_twin_attrs(&req_user, &ro, 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-worker-deny".to_owned()
        }
    );

    let second_vm = TwinPolicyContext {
        active_count: 1,
        ..TwinPolicyContext::default()
    };
    let dec = engine.evaluate_with_twin_attrs(&req_user, &second_vm, 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-single-vm".to_owned()
        }
    );

    let over_mem = TwinPolicyContext {
        memory_mib: 2_048,
        ..TwinPolicyContext::default()
    };
    let dec = engine.evaluate_with_twin_attrs(&req_user, &over_mem, 1_000)?;
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-twin-single-vm".to_owned()
        }
    );
    Ok(())
}
