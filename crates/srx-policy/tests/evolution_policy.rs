//! Cedar invariant tests for off-box GPU LoRA and non-widening evolution (`RFC-H3`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, EvolutionPolicyContext,
    PolicyContext, PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_req(
    principal_type: &str,
    action: &str,
    egress: EgressTier,
    surface_kind: SurfaceKind,
    peer_role: &str,
) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: "actor-1".to_owned(),
        action: action.to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0x55; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: egress,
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
            surface_kind,
            peer_role: peer_role.to_owned(),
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

fn passing_ctx() -> EvolutionPolicyContext {
    EvolutionPolicyContext {
        source_min_trust_rank: 3,
        canary_pass: true,
        eval_pass3_delta_bp: 500,
        has_declass_receipt: true,
        ranker_emits_verified: false,
        ranker_reads_holdout: false,
        has_cedar_smt_proof: true,
        zone01_hash_match: true,
        scope_frozen: false,
    }
}

#[test]
fn inv_evolution_1_blocks_airgap_low_trust_and_frozen_lora_submit() -> TestResult {
    let engine = CedarPolicyEngine::new([0x77; 32])?;
    let now = 1_766_318_400_000_000_000i64;
    let ctx = passing_ctx();

    let airgap = make_req(
        "User",
        "LoraJobSubmit",
        EgressTier::AirgapLocal,
        SurfaceKind::Cli,
        "Operator",
    );
    assert!(matches!(
        engine
            .evaluate_with_evolution_attrs(&airgap, &ctx, now)?
            .verdict,
        PolicyVerdict::Forbid { .. }
    ));

    let lan = make_req(
        "User",
        "LoraJobSubmit",
        EgressTier::LanVpnMesh,
        SurfaceKind::Cli,
        "Operator",
    );
    assert_eq!(
        engine
            .evaluate_with_evolution_attrs(&lan, &ctx, now)?
            .verdict,
        PolicyVerdict::Permit
    );

    for bad in [
        EvolutionPolicyContext {
            source_min_trust_rank: 2,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            scope_frozen: true,
            ..ctx
        },
    ] {
        assert_eq!(
            engine
                .evaluate_with_evolution_attrs(&lan, &bad, now)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-evolution-1-no-airgap-or-low-trust-lora".to_owned()
            }
        );
    }
    Ok(())
}

#[test]
fn inv_evolution_2_3_4_enforce_canary_eval_ranker_and_proof_gates() -> TestResult {
    let engine = CedarPolicyEngine::new([0x77; 32])?;
    let now = 1_766_318_400_000_000_000i64;
    let ctx = passing_ctx();

    let promote_lora = make_req(
        "User",
        "PromoteLoraAdapter",
        EgressTier::LanVpnMesh,
        SurfaceKind::Cli,
        "Operator",
    );
    assert_eq!(
        engine
            .evaluate_with_evolution_attrs(&promote_lora, &ctx, now)?
            .verdict,
        PolicyVerdict::Permit
    );
    for bad in [
        EvolutionPolicyContext {
            canary_pass: false,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            eval_pass3_delta_bp: 499,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            has_declass_receipt: false,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            scope_frozen: true,
            ..ctx.clone()
        },
    ] {
        assert_eq!(
            engine
                .evaluate_with_evolution_attrs(&promote_lora, &bad, now)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-evolution-2-lora-promote-gates".to_owned()
            }
        );
    }

    let rank = make_req(
        "Agent",
        "RankChangeValue",
        EgressTier::AirgapLocal,
        SurfaceKind::Cli,
        "Member",
    );
    assert_eq!(
        engine
            .evaluate_with_evolution_attrs(&rank, &ctx, now)?
            .verdict,
        PolicyVerdict::Permit
    );
    for bad in [
        EvolutionPolicyContext {
            ranker_emits_verified: true,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            ranker_reads_holdout: true,
            ..ctx.clone()
        },
    ] {
        assert_eq!(
            engine
                .evaluate_with_evolution_attrs(&rank, &bad, now)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-evolution-3-ranker-heuristic-only".to_owned()
            }
        );
    }

    let promote_cand = make_req(
        "User",
        "PromoteEvolutionCandidate",
        EgressTier::LanVpnMesh,
        SurfaceKind::Cli,
        "Operator",
    );
    assert_eq!(
        engine
            .evaluate_with_evolution_attrs(&promote_cand, &ctx, now)?
            .verdict,
        PolicyVerdict::Permit
    );
    for bad in [
        EvolutionPolicyContext {
            has_cedar_smt_proof: false,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            zone01_hash_match: false,
            ..ctx.clone()
        },
        EvolutionPolicyContext {
            source_min_trust_rank: 2,
            ..ctx.clone()
        },
    ] {
        assert_eq!(
            engine
                .evaluate_with_evolution_attrs(&promote_cand, &bad, now)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-evolution-4-candidate-proof-and-zone01".to_owned()
            }
        );
    }
    Ok(())
}

#[test]
fn inv_evolution_5_blocks_non_human_and_readonly_peers() -> TestResult {
    let engine = CedarPolicyEngine::new([0x77; 32])?;
    let now = 1_766_318_400_000_000_000i64;
    let ctx = passing_ctx();

    for action in [
        "LoraJobSubmit",
        "PromoteLoraAdapter",
        "PromoteEvolutionCandidate",
        "EvolutionFreeze",
    ] {
        for (ptype, surface, role) in [
            ("Agent", SurfaceKind::Cli, "Member"),
            ("Worker", SurfaceKind::Cli, "Member"),
            ("Plugin", SurfaceKind::Cli, "Member"),
            ("Peer", SurfaceKind::TvKiosk, "Member"),
            ("Peer", SurfaceKind::DesktopGui, "KioskViewer"),
            ("Peer", SurfaceKind::DesktopGui, "Observer"),
        ] {
            let req = make_req(ptype, action, EgressTier::LanVpnMesh, surface, role);
            assert!(
                matches!(
                    engine
                        .evaluate_with_evolution_attrs(&req, &ctx, now)?
                        .verdict,
                    PolicyVerdict::Forbid { .. }
                ),
                "expected deny for {action}/{ptype}/{surface:?}/{role}"
            );
        }
    }

    let invalid = EvolutionPolicyContext {
        source_min_trust_rank: 9,
        ..ctx
    };
    let req = make_req(
        "User",
        "EvolutionFreeze",
        EgressTier::AirgapLocal,
        SurfaceKind::Cli,
        "Operator",
    );
    assert!(
        engine
            .evaluate_with_evolution_attrs(&req, &invalid, now)
            .is_err()
    );
    Ok(())
}
