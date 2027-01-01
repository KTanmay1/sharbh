//! Cedar invariant tests for `RFC-H2` delegated policy envelopes (`inv-envelope-1..5`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, EnvelopePolicyContext,
    PolicyContext, PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn base_req(
    principal_type: &str,
    principal_id: &str,
    action: &str,
    action_risk: ActionRisk,
    egress_tier: EgressTier,
) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: principal_id.to_owned(),
        action: action.to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([3; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk,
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

fn valid_ctx() -> EnvelopePolicyContext {
    EnvelopePolicyContext {
        revoked: false,
        expired: false,
        budget_exhausted: false,
        scope_frozen: false,
        overlay_tighten_only: true,
        custom_overlay: false,
        has_ratify_receipt: true,
        target_action: "WriteFile".to_owned(),
        a2a_next_state: "VerifiedDraft".to_owned(),
    }
}

#[test]
fn p03_ceiling_and_bounds_block_dangerous_or_expired_envelopes() -> TestResult {
    assert!(srx_policy::ALLOWED_FREEZE_SCOPES.contains(&"delegated"));
    let engine = CedarPolicyEngine::new([0u8; 32])?;
    let now = 1_700_000_000_000_000_000i64;

    // DestructiveOrPrivilege (actionRisk >= 3) denied by inv-envelope-1.
    let non_rev = base_req(
        "User",
        "alice",
        "MintDelegatedEnvelope",
        ActionRisk::DestructiveOrPrivilege,
        EgressTier::AirgapLocal,
    );
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&non_rev, &valid_ctx(), now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-envelope-1-p03-ceiling".to_owned()
        }
    );

    // ForcePush target action denied even when risk is LocalReversible.
    let mint = base_req(
        "User",
        "alice",
        "MintDelegatedEnvelope",
        ActionRisk::LocalReversible,
        EgressTier::AirgapLocal,
    );
    let mut fp_ctx = valid_ctx();
    fp_ctx.target_action = "ForcePush".to_owned();
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&mint, &fp_ctx, now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-envelope-1-p03-ceiling".to_owned()
        }
    );

    // Default context fails closed on RatifyProposal (inv-envelope-2-bounds).
    let ratify = base_req(
        "User",
        "alice",
        "RatifyProposal",
        ActionRisk::LocalReversible,
        EgressTier::AirgapLocal,
    );
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&ratify, &EnvelopePolicyContext::default(), now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-envelope-2-bounds".to_owned()
        }
    );

    // Valid context permits RatifyProposal.
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&ratify, &valid_ctx(), now)?
            .verdict,
        PolicyVerdict::Permit
    );
    Ok(())
}

#[test]
fn human_control_tighten_only_and_a2a_ratification_invariants_hold() -> TestResult {
    let engine = CedarPolicyEngine::new([0u8; 32])?;
    let now = 1_700_000_000_000_000_000i64;

    // Agent cannot mint, revoke, or ratify.
    for action in [
        "MintDelegatedEnvelope",
        "RevokeDelegatedEnvelope",
        "RatifyProposal",
    ] {
        let req = base_req(
            "Agent",
            "bot-1",
            action,
            ActionRisk::LocalReversible,
            EgressTier::AirgapLocal,
        );
        assert_eq!(
            engine
                .evaluate_with_envelope_attrs(&req, &valid_ctx(), now)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-envelope-3-human-only-control".to_owned()
            }
        );
    }

    // Custom overlay without tighten-only proof denied by inv-envelope-4.
    let mint = base_req(
        "User",
        "alice",
        "MintDelegatedEnvelope",
        ActionRisk::LocalReversible,
        EgressTier::AirgapLocal,
    );
    let mut custom_bad = valid_ctx();
    custom_bad.custom_overlay = true;
    custom_bad.overlay_tighten_only = false;
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&mint, &custom_bad, now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-envelope-4-tighten-only-proof".to_owned()
        }
    );

    // A2A Ratified denied under AirgapLocal or without receipt.
    let mut a2a_ctx = valid_ctx();
    a2a_ctx.a2a_next_state = "Ratified".to_owned();
    let a2a_airgap = base_req(
        "User",
        "alice",
        "StepA2aNegotiation",
        ActionRisk::LocalReversible,
        EgressTier::AirgapLocal,
    );
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&a2a_airgap, &a2a_ctx, now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-envelope-5-a2a-ratification-gate".to_owned()
        }
    );

    let a2a_relay = base_req(
        "User",
        "alice",
        "StepA2aNegotiation",
        ActionRisk::LocalReversible,
        EgressTier::InternetRelay,
    );
    let mut no_receipt = a2a_ctx.clone();
    no_receipt.has_ratify_receipt = false;
    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&a2a_relay, &no_receipt, now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-envelope-5-a2a-ratification-gate".to_owned()
        }
    );

    assert_eq!(
        engine
            .evaluate_with_envelope_attrs(&a2a_relay, &a2a_ctx, now)?
            .verdict,
        PolicyVerdict::Permit
    );
    Ok(())
}
