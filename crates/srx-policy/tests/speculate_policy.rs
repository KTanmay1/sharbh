//! Cedar invariant tests for speculative drafts and pre-builds (`RFC-H1B`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, PolicyContext,
    PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SpeculatePolicyContext, SurfaceKind,
    TrustRank,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn base_req(
    principal_type: &str,
    principal_id: &str,
    action: &str,
    egress_tier: EgressTier,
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
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier,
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

fn admitted_ctx() -> SpeculatePolicyContext {
    SpeculatePolicyContext {
        opt_in: true,
        power_admitted: true,
        scope_frozen: false,
        plan_digest_signed: true,
        projected_cloud_spend_micro_usd: 0,
        cap_cloud_spend_micro_usd: 0,
    }
}

#[test]
fn prebuild_requires_opt_in_power_unfrozen_signed_plan_airgap_and_cloud_cap() -> TestResult {
    let engine = CedarPolicyEngine::new([0u8; 32])?;
    let req = base_req(
        "Worker",
        "srx-dream",
        "SpeculatePlanItem",
        EgressTier::AirgapLocal,
    );
    let now = 1_700_000_000_000_000_000i64;

    // Default context fails closed.
    let d_default =
        engine.evaluate_with_speculate_attrs(&req, &SpeculatePolicyContext::default(), now)?;
    assert_eq!(
        d_default.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-1-require-optin-power-unfrozen".to_owned()
        }
    );

    // Admitted zero-spend airgapped context permits.
    let d_ok = engine.evaluate_with_speculate_attrs(&req, &admitted_ctx(), now)?;
    assert_eq!(d_ok.verdict, PolicyVerdict::Permit);

    // Missing opt-in denied.
    let mut c = admitted_ctx();
    c.opt_in = false;
    assert_eq!(
        engine.evaluate_with_speculate_attrs(&req, &c, now)?.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-1-require-optin-power-unfrozen".to_owned()
        }
    );

    // Missing AC power admission denied.
    let mut c = admitted_ctx();
    c.power_admitted = false;
    assert_eq!(
        engine.evaluate_with_speculate_attrs(&req, &c, now)?.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-1-require-optin-power-unfrozen".to_owned()
        }
    );

    // Frozen scope denied.
    let mut c = admitted_ctx();
    c.scope_frozen = true;
    assert_eq!(
        engine.evaluate_with_speculate_attrs(&req, &c, now)?.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-1-require-optin-power-unfrozen".to_owned()
        }
    );

    // Unsigned plan digest denied.
    let mut c = admitted_ctx();
    c.plan_digest_signed = false;
    assert_eq!(
        engine.evaluate_with_speculate_attrs(&req, &c, now)?.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-2-require-signed-plan-digest".to_owned()
        }
    );

    // Non-AirgapLocal egress tier denied by inv-speculate-2.
    let req_relay = base_req(
        "Worker",
        "srx-dream",
        "SpeculatePlanItem",
        EgressTier::InternetRelay,
    );
    assert_eq!(
        engine
            .evaluate_with_speculate_attrs(&req_relay, &admitted_ctx(), now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-2-require-signed-plan-digest".to_owned()
        }
    );

    // Non-zero spend under default zero cap denied.
    let mut c = admitted_ctx();
    c.projected_cloud_spend_micro_usd = 1;
    assert_eq!(
        engine.evaluate_with_speculate_attrs(&req, &c, now)?.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-3-zero-cloud-spend-default".to_owned()
        }
    );

    // Negative spend or cap denied.
    let mut c = admitted_ctx();
    c.projected_cloud_spend_micro_usd = -1;
    assert_eq!(
        engine.evaluate_with_speculate_attrs(&req, &c, now)?.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-speculate-3-zero-cloud-spend-default".to_owned()
        }
    );
    Ok(())
}

#[test]
fn open_discard_and_freeze_are_human_operator_only() -> TestResult {
    let engine = CedarPolicyEngine::new([0u8; 32])?;
    let now = 1_700_000_000_000_000_000i64;
    let ctx = admitted_ctx();

    for action in [
        "SpeculateDraftOpen",
        "SpeculateDraftDiscard",
        "SpeculateFreeze",
    ] {
        let user_req = base_req("User", "alice", action, EgressTier::AirgapLocal);
        assert_eq!(
            engine
                .evaluate_with_speculate_attrs(&user_req, &ctx, now)?
                .verdict,
            PolicyVerdict::Permit,
            "User must be allowed for {action}"
        );

        for (ptype, pid) in [
            ("Agent", "agent-1"),
            ("Worker", "srx-dream"),
            ("Plugin", "plug-1"),
        ] {
            let denied = base_req(ptype, pid, action, EgressTier::AirgapLocal);
            assert_eq!(
                engine
                    .evaluate_with_speculate_attrs(&denied, &ctx, now)?
                    .verdict,
                PolicyVerdict::Forbid {
                    rule_id: "inv-speculate-4-human-only-open-discard-freeze".to_owned()
                },
                "{ptype} must be denied for {action}"
            );
        }

        let mut ro_peer = base_req("Peer", "peer-ro", action, EgressTier::AirgapLocal);
        ro_peer.context.surface_kind = SurfaceKind::DesktopGui;
        ro_peer.context.peer_role = "Observer".to_owned();
        ro_peer.context.peer_verified = true;
        assert_eq!(
            engine
                .evaluate_with_speculate_attrs(&ro_peer, &ctx, now)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-speculate-4-human-only-open-discard-freeze".to_owned()
            }
        );

        let mut kiosk_peer = base_req("Peer", "peer-tv", action, EgressTier::AirgapLocal);
        kiosk_peer.context.surface_kind = SurfaceKind::TvKiosk;
        kiosk_peer.context.peer_role = "KioskViewer".to_owned();
        kiosk_peer.context.peer_verified = true;
        assert!(matches!(
            engine
                .evaluate_with_speculate_attrs(&kiosk_peer, &ctx, now)?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));

        let mut op_peer = base_req("Peer", "peer-op", action, EgressTier::AirgapLocal);
        op_peer.context.surface_kind = SurfaceKind::DesktopGui;
        op_peer.context.peer_role = "Operator".to_owned();
        op_peer.context.peer_verified = true;
        assert_eq!(
            engine
                .evaluate_with_speculate_attrs(&op_peer, &ctx, now)?
                .verdict,
            PolicyVerdict::Permit
        );
    }
    Ok(())
}
