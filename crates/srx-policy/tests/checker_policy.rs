//! Cedar invariant tests for `Lane 1` `.wasm` checker lifecycle (`RFC-H1C`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, CheckerPolicyContext, EgressTier,
    PolicyContext, PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_req(principal_type: &str, surface_kind: SurfaceKind, peer_role: &str) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: "actor-1".to_owned(),
        action: "CheckerMutate".to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0x42; 16]),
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

fn valid_promote() -> CheckerPolicyContext {
    CheckerPolicyContext {
        op: "Promote".to_owned(),
        has_approval_receipt: false,
        source_trust_rank: 4,
        session_tainted: false,
        has_liveness_receipt: true,
    }
}

#[test]
fn inv_checker_1_denies_non_human_and_readonly_peers() -> TestResult {
    let engine = CedarPolicyEngine::new([0x33; 32])?;
    let now = 1_766_318_400_000_000_000i64;
    let ctx = valid_promote();

    for (ptype, surface, role) in [
        ("Agent", SurfaceKind::Cli, "Member"),
        ("Worker", SurfaceKind::Cli, "Member"),
        ("Plugin", SurfaceKind::Cli, "Member"),
        ("Peer", SurfaceKind::TvKiosk, "Member"),
        ("Peer", SurfaceKind::DesktopGui, "KioskViewer"),
        ("Peer", SurfaceKind::DesktopGui, "Observer"),
    ] {
        let decision =
            engine.evaluate_with_checker_attrs(&make_req(ptype, surface, role), &ctx, now)?;
        match (&decision.verdict, surface) {
            (PolicyVerdict::Forbid { rule_id }, SurfaceKind::TvKiosk) => {
                assert!(
                    rule_id == "inv-checker-1-human-only-mutate"
                        || rule_id == "inv-6-tv-kiosk-wallboard-only",
                    "unexpected forbid rule for TvKiosk: {rule_id}"
                );
            }
            (PolicyVerdict::Forbid { rule_id }, _) => {
                assert_eq!(
                    rule_id, "inv-checker-1-human-only-mutate",
                    "expected inv-checker-1 deny for {ptype}/{surface:?}/{role}"
                );
            }
            (other, _) => panic!(
                "expected Forbid for {ptype}/{surface:?}/{role}, got {other:?}"
            ),
        }
    }

    let human = engine.evaluate_with_checker_attrs(
        &make_req("User", SurfaceKind::Cli, "Operator"),
        &ctx,
        now,
    )?;
    assert_eq!(human.verdict, PolicyVerdict::Permit);
    Ok(())
}

#[test]
fn inv_checker_2_requires_approval_receipt_on_retire() -> TestResult {
    let engine = CedarPolicyEngine::new([0x33; 32])?;
    let now = 1_766_318_400_000_000_000i64;
    let req = make_req("User", SurfaceKind::Cli, "Operator");

    let unapproved = CheckerPolicyContext {
        op: "Retire".to_owned(),
        has_approval_receipt: false,
        source_trust_rank: 4,
        session_tainted: false,
        has_liveness_receipt: true,
    };
    assert_eq!(
        engine
            .evaluate_with_checker_attrs(&req, &unapproved, now)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-checker-2-retire-requires-approval".to_owned()
        }
    );

    let approved = CheckerPolicyContext {
        has_approval_receipt: true,
        ..unapproved
    };
    assert_eq!(
        engine
            .evaluate_with_checker_attrs(&req, &approved, now)?
            .verdict,
        PolicyVerdict::Permit
    );
    Ok(())
}

#[test]
fn inv_checker_3_blocks_tainted_low_rank_and_unproven_promote() -> TestResult {
    let engine = CedarPolicyEngine::new([0x33; 32])?;
    let now = 1_766_318_400_000_000_000i64;
    let req = make_req("User", SurfaceKind::Cli, "Operator");

    for bad in [
        CheckerPolicyContext::default(),
        CheckerPolicyContext {
            session_tainted: true,
            ..valid_promote()
        },
        CheckerPolicyContext {
            source_trust_rank: 2,
            ..valid_promote()
        },
        CheckerPolicyContext {
            has_liveness_receipt: false,
            ..valid_promote()
        },
    ] {
        assert_eq!(
            engine.evaluate_with_checker_attrs(&req, &bad, now)?.verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-checker-3-promote-requires-trusted-liveness".to_owned()
            }
        );
    }

    let verified_artifact = CheckerPolicyContext {
        source_trust_rank: 3,
        ..valid_promote()
    };
    assert_eq!(
        engine
            .evaluate_with_checker_attrs(&req, &verified_artifact, now)?
            .verdict,
        PolicyVerdict::Permit
    );

    // Human quarantine and restore remain permitted even with low trust rank.
    for op in ["Quarantine", "Restore"] {
        let ctx = CheckerPolicyContext {
            op: op.to_owned(),
            has_approval_receipt: false,
            source_trust_rank: 0,
            session_tainted: false,
            has_liveness_receipt: false,
        };
        assert_eq!(
            engine.evaluate_with_checker_attrs(&req, &ctx, now)?.verdict,
            PolicyVerdict::Permit
        );
    }

    // Invalid op fails closed with EntityParse.
    let invalid = CheckerPolicyContext {
        op: "Delete".to_owned(),
        ..valid_promote()
    };
    assert!(
        engine
            .evaluate_with_checker_attrs(&req, &invalid, now)
            .is_err()
    );
    Ok(())
}
