#![forbid(unsafe_code)]

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, BrowserTakeoverPolicyContext, CEDAR_BASELINE_POLICIES_SRC,
    CedarPolicyEngine, EgressTier, PolicyContext, PolicyRequest, PolicyVerdict, SandboxTier,
    SessionId, SurfaceKind, TrustRank, inspect_cedar_policies,
};

fn base_req(surface_kind: SurfaceKind, peer_role: &str, action: &str) -> PolicyRequest {
    PolicyRequest {
        principal_type: "Peer".to_owned(),
        principal_id: "peer-browser-1".to_owned(),
        action: action.to_owned(),
        resource_type: "File".to_owned(),
        resource_id: "viewport".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0x44u8; 16]),
            autonomy_mode: AutonomyMode::SupervisedWave,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::InternetRelay,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::ReadOnly,
            target_is_pinned_llm_provider: false,
            has_verified_tier3_override: false,
            human_approved: true,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            pinned_allowlist_match: false,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind,
            peer_role: peer_role.to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            declassification: None,
            expected_source_digest: None,
        },
    }
}

#[test]
fn strict_schema_includes_browser_takeover_invariants_19a_and_19b() {
    let metas = inspect_cedar_policies(CEDAR_BASELINE_POLICIES_SRC)
        .unwrap_or_else(|e| panic!("strict cedar validation failed: {e}"));
    for id in [
        "inv-19a-browser-tier-a-allowlist",
        "inv-19b-browser-kiosk-deny",
        "inv-19c-browser-html-allowlist",
    ] {
        assert!(
            metas.iter().any(|m| m.id == id && m.is_forbid),
            "missing forbid rule {id}"
        );
    }
}

#[test]
fn inv_19a_and_19b_enforce_allowlist_and_deny_kiosk() {
    let engine = CedarPolicyEngine::new([0x29u8; 32]).unwrap_or_else(|e| panic!("cedar init: {e}"));

    // TierA without allowlist denies with inv-19a.
    let unallowlisted = BrowserTakeoverPolicyContext {
        tier: Some("TierA".to_owned()),
        origin_allowlisted: false,
        takeover_active: false,
    };
    let dec = engine
        .evaluate_with_browser_takeover_attrs(
            &base_req(SurfaceKind::DesktopGui, "Operator", "ReadFile"),
            &unallowlisted,
            100,
        )
        .unwrap_or_else(|e| panic!("tier a deny eval: {e}"));
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-19a-browser-tier-a-allowlist".to_owned(),
        }
    );

    // TierA with allowlist permits Operator.
    let allowlisted = BrowserTakeoverPolicyContext {
        origin_allowlisted: true,
        ..unallowlisted
    };
    let dec = engine
        .evaluate_with_browser_takeover_attrs(
            &base_req(SurfaceKind::DesktopGui, "Operator", "ReadFile"),
            &allowlisted,
            100,
        )
        .unwrap_or_else(|e| panic!("tier a allow eval: {e}"));
    assert_eq!(dec.verdict, PolicyVerdict::Permit);

    // TierB permits non-kiosk operator.
    let tier_b = BrowserTakeoverPolicyContext {
        tier: Some("TierB".to_owned()),
        origin_allowlisted: false,
        takeover_active: true,
    };
    let dec = engine
        .evaluate_with_browser_takeover_attrs(
            &base_req(SurfaceKind::DesktopGui, "Operator", "ReadFile"),
            &tier_b,
            100,
        )
        .unwrap_or_else(|e| panic!("tier b allow eval: {e}"));
    assert_eq!(dec.verdict, PolicyVerdict::Permit);

    // TvKiosk and KioskViewer are denied by inv-19b.
    for (surf, role, action) in [
        (SurfaceKind::TvKiosk, "Operator", "ReadWallboard"),
        (SurfaceKind::DesktopGui, "KioskViewer", "ReadFile"),
    ] {
        let dec = engine
            .evaluate_with_browser_takeover_attrs(&base_req(surf, role, action), &tier_b, 100)
            .unwrap_or_else(|e| panic!("kiosk eval: {e}"));
        assert!(
            dec.determining_policy_ids
                .iter()
                .any(|id| id == "inv-19b-browser-kiosk-deny"),
            "expected inv-19b-browser-kiosk-deny in {:?}",
            dec.determining_policy_ids
        );
        assert!(matches!(dec.verdict, PolicyVerdict::Forbid { .. }));
    }

    // Html without allowlist denies with inv-19c.
    let html_unlisted = BrowserTakeoverPolicyContext {
        tier: Some("Html".to_owned()),
        origin_allowlisted: false,
        takeover_active: false,
    };
    let dec = engine
        .evaluate_with_browser_takeover_attrs(
            &base_req(SurfaceKind::DesktopGui, "Operator", "ReadFile"),
            &html_unlisted,
            100,
        )
        .unwrap_or_else(|e| panic!("html deny eval: {e}"));
    assert_eq!(
        dec.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-19c-browser-html-allowlist".to_owned(),
        }
    );

    // Html with allowlist permits Operator.
    let html_listed = BrowserTakeoverPolicyContext {
        origin_allowlisted: true,
        ..html_unlisted
    };
    let dec = engine
        .evaluate_with_browser_takeover_attrs(
            &base_req(SurfaceKind::DesktopGui, "Operator", "ReadFile"),
            &html_listed,
            100,
        )
        .unwrap_or_else(|e| panic!("html allow eval: {e}"));
    assert_eq!(dec.verdict, PolicyVerdict::Permit);

    // Invalid tier fails closed.
    let bad = BrowserTakeoverPolicyContext {
        tier: Some("TierC".to_owned()),
        origin_allowlisted: true,
        takeover_active: false,
    };
    assert!(
        engine
            .evaluate_with_browser_takeover_attrs(
                &base_req(SurfaceKind::DesktopGui, "Operator", "ReadFile"),
                &bad,
                100,
            )
            .is_err()
    );
}
