//! Cedar policy tests for `RFC-H1` (`inv-havo-1..3` and `inv-9-plan-explore-readonly`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CedarPolicyEngine, EgressTier, HavoPolicyContext,
    PolicyContext, PolicyRequest, PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};

fn base_req(
    principal_type: &str,
    principal_id: &str,
    action: &str,
    agent_mode: AgentMode,
    surface_kind: SurfaceKind,
    peer_role: &str,
    peer_verified: bool,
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
            egress_tier: EgressTier::AirgapLocal,
            agent_mode,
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
            surface_kind,
            peer_role: peer_role.to_owned(),
            peer_verified,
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
fn havo_invariants_enforce_nonhuman_readonly_admin_and_plan_explore()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = CedarPolicyEngine::new([0u8; 32])?;
    let now = 1_700_000_000_000_000_000;

    // inv-havo-1: Agent, Worker, Plugin, and unverified/revoked Peer denied taste writes & escape backfill.
    for (ptype, action) in [
        ("Agent", "RecordTasteEvent"),
        ("Worker", "MutateTastePrior"),
        ("Plugin", "BackfillHavoEscape"),
    ] {
        let req = base_req(
            ptype,
            "p1",
            action,
            AgentMode::Build,
            SurfaceKind::Cli,
            "",
            false,
        );
        let d = engine.evaluate_with_havo_attrs(&req, &HavoPolicyContext::default(), now)?;
        assert!(
            matches!(d.verdict, PolicyVerdict::Forbid { .. }),
            "{ptype} {action}: {d:?}"
        );
    }
    let unverified_peer = base_req(
        "Peer",
        "peer1",
        "RecordTasteEvent",
        AgentMode::Build,
        SurfaceKind::DesktopGui,
        "Operator",
        false,
    );
    let d =
        engine.evaluate_with_havo_attrs(&unverified_peer, &HavoPolicyContext::default(), now)?;
    assert!(
        matches!(d.verdict, PolicyVerdict::Forbid { .. })
            && d.determining_policy_ids.iter().any(|id| id == "inv-havo-1"),
        "expected inv-havo-1 in {d:?}"
    );

    // inv-havo-2: TvKiosk / KioskViewer / Observer / isReadonlyPeer cannot mutate.
    let kiosk_peer = base_req(
        "Peer",
        "tv1",
        "ReportHavoSample",
        AgentMode::Build,
        SurfaceKind::TvKiosk,
        "KioskViewer",
        true,
    );
    let d = engine.evaluate_with_havo_attrs(&kiosk_peer, &HavoPolicyContext::default(), now)?;
    assert!(
        matches!(d.verdict, PolicyVerdict::Forbid { .. })
            && d.determining_policy_ids.iter().any(|id| id == "inv-havo-2"),
        "expected inv-havo-2 in {d:?}"
    );

    // inv-havo-3: BackfillHavoEscape requires actorPlane == "Admin".
    let user_client = base_req(
        "User",
        "u1",
        "BackfillHavoEscape",
        AgentMode::Build,
        SurfaceKind::Cli,
        "",
        false,
    );
    let denied = engine.evaluate_with_havo_attrs(
        &user_client,
        &HavoPolicyContext {
            actor_plane: "Client".to_owned(),
            ..HavoPolicyContext::default()
        },
        now,
    )?;
    assert!(
        matches!(denied.verdict, PolicyVerdict::Forbid { .. })
            && denied
                .determining_policy_ids
                .iter()
                .any(|id| id == "inv-havo-3"),
        "expected inv-havo-3 in {denied:?}"
    );

    let allowed = engine.evaluate_with_havo_attrs(
        &user_client,
        &HavoPolicyContext {
            actor_plane: "Admin".to_owned(),
            ..HavoPolicyContext::default()
        },
        now,
    )?;
    assert_eq!(allowed.verdict, PolicyVerdict::Permit);

    // inv-9-plan-explore-readonly: Agent in Plan/Explore blocked on ReportHavoSample.
    let plan_agent = base_req(
        "Agent",
        "a1",
        "ReportHavoSample",
        AgentMode::Plan,
        SurfaceKind::Cli,
        "",
        false,
    );
    let d = engine.evaluate_with_havo_attrs(&plan_agent, &HavoPolicyContext::default(), now)?;
    assert!(
        matches!(d.verdict, PolicyVerdict::Forbid { .. })
            && d.determining_policy_ids
                .iter()
                .any(|id| id == "inv-9-plan-explore-readonly"),
        "expected inv-9-plan-explore-readonly in {d:?}"
    );
    Ok(())
}
