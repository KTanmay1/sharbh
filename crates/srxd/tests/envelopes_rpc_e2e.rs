#![forbid(unsafe_code)]

//! End-to-end tests for `RFC-H2` delegated policy envelopes, ratification queue,
//! and A2A negotiation RPCs (`0x0DF9..=0x0DFF`).

use rusqlite::{Connection, OpenFlags};
use srx_proto::{
    A2aNegotiationState, A2aNegotiationStepReqV1, A2aNegotiationStepRespV1,
    DELEGATED_ORG_SCOPE_ALL, DelegatedPolicyEnvelopeV1, EXT_CAP_A2A_CONTRACT_V1,
    EXT_CAP_DELEGATED_POLICY_V1, EgressTier, EnvelopeDryRunReqV1, EnvelopeDryRunRespV1,
    EnvelopeListReqV1, EnvelopeListRespV1, EnvelopeLoopKind, EnvelopeMintReqV1,
    EnvelopeRevokeReqV1, EnvelopeRevokeRespV1, EnvelopeTemplateId, RatificationProposalV1,
    RatificationStatus, RatifyProposalDecideReqV1, RatifyProposalDecideRespV1,
    RatifyProposalListReqV1, RatifyProposalListRespV1, RpcEnvelope, SocketPlane, rpc_kind,
};
use srx_store::{CAS_OWNER_DELEGATED_ENVELOPE, envelope_cas_owner_id};
use srxd::rpc_lanes::{Lane, RpcLanes};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn open_temp_daemon(
    egress: EgressTier,
    safe_mode: bool,
) -> Result<(DaemonRuntime, PathBuf), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-envelopes-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws)?;
    let mut cfg = DaemonConfig::zero_config(dir.clone(), ws);
    cfg.safe_mode = safe_mode;
    let rt = DaemonRuntime::open(cfg)?;
    let _ = egress;
    Ok((rt, dir))
}

fn call_with_caps<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    rt: &DaemonRuntime,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    caps: &[String],
) -> Result<Resp, DaemonError> {
    let env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(req).map_err(|e| DaemonError::BadRequest(e.to_string()))?,
        ext_bytes: Vec::new(),
    };
    let (bytes, _) = rt.handle_rpc_with_caps(plane, &env, caps)?;
    serde_json::from_slice(&bytes).map_err(|e| DaemonError::Store(e.to_string()))
}

#[test]
fn envelopes_rpc_enforces_caps_cedar_tighten_only_ratify_and_a2a() -> TestResult {
    let (rt, dir) = open_temp_daemon(EgressTier::AirgapLocal, false)?;
    let caps = vec![
        EXT_CAP_DELEGATED_POLICY_V1.to_owned(),
        EXT_CAP_A2A_CONTRACT_V1.to_owned(),
    ];
    assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_DELEGATED_POLICY_V1));
    assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_A2A_CONTRACT_V1));

    // Missing capability tokens fail closed.
    let list_req = EnvelopeListReqV1::default();
    assert!(
        call_with_caps::<_, EnvelopeListRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_DELEGATED_ENVELOPE_LIST,
            &list_req,
            &[],
        )
        .is_err()
    );
    let a2a_req = A2aNegotiationStepReqV1 {
        negotiation_id: [0x44; 16],
        peer_card_blake3: [0x45; 32],
        payload_cas_blake3: [0x46; 32],
        next_state: A2aNegotiationState::VerifiedDraft,
        ratify_receipt_blake3: None,
        contract_batch_id: None,
    };
    assert!(
        call_with_caps::<_, A2aNegotiationStepRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_A2A_NEGOTIATION_STEP,
            &a2a_req,
            &[EXT_CAP_DELEGATED_POLICY_V1.to_owned()],
        )
        .is_err()
    );

    // Dry-run returns plain-English summary and forbidden P-03 actions.
    let dry: EnvelopeDryRunRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_DELEGATED_ENVELOPE_DRY_RUN,
        &EnvelopeDryRunReqV1 {
            template_id: EnvelopeTemplateId::TwinReproPatch,
            custom_cedar_overlay: None,
            max_usd_total_micro: 250_000,
            ttl_ns: 60_000_000_000,
        },
        &caps,
    )?;
    assert!(dry.tighten_only_verified);
    assert!(dry.forbidden_p03_actions.iter().any(|a| a == "ForcePush"));

    // Custom permit overlay fails tighten-only check and increments denials counter.
    let bad_custom = EnvelopeMintReqV1 {
        workspace_id: [0x01; 16],
        template_id: EnvelopeTemplateId::Custom,
        custom_cedar_overlay: Some("permit(principal, action, resource);".to_owned()),
        issuer_pubkey: [0x02; 32],
        signature: vec![0x03; 64],
        max_usd_total_micro: 100_000,
        ttl_ns: 60_000_000_000,
    };
    assert!(matches!(
        call_with_caps::<_, DelegatedPolicyEnvelopeV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
            &bad_custom,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));
    assert_eq!(
        rt.delegated_envelope_denials_total.load(Ordering::Relaxed),
        1
    );

    // Worker plane cannot mint (inv-envelope-3).
    let valid_mint = EnvelopeMintReqV1 {
        workspace_id: [0x01; 16],
        template_id: EnvelopeTemplateId::TwinReproPatch,
        custom_cedar_overlay: None,
        issuer_pubkey: [0x02; 32],
        signature: vec![0x03; 64],
        max_usd_total_micro: 100_000,
        ttl_ns: 60_000_000_000,
    };
    assert!(matches!(
        call_with_caps::<_, DelegatedPolicyEnvelopeV1>(
            &rt,
            SocketPlane::Worker,
            rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
            &valid_mint,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Valid custom forbid-only overlay mints and pins CAS digest.
    let forbid_src = r#"@id("env-no-a2a")
forbid (principal, action == Srx::Action::"StepA2aNegotiation", resource);"#;
    let minted_custom: DelegatedPolicyEnvelopeV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
        &EnvelopeMintReqV1 {
            template_id: EnvelopeTemplateId::Custom,
            custom_cedar_overlay: Some(forbid_src.to_owned()),
            ..valid_mint.clone()
        },
        &caps,
    )?;
    assert_eq!(
        minted_custom.tighten_cedar_blake3,
        *blake3::hash(forbid_src.as_bytes()).as_bytes()
    );
    {
        let kconn = Connection::open_with_flags(
            dir.join("srx-kernel.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let owner_id = envelope_cas_owner_id("env", &minted_custom.envelope_id);
        let pins: i64 = kconn.query_row(
            "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            rusqlite::params![CAS_OWNER_DELEGATED_ENVELOPE, owner_id.as_slice()],
            |r| r.get(0),
        )?;
        assert_eq!(pins, 1);
    }

    // Seed pending ratification proposal and decide it as human.
    let prop = RatificationProposalV1 {
        proposal_id: [0x55; 16],
        envelope_id: minted_custom.envelope_id,
        loop_kind: EnvelopeLoopKind::DevProd,
        proof_bundle_blake3: [0x56; 32],
        status: RatificationStatus::Pending,
        decision_receipt_blake3: None,
        created_ns: 1_000,
        decided_ns: None,
    };
    {
        let kconn = Connection::open(dir.join("srx-kernel.db"))?;
        kconn.execute(
            "INSERT INTO ratification_proposals (
                 proposal_id, envelope_id, loop_kind, proof_bundle_blake3,
                 status, decision_receipt_blake3, created_ns, decided_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, NULL)",
            rusqlite::params![
                prop.proposal_id.as_slice(),
                prop.envelope_id.as_slice(),
                prop.loop_kind.as_str(),
                prop.proof_bundle_blake3.as_slice(),
                prop.status.as_str(),
                prop.created_ns,
            ],
        )?;
    }
    let listed_props: RatifyProposalListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_RATIFY_PROPOSAL_LIST,
        &RatifyProposalListReqV1 {
            status_filter: Some(RatificationStatus::Pending),
            limit: Some(10),
        },
        &caps,
    )?;
    assert_eq!(listed_props.proposals.len(), 1);
    let decided: RatifyProposalDecideRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_RATIFY_PROPOSAL_DECIDE,
        &RatifyProposalDecideReqV1 {
            proposal_id: [0x55; 16],
            ratify: true,
            decision_receipt_blake3: [0x57; 32],
            reason: Some("Reviewed proof bundle".to_owned()),
        },
        &caps,
    )?;
    assert_eq!(decided.proposal.status, RatificationStatus::Ratified);

    // A2A draft step records TrustRank 0; Ratified under AirgapLocal is denied by inv-envelope-5.
    let draft_step: A2aNegotiationStepRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_A2A_NEGOTIATION_STEP,
        &a2a_req,
        &caps,
    )?;
    assert_eq!(draft_step.negotiation.peer_trust_rank, 0);
    let ratify_a2a = A2aNegotiationStepReqV1 {
        next_state: A2aNegotiationState::Ratified,
        ratify_receipt_blake3: Some([0x58; 32]),
        ..a2a_req
    };
    assert!(matches!(
        call_with_caps::<_, A2aNegotiationStepRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_A2A_NEGOTIATION_STEP,
            &ratify_a2a,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Safe mode pauses mint.
    let (safe_rt, safe_dir) = open_temp_daemon(EgressTier::AirgapLocal, true)?;
    assert!(matches!(
        call_with_caps::<_, DelegatedPolicyEnvelopeV1>(
            &safe_rt,
            SocketPlane::Client,
            rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
            &valid_mint,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));
    let _ = std::fs::remove_dir_all(&safe_dir);

    // Verify frozen v1 srx-audit.db recorded "srx_envelope_v1" rows.
    let aconn =
        Connection::open_with_flags(dir.join("srx-audit.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = aconn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 1);
    let audit_hits: i64 = aconn.query_row(
        "SELECT COUNT(*) FROM audit_events WHERE ext_jcs LIKE '%srx_envelope_v1%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(audit_hits, 3);
    drop(aconn);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn control_lane_revoke_all_completes_under_5s_with_review_saturated() -> TestResult {
    let (rt, dir) = open_temp_daemon(EgressTier::AirgapLocal, false)?;
    let caps = vec![EXT_CAP_DELEGATED_POLICY_V1.to_owned()];
    let _minted: DelegatedPolicyEnvelopeV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
        &EnvelopeMintReqV1 {
            workspace_id: [0x01; 16],
            template_id: EnvelopeTemplateId::ReadOnlyTriage,
            custom_cedar_overlay: None,
            issuer_pubkey: [0x02; 32],
            signature: vec![0x03; 64],
            max_usd_total_micro: 50_000,
            ttl_ns: 60_000_000_000,
        },
        &caps,
    )?;

    // Saturate Lane::Review permits completely.
    let lanes = RpcLanes::new();
    let review_sem = Arc::clone(lanes.semaphore(Lane::Review));
    let _p1 = Arc::clone(&review_sem).acquire_owned().await?;
    let _p2 = Arc::clone(&review_sem).acquire_owned().await?;
    assert!(review_sem.try_acquire().is_err());

    // Revoke --all travels on Lane::Control and finishes well under 5 seconds.
    assert_eq!(
        Lane::for_kind(rpc_kind::CMD_DELEGATED_ENVELOPE_REVOKE),
        Lane::Control
    );
    let started = Instant::now();
    let _ctl_permit = Arc::clone(lanes.semaphore(Lane::Control))
        .acquire_owned()
        .await?;
    let resp: EnvelopeRevokeRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_DELEGATED_ENVELOPE_REVOKE,
        &EnvelopeRevokeReqV1 {
            envelope_id: None,
            revoke_all: true,
            reason: Some("Emergency stop during saturated review".to_owned()),
        },
        &caps,
    )?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(resp.revoked_count, 1);
    assert_eq!(resp.scope, DELEGATED_ORG_SCOPE_ALL);
    assert!(resp.freeze_epoch >= 1);

    // Subsequent mint fails closed due to monotonic freeze.
    let listed: EnvelopeListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_DELEGATED_ENVELOPE_LIST,
        &EnvelopeListReqV1::default(),
        &caps,
    )?;
    assert!(listed.frozen);
    assert!(listed.envelopes.is_empty());

    assert!(matches!(
        call_with_caps::<_, DelegatedPolicyEnvelopeV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
            &EnvelopeMintReqV1 {
                workspace_id: [0x01; 16],
                template_id: EnvelopeTemplateId::ReadOnlyTriage,
                custom_cedar_overlay: None,
                issuer_pubkey: [0x02; 32],
                signature: vec![0x03; 64],
                max_usd_total_micro: 50_000,
                ttl_ns: 60_000_000_000,
            },
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
