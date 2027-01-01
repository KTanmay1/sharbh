//! Wire contract and validation tests for `RFC-H2` (`0x0DF9..=0x0DFF`).

use srx_proto::{
    A2aNegotiationState, A2aNegotiationStateV1, A2aNegotiationStepReqV1, DELEGATED_ORG_SCOPE_ALL,
    DELEGATED_ORG_SCOPE_PREFIX, DelegatedPolicyEnvelopeV1, EXT_CAP_A2A_CONTRACT_V1,
    EXT_CAP_DELEGATED_POLICY_V1, EnvelopeDryRunReqV1, EnvelopeDryRunRespV1, EnvelopeListReqV1,
    EnvelopeListRespV1, EnvelopeLoopKind, EnvelopeMintReqV1, EnvelopeRevokeReqV1,
    EnvelopeRevokeRespV1, EnvelopeTemplateId, MAX_DEV_PROD_HOP_COUNT, MAX_ENVELOPE_LIST,
    MAX_RATIFY_PROPOSAL_LIST, RatificationProposalV1, RatificationStatus,
    RatifyProposalDecideReqV1, RatifyProposalListReqV1, rpc_kind, validate_envelope_text,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn envelope_opcodes_caps_and_freeze_scope_are_disjoint() {
    assert_eq!(EXT_CAP_DELEGATED_POLICY_V1, "delegated_policy_v1");
    assert_eq!(EXT_CAP_A2A_CONTRACT_V1, "a2a_contract_v1");
    assert_eq!(DELEGATED_ORG_SCOPE_PREFIX, "delegated:");
    assert_eq!(DELEGATED_ORG_SCOPE_ALL, "delegated:*");
    #[cfg(feature = "ed25519")]
    assert!(srx_proto::ALLOWED_FREEZE_SCOPES.contains(&"delegated"));
    assert_eq!(rpc_kind::CHECKER_RANGE_END, 0x0DF8);
    assert_eq!(rpc_kind::ENVELOPE_RANGE_START, 0x0DF9);
    assert_eq!(rpc_kind::CMD_DELEGATED_ENVELOPE_MINT, 0x0DF9);
    assert_eq!(rpc_kind::CMD_DELEGATED_ENVELOPE_LIST, 0x0DFA);
    assert_eq!(rpc_kind::CMD_DELEGATED_ENVELOPE_DRY_RUN, 0x0DFB);
    assert_eq!(rpc_kind::CMD_DELEGATED_ENVELOPE_REVOKE, 0x0DFC);
    assert_eq!(rpc_kind::CMD_RATIFY_PROPOSAL_LIST, 0x0DFD);
    assert_eq!(rpc_kind::CMD_RATIFY_PROPOSAL_DECIDE, 0x0DFE);
    assert_eq!(rpc_kind::CMD_A2A_NEGOTIATION_STEP, 0x0DFF);
    assert_eq!(rpc_kind::ENVELOPE_RANGE_END, 0x0DFF);
    const {
        assert!(rpc_kind::ENVELOPE_RANGE_START > rpc_kind::CHECKER_RANGE_END);
        assert!(rpc_kind::ENVELOPE_RANGE_END < rpc_kind::DRIVE_RANGE_START);
        assert!(MAX_DEV_PROD_HOP_COUNT == 2);
        assert!(MAX_ENVELOPE_LIST == 128);
        assert!(MAX_RATIFY_PROPOSAL_LIST == 128);
    }
}

#[test]
fn envelope_enums_dto_roundtrip_and_deny_unknown_fields() -> TestResult {
    for tpl in [
        EnvelopeTemplateId::ReadOnlyTriage,
        EnvelopeTemplateId::TwinReproPatch,
        EnvelopeTemplateId::CanaryRollbackOnly,
        EnvelopeTemplateId::A2aDraftNegotiator,
        EnvelopeTemplateId::Custom,
    ] {
        assert_eq!(EnvelopeTemplateId::parse(tpl.as_str())?, tpl);
        assert!(!tpl.summary().is_empty());
    }
    assert!(EnvelopeTemplateId::parse("admin_all").is_err());

    for lk in [
        EnvelopeLoopKind::DevProd,
        EnvelopeLoopKind::Compiler,
        EnvelopeLoopKind::A2aContract,
    ] {
        assert_eq!(EnvelopeLoopKind::parse(lk.as_str())?, lk);
    }
    for st in [
        RatificationStatus::Pending,
        RatificationStatus::Ratified,
        RatificationStatus::Rejected,
        RatificationStatus::Expired,
    ] {
        assert_eq!(RatificationStatus::parse(st.as_str())?, st);
    }
    for ns in [
        A2aNegotiationState::Proposed,
        A2aNegotiationState::Counteroffered,
        A2aNegotiationState::VerifiedDraft,
        A2aNegotiationState::Ratified,
        A2aNegotiationState::Rejected,
        A2aNegotiationState::Expired,
    ] {
        assert_eq!(A2aNegotiationState::parse(ns.as_str())?, ns);
    }

    assert!(validate_envelope_text("triage-ok", 64, "label").is_ok());
    assert!(validate_envelope_text(" untrimmed", 64, "label").is_err());
    assert!(validate_envelope_text("bad\u{202E}bidi", 64, "label").is_err());

    let env = DelegatedPolicyEnvelopeV1 {
        envelope_id: [0x01; 16],
        workspace_id: [0x02; 16],
        template_id: EnvelopeTemplateId::TwinReproPatch,
        tighten_cedar_blake3: [0x03; 32],
        issuer_pubkey: [0x04; 32],
        signature: vec![0x05; 64],
        revocation_epoch: 1,
        revoked_ns: None,
        max_usd_total_micro: 500_000,
        spent_micro_usd: 0,
        not_before_ns: 100,
        expires_ns: 200,
        created_ns: 100,
    };
    let mint = EnvelopeMintReqV1 {
        workspace_id: [0x02; 16],
        template_id: EnvelopeTemplateId::TwinReproPatch,
        custom_cedar_overlay: None,
        issuer_pubkey: [0x04; 32],
        signature: vec![0x05; 64],
        max_usd_total_micro: 500_000,
        ttl_ns: 3_600_000_000_000,
    };
    let list_req = EnvelopeListReqV1::default();
    let list_resp = EnvelopeListRespV1 {
        envelopes: vec![env],
        frozen: false,
        denials_total: 2,
    };
    let dry_req = EnvelopeDryRunReqV1 {
        template_id: EnvelopeTemplateId::ReadOnlyTriage,
        custom_cedar_overlay: None,
        max_usd_total_micro: 0,
        ttl_ns: 60,
    };
    let dry_resp = EnvelopeDryRunRespV1 {
        template_id: EnvelopeTemplateId::ReadOnlyTriage,
        summary: EnvelopeTemplateId::ReadOnlyTriage.summary().to_owned(),
        tighten_only_verified: true,
        forbidden_p03_actions: vec!["ForcePush".to_owned()],
        max_usd_total_micro: 0,
        ttl_ns: 60,
    };
    let rev_req = EnvelopeRevokeReqV1 {
        envelope_id: None,
        revoke_all: true,
        reason: Some("Incident stop".to_owned()),
    };
    let rev_resp = EnvelopeRevokeRespV1 {
        revoked_count: 3,
        policy_epoch: 2,
        freeze_epoch: 2,
        scope: DELEGATED_ORG_SCOPE_ALL.to_owned(),
    };
    let prop = RatificationProposalV1 {
        proposal_id: [0x11; 16],
        envelope_id: [0x01; 16],
        loop_kind: EnvelopeLoopKind::DevProd,
        proof_bundle_blake3: [0x12; 32],
        status: RatificationStatus::Pending,
        decision_receipt_blake3: None,
        created_ns: 150,
        decided_ns: None,
    };
    let decide_req = RatifyProposalDecideReqV1 {
        proposal_id: [0x11; 16],
        ratify: true,
        decision_receipt_blake3: [0x13; 32],
        reason: None,
    };
    let neg = A2aNegotiationStateV1 {
        negotiation_id: [0x21; 16],
        peer_card_blake3: [0x22; 32],
        peer_trust_rank: 0,
        state: A2aNegotiationState::Counteroffered,
        contract_batch_id: None,
        payload_cas_blake3: [0x23; 32],
        updated_ns: 180,
    };
    let step_req = A2aNegotiationStepReqV1 {
        negotiation_id: [0x21; 16],
        peer_card_blake3: [0x22; 32],
        payload_cas_blake3: [0x23; 32],
        next_state: A2aNegotiationState::VerifiedDraft,
        ratify_receipt_blake3: None,
        contract_batch_id: None,
    };

    assert_eq!(
        serde_json::from_str::<EnvelopeMintReqV1>(&serde_json::to_string(&mint)?)?,
        mint
    );
    assert_eq!(
        serde_json::from_str::<EnvelopeListReqV1>(&serde_json::to_string(&list_req)?)?,
        list_req
    );
    assert_eq!(
        serde_json::from_str::<EnvelopeListRespV1>(&serde_json::to_string(&list_resp)?)?,
        list_resp
    );
    assert_eq!(
        serde_json::from_str::<EnvelopeDryRunReqV1>(&serde_json::to_string(&dry_req)?)?,
        dry_req
    );
    assert_eq!(
        serde_json::from_str::<EnvelopeDryRunRespV1>(&serde_json::to_string(&dry_resp)?)?,
        dry_resp
    );
    assert_eq!(
        serde_json::from_str::<EnvelopeRevokeReqV1>(&serde_json::to_string(&rev_req)?)?,
        rev_req
    );
    assert_eq!(
        serde_json::from_str::<EnvelopeRevokeRespV1>(&serde_json::to_string(&rev_resp)?)?,
        rev_resp
    );
    assert_eq!(
        serde_json::from_str::<RatificationProposalV1>(&serde_json::to_string(&prop)?)?,
        prop
    );
    assert_eq!(
        serde_json::from_str::<RatifyProposalListReqV1>(&serde_json::to_string(
            &RatifyProposalListReqV1::default()
        )?)?,
        RatifyProposalListReqV1::default()
    );
    assert_eq!(
        serde_json::from_str::<RatifyProposalDecideReqV1>(&serde_json::to_string(&decide_req)?)?,
        decide_req
    );
    assert_eq!(
        serde_json::from_str::<A2aNegotiationStateV1>(&serde_json::to_string(&neg)?)?,
        neg
    );
    assert_eq!(
        serde_json::from_str::<A2aNegotiationStepReqV1>(&serde_json::to_string(&step_req)?)?,
        step_req
    );

    assert!(serde_json::from_str::<EnvelopeListReqV1>(r#"{"extra":true}"#).is_err());
    Ok(())
}
