use srx_proto::{
    EXT_CAP_SPECULATE_V1, SPECULATE_ORG_SCOPE, SpeculateDraftListReqV1, SpeculateDraftListRespV1,
    SpeculateDraftRecordV1, SpeculateDraftState, SpeculateFreezeReqV1, decode_cap_ext_v2,
    encode_cap_ext_v2, rpc_kind,
};

#[test]
fn speculate_cap_ext_v2_and_opcodes_stay_in_dream_range() -> Result<(), Box<dyn std::error::Error>>
{
    let encoded = encode_cap_ext_v2(&[EXT_CAP_SPECULATE_V1])?;
    let decoded = decode_cap_ext_v2(&encoded)?;
    assert_eq!(decoded, vec![EXT_CAP_SPECULATE_V1.to_owned()]);
    assert_eq!(SPECULATE_ORG_SCOPE, "speculate:drafts");

    for op in [
        rpc_kind::CMD_SPECULATE_DRAFT_LIST,
        rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
        rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
        rpc_kind::CMD_SPECULATE_FREEZE,
    ] {
        assert!(
            (rpc_kind::DREAM_START..=0x0BFF).contains(&op),
            "opcode {op:#x} escaped DREAM range"
        );
    }
    Ok(())
}

#[test]
fn speculate_dtos_roundtrip_json_and_deny_unknown_fields() -> Result<(), Box<dyn std::error::Error>>
{
    let draft = SpeculateDraftRecordV1 {
        draft_id: [1u8; 16],
        workspace_id: [2u8; 16],
        plan_item_id: "plan-01".to_owned(),
        plan_digest_blake3: [3u8; 32],
        base_head_oid: vec![0xaa; 20],
        worktree_lease_id: Some([4u8; 16]),
        ghost_commit_oid: Some(vec![0xbb; 20]),
        state: SpeculateDraftState::Ready,
        evidence_cas_blake3: Some([5u8; 32]),
        cloud_spend_micro_usd: 0,
        created_ns: 1_000,
        expires_ns: 86_401_000,
        evicted_reason: None,
    };
    let resp = SpeculateDraftListRespV1 {
        drafts: vec![draft],
        frozen: false,
        speculative_evictions_total: 2,
        ac_power_skips_total: 7,
    };
    let json = serde_json::to_string(&resp)?;
    let parsed: SpeculateDraftListRespV1 = serde_json::from_str(&json)?;
    assert_eq!(parsed, resp);

    let bad_req = r#"{"workspace_id":null,"current_head_oid":null,"limit":10,"extra":true}"#;
    assert!(serde_json::from_str::<SpeculateDraftListReqV1>(bad_req).is_err());

    let freeze = SpeculateFreezeReqV1 {
        freeze: true,
        reason: Some("3 AM incident".to_owned()),
    };
    let freeze_json = serde_json::to_string(&freeze)?;
    assert_eq!(
        serde_json::from_str::<SpeculateFreezeReqV1>(&freeze_json)?,
        freeze
    );

    assert_eq!(
        SpeculateDraftState::parse(SpeculateDraftState::Evicted.as_str())?,
        SpeculateDraftState::Evicted
    );
    assert!(SpeculateDraftState::parse("Unknown").is_err());
    Ok(())
}
