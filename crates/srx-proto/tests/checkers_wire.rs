//! Wire contract and validation tests for `RFC-H1C` (`0x0DF6..=0x0DF8`).

use srx_proto::{
    CheckerLibListReqV1, CheckerLibListRespV1, CheckerLibraryStatV1, CheckerLifecycleState,
    CheckerMutateOp, CheckerMutateReqV1, CheckerMutateRespV1, EXT_CAP_CHECKER_LIB_V1,
    GraphCompleteness, MAX_OCC_RETRY_COUNT, MIN_OCC_LEAF_CONFLICTS, OCC_MERGE_WINDOW,
    SymbolEditLeaseV1, SymbolLeaseStatusReqV1, SymbolLeaseStatusRespV1, TrustRank,
    decode_cap_ext_v2, encode_cap_ext_v2, rpc_kind, should_quarantine_checker,
    validate_checker_text,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn cap_token_and_opcodes_stay_in_havo_tail() -> TestResult {
    assert_eq!(EXT_CAP_CHECKER_LIB_V1, "checker_lib_v1");
    let encoded = encode_cap_ext_v2(&[EXT_CAP_CHECKER_LIB_V1])?;
    let decoded = decode_cap_ext_v2(&encoded)?;
    assert_eq!(decoded, vec![EXT_CAP_CHECKER_LIB_V1.to_owned()]);

    assert_eq!(rpc_kind::CHECKER_RANGE_START, 0x0DF6);
    assert_eq!(rpc_kind::CMD_CHECKER_LIB_LIST, 0x0DF6);
    assert_eq!(rpc_kind::CMD_CHECKER_LIB_MUTATE, 0x0DF7);
    assert_eq!(rpc_kind::CMD_SYMBOL_LEASE_STATUS, 0x0DF8);
    assert_eq!(rpc_kind::CHECKER_RANGE_END, 0x0DF8);
    assert_eq!(MAX_OCC_RETRY_COUNT, 2);
    assert_eq!(MIN_OCC_LEAF_CONFLICTS, 3);
    assert_eq!(OCC_MERGE_WINDOW, 100);
    Ok(())
}

#[test]
fn dtos_roundtrip_json_postcard_and_reject_unknown_fields() -> TestResult {
    let stat = CheckerLibraryStatV1 {
        checker_id: "chk-no-unwrap".to_owned(),
        wasm_blake3: [0x11; 32],
        liveness_receipt_blake3: [0x22; 32],
        retired_approval_blake3: None,
        state: CheckerLifecycleState::Active,
        runs_total: 12,
        catches_total: 4,
        false_positives_total: 0,
        p95_ms: 19,
        updated_ns: 1_766_318_400_000_000_000,
    };
    let list_req = CheckerLibListReqV1 {
        state_filter: Some(CheckerLifecycleState::Active),
        limit: Some(16),
    };
    let list_resp = CheckerLibListRespV1 {
        items: vec![stat.clone()],
        quarantined_count: 1,
        pruned_total: 2,
    };
    let mut_req = CheckerMutateReqV1 {
        op: CheckerMutateOp::Promote,
        checker_id: "chk-no-unwrap".to_owned(),
        wasm_blake3: Some([0x11; 32]),
        liveness_receipt_blake3: Some([0x22; 32]),
        retired_approval_blake3: None,
        source_trust_rank: Some(TrustRank::OperatorSigned),
        session_tainted: false,
        liveness_clean_passed: true,
        liveness_planted_caught: true,
        reason: Some("Initial verified promote".to_owned()),
    };
    let mut_resp = CheckerMutateRespV1 {
        stat,
        walkthrough_required: false,
        audit_event_seq: 7,
    };
    let lease = SymbolEditLeaseV1 {
        lease_id: [0xAA; 16],
        workspace_id: [0xBB; 16],
        symbol_id: "crate::foo::bar".to_owned(),
        file_path: "crates/srx-proto/src/checkers.rs".to_owned(),
        owner_session_id: [0xCC; 16],
        graph_completeness: GraphCompleteness::Exact,
        retry_count: 1,
        expires_ns: 1_766_318_460_000_000_000,
    };
    let lease_req = SymbolLeaseStatusReqV1 {
        workspace_id: Some([0xBB; 16]),
        limit: Some(32),
    };
    let lease_resp = SymbolLeaseStatusRespV1 {
        occ_enabled: true,
        leaf_conflicts_in_window: 3,
        merges_in_window: 50,
        graph_completeness: GraphCompleteness::Exact,
        partial_index_badge: false,
        tier2_fallback_count: 4,
        leases: vec![lease],
    };

    assert_eq!(
        postcard::from_bytes::<CheckerLibListReqV1>(&postcard::to_allocvec(&list_req)?)?,
        list_req
    );
    assert_eq!(
        postcard::from_bytes::<CheckerLibListRespV1>(&postcard::to_allocvec(&list_resp)?)?,
        list_resp
    );
    assert_eq!(
        postcard::from_bytes::<CheckerMutateReqV1>(&postcard::to_allocvec(&mut_req)?)?,
        mut_req
    );
    assert_eq!(
        postcard::from_bytes::<CheckerMutateRespV1>(&postcard::to_allocvec(&mut_resp)?)?,
        mut_resp
    );
    assert_eq!(
        postcard::from_bytes::<SymbolLeaseStatusReqV1>(&postcard::to_allocvec(&lease_req)?)?,
        lease_req
    );
    assert_eq!(
        postcard::from_bytes::<SymbolLeaseStatusRespV1>(&postcard::to_allocvec(&lease_resp)?)?,
        lease_resp
    );

    let json = serde_json::to_string(&mut_req)?;
    let decoded: CheckerMutateReqV1 = serde_json::from_str(&json)?;
    assert_eq!(decoded, mut_req);

    let mut obj: serde_json::Value = serde_json::from_str(&json)?;
    if let Some(m) = obj.as_object_mut() {
        m.insert("extra".to_owned(), serde_json::json!(true));
    }
    assert!(serde_json::from_value::<CheckerMutateReqV1>(obj).is_err());
    Ok(())
}

#[test]
fn validates_text_enums_and_quarantine_thresholds() -> TestResult {
    validate_checker_text("chk-safe-1", 64, "checker_id")?;
    assert!(validate_checker_text("", 64, "checker_id").is_err());
    assert!(validate_checker_text(" padded", 64, "checker_id").is_err());
    assert!(validate_checker_text("bad\u{202E}bidi", 64, "checker_id").is_err());
    assert!(validate_checker_text("bad\u{0007}ctrl", 64, "checker_id").is_err());
    assert!(validate_checker_text("too-long", 4, "checker_id").is_err());

    assert_eq!(
        CheckerLifecycleState::parse("Quarantined")?,
        CheckerLifecycleState::Quarantined
    );
    assert!(CheckerLifecycleState::parse("Deleted").is_err());
    assert_eq!(CheckerMutateOp::parse("Retire")?, CheckerMutateOp::Retire);
    assert!(CheckerMutateOp::parse("Delete").is_err());

    // OQ-H1C-1 integer thresholds.
    assert!(!should_quarantine_checker(19, 3));
    assert!(should_quarantine_checker(20, 3));
    assert!(!should_quarantine_checker(20, 2));
    assert!(!should_quarantine_checker(40, 1));
    assert!(should_quarantine_checker(40, 2));
    assert!(should_quarantine_checker(100, 5));
    Ok(())
}
