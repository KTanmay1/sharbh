//! Wire contract tests for `RFC-H1` `HAVO`, taste priors, and `0x0DF0..=0x0DF5`.

use srx_proto::{
    CapFlags, DeliveryMode, EXT_CAP_HAVO_V1, EscapeSeverity, FutureCostBadgesV1, GraphCompleteness,
    HavoEscapeRecordReq, HavoEscapeRecordResp, HavoSampleReportReq, HavoSampleReportResp,
    HavoSummaryReq, HavoSummaryResp, HavoSurface, MAX_HAVO_SUMMARY_ROWS, MAX_TASTE_KEY_BYTES,
    MAX_TASTE_LIST, MAX_TASTE_PRIORS_PER_REPO, MAX_TASTE_VALUE_BYTES, ObligationKind, OverrideKind,
    ProofObligation, Reversibility, ReviewProofGetResp, ReviewProofGetV2Resp, ReviewReceiptCard,
    ReviewTier, TaskKind, TasteEventKind, TasteEventRecordReq, TasteEventRecordResp,
    TasteMutateAction, TastePriorListReq, TastePriorListResp, TastePriorMutateReq,
    TastePriorMutateResp, TastePriorV1, rpc_kind,
};

fn roundtrip<T>(value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + core::fmt::Debug,
{
    let bytes = postcard::to_allocvec(value).unwrap_or_else(|e| panic!("postcard encode: {e}"));
    let decoded: T =
        postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("postcard decode: {e}"));
    assert_eq!(&decoded, value);
}

#[test]
fn havo_opcodes_and_cap_token_are_disjoint_and_keep_capflags_bits_52_to_63_free() {
    assert_eq!(EXT_CAP_HAVO_V1, "havo_v1");
    assert_eq!(rpc_kind::HAVO_RANGE_START, 0x0DF0);
    assert_eq!(rpc_kind::CMD_HAVO_SUMMARY_GET, 0x0DF0);
    assert_eq!(rpc_kind::CMD_HAVO_SAMPLE_REPORT, 0x0DF1);
    assert_eq!(rpc_kind::CMD_TASTE_PRIOR_LIST, 0x0DF2);
    assert_eq!(rpc_kind::CMD_TASTE_EVENT_RECORD, 0x0DF3);
    assert_eq!(rpc_kind::CMD_TASTE_PRIOR_MUTATE, 0x0DF4);
    assert_eq!(rpc_kind::CMD_HAVO_ESCAPE_RECORD, 0x0DF5);
    assert_eq!(rpc_kind::HAVO_RANGE_END, 0x0DF5);
    const { assert!(rpc_kind::HAVO_RANGE_START > rpc_kind::SDLC_RANGE_END) };
    const { assert!(rpc_kind::HAVO_RANGE_END < rpc_kind::DRIVE_RANGE_START) };
    assert_eq!(
        CapFlags::all().bits() & (!0u64 << 52),
        0,
        "CapFlags bits 52..=63 must remain free"
    );
    assert_eq!(MAX_TASTE_LIST, 256);
    assert_eq!(MAX_TASTE_KEY_BYTES, 128);
    assert_eq!(MAX_TASTE_VALUE_BYTES, 128);
    assert_eq!(MAX_TASTE_PRIORS_PER_REPO, 1_024);
    assert_eq!(MAX_HAVO_SUMMARY_ROWS, 50_000);
}

#[test]
fn havo_enums_default_and_roundtrip_canonical_labels() {
    assert_eq!(DeliveryMode::default(), DeliveryMode::Verified);
    assert_eq!(TaskKind::default(), TaskKind::Feature);
    assert_eq!(OverrideKind::default(), OverrideKind::None);
    assert_eq!(
        Reversibility::Reversible.max_restrictive(Reversibility::HardToReverse),
        Reversibility::HardToReverse
    );
    assert_eq!(
        Reversibility::Reversible.max_restrictive(Reversibility::Reversible),
        Reversibility::Reversible
    );

    roundtrip(&DeliveryMode::Scratch);
    roundtrip(&TaskKind::Regression);
    roundtrip(&HavoSurface::WebZeroJs);
    roundtrip(&Reversibility::Reversible);
    roundtrip(&TasteEventKind::UndoToast);
    roundtrip(&TasteMutateAction::ResetAll);
    roundtrip(&OverrideKind::BreakGlass);
    roundtrip(&EscapeSeverity::P0);
}

#[test]
fn havo_dtos_roundtrip_via_postcard() {
    roundtrip(&HavoSummaryReq {
        repo_id: "sharbh".to_owned(),
        window_days: 30,
    });
    roundtrip(&HavoSummaryResp {
        median_active_review_ms: Some(12_345),
        mean_interrupts: Some(1.5),
        median_interrupts: Some(1),
        interactive_coverage_ratio: 0.92,
        web_zero_js_count: 3,
        policy_approvals_shown: 7,
        p03_bypasses: 0,
        probabilistic_overrides: 0,
        p0_p1_escapes: 0,
        truncated: false,
    });
    roundtrip(&HavoSampleReportReq {
        source_event_id: [1; 16],
        task_id: [2; 16],
        change_id: [3; 16],
        session_id: [4; 16],
        review_id: Some([5; 16]),
        repo_id: "sharbh".to_owned(),
        surface: HavoSurface::Cli,
        obligation_kind: ObligationKind::FormatOnly,
        tier: ReviewTier::AutoVerified,
        active_review_ms: 4_200,
        human_wait_ms: 9_000,
        prompt_interrupts: 1,
        policy_approvals_shown: 0,
        assumptions_overridden: 0,
        override_kind: OverrideKind::None,
        cost_micro_usd: 150,
        verified_outcome_digest: Some([6; 32]),
    });
    roundtrip(&HavoSampleReportResp { deduped: false });
    roundtrip(&HavoEscapeRecordReq {
        source_event_id: [7; 16],
        repo_id: "sharbh".to_owned(),
        review_id: [8; 16],
        severity: EscapeSeverity::P1,
        reason: "post-merge panic".to_owned(),
        escape_incident_id: "inc-42".to_owned(),
    });
    roundtrip(&HavoEscapeRecordResp {
        deduped: false,
        breaker_tripped: true,
    });
    let prior = TastePriorV1 {
        decision_key: "fmt:trailing_comma".to_owned(),
        default_value: "always".to_owned(),
        reversibility: Reversibility::Reversible,
        accept_count: 3,
        reject_count: 0,
        pinned_rule_id: Some("rule-1".to_owned()),
        forgotten_ns: None,
        reset_epoch: 1,
        updated_ns: 1_700_000_000_000_000_000,
    };
    roundtrip(&TastePriorListReq {
        repo_root_hash: [9; 32],
        include_forgotten: false,
        limit: 50,
    });
    roundtrip(&TastePriorListResp {
        reset_epoch: 1,
        items: vec![prior],
    });
    roundtrip(&TasteEventRecordReq {
        repo_root_hash: [9; 32],
        source_event_id: [10; 16],
        session_id: [11; 16],
        decision_key: "fmt:trailing_comma".to_owned(),
        default_value: "always".to_owned(),
        obligation_kind: Some(ObligationKind::FormatOnly),
        ast_category_ref: Some([12; 32]),
        kind: TasteEventKind::Accept,
        expected_reset_epoch: 1,
    });
    roundtrip(&TasteEventRecordResp {
        deduped: false,
        accept_count: 3,
        reject_count: 0,
        reset_epoch: 1,
    });
    roundtrip(&TastePriorMutateReq {
        repo_root_hash: [9; 32],
        decision_key: Some("fmt:trailing_comma".to_owned()),
        pinned_rule_id: None,
        action: TasteMutateAction::Forget,
        expected_reset_epoch: 1,
    });
    roundtrip(&TastePriorMutateResp {
        reset_epoch: 1,
        audit_event_id: [13; 16],
    });
    roundtrip(&ReviewProofGetV2Resp {
        v1: ReviewProofGetResp {
            receipt: ReviewReceiptCard {
                review_id: [14; 16],
                tier: ReviewTier::StandardReview,
                trigger_sentence: "manual check".to_owned(),
                claim_proven: "format check passed".to_owned(),
                unverified_assumptions: vec!["none".to_owned()],
                batch_approval_required: false,
                policy_epoch: 1,
                effective_frozen: false,
            },
            obligations: vec![ProofObligation {
                obligation_id: [16; 16],
                kind: ObligationKind::FormatOnly,
                scope_symbol: "src/lib.rs".to_owned(),
                satisfied: true,
                evidence_refs: vec![],
                assumption_summary: "pure formatting".to_owned(),
            }],
            walkthrough: None,
            walkthrough_cas_blake3: None,
            global_epoch: 1,
            repo_epoch: 1,
            proof_bundle_blake3: [15; 32],
            wave_digest: [17; 32],
        },
        future_cost: Some(FutureCostBadgesV1 {
            reverse_fan_out: 4,
            reverse_truncated: false,
            graph_completeness: GraphCompleteness::Partial,
            churn_30d: Some(12),
        }),
    });
}
