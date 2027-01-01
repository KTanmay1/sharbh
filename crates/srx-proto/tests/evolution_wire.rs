//! Wire contract and validation tests for `RFC-H3` (`0x0BE4..=0x0BE9`).

use srx_proto::{
    EXT_CAP_EVOLUTION_V1, EvolutionCandidatePromoteReqV1, EvolutionCandidateState,
    EvolutionCandidateV1, EvolutionFreezeReqV1, LORA_ROLLBACK_RETENTION_GENERATIONS,
    LoraAdapterRecordV1, LoraAdapterState, LoraJobSpecV1, LoraWeightTransport,
    MIN_LORA_CANARY_CORPUS_SIZE, MIN_LORA_EVAL_PASS3_DELTA_BP, MIN_LORA_HOST_VRAM_GIB,
    SearchValueBudgetV1, TrustRank, decode_cap_ext_v2, encode_cap_ext_v2, rpc_kind,
    validate_evolution_text,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn cap_token_opcodes_and_thresholds_match_spec() -> TestResult {
    assert_eq!(EXT_CAP_EVOLUTION_V1, "evolution_v1");
    let encoded = encode_cap_ext_v2(&[EXT_CAP_EVOLUTION_V1])?;
    assert_eq!(decode_cap_ext_v2(&encoded)?, vec![EXT_CAP_EVOLUTION_V1]);

    assert_eq!(rpc_kind::EVOLUTION_RANGE_START, 0x0BE4);
    assert_eq!(rpc_kind::CMD_LORA_JOB_SUBMIT, 0x0BE4);
    assert_eq!(rpc_kind::CMD_LORA_ADAPTER_LIST, 0x0BE5);
    assert_eq!(rpc_kind::CMD_LORA_ADAPTER_PROMOTE, 0x0BE6);
    assert_eq!(rpc_kind::CMD_EVOLUTION_CANDIDATE_LIST, 0x0BE7);
    assert_eq!(rpc_kind::CMD_EVOLUTION_CANDIDATE_PROMOTE, 0x0BE8);
    assert_eq!(rpc_kind::CMD_EVOLUTION_FREEZE, 0x0BE9);
    assert_eq!(rpc_kind::EVOLUTION_RANGE_END, 0x0BE9);

    assert_eq!(MIN_LORA_HOST_VRAM_GIB, 64);
    assert_eq!(MIN_LORA_EVAL_PASS3_DELTA_BP, 500);
    assert_eq!(MIN_LORA_CANARY_CORPUS_SIZE, 64);
    assert_eq!(LORA_ROLLBACK_RETENTION_GENERATIONS, 2);

    assert!(LoraWeightTransport::MtlsArtifactStore.is_allowed_for_weights());
    assert!(LoraWeightTransport::OciRegistry.is_allowed_for_weights());
    assert!(!LoraWeightTransport::SelfHostedIrohRelay.is_allowed_for_weights());
    Ok(())
}

#[test]
fn dtos_roundtrip_and_reject_unknown_fields() -> TestResult {
    let spec = LoraJobSpecV1 {
        adapter_id: [1u8; 16],
        workspace_id: [2u8; 16],
        base_model_sha256: [3u8; 32],
        weights_blake3: [4u8; 32],
        training_manifest_blake3: [5u8; 32],
        min_host_vram_gib: 64,
        source_min_trust_rank: TrustRank::VerifiedArtifact,
        airgap_local: false,
        transport: LoraWeightTransport::OciRegistry,
        reason: Some("Nightly repo adaptation".to_owned()),
    };
    let rec = LoraAdapterRecordV1 {
        adapter_id: [1u8; 16],
        workspace_id: [2u8; 16],
        base_model_sha256: [3u8; 32],
        weights_blake3: [4u8; 32],
        training_manifest_blake3: [5u8; 32],
        declassification_receipt_blake3: Some([6u8; 32]),
        min_host_vram_gib: 64,
        canary_pass: true,
        eval_pass3_delta_bp: 550,
        state: LoraAdapterState::Promoted,
        created_ns: 1_766_318_400_000_000_000,
    };
    let cand = EvolutionCandidateV1 {
        candidate_id: [7u8; 16],
        workspace_id: [2u8; 16],
        cedar_non_widening_proof_blake3: [8u8; 32],
        source_min_trust_rank: 4,
        zone01_hash_sha256: [9u8; 32],
        eval_pass3_bp: 8400,
        usd_per_outcome_micro: 12_000,
        state: EvolutionCandidateState::Verified,
        created_ns: 1_766_318_400_000_000_000,
    };
    let budget = SearchValueBudgetV1 {
        budget_id: [10u8; 16],
        run_id: [11u8; 16],
        single_shot_cap_micro_usd: 100_000,
        search_cap_micro_usd: 200_000,
        spent_micro_usd: 50_000,
        created_ns: 1_766_318_400_000_000_000,
    };
    let promote = EvolutionCandidatePromoteReqV1 {
        candidate_id: [7u8; 16],
        expected_zone01_hash_sha256: [9u8; 32],
        has_cedar_smt_proof: true,
        reason: Some("Passed non-widening proof".to_owned()),
    };
    let freeze = EvolutionFreezeReqV1 {
        freeze: true,
        reason: Some("Stop-loss".to_owned()),
    };

    assert_eq!(
        postcard::from_bytes::<LoraJobSpecV1>(&postcard::to_allocvec(&spec)?)?,
        spec
    );
    assert_eq!(
        postcard::from_bytes::<LoraAdapterRecordV1>(&postcard::to_allocvec(&rec)?)?,
        rec
    );
    assert_eq!(
        postcard::from_bytes::<EvolutionCandidateV1>(&postcard::to_allocvec(&cand)?)?,
        cand
    );
    assert_eq!(
        postcard::from_bytes::<SearchValueBudgetV1>(&postcard::to_allocvec(&budget)?)?,
        budget
    );
    assert_eq!(
        postcard::from_bytes::<EvolutionCandidatePromoteReqV1>(&postcard::to_allocvec(&promote)?)?,
        promote
    );
    assert_eq!(
        postcard::from_bytes::<EvolutionFreezeReqV1>(&postcard::to_allocvec(&freeze)?)?,
        freeze
    );

    let json = serde_json::to_string(&spec)?;
    let mut obj: serde_json::Value = serde_json::from_str(&json)?;
    if let Some(m) = obj.as_object_mut() {
        m.insert("extra".to_owned(), serde_json::json!(1));
    }
    assert!(serde_json::from_value::<LoraJobSpecV1>(obj).is_err());

    validate_evolution_text("safe-note", 64, "reason")?;
    assert!(validate_evolution_text("bad\u{202E}bidi", 64, "reason").is_err());
    assert!(LoraAdapterState::parse("Bad").is_err());
    assert!(EvolutionCandidateState::parse("Bad").is_err());
    Ok(())
}
