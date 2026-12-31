//! Wire contract, opcode range, and fail-closed validation tests for `RFC-C2` (`design/twin.md`).

use srx_proto::{
    CapFlags, EXT_CAP_TWIN_V1, EgressTier, MAX_TWIN_MEMORY_MIB, MAX_TWIN_SKELETON_BYTES,
    TwinBackendKind, TwinDiffVerdict, TwinLifecycleState, TwinReplayStepReq, TwinReplayStepResp,
    TwinSnapshotDiffReq, TwinSnapshotDiffResp, TwinSpawnReq, TwinSpawnResp, TwinStatusEntry,
    TwinTeardownReq, TwinTeardownResp, decode_cap_ext_v2, encode_cap_ext_v2, rpc_kind,
};

#[test]
fn twin_opcodes_and_ext_cap_respect_mandrh_range_and_free_capflags()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(EXT_CAP_TWIN_V1, "twin_v1");
    let ops = [
        rpc_kind::CMD_MN_TWIN_SPAWN,
        rpc_kind::CMD_MN_TWIN_REPLAY_STEP,
        rpc_kind::CMD_MN_TWIN_SNAPSHOT_DIFF,
        rpc_kind::CMD_MN_TWIN_TEARDOWN,
    ];
    assert_eq!(ops, [0x0D99, 0x0D9A, 0x0D9B, 0x0D9C]);
    for op in ops {
        assert!((rpc_kind::MANDRH_RANGE_START..=rpc_kind::MANDRH_RANGE_END).contains(&op));
    }
    // 0x0D9D..=0x0D9F must remain free.
    assert_eq!(
        rpc_kind::MANDRH_RANGE_END - rpc_kind::CMD_MN_TWIN_TEARDOWN,
        3
    );
    // CapFlags bits 52..=63 must remain free (no primary CapFlags allocated).
    let upper_free_mask = !((1u64 << 52) - 1);
    assert_eq!(CapFlags::all().bits() & upper_free_mask, 0);

    let encoded = encode_cap_ext_v2(&[EXT_CAP_TWIN_V1])?;
    let decoded = decode_cap_ext_v2(&encoded)?;
    assert_eq!(decoded, vec![EXT_CAP_TWIN_V1.to_owned()]);
    Ok(())
}

#[test]
fn twin_dtos_roundtrip_json_and_postcard() -> Result<(), Box<dyn std::error::Error>> {
    let spawn_req = TwinSpawnReq {
        repro_id: [1u8; 16],
        skeleton_blake3: [2u8; 32],
        skeleton_json: Some(r#"{"trace_id":"abc","spans":[]}"#.to_owned()),
        backend: TwinBackendKind::Mandrh,
        memory_mib: 1024,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "4d7cd4dc9".to_owned(),
    };
    spawn_req.validate()?;
    let j = serde_json::to_string(&spawn_req)?;
    assert_eq!(serde_json::from_str::<TwinSpawnReq>(&j)?, spawn_req);
    let p = postcard::to_allocvec(&spawn_req)?;
    assert_eq!(postcard::from_bytes::<TwinSpawnReq>(&p)?, spawn_req);

    let spawn_resp = TwinSpawnResp {
        twin_id: [3u8; 16],
        backend_used: TwinBackendKind::Mandrh,
        vm_gen_id: [4u8; 16],
        prng_reseeded: true,
        memory_mib: 1024,
        lease_id: [5u8; 16],
        skeleton_blake3: [2u8; 32],
    };
    let p = postcard::to_allocvec(&spawn_resp)?;
    assert_eq!(postcard::from_bytes::<TwinSpawnResp>(&p)?, spawn_resp);

    let step_req = TwinReplayStepReq {
        twin_id: [3u8; 16],
        step_seq: 1,
        command: "srx-replay".to_owned(),
        args: vec!["--check".to_owned()],
        timeout_ms: 5_000,
    };
    step_req.validate()?;
    let step_resp = TwinReplayStepResp {
        twin_id: [3u8; 16],
        step_seq: 1,
        exit_code: 0,
        state_digest: [6u8; 32],
        infra_diverged: false,
        detail: "ok".to_owned(),
    };
    let p = postcard::to_allocvec(&step_resp)?;
    assert_eq!(postcard::from_bytes::<TwinReplayStepResp>(&p)?, step_resp);

    let diff_req = TwinSnapshotDiffReq {
        base_twin_id: [3u8; 16],
        candidate_twin_id: [7u8; 16],
        repro_id: Some([1u8; 16]),
        skeleton_blake3: [2u8; 32],
    };
    diff_req.validate()?;
    let diff_resp = TwinSnapshotDiffResp {
        verdict: TwinDiffVerdict::FixedGreen,
        counterfactual_diff_digest: [8u8; 32],
        base_digest: [6u8; 32],
        candidate_digest: [9u8; 32],
        proof_decayed: false,
        changed_keys: vec!["fs.order".to_owned()],
        detail: "fixed".to_owned(),
    };
    let p = postcard::to_allocvec(&diff_resp)?;
    assert_eq!(postcard::from_bytes::<TwinSnapshotDiffResp>(&p)?, diff_resp);

    let td_req = TwinTeardownReq {
        twin_id: [3u8; 16],
        reason: "done".to_owned(),
        force_sigkill: false,
    };
    td_req.validate()?;
    let td_resp = TwinTeardownResp {
        twin_id: [3u8; 16],
        released_lease: true,
        unpinned_cas: 1,
        terminated_state: TwinLifecycleState::Stopped,
    };
    let p = postcard::to_allocvec(&td_resp)?;
    assert_eq!(postcard::from_bytes::<TwinTeardownResp>(&p)?, td_resp);

    let status = TwinStatusEntry {
        twin_id: [3u8; 16],
        repro_id: [1u8; 16],
        backend: TwinBackendKind::Tier1MicroVm,
        state: TwinLifecycleState::Active,
        memory_mib: 512,
        elapsed_ms: 420,
        skeleton_blake3: [2u8; 32],
    };
    let sj = serde_json::to_string(&status)?;
    assert_eq!(serde_json::from_str::<TwinStatusEntry>(&sj)?, status);
    Ok(())
}

#[test]
fn twin_validation_fails_closed_on_unknown_fields_bidi_and_limits() {
    let bad_json = r#"{"twin_id":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"reason":"ok","force_sigkill":false,"extra":1}"#;
    assert!(serde_json::from_str::<TwinTeardownReq>(bad_json).is_err());

    let over_mem = TwinSpawnReq {
        repro_id: [1u8; 16],
        skeleton_blake3: [2u8; 32],
        skeleton_json: None,
        backend: TwinBackendKind::Auto,
        memory_mib: MAX_TWIN_MEMORY_MIB + 1,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc".to_owned(),
    };
    assert!(over_mem.validate().is_err());

    let bidi_req = TwinSpawnReq {
        repro_id: [1u8; 16],
        skeleton_blake3: [2u8; 32],
        skeleton_json: Some("{\"a\":\"\u{202e}x\"}".to_owned()),
        backend: TwinBackendKind::Mandrh,
        memory_mib: 512,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc".to_owned(),
    };
    assert!(bidi_req.validate().is_err());

    let over_skel = TwinSpawnReq {
        repro_id: [1u8; 16],
        skeleton_blake3: [2u8; 32],
        skeleton_json: Some("a".repeat(MAX_TWIN_SKELETON_BYTES + 1)),
        backend: TwinBackendKind::Mandrh,
        memory_mib: 512,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc".to_owned(),
    };
    assert!(over_skel.validate().is_err());

    assert_eq!(
        TwinDiffVerdict::TwinInfraDiverged.dev_label(),
        "infra diverged"
    );
    assert_eq!(
        TwinDiffVerdict::ProofDecayed.dev_label(),
        "assumption changed"
    );
    assert_eq!(
        TwinLifecycleState::InfraDiverged.dev_label(),
        "infra diverged"
    );
}
