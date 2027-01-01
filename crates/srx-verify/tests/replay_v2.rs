#![allow(deprecated)]
use srx_proto::{ReplayExecMode, ReplayTurnRecordV2, ShadowOutboxEntry, ShadowOutboxState};
use srx_verify::VerifyError;
use srx_verify::replay::{
    REPLAY_TAPE_V2_SCHEMA_VERSION, ReplayTapeV2, record_replay_tape_v2, verify_replay_tape_v2,
};

fn sample_turn(turn_seq: u64, exec_mode: ReplayExecMode) -> ReplayTurnRecordV2 {
    ReplayTurnRecordV2 {
        turn_id: [u8::try_from(turn_seq + 1).unwrap_or(1); 16],
        session_id: [0x11; 16],
        parent_turn_id: if turn_seq > 0 { Some([1; 16]) } else { None },
        turn_seq,
        exec_mode,
        worktree_oid: [0x22; 32],
        tape_cas_digest: [0x33; 32],
        env_canon_sha256: [0x44; 32],
        created_ns: 1_766_318_400_000_000_000 + (turn_seq as i64),
    }
}

fn sample_outbox(state: ShadowOutboxState, ignored: bool) -> ShadowOutboxEntry {
    ShadowOutboxEntry {
        outbox_id: [0x55; 16],
        session_id: [0x11; 16],
        branch_id: [0x66; 16],
        idempotency_key: [0x77; 32],
        tool_name: "github.post_comment".to_owned(),
        mcp_read_only_hint_ignored: ignored,
        payload_cas_digest: [0x88; 32],
        payload_blake3: [0x99; 32],
        state,
        approval_receipt_id: None,
        created_ns: 1_766_318_400_000_000_010,
        updated_ns: 1_766_318_400_000_000_020,
    }
}

#[test]
fn replay_tape_v2_records_verifies_and_roundtrips_json() -> Result<(), Box<dyn std::error::Error>> {
    let turns = vec![
        sample_turn(1, ReplayExecMode::StubReplayed),
        sample_turn(2, ReplayExecMode::ReExecutedLive),
    ];
    let outbox = vec![sample_outbox(ShadowOutboxState::Trapped, true)];
    let tape = record_replay_tape_v2("eval-tape-v2", true, turns, outbox)?;
    assert_eq!(tape.schema_version, REPLAY_TAPE_V2_SCHEMA_VERSION);

    let outcome = verify_replay_tape_v2(&tape, true)?;
    assert_eq!(outcome.turn_count, 2);
    assert_eq!(outcome.stub_replayed_turns, 1);
    assert_eq!(outcome.live_re_executed_turns, 1);
    assert_eq!(outcome.trapped_outbox_count, 1);
    assert_eq!(outcome.tape_blake3, tape.tape_blake3);

    let encoded = serde_json::to_string(&tape)?;
    let decoded: ReplayTapeV2 = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, tape);

    let mut with_extra: serde_json::Value = serde_json::from_str(&encoded)?;
    if let Some(obj) = with_extra.as_object_mut() {
        obj.insert("unexpected".to_owned(), serde_json::Value::Bool(true));
    }
    assert!(serde_json::from_value::<ReplayTapeV2>(with_extra).is_err());
    Ok(())
}

#[test]
fn replay_tape_v2_detects_tampering_and_bad_turn_order() -> Result<(), Box<dyn std::error::Error>> {
    let tape = record_replay_tape_v2(
        "tamper-check",
        true,
        vec![sample_turn(1, ReplayExecMode::StubReplayed)],
        vec![sample_outbox(ShadowOutboxState::Trapped, true)],
    )?;
    let mut tampered_turn = tape.clone();
    tampered_turn.turns[0].env_canon_sha256[0] ^= 0xFF;
    assert!(matches!(
        verify_replay_tape_v2(&tampered_turn, true),
        Err(VerifyError::InvalidInput(_))
    ));

    let mut tampered_outbox = tape;
    tampered_outbox.shadow_outbox[0].tool_name = "evil.tool".to_owned();
    assert!(matches!(
        verify_replay_tape_v2(&tampered_outbox, true),
        Err(VerifyError::InvalidInput(_))
    ));

    assert!(matches!(
        record_replay_tape_v2(
            "dup-seq",
            true,
            vec![
                sample_turn(2, ReplayExecMode::StubReplayed),
                sample_turn(2, ReplayExecMode::StubReplayed),
            ],
            vec![],
        ),
        Err(VerifyError::InvalidInput(_))
    ));
    assert!(matches!(
        record_replay_tape_v2(
            "dec-seq",
            true,
            vec![
                sample_turn(5, ReplayExecMode::StubReplayed),
                sample_turn(3, ReplayExecMode::StubReplayed),
            ],
            vec![],
        ),
        Err(VerifyError::InvalidInput(_))
    ));
    Ok(())
}

#[test]
fn replay_tape_v2_enforces_outbox_trap_and_airgap_policies() {
    let unignored = sample_outbox(ShadowOutboxState::Trapped, false);
    assert!(matches!(
        record_replay_tape_v2(
            "hint-trusted",
            true,
            vec![sample_turn(1, ReplayExecMode::StubReplayed)],
            vec![unignored],
        ),
        Err(VerifyError::PolicyDenied(_))
    ));

    let mut promoted_with_receipt = sample_outbox(ShadowOutboxState::Promoted, true);
    promoted_with_receipt.approval_receipt_id = Some([0xAA; 16]);
    assert!(matches!(
        record_replay_tape_v2(
            "airgap-promoted",
            true,
            vec![sample_turn(1, ReplayExecMode::StubReplayed)],
            vec![promoted_with_receipt.clone()],
        ),
        Err(VerifyError::PolicyDenied(_))
    ));

    let promoted_no_receipt = sample_outbox(ShadowOutboxState::Promoted, true);
    assert!(matches!(
        record_replay_tape_v2(
            "missing-receipt",
            false,
            vec![sample_turn(1, ReplayExecMode::StubReplayed)],
            vec![promoted_no_receipt],
        ),
        Err(VerifyError::PolicyDenied(_))
    ));

    let non_airgap = record_replay_tape_v2(
        "approved-promoted",
        false,
        vec![sample_turn(1, ReplayExecMode::StubReplayed)],
        vec![promoted_with_receipt],
    );
    assert!(non_airgap.is_ok());
    if let Ok(tape) = non_airgap {
        assert!(matches!(
            verify_replay_tape_v2(&tape, true),
            Err(VerifyError::PolicyDenied(_))
        ));
        assert!(verify_replay_tape_v2(&tape, false).is_ok());
    }
}
