//! `Tier 1` tests for `ReplayTapeV2`, canonical env, and `>= 25` offline `/branch` stub replays (`FRT-CUJ-1`).

use proptest::prelude::*;
use srx_kernel::WorkspaceTrustDecision;
use srx_proto::{ReplayExecMode, ShadowOutboxEntry, ShadowOutboxState, TrustRank};
use srx_verify::replay_tape::{
    REPLAY_TAPE_V2_SCHEMA_VERSION, ReplayTapeV2, record_replay_tape_v2, verify_replay_tape_v2,
};
use srx_verify::{
    CANONICAL_LC_ALL, CANONICAL_TZ, REPLAY_TAPE_V2_MAGIC, RawTurnV2Input, ReplayTapeV2Meta,
    VERIFY_CACHE_V2_PREFIX, VerifyError, build_canonical_replay_env,
    compute_normalized_output_sha256, fork_replay_tape_v2, normalize_live_output,
    replay_tape_v2_offline, validate_canonical_replay_env, verify_cache_v2_key,
};

fn sample_meta(fork_turn_seq: u64) -> ReplayTapeV2Meta {
    let env = build_canonical_replay_env(1_735_344_000, 42, Some("/tmp/srx-iso-run"))
        .unwrap_or_else(|e| panic!("build env: {e}"));
    ReplayTapeV2Meta {
        tape_id: String::from("frt-cuj-1-tape"),
        session_id: [0x11u8; 16],
        branch_id: [0x22u8; 16],
        fork_turn_seq,
        canonical_env: env,
        airgap_only: true,
        shadow_outbox: Vec::new(),
        source_trust_rank: TrustRank::OperatorSigned,
        workspace_trust: WorkspaceTrustDecision::Trusted,
        parent_turn_id: Some([0x44u8; 16]),
        crypto_shred_key_id: Some("key-2027-01".to_owned()),
    }
}

fn sample_turns(total: usize, fork_turn_seq: u64) -> Vec<RawTurnV2Input> {
    (0..total)
        .map(|i| {
            let seq = i as u64;
            let mut oid = [0u8; 32];
            oid[0] = (seq & 0xff) as u8;
            oid[31] = 0xa5;
            RawTurnV2Input {
                turn_seq: seq,
                parent_turn_seq: i.checked_sub(1).map(|p| p as u64),
                exec_mode: if seq <= fork_turn_seq {
                    ReplayExecMode::StubReplayed
                } else {
                    ReplayExecMode::ReExecutedLive
                },
                worktree_oid: oid,
                exit_code: 0,
                stdout: format!("step={seq} tmp=/tmp/srx-iso-run/item-{seq}\r\n"),
                stderr: String::new(),
                duration_ms: 5 + seq,
            }
        })
        .collect()
}

#[test]
fn replay_tape_v2_magic_prefix_and_canonical_env_validation() {
    assert_eq!(REPLAY_TAPE_V2_MAGIC, b"srx.verify.replay/v2\0");
    assert_eq!(VERIFY_CACHE_V2_PREFIX, "verify_cache/v2");
    assert_eq!(REPLAY_TAPE_V2_SCHEMA_VERSION, 2);

    let env = build_canonical_replay_env(1_700_000_000, 0, Some("/tmp/srx-sandbox"))
        .unwrap_or_else(|e| panic!("build env: {e}"));
    assert_eq!(
        env.get("SOURCE_DATE_EPOCH").map(String::as_str),
        Some("1700000000")
    );
    assert_eq!(env.get("TZ").map(String::as_str), Some(CANONICAL_TZ));
    assert_eq!(
        env.get("LC_ALL").map(String::as_str),
        Some(CANONICAL_LC_ALL)
    );
    assert_eq!(env.get("PYTHONHASHSEED").map(String::as_str), Some("0"));
    assert!(validate_canonical_replay_env(&env).is_ok());

    for bad_key in ["SOURCE_DATE_EPOCH", "TZ", "LC_ALL", "PYTHONHASHSEED"] {
        let mut missing = env.clone();
        missing.remove(bad_key);
        assert!(
            matches!(
                validate_canonical_replay_env(&missing),
                Err(VerifyError::InvalidInput(_))
            ),
            "expected missing {bad_key} to fail"
        );
    }

    let mut bad_tz = env.clone();
    bad_tz.insert(String::from("TZ"), String::from("America/New_York"));
    assert!(matches!(
        validate_canonical_replay_env(&bad_tz),
        Err(VerifyError::InvalidInput(_))
    ));

    let mut bad_locale = env.clone();
    bad_locale.insert(String::from("LC_ALL"), String::from("en_US.UTF-8"));
    assert!(matches!(
        validate_canonical_replay_env(&bad_locale),
        Err(VerifyError::InvalidInput(_))
    ));

    let mut bad_seed = env.clone();
    bad_seed.insert(String::from("PYTHONHASHSEED"), String::from("random"));
    assert!(matches!(
        validate_canonical_replay_env(&bad_seed),
        Err(VerifyError::InvalidInput(_))
    ));
}

#[test]
fn frt_cuj_1_runs_twenty_five_plus_deterministic_offline_branch_stub_replays() {
    let parent_meta = sample_meta(2);
    let parent_turns = sample_turns(5, 2);
    let parent = record_replay_tape_v2(&parent_meta, &parent_turns, &["CANARY_SECRET_XYZ"])
        .unwrap_or_else(|e| panic!("record parent: {e}"));

    assert_eq!(parent.magic.as_slice(), REPLAY_TAPE_V2_MAGIC);
    assert_eq!(parent.cache_prefix, VERIFY_CACHE_V2_PREFIX);

    let parent_outcome = replay_tape_v2_offline(&parent, true, &["CANARY_SECRET_XYZ"])
        .unwrap_or_else(|e| panic!("replay parent: {e}"));
    assert_eq!(parent_outcome.stub_replayed_seqs, vec![0, 1, 2]);
    assert_eq!(parent_outcome.re_executed_live_seqs, vec![3, 4]);
    assert_eq!(parent_outcome.live_upstream_calls, 0);
    assert_eq!(parent_outcome.canary_matches, 0);
    assert!(
        parent_outcome
            .cache_keys
            .iter()
            .all(|k| k.starts_with(&format!("{VERIFY_CACHE_V2_PREFIX}/")))
    );

    // Execute 30 deterministic offline /branch stub replays (>= 25 required by FRT-CUJ-1).
    let expected_key = verify_cache_v2_key(
        fork_replay_tape_v2(&parent, [0x99u8; 16], 2)
            .unwrap_or_else(|e| panic!("ref fork: {e}"))
            .tape_sha256,
        parent.env_canon_sha256,
        parent.turns[0].worktree_oid,
    );
    assert!(expected_key.starts_with("verify_cache/v2/"));

    for idx in 0u8..30 {
        let mut branch_id = [0u8; 16];
        branch_id[0] = idx.wrapping_add(1);
        branch_id[15] = 0xbb;
        let fork_a = fork_replay_tape_v2(&parent, branch_id, 2)
            .unwrap_or_else(|e| panic!("fork_a {idx}: {e}"));
        let fork_b = fork_replay_tape_v2(&parent, branch_id, 2)
            .unwrap_or_else(|e| panic!("fork_b {idx}: {e}"));
        assert_eq!(fork_a.tape_sha256, fork_b.tape_sha256);

        let out_a = replay_tape_v2_offline(&fork_a, true, &["CANARY_SECRET_XYZ"])
            .unwrap_or_else(|e| panic!("replay_a {idx}: {e}"));
        let out_b = replay_tape_v2_offline(&fork_b, true, &["CANARY_SECRET_XYZ"])
            .unwrap_or_else(|e| panic!("replay_b {idx}: {e}"));
        assert_eq!(out_a.stub_replayed_seqs, vec![0, 1, 2]);
        assert!(out_a.re_executed_live_seqs.is_empty());
        assert_eq!(out_a.live_upstream_calls, 0);
        assert_eq!(out_a.canary_matches, 0);
        assert_eq!(
            out_a.reproduced_worktree_oids,
            out_b.reproduced_worktree_oids
        );
        assert_eq!(out_a.reproduced_exit_codes, out_b.reproduced_exit_codes);
        assert_eq!(out_a.normalized_digests, out_b.normalized_digests);
        assert_eq!(out_a.cache_keys, out_b.cache_keys);
    }
}

#[test]
fn replay_tape_v2_rejects_tamper_wrong_magic_bad_prefix_and_secret_leaks() {
    let meta = sample_meta(1);
    let turns = sample_turns(2, 1);
    let tape = record_replay_tape_v2(&meta, &turns, &["TOP_SECRET_CANARY"])
        .unwrap_or_else(|e| panic!("record: {e}"));

    // Wrong magic header.
    let mut bad_magic = tape.clone();
    bad_magic.magic = b"srx.verify.replay/v1\0".to_vec();
    assert!(matches!(
        replay_tape_v2_offline(&bad_magic, true, &[]),
        Err(VerifyError::InvalidInput(_))
    ));

    // Wrong cache prefix.
    let mut bad_prefix = tape.clone();
    bad_prefix.cache_prefix = String::from("verify_cache/v1");
    assert!(matches!(
        replay_tape_v2_offline(&bad_prefix, true, &[]),
        Err(VerifyError::InvalidInput(_))
    ));

    // Tampered turn output without updating digest.
    let mut tampered_out = tape.clone();
    tampered_out.turns[0].stdout_redacted.push_str("tampered");
    assert!(matches!(
        replay_tape_v2_offline(&tampered_out, true, &[]),
        Err(VerifyError::InvalidInput(_))
    ));

    // Tampered env digest.
    let mut tampered_env = tape.clone();
    tampered_env.env_canon_sha256[0] ^= 0xff;
    assert!(matches!(
        replay_tape_v2_offline(&tampered_env, true, &[]),
        Err(VerifyError::InvalidInput(_))
    ));

    // Tampered exec_mode on prefix turn (re-signed digest must still fail prefix check).
    let mut tampered_mode = tape.clone();
    tampered_mode.turns[0].exec_mode = ReplayExecMode::ReExecutedLive;
    tampered_mode.tape_sha256 = tampered_mode.compute_sha256();
    assert!(matches!(
        replay_tape_v2_offline(&tampered_mode, true, &[]),
        Err(VerifyError::InvalidInput(_))
    ));

    // Re-signed tape containing a raw canary must fail SandboxViolation.
    let mut leaked = tape.clone();
    leaked.turns[1].stdout_redacted = String::from("leak=TOP_SECRET_CANARY");
    leaked.turns[1].normalized_output_sha256 = compute_normalized_output_sha256(
        &leaked.turns[1].stdout_redacted,
        "",
        Some("/tmp/srx-iso-run"),
    );
    leaked.tape_sha256 = leaked.compute_sha256();
    assert!(matches!(
        replay_tape_v2_offline(&leaked, true, &["TOP_SECRET_CANARY"]),
        Err(VerifyError::SandboxViolation(_))
    ));

    // Non-airgap tape denied under AirgapLocal.
    let mut non_airgap_meta = sample_meta(0);
    non_airgap_meta.airgap_only = false;
    let non_airgap = record_replay_tape_v2(&non_airgap_meta, &sample_turns(1, 0), &[])
        .unwrap_or_else(|e| panic!("record non-airgap: {e}"));
    assert!(matches!(
        replay_tape_v2_offline(&non_airgap, true, &[]),
        Err(VerifyError::PolicyDenied(_))
    ));
}

#[test]
fn replay_tape_v2_normalizes_and_appends_reexecuted_live_steps() {
    let meta = sample_meta(0);
    let turns = sample_turns(1, 0);
    let base = record_replay_tape_v2(&meta, &turns, &["CANARY_LIVE"])
        .unwrap_or_else(|e| panic!("record base: {e}"));

    let live_a = RawTurnV2Input {
        turn_seq: 1,
        parent_turn_seq: Some(0),
        exec_mode: ReplayExecMode::ReExecutedLive,
        worktree_oid: [0x55u8; 32],
        exit_code: 0,
        stdout: String::from("ok /tmp/srx-iso-run/a.txt   \r\nCANARY_LIVE\r\n"),
        stderr: String::new(),
        duration_ms: 12,
    };
    let live_b = RawTurnV2Input {
        stdout: String::from("ok /tmp/srx-iso-run/a.txt\nCANARY_LIVE\n"),
        duration_ms: 99,
        ..live_a.clone()
    };

    let tape_a = base
        .append_reexecuted_live(&live_a, &["CANARY_LIVE"])
        .unwrap_or_else(|e| panic!("append a: {e}"));
    let tape_b = base
        .append_reexecuted_live(&live_b, &["CANARY_LIVE"])
        .unwrap_or_else(|e| panic!("append b: {e}"));

    assert!(!tape_a.turns[1].stdout_redacted.contains("CANARY_LIVE"));
    assert_eq!(
        normalize_live_output("ok /tmp/srx-iso-run/a.txt   \r\n", Some("/tmp/srx-iso-run")),
        "ok <TMPDIR>/a.txt\n"
    );
    assert_eq!(
        tape_a.turns[1].normalized_output_sha256,
        tape_b.turns[1].normalized_output_sha256
    );
}

#[test]
fn canonical_replay_tape_v2_binds_outbox_trust_parent_and_shred_key()
-> Result<(), Box<dyn std::error::Error>> {
    let mut meta = sample_meta(0);
    meta.shadow_outbox.push(ShadowOutboxEntry {
        outbox_id: [0x55; 16],
        session_id: [0x11; 16],
        branch_id: [0x22; 16],
        idempotency_key: [0x77; 32],
        tool_name: "github.post_comment".to_owned(),
        mcp_read_only_hint_ignored: true,
        payload_cas_digest: [0x88; 32],
        payload_blake3: [0x99; 32],
        state: ShadowOutboxState::Trapped,
        approval_receipt_id: None,
        created_ns: 1_766_318_400_000_000_010,
        updated_ns: 1_766_318_400_000_000_020,
    });
    let tape = record_replay_tape_v2(&meta, &sample_turns(1, 0), &[])?;
    let outcome = verify_replay_tape_v2(&tape, true)?;
    assert_eq!(outcome.trapped_outbox_count, 1);

    // Tampering with any new Day-1 trajectory field fails verification.
    let mut bad_rank = tape.clone();
    bad_rank.source_trust_rank = TrustRank::UntrustedExternal;
    assert!(verify_replay_tape_v2(&bad_rank, true).is_err());

    let mut bad_ws = tape.clone();
    bad_ws.workspace_trust = WorkspaceTrustDecision::Untrusted;
    assert!(verify_replay_tape_v2(&bad_ws, true).is_err());

    let mut bad_parent = tape.clone();
    bad_parent.parent_turn_id = None;
    assert!(verify_replay_tape_v2(&bad_parent, true).is_err());

    let mut bad_shred = tape.clone();
    bad_shred.crypto_shred_key_id = Some("other-key".to_owned());
    assert!(verify_replay_tape_v2(&bad_shred, true).is_err());

    let mut bad_outbox = tape;
    bad_outbox.shadow_outbox[0].tool_name = "evil.tool".to_owned();
    assert!(verify_replay_tape_v2(&bad_outbox, true).is_err());

    // Secret material inside crypto_shred_key_id fails closed.
    let mut secret_meta = sample_meta(0);
    secret_meta.crypto_shred_key_id = Some("sk-proj-1234567890abcdefghijklmnop".to_owned());
    assert!(matches!(
        record_replay_tape_v2(&secret_meta, &sample_turns(1, 0), &[]),
        Err(VerifyError::SandboxViolation(_))
    ));
    Ok(())
}

proptest! {
    #[test]
    fn canonical_replay_tape_v2_json_roundtrip_and_tamper_proptest(
        seed in 0u64..10_000,
        flip_idx in 0usize..32,
        exit_code in -10i32..10,
    ) {
        let mut meta = sample_meta(0);
        meta.tape_id = format!("prop-tape-{seed}");
        let mut turns = sample_turns(1, 0);
        turns[0].exit_code = exit_code;
        let tape = record_replay_tape_v2(&meta, &turns, &[])
            .unwrap_or_else(|e| panic!("record: {e}"));
        let json = serde_json::to_string(&tape).unwrap_or_else(|e| panic!("ser: {e}"));
        let decoded: ReplayTapeV2 = serde_json::from_str(&json).unwrap_or_else(|e| panic!("de: {e}"));
        prop_assert_eq!(&decoded, &tape);
        prop_assert!(verify_replay_tape_v2(&decoded, true).is_ok());

        let mut tampered = decoded;
        tampered.tape_sha256[flip_idx] ^= 0x01;
        prop_assert!(verify_replay_tape_v2(&tampered, true).is_err());
    }
}
