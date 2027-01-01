use srx_proto::{
    IntentGroup, IntentSource, ReplayExecMode, ReplayTurnRecordV2, ShadowOutboxEntry,
    ShadowOutboxState,
};
#[allow(deprecated)]
use srx_verify::replay::record_replay_tape_v2;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("srx-cli-{tag}-{}-{nanos}", std::process::id()))
}

#[test]
fn doctor_json_and_text_emit_plain_english_status_and_certification()
-> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_srx");

    let json_out = Command::new(bin).args(["doctor", "--json"]).output()?;
    assert!(
        json_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    for key in ["sandbox", "secrets_vault", "ui_renderer"] {
        let val = doc[key].as_str().ok_or("expected string field")?;
        assert!(!val.trim().is_empty(), "{key} was empty");
    }
    assert!(matches!(
        doc["sync_mode"].as_str(),
        Some("local_solo" | "always_on_team_ci")
    ));
    assert!(matches!(
        doc["certification"].as_str(),
        Some("SoftwareOracle" | "HardwareCertified")
    ));

    let text_out = Command::new(bin).arg("doctor").output()?;
    assert!(
        text_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8_lossy(&text_out.stdout);
    for label in [
        "sandbox:",
        "secrets_vault:",
        "ui_renderer:",
        "sync_mode:",
        "certification:",
    ] {
        assert!(text.contains(label), "missing '{label}' in:\n{text}");
    }
    Ok(())
}

#[test]
fn review_group_clusters_source_and_test_files_deterministically()
-> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_srx");
    let out = Command::new(bin)
        .args([
            "review",
            "group",
            "--file",
            "crates/srx-vcs/src/hunk.rs",
            "--file",
            "crates/srx-vcs/tests/hunk_test.rs",
            "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let groups: Vec<IntentGroup> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].module_path, "crates/srx-vcs");
    assert_eq!(
        groups[0].test_paths,
        vec!["crates/srx-vcs/tests/hunk_test.rs"]
    );
    assert_eq!(groups[0].source, IntentSource::DeterministicAst);
    Ok(())
}

#[test]
#[allow(deprecated)]
fn replay_verify_validates_v2_tape_and_rejects_tampering() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = temp_dir("replay");
    fs::create_dir_all(&dir)?;
    let tape = record_replay_tape_v2(
        "cli-verify-tape",
        true,
        vec![ReplayTurnRecordV2 {
            turn_id: [1u8; 16],
            session_id: [2u8; 16],
            parent_turn_id: None,
            turn_seq: 1,
            exec_mode: ReplayExecMode::StubReplayed,
            worktree_oid: [3u8; 32],
            tape_cas_digest: [4u8; 32],
            env_canon_sha256: [5u8; 32],
            created_ns: 1_766_318_400_000_000_000,
        }],
        vec![ShadowOutboxEntry {
            outbox_id: [6u8; 16],
            session_id: [2u8; 16],
            branch_id: [7u8; 16],
            idempotency_key: [8u8; 32],
            tool_name: "github.post_comment".to_owned(),
            mcp_read_only_hint_ignored: true,
            payload_cas_digest: [9u8; 32],
            payload_blake3: [10u8; 32],
            state: ShadowOutboxState::Trapped,
            approval_receipt_id: None,
            created_ns: 1_766_318_400_000_000_001,
            updated_ns: 1_766_318_400_000_000_002,
        }],
    )?;
    let valid_path = dir.join("valid.json");
    fs::write(&valid_path, serde_json::to_vec(&tape)?)?;

    let bin = env!("CARGO_BIN_EXE_srx");
    let ok = Command::new(bin)
        .args([
            "replay",
            "verify",
            "--tape",
            &valid_path.to_string_lossy(),
            "--airgap",
            "--json",
        ])
        .output()?;
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&ok.stdout)?;
    assert_eq!(summary["turn_count"], 1);
    assert_eq!(summary["trapped_outbox_count"], 1);

    let mut tampered = tape;
    tampered.turns[0].env_canon_sha256[0] ^= 0xFF;
    let bad_path = dir.join("tampered.json");
    fs::write(&bad_path, serde_json::to_vec(&tampered)?)?;
    let bad = Command::new(bin)
        .args([
            "replay",
            "verify",
            "--tape",
            &bad_path.to_string_lossy(),
            "--airgap",
            "--json",
        ])
        .output()?;
    assert!(!bad.status.success());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn eval_and_review_help_and_fail_closed_validation() -> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_srx");

    for (sub, expected) in [
        (
            "review",
            ["get", "list", "dismiss", "conflicts", "receipt", "group"].as_slice(),
        ),
        ("eval", ["start", "status", "compare"].as_slice()),
        ("replay", ["verify", "inspect"].as_slice()),
    ] {
        let out = Command::new(bin).args([sub, "--help"]).output()?;
        assert!(out.status.success(), "{sub} --help failed");
        let text = String::from_utf8_lossy(&out.stdout);
        for cmd in expected {
            assert!(text.contains(cmd), "{sub} --help missing '{cmd}':\n{text}");
        }
    }

    let bad_eval = Command::new(bin)
        .args([
            "eval",
            "start",
            "--suite",
            "smoke",
            "--model",
            "test",
            "--rules-sha256",
            &"00".repeat(32),
            "--cap-usd-micros",
            "0",
        ])
        .output()?;
    assert!(!bad_eval.status.success());
    Ok(())
}

#[test]
fn replay_verify_supports_prefix_fork_v2_and_rejects_ambiguous_or_tampered_json()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_verify::replay_tape::{
        RawTurnV2Input, ReplayTapeV2Meta, build_canonical_replay_env, record_replay_tape_v2,
    };

    let dir = temp_dir("replay-prefix");
    fs::create_dir_all(&dir)?;
    let env = build_canonical_replay_env(1_735_344_000, 7, Some("/tmp/srx-iso"))?;
    let meta = ReplayTapeV2Meta {
        tape_id: "cli-prefix-v2".to_owned(),
        session_id: [0x11; 16],
        branch_id: [0x22; 16],
        fork_turn_seq: 0,
        canonical_env: env,
        airgap_only: true,
        shadow_outbox: Vec::new(),
        source_trust_rank: srx_proto::TrustRank::OperatorSigned,
        workspace_trust: srx_kernel::WorkspaceTrustDecision::Trusted,
        parent_turn_id: None,
        crypto_shred_key_id: None,
    };
    let turns = vec![
        RawTurnV2Input {
            turn_seq: 0,
            parent_turn_seq: None,
            exec_mode: ReplayExecMode::StubReplayed,
            worktree_oid: [0x33; 32],
            exit_code: 0,
            stdout: "stub ok\n".to_owned(),
            stderr: String::new(),
            duration_ms: 4,
        },
        RawTurnV2Input {
            turn_seq: 1,
            parent_turn_seq: Some(0),
            exec_mode: ReplayExecMode::ReExecutedLive,
            worktree_oid: [0x44; 32],
            exit_code: 0,
            stdout: "live ok\n".to_owned(),
            stderr: String::new(),
            duration_ms: 9,
        },
    ];
    let tape = record_replay_tape_v2(&meta, &turns, &[])?;
    let valid_path = dir.join("prefix-valid.json");
    fs::write(&valid_path, serde_json::to_vec(&tape)?)?;

    let bin = env!("CARGO_BIN_EXE_srx");
    let ok = Command::new(bin)
        .args([
            "replay",
            "verify",
            "--tape",
            &valid_path.to_string_lossy(),
            "--airgap",
            "--json",
        ])
        .output()?;
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&ok.stdout)?;
    assert_eq!(summary["stub_replayed_seqs"], serde_json::json!([0]));
    assert_eq!(summary["re_executed_live_seqs"], serde_json::json!([1]));
    assert_eq!(summary["live_upstream_calls"], 0);

    let mut tampered = tape.clone();
    tampered.tape_sha256[0] ^= 0x55;
    let bad_path = dir.join("prefix-tampered.json");
    fs::write(&bad_path, serde_json::to_vec(&tampered)?)?;
    let bad = Command::new(bin)
        .args([
            "replay",
            "verify",
            "--tape",
            &bad_path.to_string_lossy(),
            "--airgap",
            "--json",
        ])
        .output()?;
    assert!(!bad.status.success());

    let mut ambiguous = serde_json::to_value(&tape)?;
    ambiguous["tape_blake3"] = serde_json::to_value([0u8; 32])?;
    let amb_path = dir.join("prefix-ambiguous.json");
    fs::write(&amb_path, serde_json::to_vec(&ambiguous)?)?;
    let amb = Command::new(bin)
        .args([
            "replay",
            "verify",
            "--tape",
            &amb_path.to_string_lossy(),
            "--airgap",
            "--json",
        ])
        .output()?;
    assert!(!amb.status.success());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
