use std::process::Command;

fn srx_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_srx"))
}

#[cfg(unix)]
#[test]
fn doctor_exits_quietly_when_stdout_reader_closes() {
    use std::process::Stdio;
    let clean_home = std::env::temp_dir().join(format!("srx-bp-home-{}", std::process::id()));
    std::fs::create_dir_all(&clean_home).unwrap_or_else(|e| panic!("mkdir: {e}"));
    // Run several times because a broken pipe is timing sensitive.
    for _ in 0..5 {
        let mut child = srx_cmd()
            .env("HOME", &clean_home)
            .args(["doctor"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn srx doctor: {e}"));
        // Close the read end at once, like `srx doctor | true`.
        drop(child.stdout.take());
        let out = child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait srx doctor: {e}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked"),
            "srx must not panic on a closed stdout pipe: {stderr}"
        );
        assert!(
            !stderr.to_lowercase().contains("broken pipe"),
            "srx must not report a broken pipe: {stderr}"
        );
        assert_eq!(
            out.status.code(),
            Some(141),
            "a cut output must give the exit code of a SIGPIPE stop"
        );
    }
    let _ = std::fs::remove_dir_all(&clean_home);
}

fn srx_plan_cmd(state_home: &std::path::Path) -> Command {
    let mut cmd = srx_cmd();
    cmd.env_remove("XDG_RUNTIME_DIR")
        .env("XDG_STATE_HOME", state_home);
    cmd
}

#[test]
fn doctor_json_and_sarif_pass_in_clean_home() -> Result<(), Box<dyn std::error::Error>> {
    let clean_home = std::env::temp_dir().join(format!("srx-clean-home-{}", std::process::id()));
    std::fs::create_dir_all(&clean_home)?;

    let out = srx_cmd()
        .env("HOME", &clean_home)
        .args(["doctor", "--json"])
        .output()?;
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["cedar_schema_valid"], true);
    assert!(json["egress_enforcement"].is_string());

    let sarif_out = srx_cmd()
        .env("HOME", &clean_home)
        .args(["doctor", "--sarif"])
        .output()?;
    assert!(sarif_out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout)?;
    assert_eq!(sarif["version"], "2.1.0");

    let _ = std::fs::remove_dir_all(&clean_home);
    Ok(())
}

#[test]
fn doctor_default_text_is_concise_and_verbose_shows_full_diagnostics()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!("srx-doctor-concise-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let clean_home = base.join("home");
    let custom_state = base.join("state");
    std::fs::create_dir_all(&clean_home)?;
    std::fs::create_dir_all(&custom_state)?;

    let out = srx_cmd()
        .env("HOME", &clean_home)
        .env("XDG_CONFIG_HOME", clean_home.join(".config"))
        .env("XDG_STATE_HOME", clean_home.join(".local/state"))
        .args(["doctor"])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.lines().count() <= 15,
        "default doctor output exceeded 15 lines ({}):\n{text}",
        text.lines().count()
    );
    assert!(text.contains("sandbox:"), "missing sandbox line:\n{text}");
    assert!(
        text.contains("best_effort_ack:"),
        "missing best_effort_ack line:\n{text}"
    );
    assert!(
        text.contains("--verbose"),
        "missing --verbose hint:\n{text}"
    );
    assert!(
        !text.contains("tokens_sha256:"),
        "default doctor leaked verbose tokens_sha256 line:\n{text}"
    );

    for args in [&["--verbose", "doctor"][..], &["doctor", "--verbose"][..]] {
        let v_out = srx_cmd()
            .env("HOME", &clean_home)
            .env("XDG_CONFIG_HOME", clean_home.join(".config"))
            .env("XDG_STATE_HOME", clean_home.join(".local/state"))
            .args(args)
            .output()?;
        assert!(
            v_out.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&v_out.stderr)
        );
        let v_text = String::from_utf8_lossy(&v_out.stdout);
        assert!(
            v_text.contains("tokens_sha256:"),
            "args={args:?} missing tokens_sha256:\n{v_text}"
        );
        assert!(
            v_text.contains("host_discovery:"),
            "args={args:?} missing host_discovery:\n{v_text}"
        );
    }

    let j_out = srx_cmd()
        .env("HOME", &clean_home)
        .env("XDG_CONFIG_HOME", clean_home.join(".config"))
        .env("XDG_STATE_HOME", clean_home.join(".local/state"))
        .args([
            "--state-dir",
            custom_state.to_str().unwrap_or_default(),
            "doctor",
            "--json",
        ])
        .output()?;
    assert!(
        j_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&j_out.stderr)
    );
    assert!(
        !custom_state.join("srx-kernel.db").exists(),
        "doctor --json unexpectedly created srx-kernel.db in custom state dir"
    );

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn config_defaults_and_policy_test_and_shell_init() -> Result<(), Box<dyn std::error::Error>> {
    let cfg_out = srx_cmd()
        .args(["config", "show", "--defaults", "--json"])
        .output()?;
    assert!(cfg_out.status.success());
    let cfg: serde_json::Value = serde_json::from_slice(&cfg_out.stdout)?;
    assert_eq!(cfg["autonomy"], 1);
    assert_eq!(cfg["sandbox"], 2);
    assert_eq!(cfg["egress"], 0);

    let pol_out = srx_cmd()
        .args([
            "policy",
            "test",
            "ForcePush",
            "--principal",
            "Agent",
            "--json",
        ])
        .output()?;
    assert!(pol_out.status.success());
    let pol: serde_json::Value = serde_json::from_slice(&pol_out.stdout)?;
    assert!(pol["verdict"]["Forbid"].is_object());

    for shell in ["zsh", "bash", "fish"] {
        let sh_out = srx_cmd().args(["shell-init", shell]).output()?;
        assert!(sh_out.status.success());
        assert!(!sh_out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn report_redacts_secrets_and_home_and_surface_resolves() -> Result<(), Box<dyn std::error::Error>>
{
    let rep_out = srx_cmd()
        .env("HOME", "/Users/alice")
        .args([
            "report",
            "prepare",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Crash",
            "--body",
            "Found ghp_1234567890abcdefghij1234567890123456 in /Users/alice/dev and /repo/src/lib.rs",
            "--repo",
            "/repo",
            "--json",
        ])
        .output()?;
    assert!(
        rep_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&rep_out.stdout)?;
    let body = rep["body"].as_str().unwrap_or_default();
    assert!(!body.contains("ghp_1234567890"));
    assert!(body.contains("<HOME>"));
    assert!(body.contains("<REPO>"));
    assert!(rep["body_sha256"].as_str().is_some_and(|h| h.len() == 64));
    assert_eq!(rep["secret_redaction_count"], 1);
    assert_eq!(rep["path_redaction_count"], 2);
    assert_eq!(rep["egress_tier"], "AirgapLocal");

    let surf_out = srx_cmd().args(["surface", "--tui", "--json"]).output()?;
    assert!(surf_out.status.success());
    let surf: serde_json::Value = serde_json::from_slice(&surf_out.stdout)?;
    assert_eq!(surf["selected"], "Tui");
    Ok(())
}

#[test]
fn report_prepare_validate_file_and_audit_outbox_idempotency()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_kernel::{AuditLedger, BreakerConfig, OutboxRelay};
    use srx_store::{AuditStore, KernelStore, SqliteOutboxRelay};
    use uuid::Uuid;

    let base = std::env::temp_dir().join(format!(
        "srx-report-flow-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    let out_dir = base.join("bundle");
    let state_dir = base.join("state");
    let draft_path = base.join("draft.json");
    std::fs::create_dir_all(&base)?;

    let title_sentinel = "private-cli-report-title";
    let body_sentinel = "private-cli-report-body-detail";
    let event_id = Uuid::now_v7().to_string();

    // 1. Prepare with secret + HOME + REPO + diagnostics.
    let prep = srx_cmd()
        .env("HOME", "/Users/alice")
        .args([
            "report",
            "prepare",
            "--bug",
            "--symptom",
            "crash",
            "--crate-scope",
            "srx",
            "--label",
            "bug",
            "--title",
            title_sentinel,
            "--body",
            &format!(
                "{body_sentinel} token=ghp_1234567890abcdefghij1234567890123456 home=/Users/alice/cfg repo=/work/sharbh/Cargo.toml"
            ),
            "--repo",
            "/work/sharbh",
            "--attach-diagnostics",
            "--out",
            &draft_path.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        prep.status.success(),
        "prepare failed: {}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let prep_json: serde_json::Value = serde_json::from_slice(&prep.stdout)?;
    let prep_sha = prep_json["body_sha256"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(prep_sha.len(), 64);
    assert!(draft_path.is_file());

    // 2. Validate saved draft.
    let val = srx_cmd()
        .args([
            "report",
            "validate",
            "--draft",
            &draft_path.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        val.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    let val_json: serde_json::Value = serde_json::from_slice(&val.stdout)?;
    assert_eq!(val_json["scrub_status"], "Clean");
    assert_eq!(val_json["body_sha256"], prep_sha);

    // 3. File offline bundle and enqueue/relay metadata-only audit entry.
    let file1 = srx_cmd()
        .args([
            "report",
            "file",
            "--draft",
            &draft_path.display().to_string(),
            "--confirm-sha256",
            &prep_sha,
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
            "--actor",
            "sarvex",
            "--event-id",
            &event_id,
            "--json",
        ])
        .output()?;
    assert!(
        file1.status.success(),
        "file1 failed: {}",
        String::from_utf8_lossy(&file1.stderr)
    );
    let file1_json: serde_json::Value = serde_json::from_slice(&file1.stdout)?;
    let stem = file1_json["filename_stem"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(file1_json["audit_drained"], 1);
    assert_eq!(file1_json["audit_pending"], 0);
    assert_eq!(file1_json["audit_head_seq"], 1);

    let md = std::fs::read_to_string(out_dir.join(format!("{stem}.md")))?;
    let json_txt = std::fs::read_to_string(out_dir.join(format!("{stem}.json")))?;
    for content in [&md, &json_txt] {
        assert!(!content.contains("ghp_1234567890"));
        assert!(content.contains("<HOME>"));
        assert!(content.contains("<REPO>"));
        assert!(content.contains("## Diagnostics"));
    }

    // Verify SQLite outbox drained and audit hash chain valid with zero raw title/body (INV-GUI-09).
    {
        let kernel = KernelStore::open(&state_dir.join("srx-kernel.db"))?;
        let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
        let relay = SqliteOutboxRelay::new(&kernel, &audit);
        assert_eq!(relay.pending_count()?, 0);
        assert_eq!(audit.verify_chain(1, None)?, 1);
    }

    let audit_bytes = std::fs::read(state_dir.join("srx-audit.db"))?;
    assert!(
        !audit_bytes
            .windows(title_sentinel.len())
            .any(|w| w == title_sentinel.as_bytes()),
        "raw title leaked into srx-audit.db"
    );
    assert!(
        !audit_bytes
            .windows(body_sentinel.len())
            .any(|w| w == body_sentinel.as_bytes()),
        "raw body leaked into srx-audit.db"
    );

    // 4. Retry with identical event-id stays strictly idempotent.
    let file2 = srx_cmd()
        .args([
            "report",
            "file",
            "--draft",
            &draft_path.display().to_string(),
            "--confirm-sha256",
            &prep_sha,
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
            "--actor",
            "sarvex",
            "--event-id",
            &event_id,
            "--json",
        ])
        .output()?;
    assert!(
        file2.status.success(),
        "file2 failed: {}",
        String::from_utf8_lossy(&file2.stderr)
    );
    let file2_json: serde_json::Value = serde_json::from_slice(&file2.stdout)?;
    assert_eq!(file2_json["outbox_seq"], file1_json["outbox_seq"]);
    assert_eq!(file2_json["audit_drained"], 0);
    assert_eq!(file2_json["audit_pending"], 0);
    assert_eq!(file2_json["audit_head_seq"], 1);

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn report_security_invariants_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    use uuid::Uuid;

    let base = std::env::temp_dir().join(format!(
        "srx-report-sec-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    let out_dir = base.join("out");
    let state_dir = base.join("state");
    std::fs::create_dir_all(&base)?;

    // Unredacted secret fails validate (INV-SURF-25).
    let secret_val = srx_cmd()
        .args([
            "report",
            "validate",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Leak",
            "--body",
            "token ghp_1234567890abcdefghij1234567890123456",
        ])
        .output()?;
    assert!(!secret_val.status.success());

    // TV kiosk denied on validate and file (INV-SURF-10).
    let tv_val = srx_cmd()
        .args([
            "report",
            "validate",
            "--surface",
            "tv-kiosk",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "TV report",
            "--body",
            "Should be denied",
        ])
        .output()?;
    assert!(!tv_val.status.success());

    let tv_file = srx_cmd()
        .args([
            "report",
            "file",
            "--surface",
            "tv-kiosk",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "TV report",
            "--body",
            "Should be denied",
            "--dry-run",
        ])
        .output()?;
    assert!(!tv_file.status.success());

    // Missing confirm-sha256 without --dry-run fails closed.
    let no_sha = srx_cmd()
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "No sha",
            "--body",
            "Body text",
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
        ])
        .output()?;
    assert!(!no_sha.status.success());
    assert!(!out_dir.exists());
    assert!(!state_dir.exists());

    // Wrong confirm-sha256 fails closed without writing files or DBs.
    let bad_sha = "0".repeat(64);
    let mismatch = srx_cmd()
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Mismatch",
            "--body",
            "Body text",
            "--confirm-sha256",
            &bad_sha,
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
        ])
        .output()?;
    assert!(!mismatch.status.success());
    assert!(!out_dir.exists());
    assert!(!state_dir.exists());

    // Prepare a valid security-policy draft to test public online block vs offline export.
    let sec_prep = srx_cmd()
        .args([
            "report",
            "prepare",
            "--bug",
            "--symptom",
            "security-policy",
            "--title",
            "Sec issue",
            "--body",
            "Repro steps",
            "--json",
        ])
        .output()?;
    assert!(sec_prep.status.success());
    let sec_json: serde_json::Value = serde_json::from_slice(&sec_prep.stdout)?;
    let sec_sha = sec_json["body_sha256"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    // Online filing blocked for security-policy reports.
    let sec_online = srx_cmd()
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "security-policy",
            "--title",
            "Sec issue",
            "--body",
            "Repro steps",
            "--confirm-sha256",
            &sec_sha,
            "--egress",
            "InternetRelay",
        ])
        .output()?;
    assert!(!sec_online.status.success());

    // Offline bundle allowed in AirgapLocal with SECURITY.md warning.
    let sec_offline = srx_cmd()
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "security-policy",
            "--title",
            "Sec issue",
            "--body",
            "Repro steps",
            "--confirm-sha256",
            &sec_sha,
            "--egress",
            "AirgapLocal",
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        sec_offline.status.success(),
        "sec_offline failed: {}",
        String::from_utf8_lossy(&sec_offline.stderr)
    );
    let sec_off_json: serde_json::Value = serde_json::from_slice(&sec_offline.stdout)?;
    assert!(sec_off_json["warnings"].as_array().is_some_and(|w| {
        w.iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("SECURITY.md")))
    }));

    // Dry run creates zero files and zero DBs.
    let dry_out = base.join("dry-out");
    let dry_state = base.join("dry-state");
    let dry = srx_cmd()
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Dry",
            "--body",
            "Body text",
            "--dry-run",
            "--offline-out",
            &dry_out.display().to_string(),
            "--state-dir",
            &dry_state.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(dry.status.success());
    assert!(!dry_out.exists());
    assert!(!dry_state.exists());

    // Symlinked --offline-out and --state-dir fail closed on Unix.
    #[cfg(unix)]
    {
        let real_dir = base.join("real");
        std::fs::create_dir_all(&real_dir)?;
        let link_out = base.join("link-out");
        let link_state = base.join("link-state");
        std::os::unix::fs::symlink(&real_dir, &link_out)?;
        std::os::unix::fs::symlink(&real_dir, &link_state)?;

        let sym_out = srx_cmd()
            .args([
                "report",
                "file",
                "--bug",
                "--symptom",
                "security-policy",
                "--title",
                "Sec issue",
                "--body",
                "Repro steps",
                "--confirm-sha256",
                &sec_sha,
                "--offline-out",
                &link_out.display().to_string(),
                "--state-dir",
                &base.join("sym-state-ok").display().to_string(),
            ])
            .output()?;
        assert!(!sym_out.status.success());

        let sym_state = srx_cmd()
            .args([
                "report",
                "file",
                "--bug",
                "--symptom",
                "security-policy",
                "--title",
                "Sec issue",
                "--body",
                "Repro steps",
                "--confirm-sha256",
                &sec_sha,
                "--offline-out",
                &base.join("sym-out-ok").display().to_string(),
                "--state-dir",
                &link_state.display().to_string(),
            ])
            .output()?;
        assert!(!sym_state.status.success());
    }

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn report_default_event_id_is_idempotent_and_hardens_state_dir()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_kernel::{AuditLedger, BreakerConfig};
    use srx_store::AuditStore;
    use uuid::Uuid;

    let base = std::env::temp_dir().join(format!(
        "srx-report-hardening-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    let out_dir = base.join("out");
    let state_dir = base.join("state");
    std::fs::create_dir_all(&base)?;

    // Prepare draft and obtain body_sha256.
    let prep = srx_cmd()
        .args([
            "report",
            "prepare",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Retry test",
            "--body",
            "Deterministic idempotency body",
            "--json",
        ])
        .output()?;
    assert!(prep.status.success());
    let prep_json: serde_json::Value = serde_json::from_slice(&prep.stdout)?;
    let sha = prep_json["body_sha256"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    // Missing state-dir/XDG_STATE_HOME/HOME fails closed (no /tmp fallback).
    let no_state = srx_cmd()
        .env_remove("XDG_STATE_HOME")
        .env_remove("HOME")
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Retry test",
            "--body",
            "Deterministic idempotency body",
            "--confirm-sha256",
            &sha,
            "--offline-out",
            &out_dir.display().to_string(),
        ])
        .output()?;
    assert!(!no_state.status.success());

    // Retry WITHOUT --event-id is idempotent and does not leak $USER into srx-audit.db.
    let user_sentinel = "SECRET_OS_USERNAME_9876";
    let f1 = srx_cmd()
        .env("USER", user_sentinel)
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Retry test",
            "--body",
            "Deterministic idempotency body",
            "--confirm-sha256",
            &sha,
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        f1.status.success(),
        "f1 stderr: {}",
        String::from_utf8_lossy(&f1.stderr)
    );
    let j1: serde_json::Value = serde_json::from_slice(&f1.stdout)?;

    let f2 = srx_cmd()
        .env("USER", user_sentinel)
        .args([
            "report",
            "file",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Retry test",
            "--body",
            "Deterministic idempotency body",
            "--confirm-sha256",
            &sha,
            "--offline-out",
            &out_dir.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        f2.status.success(),
        "f2 stderr: {}",
        String::from_utf8_lossy(&f2.stderr)
    );
    let j2: serde_json::Value = serde_json::from_slice(&f2.stdout)?;
    assert_eq!(j1["outbox_seq"], j2["outbox_seq"]);
    assert_eq!(j1["audit_event_id"], j2["audit_event_id"]);
    assert_eq!(j1["audit_drained"], 1);
    assert_eq!(j2["audit_drained"], 0);
    assert_eq!(j2["audit_head_seq"], 1);

    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    assert_eq!(audit.verify_chain(1, None)?, 1);
    let raw_audit = std::fs::read(state_dir.join("srx-audit.db"))?;
    assert!(
        !raw_audit
            .windows(user_sentinel.len())
            .any(|w| w == user_sentinel.as_bytes()),
        "$USER leaked into srx-audit.db"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let state_mode = std::fs::metadata(&state_dir)?.permissions().mode() & 0o777;
        assert_eq!(
            state_mode, 0o700,
            "expected state_dir 0o700, got {state_mode:o}"
        );
        for db in ["srx-kernel.db", "srx-audit.db"] {
            let db_mode = std::fs::metadata(state_dir.join(db))?.permissions().mode() & 0o777;
            assert_eq!(db_mode, 0o600, "expected {db} 0o600, got {db_mode:o}");
        }

        // Dangling symlink --offline-out rejected before creation.
        let dangling = base.join("dangling-out");
        std::os::unix::fs::symlink(base.join("does-not-exist"), &dangling)?;
        let dangle_res = srx_cmd()
            .args([
                "report",
                "file",
                "--bug",
                "--symptom",
                "crash",
                "--title",
                "Retry test",
                "--body",
                "Deterministic idempotency body",
                "--confirm-sha256",
                &sha,
                "--offline-out",
                &dangling.display().to_string(),
                "--state-dir",
                &state_dir.display().to_string(),
            ])
            .output()?;
        assert!(!dangle_res.status.success());

        // Symlinked srx-audit.db inside --state-dir rejected.
        let sym_state = base.join("sym-db-state");
        std::fs::create_dir_all(&sym_state)?;
        let decoy = base.join("decoy.db");
        std::fs::write(&decoy, b"not-a-db")?;
        std::os::unix::fs::symlink(&decoy, sym_state.join("srx-audit.db"))?;
        let sym_db = srx_cmd()
            .args([
                "report",
                "file",
                "--bug",
                "--symptom",
                "crash",
                "--title",
                "Retry test",
                "--body",
                "Deterministic idempotency body",
                "--confirm-sha256",
                &sha,
                "--offline-out",
                &out_dir.display().to_string(),
                "--state-dir",
                &sym_state.display().to_string(),
            ])
            .output()?;
        assert!(!sym_db.status.success());
    }

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn ver_surf_65_66_cli_theme_resolution_no_color_and_repo_style_rejection()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!("srx-theme-cli-{}", std::process::id()));
    let xdg = base.join("xdg");
    let repo = base.join("repo");
    std::fs::create_dir_all(xdg.join("srx"))?;
    std::fs::create_dir_all(repo.join(".srx"))?;

    // Explicit CLI theme + cvd-safe flag.
    let out = srx_cmd()
        .env("XDG_CONFIG_HOME", &xdg)
        .current_dir(&repo)
        .args([
            "--theme",
            "parchment",
            "--cvd-safe",
            "true",
            "doctor",
            "--json",
        ])
        .output()?;
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(doc["theme"]["theme_id"], "patra-light");
    assert_eq!(doc["theme"]["theme_family"], "patra");
    assert_eq!(doc["theme"]["theme_source"], "cli_flag");
    assert_eq!(doc["theme"]["polarity"], "light");
    assert_eq!(doc["theme"]["capsule_variant"], "light");
    assert_eq!(doc["theme"]["cvd_safe"], true);
    assert_eq!(doc["theme"]["safety_capsule_lock_enforced"], true);

    // `srx theme list`, `current`, `preview`, and unknown-slug suggestion.
    let list_out = srx_cmd()
        .env("XDG_CONFIG_HOME", &xdg)
        .current_dir(&repo)
        .args(["theme", "list", "--json"])
        .output()?;
    assert!(list_out.status.success());
    let list_doc: serde_json::Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(
        list_doc["theme_count"],
        srx_icons::community::ThemeRef::all_catalog().len()
    );

    let prev_out = srx_cmd()
        .env("XDG_CONFIG_HOME", &xdg)
        .env("NO_COLOR", "1")
        .current_dir(&repo)
        .args(["theme", "preview", "shulni"])
        .output()?;
    assert!(prev_out.status.success());
    let prev_txt = String::from_utf8_lossy(&prev_out.stdout);
    assert!(prev_txt.contains("Shulni (.sn) specimen:"));
    assert!(!prev_txt.contains('\x1b'));

    let bad_prev = srx_cmd()
        .env("XDG_CONFIG_HOME", &xdg)
        .current_dir(&repo)
        .args(["theme", "preview", "shulny"])
        .output()?;
    assert!(!bad_prev.status.success());
    let bad_err = String::from_utf8_lossy(&bad_prev.stderr);
    assert!(bad_err.contains("Did you mean"));

    // Unknown SRX_THEME falls back cleanly.
    let fb = srx_cmd()
        .env("XDG_CONFIG_HOME", &xdg)
        .env("SRX_THEME", "ocean")
        .current_dir(&repo)
        .args(["doctor", "--json"])
        .output()?;
    assert!(fb.status.success());
    let fb_doc: serde_json::Value = serde_json::from_slice(&fb.stdout)?;
    assert_eq!(fb_doc["theme"]["fallback_reason"], "unknown_theme_slug");

    // Legacy UserGlobal [icons].theme = "high-contrast-dark" emits deprecation flags.
    std::fs::write(
        xdg.join("srx/config.toml"),
        "[icons]\ntheme = \"high-contrast-dark\"\n",
    )?;
    // Untrusted repo .srx/config.toml chrome-style keys are rejected.
    std::fs::write(
        repo.join(".srx/config.toml"),
        "[theme]\ntheme = \"light\"\n\n[fonts]\nfont_profile = \"sharbh-go\"\n\n[icons]\ntheme = \"light\"\nmode = \"nerd-font\"\nreduced_motion = \"never\"\n",
    )?;
    let rej = srx_cmd()
        .env("XDG_CONFIG_HOME", &xdg)
        .env_remove("SRX_THEME")
        .current_dir(&repo)
        .args(["doctor", "--json"])
        .output()?;
    assert!(rej.status.success());
    let rej_doc: serde_json::Value = serde_json::from_slice(&rej.stdout)?;
    assert_eq!(rej_doc["theme"]["theme_id"], "hc-dark");
    assert_eq!(rej_doc["theme"]["deprecated_alias"], true);
    assert_eq!(rej_doc["theme"]["legacy_icons_theme_warning"], true);
    let keys = rej_doc["theme"]["rejected_repo_style_keys"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for expected in [
        "theme",
        "fonts",
        "icons.theme",
        "icons.mode",
        "icons.reduced_motion",
    ] {
        assert!(
            keys.iter().any(|v| v.as_str() == Some(expected)),
            "missing rejected key `{expected}` in {keys:?}"
        );
    }

    // NO_COLOR=1 and TERM=dumb emit zero SGR escapes while keeping [BLOCKED].
    for (k, v) in [("NO_COLOR", "1"), ("TERM", "dumb")] {
        let pol = srx_cmd()
            .env(k, v)
            .env("COLORTERM", "truecolor")
            .args(["policy", "explain", "ForcePush"])
            .output()?;
        assert!(pol.status.success());
        let txt = String::from_utf8_lossy(&pol.stdout);
        assert!(txt.contains("[BLOCKED]"), "expected [BLOCKED] in {txt}");
        assert!(
            !txt.contains('\x1b'),
            "unexpected ANSI escape under {k}={v}: {txt:?}"
        );
    }

    // COLORTERM=truecolor emits TrueColor ANSI sequence + [BLOCKED].
    let tc = srx_cmd()
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .args(["policy", "explain", "ForcePush"])
        .output()?;
    assert!(tc.status.success());
    let tc_txt = String::from_utf8_lossy(&tc.stdout);
    assert!(tc_txt.contains("[BLOCKED]"));
    assert!(tc_txt.contains("\x1b[38;2;"));

    // Tainted policy test emits canonical context-tainted ASCII glyph (`TN`) with no ANSI escapes under NO_COLOR=1.
    let tainted_out = srx_cmd()
        .env("NO_COLOR", "1")
        .env("COLORTERM", "truecolor")
        .args(["policy", "test", "ReadFile", "--tainted"])
        .output()?;
    assert!(tainted_out.status.success());
    let tainted_txt = String::from_utf8_lossy(&tainted_out.stdout);
    assert!(
        tainted_txt.contains("[TAINTED] TN"),
        "expected [TAINTED] TN in {tainted_txt}"
    );
    assert!(
        !tainted_txt.contains('\x1b'),
        "unexpected ANSI escape under NO_COLOR=1: {tainted_txt:?}"
    );

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn protected_path_policy_and_report_title_redaction() -> Result<(), Box<dyn std::error::Error>> {
    let pol = srx_cmd()
        .args([
            "policy",
            "test",
            "WriteFile",
            "--principal",
            "Agent",
            "--tainted",
            "--protected-path",
            "--json",
        ])
        .output()?;
    assert!(pol.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&pol.stdout)?;
    assert!(doc["verdict"]["Forbid"].is_object());

    let rep = srx_cmd()
        .env("HOME", "/Users/alice")
        .args([
            "report",
            "prepare",
            "--bug",
            "--symptom",
            "crash",
            "--title",
            "Crash in /Users/alice/dev",
            "--body",
            "details",
            "--json",
        ])
        .output()?;
    assert!(rep.status.success());
    let rep_doc: serde_json::Value = serde_json::from_slice(&rep.stdout)?;
    let title = rep_doc["title"].as_str().unwrap_or_default();
    assert!(!title.contains("/Users/alice"));
    assert!(title.contains("<HOME>"));
    Ok(())
}

fn resolve_test_sibling(name: &str) -> Option<std::path::PathBuf> {
    let exe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_srx"));
    let dir = exe.parent()?;
    [dir.join(name), dir.parent()?.join(name)]
        .into_iter()
        .find(|cand| cand.is_file())
}

#[test]
fn output_format_json_matches_json_flag_across_cli_commands() {
    // Every CLI command that owns a local `--json` flag must emit the same
    // bytes for the global `--output-format json` option. A command that
    // forgets to honor the global option fails this test.
    let home = std::env::temp_dir().join(format!("srx-ofj-all-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap_or_else(|e| panic!("mkdir home: {e}"));
    let state_str = home.join("no-daemon-state").to_string_lossy().into_owned();
    let config_str = home.join("config.toml").to_string_lossy().into_owned();

    // Each case lists the base argv without output flags. The local form
    // appends `--json`; the global form prepends `--output-format json`.
    let cases: Vec<Vec<String>> = vec![
        vec![
            "daemon".to_owned(),
            "status".to_owned(),
            "--state-dir".to_owned(),
            state_str,
        ],
        vec![
            "policy".to_owned(),
            "test".to_owned(),
            "ReadFile".to_owned(),
        ],
        vec![
            "policy".to_owned(),
            "explain".to_owned(),
            "ReadFile".to_owned(),
        ],
        vec!["surface".to_owned()],
        vec![
            "config".to_owned(),
            "set".to_owned(),
            "egress".to_owned(),
            "airgap-local".to_owned(),
            "--config".to_owned(),
            config_str,
        ],
    ];

    let mut all = cases;
    // `srx bots` shells out to the `srx-bots` sibling; cover it only when built.
    if resolve_test_sibling("srx-bots").is_some() {
        all.push(vec!["bots".to_owned(), "templates".to_owned()]);
    }

    for base in &all {
        let mut local = base.clone();
        local.push("--json".to_owned());
        let local_out = srx_cmd()
            .env("HOME", &home)
            .args(local.iter())
            .output()
            .unwrap_or_else(|e| panic!("run {local:?}: {e}"));
        assert!(
            local_out.status.success(),
            "{local:?} failed: {}",
            String::from_utf8_lossy(&local_out.stderr)
        );
        assert!(!local_out.stdout.is_empty(), "{local:?} produced no stdout");
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&local_out.stdout);
        assert!(
            parsed.is_ok(),
            "{local:?} must emit JSON, got: {}",
            String::from_utf8_lossy(&local_out.stdout)
        );

        let mut global = vec!["--output-format".to_owned(), "json".to_owned()];
        global.extend(base.iter().cloned());
        let global_out = srx_cmd()
            .env("HOME", &home)
            .args(global.iter())
            .output()
            .unwrap_or_else(|e| panic!("run {global:?}: {e}"));
        assert_eq!(
            global_out.stdout,
            local_out.stdout,
            "{base:?}: --output-format json must match --json.
  --json: {}
  --output-format: {}",
            String::from_utf8_lossy(&local_out.stdout),
            String::from_utf8_lossy(&global_out.stdout)
        );

        let text_out = srx_cmd()
            .env("HOME", &home)
            .args(base.iter())
            .output()
            .unwrap_or_else(|e| panic!("run {base:?}: {e}"));
        assert_ne!(
            text_out.stdout, local_out.stdout,
            "{base:?}: default text output must differ from --json output"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
}

fn unique_plan_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("srx-plan-cli-{tag}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn plan_doc(id: &str, key: &str, kind: &str, title: &str, deps: &[&str], extra: &str) -> String {
    let deps_line = if deps.is_empty() {
        String::new()
    } else {
        let joined: Vec<String> = deps.iter().map(|d| format!("\"{d}\"")).collect();
        format!("depends_on = [{}]\n", joined.join(", "))
    };
    format!(
        "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"{id}\"\nkey = \"{key}\"\nkind = \"{kind}\"\ntitle = \"{title}\"\nstatus = \"todo\"\npriority = \"p1\"\n{deps_line}{extra}```\n\n# {title}\n"
    )
}

#[test]
fn plan_check_graph_sync_happy_path_and_fence_preservation()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = unique_plan_dir("happy");
    let state_home = unique_plan_dir("happy-state");
    std::fs::create_dir_all(repo.join("plan/epics"))?;
    std::fs::create_dir_all(repo.join("plan/tasks"))?;

    std::fs::write(
        repo.join("plan/epics/e-core.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000001",
            "e-core",
            "epic",
            "Core Epic",
            &[],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/tasks/t-alpha.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000002",
            "t-alpha",
            "task",
            "Alpha Task",
            &[],
            "epic = \"e-core\"\n",
        ),
    )?;
    std::fs::write(
        repo.join("plan/tasks/t-beta.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000003",
            "t-beta",
            "task",
            "Beta Task",
            &["t-alpha"],
            "epic = \"e-core\"\n",
        ),
    )?;

    let check = srx_cmd()
        .args(["plan", "check", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(
        check.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    assert_eq!(check_json["ok"], true);
    assert_eq!(check_json["item_count"], 3);
    assert_eq!(check_json["edge_count"], 1);

    let graph = srx_cmd()
        .args(["plan", "graph", "--repo", &repo.to_string_lossy()])
        .output()?;
    assert!(graph.status.success());
    let graph_txt = String::from_utf8_lossy(&graph.stdout);
    assert!(
        graph_txt.contains("n_t_alpha --> n_t_beta"),
        "expected blocker->dependent edge in graph: {graph_txt}"
    );

    // Dry-run does not create plan/README.md.
    let dry = srx_plan_cmd(&state_home)
        .args([
            "plan",
            "sync",
            "--repo",
            &repo.to_string_lossy(),
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout)?;
    assert_eq!(dry_json["changed"], true);
    assert_eq!(dry_json["dry_run"], true);
    assert!(!repo.join("plan/README.md").exists());

    // Real sync creates plan/README.md; second sync is idempotent.
    let s1 = srx_plan_cmd(&state_home)
        .args(["plan", "sync", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(
        s1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let s1_json: serde_json::Value = serde_json::from_slice(&s1.stdout)?;
    assert_eq!(s1_json["changed"], true);

    let s2 = srx_plan_cmd(&state_home)
        .args(["plan", "sync", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(
        s2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&s2.stderr)
    );
    let s2_json: serde_json::Value = serde_json::from_slice(&s2.stdout)?;
    assert_eq!(s2_json["changed"], false);

    // Check passes on clean README.
    let chk_ok = srx_plan_cmd(&state_home)
        .args([
            "plan",
            "sync",
            "--repo",
            &repo.to_string_lossy(),
            "--check",
            "--json",
        ])
        .output()?;
    assert!(chk_ok.status.success());

    // Preserve user prose and fenced literal markers while detecting & fixing drift.
    let readme_path = repo.join("plan/README.md");
    let current = std::fs::read_to_string(&readme_path)?;
    let custom = format!(
        "Custom intro\n\n~~~markdown\n<!-- srx:plan:start:dag -->\nliteral example\n<!-- srx:plan:end:dag -->\n~~~\n\n{}",
        current.replace("Total items: 3", "Total items: 999")
    );
    std::fs::write(&readme_path, custom)?;
    let chk_bad = srx_plan_cmd(&state_home)
        .args([
            "plan",
            "sync",
            "--repo",
            &repo.to_string_lossy(),
            "--check",
            "--json",
        ])
        .output()?;
    assert!(!chk_bad.status.success());
    let bad_json: serde_json::Value = serde_json::from_slice(&chk_bad.stdout)?;
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["changed"], true);

    let fix = srx_plan_cmd(&state_home)
        .args(["plan", "sync", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(
        fix.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fix.stderr)
    );
    let fixed = std::fs::read_to_string(&readme_path)?;
    assert!(fixed.contains("Custom intro"));
    assert!(fixed.contains("literal example"));
    assert!(fixed.contains("Total items: 3"));

    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&state_home);
    Ok(())
}

#[test]
fn plan_check_detects_cycles_self_loop_unresolved_dups_and_kind_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    // Multi-node cycle + self-loop blocks sync.
    let repo = unique_plan_dir("cycles");
    std::fs::create_dir_all(repo.join("plan/epics"))?;
    std::fs::create_dir_all(repo.join("plan/tasks"))?;
    std::fs::write(
        repo.join("plan/tasks/t-ca.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000010",
            "t-ca",
            "task",
            "Cycle A",
            &["t-cb"],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/tasks/t-cb.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000011",
            "t-cb",
            "task",
            "Cycle B",
            &["t-ca"],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/tasks/t-self.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000012",
            "t-self",
            "task",
            "Self Loop",
            &["t-self"],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/tasks/t-miss.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000013",
            "t-miss",
            "task",
            "Missing Edge",
            &["t-ghost"],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/epics/t-wrong.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000014",
            "t-wrong",
            "task",
            "Task In Epics",
            &[],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/epics/e-dup.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000015",
            "e-dup",
            "epic",
            "Dup Epic",
            &[],
            "",
        ),
    )?;
    std::fs::write(
        repo.join("plan/tasks/e-dup.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000015",
            "e-dup",
            "task",
            "Dup Task",
            &[],
            "",
        ),
    )?;

    let out = srx_cmd()
        .args(["plan", "check", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(!out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["ok"], false);
    let codes: Vec<&str> = json["diagnostics"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d["code"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for expected in [
        "PLAN_CYCLE",
        "PLAN_UNRESOLVED_EDGE",
        "PLAN_KIND_MISMATCH",
        "PLAN_DUPLICATE_KEY",
        "PLAN_DUPLICATE_ID",
    ] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }

    let state_home = unique_plan_dir("cycles-state");
    let sync = srx_plan_cmd(&state_home)
        .args(["plan", "sync", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(!sync.status.success());
    let sync_json: serde_json::Value = serde_json::from_slice(&sync.stdout)?;
    let sync_diags = sync_json["diagnostics"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d["code"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(
        sync_diags.contains(&"PLAN_CYCLE"),
        "expected PLAN_CYCLE in {sync_json}"
    );
    assert!(!repo.join("plan/README.md").exists());

    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&state_home);
    Ok(())
}

#[test]
fn plan_security_bounds_forbidden_ext_oversize_and_symlinks()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = unique_plan_dir("sec");
    let outside = unique_plan_dir("outside");
    std::fs::create_dir_all(repo.join("plan/tasks"))?;
    std::fs::create_dir_all(&outside)?;

    std::fs::write(
        repo.join("plan/tasks/t-weaken.md"),
        plan_doc(
            "01948b2a-7c3d-7e80-9a1b-000000000020",
            "t-weaken",
            "task",
            "Bad Ext",
            &[],
            "\n[ext]\nsandbox = \"off\"\n",
        ),
    )?;
    let big_body = "x".repeat(260 * 1024);
    std::fs::write(
        repo.join("plan/tasks/t-big.md"),
        format!(
            "{}\n{big_body}\n",
            plan_doc(
                "01948b2a-7c3d-7e80-9a1b-000000000021",
                "t-big",
                "task",
                "Big",
                &[],
                "",
            )
        ),
    )?;

    let out = srx_cmd()
        .args(["plan", "check", "--repo", &repo.to_string_lossy(), "--json"])
        .output()?;
    assert!(!out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let codes: Vec<&str> = json["diagnostics"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d["code"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(codes.contains(&"PLAN_CONFIG_WEAKEN_DENIED"), "{codes:?}");
    assert!(codes.contains(&"PLAN_OVERSIZED"), "{codes:?}");

    #[cfg(unix)]
    {
        // Symlinked task file escapes root -> rejected.
        let secret = outside.join("secret.md");
        std::fs::write(
            &secret,
            plan_doc(
                "01948b2a-7c3d-7e80-9a1b-000000000022",
                "t-evil",
                "task",
                "Evil",
                &[],
                "",
            ),
        )?;
        let _ = std::fs::remove_file(repo.join("plan/tasks/t-weaken.md"));
        let _ = std::fs::remove_file(repo.join("plan/tasks/t-big.md"));
        std::os::unix::fs::symlink(&secret, repo.join("plan/tasks/t-evil.md"))?;
        let sym_file = srx_cmd()
            .args(["plan", "check", "--repo", &repo.to_string_lossy()])
            .output()?;
        assert!(!sym_file.status.success());

        // Symlinked plan/README.md rejected by sync with JSON error envelope.
        let _ = std::fs::remove_file(repo.join("plan/tasks/t-evil.md"));
        let state_home = unique_plan_dir("sec-state");
        std::os::unix::fs::symlink(&secret, repo.join("plan/README.md"))?;
        let sym_readme = srx_plan_cmd(&state_home)
            .args(["plan", "sync", "--repo", &repo.to_string_lossy(), "--json"])
            .output()?;
        assert!(!sym_readme.status.success());
        let sym_readme_json: serde_json::Value = serde_json::from_slice(&sym_readme.stdout)?;
        assert_eq!(sym_readme_json["ok"], false);
        let err_msg = sym_readme_json["error"].as_str().unwrap_or("");
        assert!(
            err_msg.contains("symlink"),
            "expected symlink rejection, got {sym_readme_json}"
        );
        let _ = std::fs::remove_dir_all(&state_home);

        // Symlinked plan/tasks directory rejected by check.
        let _ = std::fs::remove_file(repo.join("plan/README.md"));
        let _ = std::fs::remove_dir_all(repo.join("plan/tasks"));
        std::os::unix::fs::symlink(&outside, repo.join("plan/tasks"))?;
        let sym_dir = srx_cmd()
            .args(["plan", "check", "--repo", &repo.to_string_lossy()])
            .output()?;
        assert!(!sym_dir.status.success());

        // Symlinked plan/ directory itself rejected by check.
        let _ = std::fs::remove_dir_all(repo.join("plan"));
        std::os::unix::fs::symlink(&outside, repo.join("plan"))?;
        let sym_plan = srx_cmd()
            .args(["plan", "check", "--repo", &repo.to_string_lossy()])
            .output()?;
        assert!(!sym_plan.status.success());
    }

    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&outside);
    Ok(())
}

#[test]
fn plan_check_passes_on_live_sharbh_repo() -> Result<(), Box<dyn std::error::Error>> {
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let out = srx_cmd()
        .args([
            "plan",
            "check",
            "--repo",
            &repo_root.to_string_lossy(),
            "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["ok"], true);
    assert!(json["item_count"].as_u64().unwrap_or(0) >= 14);
    assert!(json["edge_count"].as_u64().unwrap_or(0) >= 1);
    Ok(())
}

#[test]
fn swarm_hyperplan_and_map_cli_dispatch_json_over_ipc() -> Result<(), Box<dyn std::error::Error>> {
    let hp = srx_cmd()
        .args([
            "hyperplan",
            "--dry-run",
            "--json",
            "--epic",
            "e-swarm",
            "--budget",
            "500000",
            "--max-rounds",
            "3",
            "plan auth",
        ])
        .output()?;
    assert!(
        hp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&hp.stderr)
    );
    let hp_json: serde_json::Value = serde_json::from_slice(&hp.stdout)?;
    assert_eq!(hp_json["command"], "Hyperplan");
    assert_eq!(
        hp_json["rpc_kind"],
        u64::from(srx_proto::rpc_kind::PLAN_PROPOSE)
    );
    assert_eq!(hp_json["args"]["dry_run"], true);
    assert_eq!(hp_json["args"]["epic"], "e-swarm");
    assert_eq!(hp_json["args"]["budget_micro_usd"], 500_000);
    assert_eq!(hp_json["args"]["max_rounds"], 3);
    assert_eq!(hp_json["args"]["topic"], "plan auth");

    let map = srx_cmd()
        .args(["map", "--dry-run", "--json", "srx-kernel"])
        .output()?;
    assert!(
        map.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&map.stderr)
    );
    let map_json: serde_json::Value = serde_json::from_slice(&map.stdout)?;
    assert_eq!(map_json["command"], "Map");
    assert_eq!(
        map_json["rpc_kind"],
        u64::from(srx_proto::rpc_kind::INDEX_RANGE_START)
    );
    Ok(())
}

#[test]
fn unified_srx_smoke_render_and_non_tty_help() -> Result<(), Box<dyn std::error::Error>> {
    let smoke = srx_cmd().args(["--smoke-render"]).output()?;
    assert!(
        smoke.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&smoke.stderr)
    );
    let smoke_out = String::from_utf8_lossy(&smoke.stdout);
    assert!(
        smoke_out.contains("120x40, 5 panes, mode=PairXp"),
        "{smoke_out}"
    );

    let mini = srx_cmd().args(["--mini", "--smoke-render"]).output()?;
    assert!(
        mini.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&mini.stderr)
    );
    let mini_out = String::from_utf8_lossy(&mini.stdout);
    assert!(mini_out.contains("layout=Mini"), "{mini_out}");

    let piped = srx_cmd().stdin(std::process::Stdio::null()).output()?;
    assert!(
        piped.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&piped.stderr)
    );
    let piped_out = String::from_utf8_lossy(&piped.stdout);
    assert!(piped_out.contains("Usage: srx"), "{piped_out}");
    assert!(!piped_out.contains("\x1b[?1049h"));
    Ok(())
}

#[test]
fn llm_fit_help_advertises_calibration_flags() -> Result<(), Box<dyn std::error::Error>> {
    let out = srx_cmd().args(["llm", "fit", "--help"]).output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(txt.contains("--bandwidth-gbs"), "{txt}");
    assert!(txt.contains("--device"), "{txt}");
    assert!(txt.contains("--calibration-file"), "{txt}");
    Ok(())
}

#[test]
fn llm_recommend_help_and_json_output() -> Result<(), Box<dyn std::error::Error>> {
    let help = srx_cmd().args(["llm", "recommend", "--help"]).output()?;
    assert!(
        help.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&help.stderr)
    );
    let txt = String::from_utf8_lossy(&help.stdout);
    assert!(txt.contains("--use-case"), "{txt}");
    assert!(txt.contains("--budget-mib"), "{txt}");
    assert!(txt.contains("--bandwidth-gbs"), "{txt}");
    assert!(txt.contains("--idle"), "{txt}");
    assert!(txt.contains("--limit"), "{txt}");

    let out = srx_cmd()
        .args([
            "llm",
            "recommend",
            "--budget-mib",
            "4608",
            "--bandwidth-gbs",
            "100",
            "--limit",
            "3",
            "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(payload["budget_mib"], 4608);
    assert_eq!(payload["use_case"], "coding");
    let recs = payload["recommendations"]
        .as_array()
        .ok_or("missing recommendations array")?;
    assert!(!recs.is_empty());
    assert!(recs.len() <= 3);
    Ok(())
}

#[test]
fn research_and_scout_front_doors_expose_help_and_require_repo_root()
-> Result<(), Box<dyn std::error::Error>> {
    let top_help = srx_cmd().arg("--help").output()?;
    assert!(
        top_help.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&top_help.stderr)
    );
    let top_txt = String::from_utf8_lossy(&top_help.stdout);
    assert!(top_txt.contains("research"), "{top_txt}");
    assert!(top_txt.contains("scout"), "{top_txt}");

    for sub in ["research", "scout"] {
        let help = srx_cmd().args([sub, "--help"]).output()?;
        assert!(
            help.status.success(),
            "sub={sub} stderr={}",
            String::from_utf8_lossy(&help.stderr)
        );
    }

    let tmp = std::env::temp_dir().join(format!("srx-frontdoor-outside-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    for (sub, arg) in [("research", "stats"), ("scout", "status")] {
        let out = srx_cmd().current_dir(&tmp).args([sub, arg]).output()?;
        assert!(
            !out.status.success(),
            "expected failure for srx {sub} {arg}"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("must run inside the Sharbh repository"),
            "sub={sub} err={err}"
        );
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

fn make_synthetic_cleanroom_ttf(license: &str) -> Vec<u8> {
    let checksum = |data: &[u8]| -> u32 {
        let mut sum = 0u32;
        let mut i = 0usize;
        while i < data.len() {
            let b0 = data.get(i).copied().unwrap_or(0);
            let b1 = data.get(i + 1).copied().unwrap_or(0);
            let b2 = data.get(i + 2).copied().unwrap_or(0);
            let b3 = data.get(i + 3).copied().unwrap_or(0);
            sum = sum.wrapping_add(u32::from_be_bytes([b0, b1, b2, b3]));
            i += 4;
        }
        sum
    };
    let mut name = Vec::new();
    let lic_bytes: Vec<u8> = license.encode_utf16().flat_map(u16::to_be_bytes).collect();
    name.extend_from_slice(&0u16.to_be_bytes());
    name.extend_from_slice(&1u16.to_be_bytes());
    name.extend_from_slice(&18u16.to_be_bytes());
    name.extend_from_slice(&3u16.to_be_bytes());
    name.extend_from_slice(&1u16.to_be_bytes());
    name.extend_from_slice(&0x0409u16.to_be_bytes());
    name.extend_from_slice(&13u16.to_be_bytes());
    name.extend_from_slice(&(lic_bytes.len() as u16).to_be_bytes());
    name.extend_from_slice(&0u16.to_be_bytes());
    name.extend_from_slice(&lic_bytes);
    while name.len() % 4 != 0 {
        name.push(0);
    }
    let mut head = vec![0u8; 54];
    head[12..16].copy_from_slice(&0x5F0F_3CF5u32.to_be_bytes());
    let head_off = 44usize;
    let name_off = head_off + 56;
    let mut out = vec![0u8; name_off + name.len()];
    out[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    out[4..6].copy_from_slice(&2u16.to_be_bytes());
    out[12..16].copy_from_slice(b"head");
    out[16..20].copy_from_slice(&checksum(&head).to_be_bytes());
    out[20..24].copy_from_slice(&(head_off as u32).to_be_bytes());
    out[24..28].copy_from_slice(&54u32.to_be_bytes());
    out[28..32].copy_from_slice(b"name");
    out[32..36].copy_from_slice(&checksum(&name).to_be_bytes());
    out[36..40].copy_from_slice(&(name_off as u32).to_be_bytes());
    out[40..44].copy_from_slice(&(name.len() as u32).to_be_bytes());
    out[head_off..head_off + 54].copy_from_slice(&head);
    out[name_off..name_off + name.len()].copy_from_slice(&name);
    let adj = 0xB1B0_AFBAu32.wrapping_sub(checksum(&out));
    out[head_off + 8..head_off + 12].copy_from_slice(&adj.to_be_bytes());
    out
}

#[test]
fn doctor_and_font_subcommands_verify_cleanroom_mit_and_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_kit::SHARBH_NF_EXPECTED_FILES;

    let base = std::env::temp_dir().join(format!("srx-cli-font-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let src_ok = base.join("ok");
    let src_bad = base.join("bad");
    let dst_ok = base.join("dst-ok");
    let dst_bad = base.join("dst-bad");
    let empty_dir = base.join("empty");
    std::fs::create_dir_all(&src_ok)?;
    std::fs::create_dir_all(&src_bad)?;
    std::fs::create_dir_all(&empty_dir)?;

    let mit = make_synthetic_cleanroom_ttf("Apache-2.0 License");
    let ofl = make_synthetic_cleanroom_ttf("SIL Open Font License 1.1 (OFL-1.1)");
    for f in SHARBH_NF_EXPECTED_FILES {
        std::fs::write(src_ok.join(f), &mit)?;
        std::fs::write(src_bad.join(f), &mit)?;
    }
    std::fs::write(src_bad.join("SharbhNerdFont-Regular.ttf"), &ofl)?;

    // Doctor reports verified 14 sidecars when SRX_FONT_DIR points to clean-room Apache-2.0 suite.
    let doc_ok = srx_cmd()
        .env("SRX_FONT_DIR", &src_ok)
        .args(["--font-profile", "sharbh-nf", "doctor", "--json"])
        .output()?;
    assert!(doc_ok.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_ok.stdout)?;
    assert_eq!(doc_json["theme"]["font_profile"], "sharbh-nf");
    assert_eq!(doc_json["theme"]["effective_font_profile"], "sharbh-nf");
    assert_eq!(doc_json["theme"]["verified_sidecar_count"], 14);
    assert!(doc_json["theme"]["font_fallback_reason"].is_null());

    // Unknown raw font name is redacted to "custom" (non-PII).
    let doc_custom = srx_cmd()
        .args(["--font-profile", "SecretUserFont", "doctor", "--json"])
        .output()?;
    assert!(doc_custom.status.success());
    let custom_json: serde_json::Value = serde_json::from_slice(&doc_custom.stdout)?;
    assert_eq!(custom_json["theme"]["font_profile"], "custom");
    assert_eq!(
        custom_json["theme"]["effective_font_profile"],
        "system-native"
    );
    assert_eq!(
        custom_json["theme"]["font_fallback_reason"],
        "custom_host_only"
    );

    // srx font status --json reports 55/55 PUA specs and 14 verified sidecars.
    let st = srx_cmd()
        .args([
            "font",
            "status",
            "--json",
            "--profile",
            "sharbh-nf",
            "--dir",
            &src_ok.to_string_lossy(),
        ])
        .output()?;
    assert!(st.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout)?;
    assert_eq!(st_json["verified_sidecar_count"], 14);
    assert_eq!(st_json["glyph_audit"]["ok"], true);
    assert_eq!(st_json["glyph_audit"]["unique_pua_count"], 55);

    // srx font check succeeds on valid Apache-2.0 dir and fails on OFL or incomplete dir.
    assert!(
        srx_cmd()
            .args(["font", "check", "--dir", &src_ok.to_string_lossy()])
            .status()?
            .success()
    );
    assert!(
        !srx_cmd()
            .args(["font", "check", "--dir", &src_bad.to_string_lossy()])
            .status()?
            .success()
    );
    assert!(
        !srx_cmd()
            .args(["font", "check", "--dir", &empty_dir.to_string_lossy()])
            .status()?
            .success()
    );

    // srx font check fails on MANIFEST.toml SHA-256 mismatch.
    std::fs::write(
        src_ok.join("MANIFEST.toml"),
        "[[fonts]]\nfile = \"SharbhNerdFont-Regular.ttf\"\nsha256 = \"deadbeef\"\n",
    )?;
    assert!(
        !srx_cmd()
            .args(["font", "check", "--dir", &src_ok.to_string_lossy()])
            .status()?
            .success()
    );
    std::fs::remove_file(src_ok.join("MANIFEST.toml"))?;

    // srx font install copies 14 verified TTFs and refuses OFL source without creating dst_bad.
    let inst_ok = srx_cmd()
        .args([
            "font",
            "install",
            "--from",
            &src_ok.to_string_lossy(),
            "--to",
            &dst_ok.to_string_lossy(),
        ])
        .output()?;
    assert!(
        inst_ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inst_ok.stderr)
    );
    for f in SHARBH_NF_EXPECTED_FILES {
        assert!(dst_ok.join(f).is_file(), "missing installed {f}");
    }
    let inst_bad = srx_cmd()
        .args([
            "font",
            "install",
            "--from",
            &src_bad.to_string_lossy(),
            "--to",
            &dst_bad.to_string_lossy(),
        ])
        .output()?;
    assert!(!inst_bad.status.success());
    assert!(!dst_bad.exists());

    // srx font preview --all-modes shows ASCII, BMP, NerdFont, Greek, and Devanagari.
    let prev = srx_cmd()
        .env("NO_COLOR", "1")
        .args(["--nerd-font", "font", "preview", "--all-modes"])
        .output()?;
    assert!(prev.status.success());
    let prev_txt = String::from_utf8_lossy(&prev.stdout);
    assert!(prev_txt.contains("icon_mode=ascii"), "{prev_txt}");
    assert!(prev_txt.contains("ASCII"), "{prev_txt}");
    assert!(prev_txt.contains("BMP"), "{prev_txt}");
    assert!(prev_txt.contains("NerdFont"), "{prev_txt}");
    assert!(prev_txt.contains("शरभ"), "{prev_txt}");

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn output_format_json_is_honored_by_doctor_scan_and_config_show() {
    let clean_home = std::env::temp_dir().join(format!("srx-ofj-home-{}", std::process::id()));
    std::fs::create_dir_all(clean_home.join("proj")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let scan_path = clean_home.join("proj").to_string_lossy().into_owned();
    let runs: Vec<Vec<String>> = vec![
        vec!["doctor".to_owned()],
        vec!["scan".to_owned(), "--path".to_owned(), scan_path],
        vec!["config".to_owned(), "show".to_owned()],
    ];
    for base in &runs {
        // --output-format json must emit a JSON object.
        let mut of = base.clone();
        of.push("--output-format".to_owned());
        of.push("json".to_owned());
        let out = srx_cmd()
            .env("HOME", &clean_home)
            .args(of.iter())
            .output()
            .unwrap_or_else(|e| panic!("run {of:?}: {e}"));
        assert!(
            out.status.success(),
            "{of:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout);
        assert!(
            parsed.is_ok_and(|v| v.is_object()),
            "{of:?} must emit JSON for --output-format json, got: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        // The default text output must not change to JSON.
        let text = srx_cmd()
            .env("HOME", &clean_home)
            .args(base.iter())
            .output()
            .unwrap_or_else(|e| panic!("run {base:?}: {e}"));
        let text_str = String::from_utf8_lossy(&text.stdout);
        assert!(
            !text_str.trim_start().starts_with('{'),
            "{base:?} default output must stay text, got: {text_str}"
        );
    }
    let _ = std::fs::remove_dir_all(&clean_home);
}

#[test]
fn config_show_provenance_policy_explain_live_and_kebab_aliases()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-cli-prov-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("repo-tight/.srx"))?;
    std::fs::create_dir_all(dir.join("repo-weak/.srx"))?;
    let user_cfg = dir.join("config.toml");
    std::fs::write(&user_cfg, "[network]\negress_tier = \"cloud-proxy\"\n")?;
    std::fs::write(
        dir.join("repo-tight/.srx/config.json"),
        r#"{"autonomy":"Manual"}"#,
    )?;
    std::fs::write(
        dir.join("repo-weak/.srx/config.json"),
        r#"{"egress":"InternetRelay","hooks.fail_closed":false}"#,
    )?;
    let mdm_cfg = dir.join("org-mdm.json");
    std::fs::write(&mdm_cfg, r#"{"egress":"AirgapLocal"}"#)?;

    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
        let def_out = srx_cmd()
            .args(["config", "show", "--defaults", "--json"])
            .output()?;
        assert!(def_out.status.success());
        let def_json: serde_json::Value = serde_json::from_slice(&def_out.stdout)?;
        assert_eq!(def_json["autonomy"], 1);
        assert_eq!(def_json["sandbox"], 2);
        assert_eq!(def_json["egress"], 0);
        assert_eq!(def_json["provenance"]["autonomy"]["layer"], "BuiltIn");
        assert_eq!(def_json["provenance"]["sandbox"]["layer"], "BuiltIn");
        assert_eq!(def_json["provenance"]["egress"]["layer"], "BuiltIn");

        let tight_out = srx_cmd()
            .args(["config", "show", "--config"])
            .arg(&user_cfg)
            .arg("--repo")
            .arg(dir.join("repo-tight"))
            .arg("--json")
            .output()?;
        assert!(tight_out.status.success());
        let tight_json: serde_json::Value = serde_json::from_slice(&tight_out.stdout)?;
        assert_eq!(tight_json["egress"], 2);
        assert_eq!(tight_json["provenance"]["egress"]["layer"], "UserGlobal");
        assert_eq!(tight_json["autonomy"], 0);
        assert_eq!(tight_json["provenance"]["autonomy"]["layer"], "TrustedRepo");

        let weak_out = srx_cmd()
            .args(["config", "show", "--config"])
            .arg(&user_cfg)
            .arg("--repo")
            .arg(dir.join("repo-weak"))
            .arg("--json")
            .output()?;
        assert!(weak_out.status.success());
        let weak_json: serde_json::Value = serde_json::from_slice(&weak_out.stdout)?;
        assert!(
            weak_json["rejected_repo_keys"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "expected rejected_repo_keys in {weak_json}"
        );

        let mdm_out = srx_cmd()
            .args(["config", "show", "--config"])
            .arg(&user_cfg)
            .arg("--org-mdm")
            .arg(&mdm_cfg)
            .arg("--json")
            .output()?;
        assert!(mdm_out.status.success());
        let mdm_json: serde_json::Value = serde_json::from_slice(&mdm_out.stdout)?;
        assert_eq!(mdm_json["egress"], 0);
        assert_eq!(mdm_json["provenance"]["egress"]["layer"], "OrgMdm");

        let forbid_out = srx_cmd()
            .args([
                "policy",
                "explain",
                "ForcePush",
                "--autonomy",
                "pair-xp",
                "--sandbox",
                "tier2-os-sandbox",
                "--egress",
                "airgap-local",
                "--json",
            ])
            .output()?;
        assert!(forbid_out.status.success());
        let forbid_json: serde_json::Value = serde_json::from_slice(&forbid_out.stdout)?;
        assert_eq!(forbid_json["live_cedar"], true);
        assert_eq!(forbid_json["cedar_forbid"], true);
        assert_eq!(forbid_json["badge"], "BLOCKED");
        assert!(
            forbid_json["determining_policy_ids"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        let permit_out = srx_cmd()
            .args([
                "policy",
                "explain",
                "ReadFile",
                "--autonomy",
                "pair-xp",
                "--sandbox",
                "tier2-os-sandbox",
                "--egress",
                "airgap-local",
                "--json",
            ])
            .output()?;
        assert!(permit_out.status.success());
        let permit_json: serde_json::Value = serde_json::from_slice(&permit_out.stdout)?;
        assert_eq!(permit_json["live_cedar"], true);
        assert_eq!(permit_json["cedar_allow"], true);
        assert_eq!(permit_json["badge"], "PERMIT");
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

#[test]
fn config_inspect_sync_scopes_classifies_keys_and_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-config-sync-scopes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
[surface]
theme = "dark"
[agent]
compact_buffer = 8192
[sandbox]
tier = "tier2"
[secrets]
token = "redacted"
[unknown]
custom_flag = true
"#,
    )?;

    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
        let def_out = srx_cmd()
            .args(["config", "inspect", "--defaults", "--sync-scopes", "--json"])
            .output()?;
        assert!(def_out.status.success());
        let def_json: serde_json::Value = serde_json::from_slice(&def_out.stdout)?;
        assert_eq!(
            def_json["sync_scopes"]["surface.theme"],
            "appearance_wallboard"
        );
        assert_eq!(def_json["sync_scopes"]["agent.compact_buffer"], "workspace");
        assert_eq!(def_json["sync_scopes"]["sandbox.tier"], "local_only");
        assert_eq!(
            def_json["sync_scopes"]["secrets.keyring_backend"],
            "sensitive_vault"
        );

        let file_out = srx_cmd()
            .args(["config", "inspect", "--config"])
            .arg(&cfg_path)
            .args(["--sync-scopes", "--json"])
            .output()?;
        assert!(file_out.status.success());
        let file_json: serde_json::Value = serde_json::from_slice(&file_out.stdout)?;
        assert_eq!(file_json["sync_scopes"]["secrets.token"], "sensitive_vault");
        assert_eq!(
            file_json["sync_scopes"]["unknown.custom_flag"],
            "local_only"
        );

        let plain_out = srx_cmd()
            .args(["config", "show", "--defaults", "--json"])
            .output()?;
        assert!(plain_out.status.success());
        let plain_json: serde_json::Value = serde_json::from_slice(&plain_out.stdout)?;
        assert!(plain_json.get("sync_scopes").is_none());
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

#[test]
fn id_sync_config_routing_enforces_scopes_and_blocks_sensitive_vaults()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-id-sync-routing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let state_dir = dir.join("state");
    let cfg_path = dir.join("config.toml");
    let secret = "ghp_1234567890abcdef1234567890abcdef1234";
    std::fs::write(
        &cfg_path,
        format!(
            r#"
[surface]
theme = "dark"
[ui]
banner = "{secret}"
[agent]
compact_buffer = 8192
[sandbox]
tier = "tier2"
[secrets]
api_token = "should-not-leak"
"#
        ),
    )?;

    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
        let init_out = srx_cmd()
            .args(["id", "init", "--offline", "--state-dir"])
            .arg(&state_dir)
            .args(["--label", "test-host", "--json"])
            .output()?;
        assert!(
            init_out.status.success(),
            "id init stderr: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let sync_out = srx_cmd()
            .args(["id", "sync", "--offline", "--state-dir"])
            .arg(&state_dir)
            .args(["--config"])
            .arg(&cfg_path)
            .args(["--json"])
            .output()?;
        assert!(
            sync_out.status.success(),
            "id sync stderr: {}",
            String::from_utf8_lossy(&sync_out.stderr)
        );
        let stdout_txt = String::from_utf8_lossy(&sync_out.stdout);
        let stderr_txt = String::from_utf8_lossy(&sync_out.stderr);
        assert!(
            !stdout_txt.contains(secret) && !stderr_txt.contains(secret),
            "raw secret leaked in id sync output"
        );
        let sync_json: serde_json::Value = serde_json::from_slice(&sync_out.stdout)?;
        assert_eq!(sync_json["code"], "ID_AIRGAP_BLOCKED");
        assert_eq!(
            sync_json["config_routing"]["appearance_wallboard_keys"],
            serde_json::json!(["surface.theme"])
        );
        assert_eq!(
            sync_json["config_routing"]["workspace_keys"],
            serde_json::json!(["agent.compact_buffer"])
        );
        assert_eq!(
            sync_json["config_routing"]["blocked_local_keys"],
            serde_json::json!(["sandbox.tier"])
        );
        let blocked_sensitive = sync_json["config_routing"]["blocked_sensitive_keys"]
            .as_array()
            .ok_or("missing blocked_sensitive_keys array")?;
        assert!(blocked_sensitive.iter().any(|v| v == "secrets.api_token"));
        assert!(blocked_sensitive.iter().any(|v| v == "ui.banner"));

        let sens_out = srx_cmd()
            .args(["id", "sync", "--offline", "--state-dir"])
            .arg(&state_dir)
            .args(["--vault", "3", "--config"])
            .arg(&cfg_path)
            .args(["--json"])
            .output()?;
        assert!(!sens_out.status.success());
        let sens_err = String::from_utf8_lossy(&sens_out.stderr);
        assert!(
            sens_err.contains("ID_SECRET_LEAK_BLOCKED"),
            "expected ID_SECRET_LEAK_BLOCKED in stderr: {sens_err}"
        );
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}
