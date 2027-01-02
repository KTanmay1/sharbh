#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI integration tests for `srx wrap` (secret scrubbing, receipts, exit propagation, fail-closed checks).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const SRX_BIN: &str = env!("CARGO_BIN_EXE_srx");
static SEQ: AtomicU64 = AtomicU64::new(0);

const SENTINEL_OPENAI: &str = "sk-proj-SharbhWrapSentinelSecret111111";
const SENTINEL_ANTHROPIC: &str = "sk-ant-SharbhWrapSentinelSecret222222";

fn temp_dir(tag: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-wrap-cli-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    dir
}

#[test]
fn wrap_help_documents_flags_and_command_separator() {
    let out = Command::new(SRX_BIN)
        .args(["wrap", "--help"])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx wrap --help failed: {e}"));
    assert!(
        out.status.success(),
        "wrap --help failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--workdir",
        "--allow-net",
        "--strict-airgap",
        "--allow-env",
        "--dry-run",
        "--json",
        "--receipt",
        "COMMAND",
    ] {
        assert!(help.contains(flag), "wrap --help missing {flag}:\n{help}");
    }
    for leaked in [
        "--theme",
        "--cvd-safe",
        "--ascii-icons",
        "--nerd-font",
        "--font-profile",
        "--fidelity-profile",
        "--backdrop-mode",
        "--density",
    ] {
        assert!(
            !help.contains(leaked),
            "wrap --help leaked TUI styling flag {leaked}:\n{help}"
        );
    }
}

#[test]
fn wrap_dry_run_json_reports_scrubbed_names_without_leaking_values() {
    let dir = temp_dir("dry-run");
    let out = Command::new(SRX_BIN)
        .env("OPENAI_API_KEY", SENTINEL_OPENAI)
        .env("ANTHROPIC_API_KEY", SENTINEL_ANTHROPIC)
        .args(["wrap", "--workdir"])
        .arg(&dir)
        .args(["--dry-run", "--json", "--", "srx", "--version"])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx wrap --dry-run failed: {e}"));

    assert!(
        out.status.success(),
        "wrap --dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for secret in [SENTINEL_OPENAI, SENTINEL_ANTHROPIC] {
        assert!(!stdout.contains(secret), "secret leaked in stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
    }

    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON output: {e}\n{stdout}"));
    assert_eq!(parsed["schema"], "sharbh.wrap-receipt/v1");
    assert_eq!(parsed["mode"], "dry_run");
    let scrubbed = parsed["scrubbed_secret_env_keys"]
        .as_array()
        .unwrap_or_else(|| panic!("missing scrubbed_secret_env_keys array"));
    let forwarded = parsed["forwarded_env_keys"]
        .as_array()
        .unwrap_or_else(|| panic!("missing forwarded_env_keys array"));
    for key in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"] {
        assert!(
            scrubbed.iter().any(|v| v.as_str() == Some(key)),
            "expected {key} in scrubbed_secret_env_keys: {scrubbed:?}"
        );
        assert!(
            !forwarded.iter().any(|v| v.as_str() == Some(key)),
            "unexpected {key} in forwarded_env_keys: {forwarded:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrap_live_strips_ambient_provider_keys_and_writes_receipt() {
    let dir = temp_dir("live");
    let state_dir = temp_dir("live-state");
    let receipt_path = dir.join("wrap-receipt.json");
    let out = Command::new(SRX_BIN)
        .env("OPENAI_API_KEY", SENTINEL_OPENAI)
        .env("ANTHROPIC_API_KEY", SENTINEL_ANTHROPIC)
        .args(["wrap", "--workdir"])
        .arg(&dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--acknowledge-best-effort", "--quiet", "--receipt"])
        .arg(&receipt_path)
        .args(["--", SRX_BIN, "scan", "--path"])
        .arg(&dir)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx wrap live failed: {e}"));

    assert!(
        out.status.success(),
        "wrap live failed (status={}): stderr={}\nstdout={}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let receipt_raw =
        fs::read_to_string(&receipt_path).unwrap_or_else(|e| panic!("read receipt failed: {e}"));

    for secret in [SENTINEL_OPENAI, SENTINEL_ANTHROPIC] {
        assert!(!stdout.contains(secret), "secret leaked in child stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
        assert!(
            !receipt_raw.contains(secret),
            "secret leaked in receipt file"
        );
    }

    let scan: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid child scan JSON: {e}\n{stdout}"));
    let findings = scan["findings"]
        .as_array()
        .unwrap_or_else(|| panic!("missing findings array in child scan"));
    assert!(
        !findings
            .iter()
            .any(|f| f["rule_id"].as_str() == Some("SRX-SCAN-ENV-001")),
        "confined child still saw ambient provider keys: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f["rule_id"].as_str() == Some("SRX-SCAN-CREDS-001")),
        "confined child still saw ambient home credentials: {findings:?}"
    );

    let receipt: serde_json::Value = serde_json::from_str(&receipt_raw)
        .unwrap_or_else(|e| panic!("invalid receipt JSON: {e}\n{receipt_raw}"));
    assert_eq!(receipt["schema"], "sharbh.wrap-receipt/v1");
    assert_eq!(receipt["mode"], "executed");
    assert_eq!(receipt["exit_code"], 0);
    let scrubbed = receipt["scrubbed_secret_env_keys"]
        .as_array()
        .unwrap_or_else(|| panic!("missing scrubbed_secret_env_keys"));
    for key in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"] {
        assert!(
            scrubbed.iter().any(|v| v.as_str() == Some(key)),
            "expected {key} in receipt scrubbed_secret_env_keys: {scrubbed:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn wrap_propagates_nonzero_exit_code() {
    let dir = temp_dir("exit-code");
    let state_dir = temp_dir("exit-code-state");
    let missing = dir.join("does-not-exist");
    let direct = Command::new(SRX_BIN)
        .args(["scan", "--path"])
        .arg(&missing)
        .output()
        .unwrap_or_else(|e| panic!("spawn direct scan failed: {e}"));
    assert!(!direct.status.success());

    let wrapped = Command::new(SRX_BIN)
        .args(["wrap", "--workdir"])
        .arg(&dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args([
            "--acknowledge-best-effort",
            "--quiet",
            "--",
            SRX_BIN,
            "scan",
            "--path",
        ])
        .arg(&missing)
        .output()
        .unwrap_or_else(|e| panic!("spawn wrapped scan failed: {e}"));
    assert!(!wrapped.status.success());
    assert_eq!(wrapped.status.code(), direct.status.code());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn wrap_rejects_symlink_workdir_and_blocked_allow_env() {
    let dir = temp_dir("reject");
    let blocked = Command::new(SRX_BIN)
        .args(["wrap", "--workdir"])
        .arg(&dir)
        .args([
            "--allow-env",
            "OPENAI_API_KEY",
            "--dry-run",
            "--",
            "echo",
            "x",
        ])
        .output()
        .unwrap_or_else(|e| panic!("spawn blocked allow-env failed: {e}"));
    assert!(
        !blocked.status.success(),
        "--allow-env OPENAI_API_KEY must fail closed"
    );

    #[cfg(unix)]
    {
        let link = dir.join("workdir-link");
        let target = dir.join("real-workdir");
        fs::create_dir_all(&target).unwrap_or_else(|e| panic!("mkdir target failed: {e}"));
        std::os::unix::fs::symlink(&target, &link)
            .unwrap_or_else(|e| panic!("symlink failed: {e}"));
        let symlink_out = Command::new(SRX_BIN)
            .args(["wrap", "--workdir"])
            .arg(&link)
            .args(["--dry-run", "--", "echo", "x"])
            .output()
            .unwrap_or_else(|e| panic!("spawn symlink workdir failed: {e}"));
        assert!(
            !symlink_out.status.success(),
            "symlinked --workdir must fail closed"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrap_best_effort_blocks_until_user_global_acknowledged_then_allows_later_runs() {
    let dir = temp_dir("ack-gate");
    let state_dir = temp_dir("ack-gate-state");

    // 1. srx doctor is strictly non-destructive and reports unacknowledged state.
    let doc_before = Command::new(SRX_BIN)
        .args(["doctor", "--state-dir"])
        .arg(&state_dir)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("doctor before failed: {e}"));
    assert!(doc_before.status.success());
    assert!(
        !state_dir.join("srx-kernel.db").exists(),
        "srx doctor must not create srx-kernel.db"
    );
    let before_json: serde_json::Value = serde_json::from_slice(&doc_before.stdout)
        .unwrap_or_else(|e| panic!("invalid doctor JSON: {e}"));
    let ack_before = &before_json["best_effort_acknowledgment"];
    assert_eq!(ack_before["acknowledged"], false);
    assert_eq!(ack_before["scope"], "UserGlobal");

    if ack_before["required"] == true {
        // 2. First non-TTY BestEffort wrap without explicit flag fails closed.
        let blocked = Command::new(SRX_BIN)
            .args(["wrap", "--workdir"])
            .arg(&dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--quiet", "--", SRX_BIN, "--version"])
            .output()
            .unwrap_or_else(|e| panic!("blocked wrap spawn failed: {e}"));
        assert!(
            !blocked.status.success(),
            "unacknowledged BestEffort wrap must block"
        );
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            stderr.contains("BestEffort") && stderr.contains("UserGlobal"),
            "unexpected block message: {stderr}"
        );

        // 3. Passing --acknowledge-best-effort records the UserGlobal row and succeeds.
        let first_ok = Command::new(SRX_BIN)
            .args(["wrap", "--workdir"])
            .arg(&dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args([
                "--acknowledge-best-effort",
                "--quiet",
                "--",
                SRX_BIN,
                "--version",
            ])
            .output()
            .unwrap_or_else(|e| panic!("ack wrap spawn failed: {e}"));
        assert!(
            first_ok.status.success(),
            "ack wrap failed: {}",
            String::from_utf8_lossy(&first_ok.stderr)
        );
        assert!(state_dir.join("srx-kernel.db").exists());

        // 4. srx doctor reports the persisted UserGlobal row.
        let doc_after = Command::new(SRX_BIN)
            .args(["doctor", "--state-dir"])
            .arg(&state_dir)
            .arg("--json")
            .output()
            .unwrap_or_else(|e| panic!("doctor after failed: {e}"));
        assert!(doc_after.status.success());
        let after_json: serde_json::Value = serde_json::from_slice(&doc_after.stdout)
            .unwrap_or_else(|e| panic!("invalid doctor after JSON: {e}"));
        let ack_after = &after_json["best_effort_acknowledgment"];
        assert_eq!(ack_after["acknowledged"], true);
        assert_eq!(ack_after["scope"], "UserGlobal");
        assert_eq!(ack_after["egress_tier"], "BestEffort");
        assert!(ack_after["acknowledged_ns"].as_i64().is_some());
        assert!(ack_after["host_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(ack_after["os"].as_str().is_some_and(|s| !s.is_empty()));

        // 5. Subsequent non-TTY run succeeds without passing --acknowledge-best-effort.
        let later_ok = Command::new(SRX_BIN)
            .args(["wrap", "--workdir"])
            .arg(&dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--quiet", "--", SRX_BIN, "--version"])
            .output()
            .unwrap_or_else(|e| panic!("later wrap spawn failed: {e}"));
        assert!(
            later_ok.status.success(),
            "later wrap should not prompt or block: {}",
            String::from_utf8_lossy(&later_ok.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn doctor_displays_best_effort_acknowledgment_in_text_and_json() {
    let state_dir = temp_dir("doctor-ack");

    let ack = Command::new(SRX_BIN)
        .args(["--state-dir"])
        .arg(&state_dir)
        .arg("--acknowledge-best-effort")
        .output()
        .unwrap_or_else(|e| panic!("standalone ack failed: {e}"));
    assert!(
        ack.status.success(),
        "standalone ack failed: {}",
        String::from_utf8_lossy(&ack.stderr)
    );

    let text_out = Command::new(SRX_BIN)
        .args(["doctor", "--state-dir"])
        .arg(&state_dir)
        .output()
        .unwrap_or_else(|e| panic!("doctor text failed: {e}"));
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("best_effort_ack:"), "missing line:\n{text}");
    assert!(text.contains("scope=UserGlobal"), "missing scope:\n{text}");

    let json_out = Command::new(SRX_BIN)
        .args(["doctor", "--state-dir"])
        .arg(&state_dir)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("doctor json failed: {e}"));
    assert!(json_out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout)
        .unwrap_or_else(|e| panic!("invalid doctor json: {e}"));
    assert_eq!(json["best_effort_acknowledgment"]["scope"], "UserGlobal");

    let _ = fs::remove_dir_all(&state_dir);
}
