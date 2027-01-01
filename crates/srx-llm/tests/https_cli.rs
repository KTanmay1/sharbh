//! `srx-llm chat` wiring for HTTPS providers: fail-closed flags before any process or socket.

#![forbid(unsafe_code)]

use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Runs `srx-llm chat` with a model and prompt plus `extra`; returns success and stderr.
fn run(extra: &[&str]) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_srx-llm"))
        .args(["chat", "--model", "m", "--prompt", "p"])
        .args(extra)
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn expect_refusal(extra: &[&str], needle: &str) -> TestResult {
    let (ok, stderr) = run(extra)?;
    assert!(!ok, "{extra:?} must fail");
    assert!(stderr.contains(needle), "{extra:?}: {stderr}");
    Ok(())
}

const CRED: &str = "keychain://sharbh/openai";

#[test]
fn remote_provider_is_airgapped_unless_the_operator_widens_egress() -> TestResult {
    expect_refusal(
        &["--provider", "openai", "--credential", CRED],
        "AirgapLocal",
    )
}

#[test]
fn remote_provider_requires_a_secret_reference_and_never_echoes_a_raw_key() -> TestResult {
    expect_refusal(
        &["--provider", "openai", "--egress", "internet-relay"],
        "--credential",
    )?;
    let (ok, stderr) = run(&[
        "--provider",
        "openai",
        "--egress",
        "internet-relay",
        "--credential",
        "sk-leak-canary-0123456789",
    ])?;
    assert!(!ok);
    assert!(!stderr.contains("leak-canary"), "{stderr}");
    Ok(())
}

#[test]
fn plaintext_base_url_and_mixed_modes_are_refused() -> TestResult {
    expect_refusal(
        &[
            "--base-url",
            "http://api.example.com/v1",
            "--credential",
            CRED,
            "--egress",
            "internet-relay",
        ],
        "https://",
    )?;
    expect_refusal(&["--provider", "openai", "--port", "1234"], "--port")?;
    expect_refusal(&["--egress", "internet-relay", "--port", "1"], "--egress")?;
    expect_refusal(
        &["--provider", "openai", "--egress", "everywhere"],
        "--egress",
    )
}

#[test]
fn provider_route_launches_the_scoped_proxy() -> TestResult {
    expect_refusal(
        &[
            "--provider",
            "anthropic",
            "--credential",
            "keychain://sharbh/anthropic",
            "--egress",
            "internet-relay",
            "--proxy-bin",
            "/nonexistent/srx-proxy",
        ],
        "srx-proxy",
    )
}
