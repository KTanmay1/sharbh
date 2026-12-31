//! External Tier 1 tests for `FF-037` `ManagedCliCatalog`, `72 h` witness age-gate,
//! `DSSE` verification, `bin-locks.toml` pinning, and `Tier2OsSandbox` ACP spawn config (`ADR-0046`).

use ed25519_dalek::SigningKey;
use srx_agent::{
    CliCatalogError, ExternalAcpExecutor, MANAGED_CLI_CATALOG_COUNT, MANAGED_CLI_DSSE_PAYLOAD_TYPE,
    ManagedCliReleaseCandidate, ManagedCliReleasePayload, WITNESS_MIN_RELEASE_AGE_SECS,
    WitnessClass, WitnessTimestamp, build_cli_catalog_status, build_sandboxed_acp_config,
    builtin_managed_cli_catalog, evaluate_managed_cli_install, pin_managed_cli_binary,
};
use srx_policy::sign_dsse_envelope_from_seed;
use srx_proto::{CliCatalogStatusReq, EgressTier, PluginCrlState, SandboxTier};
use srx_sandbox::{BinLockStore, LocalSandboxProvider};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-agent-cli-cat-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn signed_candidate(
    slug: &str,
    version: &str,
    sha256_hex: &str,
    seed: &[u8; 32],
    witnesses: Vec<WitnessTimestamp>,
    crl_state: PluginCrlState,
) -> Result<(ManagedCliReleaseCandidate, [u8; 32]), Box<dyn std::error::Error>> {
    let payload = ManagedCliReleasePayload {
        slug: slug.to_owned(),
        version: version.to_owned(),
        artifact_sha256_hex: sha256_hex.to_owned(),
    };
    let payload_bytes = serde_json::to_vec(&payload)?;
    let (dsse_envelope, _) =
        sign_dsse_envelope_from_seed(MANAGED_CLI_DSSE_PAYLOAD_TYPE, &payload_bytes, "key-1", seed)?;
    let pk = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    Ok((
        ManagedCliReleaseCandidate {
            slug: slug.to_owned(),
            version: version.to_owned(),
            artifact_sha256_hex: sha256_hex.to_owned(),
            dsse_envelope,
            witnesses,
            crl_state,
        },
        pk,
    ))
}

#[test]
fn catalog_ships_31_unique_opt_in_disabled_entries() {
    let cat = builtin_managed_cli_catalog();
    let descs = srx_kernel::builtin_managed_cli_descriptors();
    assert_eq!(cat.len(), MANAGED_CLI_CATALOG_COUNT);
    assert_eq!(cat.len(), descs.len());
    assert_eq!(cat.len(), 31);
    let mut slugs = BTreeSet::new();
    for (entry, desc) in cat.iter().zip(descs.iter()) {
        assert!(
            !entry.enabled_by_opt_in,
            "entry {} must default opt-in false",
            entry.slug
        );
        assert!(slugs.insert(entry.slug), "duplicate slug {}", entry.slug);
        assert_eq!(entry.slug, desc.slug);
        assert_eq!(entry.display_name, desc.display_name);
        assert_eq!(entry.interop_kind, desc.interop_kind);
        assert_eq!(entry.binary_name, desc.binary_name);
    }
}

#[test]
fn install_gate_enforces_opt_in_airgap_crl_witness_precedence_and_dsse() -> TestResult {
    let now = 1_800_000_000u64;
    let seed = [11u8; 32];
    let sha = "a".repeat(64);
    let old_enough = now - WITNESS_MIN_RELEASE_AGE_SECS;

    let (candidate, pk) = signed_candidate(
        "claude-code",
        "1.2.3",
        &sha,
        &seed,
        vec![WitnessTimestamp {
            class: WitnessClass::TransparencyLog,
            observed_unix_secs: old_enough,
        }],
        PluginCrlState::Fresh,
    )?;

    // Opt-in required.
    assert_eq!(
        evaluate_managed_cli_install(
            &candidate,
            false,
            EgressTier::InternetRelay,
            "key-1",
            &pk,
            now
        ),
        Err(CliCatalogError::OptInRequired("claude-code".to_owned()))
    );

    // AirgapLocal blocks installation.
    let airgap_err =
        evaluate_managed_cli_install(&candidate, true, EgressTier::AirgapLocal, "key-1", &pk, now);
    assert_eq!(airgap_err, Err(CliCatalogError::AirgapBlocked));
    assert_eq!(
        airgap_err.err().map(|e| e.wire_error_code()),
        Some("AIRGAP_BLOCKED")
    );

    // Non-Good CRL fails closed.
    let mut stale = candidate.clone();
    stale.crl_state = PluginCrlState::Stale;
    assert!(matches!(
        evaluate_managed_cli_install(&stale, true, EgressTier::InternetRelay, "key-1", &pk, now),
        Err(CliCatalogError::CrlNotGood { .. })
    ));

    // Highest-assurance witness precedence: older RegistryReleaseTime cannot bypass fresh TransparencyLog.
    let mut mixed = candidate.clone();
    mixed.witnesses = vec![
        WitnessTimestamp {
            class: WitnessClass::RegistryReleaseTime,
            observed_unix_secs: now - (WITNESS_MIN_RELEASE_AGE_SECS * 10),
        },
        WitnessTimestamp {
            class: WitnessClass::TransparencyLog,
            observed_unix_secs: now - 3_600,
        },
    ];
    let hold_err =
        evaluate_managed_cli_install(&mixed, true, EgressTier::InternetRelay, "key-1", &pk, now);
    assert!(matches!(
        hold_err,
        Err(CliCatalogError::WitnessAgeHold { .. })
    ));
    assert_eq!(
        hold_err.err().map(|e| e.wire_error_code()),
        Some("WITNESS_AGE_HOLD")
    );

    // Wrong signing key fails DSSE verification.
    let wrong_pk = SigningKey::from_bytes(&[12u8; 32])
        .verifying_key()
        .to_bytes();
    assert!(matches!(
        evaluate_managed_cli_install(
            &candidate,
            true,
            EgressTier::InternetRelay,
            "key-1",
            &wrong_pk,
            now
        ),
        Err(CliCatalogError::SignatureInvalid(_))
    ));

    // Valid candidate succeeds and emits --ignore-scripts without shell.
    let plan = evaluate_managed_cli_install(
        &candidate,
        true,
        EgressTier::InternetRelay,
        "key-1",
        &pk,
        now,
    )?;
    assert_eq!(plan.program, "npm");
    assert!(plan.args.iter().any(|a| a == "--ignore-scripts"));
    assert_eq!(plan.age_hours, 168);
    Ok(())
}

#[test]
fn bin_locks_pin_verifies_and_builds_tier2_acp_config() -> TestResult {
    let dir = TempDir::new("pin")?;
    let bin_path = dir.0.join("fake-claude");
    fs::write(&bin_path, b"#!/bin/sh\necho ok\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700))?;
    }
    let lock_path = dir.0.join("bin-locks.toml");
    let mut store = BinLockStore::new();
    let entry = pin_managed_cli_binary(&mut store, &lock_path, "claude-code", &bin_path, 1_700)?;
    assert!(lock_path.is_file());
    assert_eq!(entry.tool_id, "claude-code");

    let cfg = build_sandboxed_acp_config(
        &store,
        "claude-code",
        dir.0.clone(),
        EgressTier::InternetRelay,
        vec!["--stdio".to_owned()],
    )?;
    assert_eq!(cfg.sandbox_tier, SandboxTier::Tier2OsSandbox);
    let _exec = ExternalAcpExecutor::new(Arc::new(LocalSandboxProvider::new(false)), cfg)?;

    let status = build_cli_catalog_status(
        Some(&store),
        &BTreeSet::from(["claude-code".to_owned()]),
        EgressTier::AirgapLocal,
        &CliCatalogStatusReq {
            tool_slug: Some("claude-code".to_owned()),
            include_disabled: false,
        },
    );
    assert_eq!(status.len(), 1);
    assert!(status[0].enabled_by_opt_in);
    assert!(status[0].airgap_blocked);
    assert!(status[0].pinned_sha256_hex.is_some());

    // Tampering the binary breaks SHA-256 verification fail-closed.
    fs::write(&bin_path, b"#!/bin/sh\necho tampered\n")?;
    assert!(matches!(
        build_sandboxed_acp_config(
            &store,
            "claude-code",
            dir.0.clone(),
            EgressTier::InternetRelay,
            Vec::new(),
        ),
        Err(CliCatalogError::BinLock(_))
    ));
    Ok(())
}

#[test]
fn install_and_acp_config_reject_flag_version_zero_sha_zero_witness_bad_key_and_ctrl_args()
-> TestResult {
    let now = 1_800_000_000u64;
    let seed = [17u8; 32];
    let sha = "b".repeat(64);
    let old_enough = now - WITNESS_MIN_RELEASE_AGE_SECS;
    let ok_witness = vec![WitnessTimestamp {
        class: WitnessClass::TransparencyLog,
        observed_unix_secs: old_enough,
    }];

    let (flag_ver, pk_flag) = signed_candidate(
        "claude-code",
        "--registry=https://evil.example",
        &sha,
        &seed,
        ok_witness.clone(),
        PluginCrlState::Fresh,
    )?;
    assert!(matches!(
        evaluate_managed_cli_install(
            &flag_ver,
            true,
            EgressTier::InternetRelay,
            "key-1",
            &pk_flag,
            now
        ),
        Err(CliCatalogError::InvalidInput(_))
    ));

    let (zero_sha, pk_zero) = signed_candidate(
        "claude-code",
        "1.2.3",
        &"0".repeat(64),
        &seed,
        ok_witness.clone(),
        PluginCrlState::Fresh,
    )?;
    assert!(matches!(
        evaluate_managed_cli_install(
            &zero_sha,
            true,
            EgressTier::InternetRelay,
            "key-1",
            &pk_zero,
            now
        ),
        Err(CliCatalogError::InvalidInput(_))
    ));

    let (zero_witness, pk_zw) = signed_candidate(
        "claude-code",
        "1.2.3",
        &sha,
        &seed,
        vec![WitnessTimestamp {
            class: WitnessClass::TransparencyLog,
            observed_unix_secs: 0,
        }],
        PluginCrlState::Fresh,
    )?;
    assert!(matches!(
        evaluate_managed_cli_install(
            &zero_witness,
            true,
            EgressTier::InternetRelay,
            "key-1",
            &pk_zw,
            now
        ),
        Err(CliCatalogError::InvalidInput(_))
    ));

    let (too_many_w, pk_tmw) = signed_candidate(
        "claude-code",
        "1.2.3",
        &sha,
        &seed,
        vec![
            WitnessTimestamp {
                class: WitnessClass::TransparencyLog,
                observed_unix_secs: old_enough,
            };
            65
        ],
        PluginCrlState::Fresh,
    )?;
    assert!(matches!(
        evaluate_managed_cli_install(
            &too_many_w,
            true,
            EgressTier::InternetRelay,
            "key-1",
            &pk_tmw,
            now
        ),
        Err(CliCatalogError::InvalidInput(_))
    ));

    let (ok_cand, pk_ok) = signed_candidate(
        "claude-code",
        "1.2.3",
        &sha,
        &seed,
        ok_witness,
        PluginCrlState::Fresh,
    )?;
    for bad_key in ["", "bad key", "key\u{202E}"] {
        assert!(matches!(
            evaluate_managed_cli_install(
                &ok_cand,
                true,
                EgressTier::InternetRelay,
                bad_key,
                &pk_ok,
                now
            ),
            Err(CliCatalogError::InvalidInput(_))
        ));
    }

    let dir = TempDir::new("acp-hard")?;
    let bin_path = dir.0.join("fake-claude");
    fs::write(&bin_path, b"#!/bin/sh\necho ok\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700))?;
    }
    let lock_path = dir.0.join("bin-locks.toml");
    let mut store = BinLockStore::new();
    let _ = pin_managed_cli_binary(&mut store, &lock_path, "claude-code", &bin_path, 1_700)?;
    for bad_args in [
        vec!["ok\0bad".to_owned()],
        vec!["ok\u{202E}bad".to_owned()],
        vec!["x".repeat(4_097)],
        vec!["a".to_owned(); 65],
    ] {
        assert!(matches!(
            build_sandboxed_acp_config(
                &store,
                "claude-code",
                dir.0.clone(),
                EgressTier::InternetRelay,
                bad_args
            ),
            Err(CliCatalogError::InvalidInput(_))
        ));
    }
    Ok(())
}
