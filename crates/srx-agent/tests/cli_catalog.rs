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

#[test]
fn verify_managed_cli_tuf_bundle_enforces_cli_catalog_targets_and_rollback() -> TestResult {
    use srx_policy::{
        HubSnapshotSigningKeys, ReleaseVerifyMode, ReleaseVerifyOptions,
        build_signed_release_trust_bundle, cli_catalog_artifact_class, release_artifact_class,
        sha256_hex_lower, sign_dsse_envelope,
    };
    use srx_proto::{
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE, HUB_DSSE_TARGETS_PAYLOAD_TYPE,
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE, HUB_SNAPSHOT_SCHEMA_VERSION, HubTargetDigest,
        TufClientState, TufRevocationMetadata, TufRoleDelegation, TufRootMetadata,
        TufSnapshotMetadata, TufTargetFileMeta, TufTargetsMetadata, TufTimestampMetadata,
    };
    use std::collections::BTreeMap;

    let now = 1_800_000_000i64;
    let r_sks = [
        SigningKey::from_bytes(&[31u8; 32]),
        SigningKey::from_bytes(&[32u8; 32]),
        SigningKey::from_bytes(&[33u8; 32]),
    ];
    let ts_sk = SigningKey::from_bytes(&[34u8; 32]);
    let snap_sk = SigningKey::from_bytes(&[35u8; 32]);
    let rev_sk = SigningKey::from_bytes(&[36u8; 32]);
    let rel_tgt_sk = SigningKey::from_bytes(&[37u8; 32]);
    let cli_tgt_sk = SigningKey::from_bytes(&[38u8; 32]);
    let hex_pk = |sk: &SigningKey| {
        let mut s = String::with_capacity(64);
        for b in sk.verifying_key().to_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };

    let keys = BTreeMap::from([
        ("release-root-1".to_owned(), hex_pk(&r_sks[0])),
        ("release-root-2".to_owned(), hex_pk(&r_sks[1])),
        ("release-root-3".to_owned(), hex_pk(&r_sks[2])),
        ("release-ts".to_owned(), hex_pk(&ts_sk)),
        ("release-snap".to_owned(), hex_pk(&snap_sk)),
        ("release-rev".to_owned(), hex_pk(&rev_sk)),
        ("release-tgt".to_owned(), hex_pk(&rel_tgt_sk)),
        ("cli-catalog-targets-1".to_owned(), hex_pk(&cli_tgt_sk)),
    ]);
    let root = TufRootMetadata {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        version: 2,
        expires_utc_secs: now + 86_400 * 30,
        keys,
        root: TufRoleDelegation {
            threshold: 2,
            key_ids: vec![
                "release-root-1".to_owned(),
                "release-root-2".to_owned(),
                "release-root-3".to_owned(),
            ],
        },
        timestamp: TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["release-ts".to_owned()],
        },
        snapshot: TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["release-snap".to_owned()],
        },
        revocation: TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["release-rev".to_owned()],
        },
        targets: BTreeMap::from([
            (
                release_artifact_class(),
                TufRoleDelegation {
                    threshold: 1,
                    key_ids: vec!["release-tgt".to_owned()],
                },
            ),
            (
                cli_catalog_artifact_class(),
                TufRoleDelegation {
                    threshold: 1,
                    key_ids: vec!["cli-catalog-targets-1".to_owned()],
                },
            ),
        ]),
    };

    let rev = TufRevocationMetadata {
        epoch: 1,
        expires_utc_secs: now + 86_400 * 7,
        revoked_key_ids: Vec::new(),
        revoked_manifest_sha256s: Vec::new(),
    };
    let signing_keys = HubSnapshotSigningKeys {
        root: vec![("release-root-1", &r_sks[0]), ("release-root-2", &r_sks[1])],
        timestamp: vec![("release-ts", &ts_sk)],
        snapshot: vec![("release-snap", &snap_sk)],
        revocation: vec![("release-rev", &rev_sk)],
        targets: BTreeMap::from([(release_artifact_class(), vec![("release-tgt", &rel_tgt_sk)])]),
    };
    let mut bundle = build_signed_release_trust_bundle(
        &root,
        Vec::new(),
        &rev,
        BTreeMap::new(),
        now,
        now + 86_400,
        now + 86_400 * 7,
        now + 86_400 * 30,
        1,
        1,
        1,
        &signing_keys,
    )?;

    let cli_sha = "a".repeat(64);
    let cli_class = cli_catalog_artifact_class();
    let cli_targets = TufTargetsMetadata {
        class: cli_class.clone(),
        version: 2,
        expires_utc_secs: now + 86_400 * 30,
        manifests: BTreeMap::from([(
            "cli-catalog/claude-code/1.2.3".to_owned(),
            HubTargetDigest {
                sha256: cli_sha.clone(),
                byte_size: 4096,
                license_spdx: "Apache-2.0".to_owned(),
                release: None,
            },
        )]),
    };
    let cli_targets_bytes = serde_json::to_vec(&cli_targets)?;
    let cli_targets_sha = sha256_hex_lower(&cli_targets_bytes);
    let cli_targets_env = sign_dsse_envelope(
        HUB_DSSE_TARGETS_PAYLOAD_TYPE,
        &cli_targets_bytes,
        &[("cli-catalog-targets-1", &cli_tgt_sk)],
    )?;

    // Re-sign snapshot + timestamp including cli_catalog target metadata.
    let rel_meta = bundle
        .snapshot
        .targets_envelopes
        .get(&release_artifact_class())
        .ok_or("missing release targets envelope")?;
    let rel_payload = srx_policy::decode_base64_bounded(&rel_meta.payload, 16 * 1024)
        .map_err(|e| e.to_string())?;
    let mut snap_targets = BTreeMap::new();
    snap_targets.insert(
        release_artifact_class(),
        TufTargetFileMeta {
            version: 1,
            sha256: sha256_hex_lower(&rel_payload),
            bytes: rel_payload.len() as u64,
        },
    );
    snap_targets.insert(
        cli_class.clone(),
        TufTargetFileMeta {
            version: 2,
            sha256: cli_targets_sha,
            bytes: cli_targets_bytes.len() as u64,
        },
    );
    let rev_bytes = serde_json::to_vec(&rev)?;
    let snapshot = TufSnapshotMetadata {
        version: 2,
        expires_utc_secs: now + 86_400 * 7,
        targets_versions: snap_targets,
        revocation_epoch: rev.epoch,
        revocation_sha256: sha256_hex_lower(&rev_bytes),
        display_shards: Vec::new(),
    };
    let snap_bytes = serde_json::to_vec(&snapshot)?;
    let timestamp = TufTimestampMetadata {
        version: 2,
        expires_utc_secs: now + 86_400,
        snapshot_version: 2,
        snapshot_sha256: sha256_hex_lower(&snap_bytes),
        revocation_epoch: rev.epoch,
    };
    let ts_bytes = serde_json::to_vec(&timestamp)?;
    bundle
        .snapshot
        .targets_envelopes
        .insert(cli_class.clone(), cli_targets_env);
    bundle.snapshot.snapshot_envelope = sign_dsse_envelope(
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &snap_bytes,
        &[("release-snap", &snap_sk)],
    )?;
    bundle.snapshot.timestamp_envelope = sign_dsse_envelope(
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &ts_bytes,
        &[("release-ts", &ts_sk)],
    )?;

    let bundle_json = serde_json::to_vec(&bundle)?;
    let opts = ReleaseVerifyOptions {
        mode: ReleaseVerifyMode::Online,
        last_verified_utc_secs: now,
        require_min_root_threshold: 2,
    };
    let state = TufClientState::default();

    // Valid bundle + matching (slug, version, sha256) succeeds.
    let (_verified, parsed) = srx_agent::verify_managed_cli_tuf_bundle(
        &bundle_json,
        "claude-code",
        "1.2.3",
        &cli_sha,
        &root,
        None,
        &state,
        now + 60,
        opts,
    )?;
    assert_eq!(parsed.version, 2);

    // Wrong expected sha256 fails closed with PayloadMismatch.
    let wrong_sha = "b".repeat(64);
    assert!(matches!(
        srx_agent::verify_managed_cli_tuf_bundle(
            &bundle_json,
            "claude-code",
            "1.2.3",
            &wrong_sha,
            &root,
            None,
            &state,
            now + 60,
            opts,
        ),
        Err(CliCatalogError::PayloadMismatch(_))
    ));

    // Rollback on local_state.targets_versions fails closed with SignatureInvalid.
    let mut rolled_state = TufClientState::default();
    rolled_state.targets_versions.insert(cli_class.clone(), 5);
    assert!(matches!(
        srx_agent::verify_managed_cli_tuf_bundle(
            &bundle_json,
            "claude-code",
            "1.2.3",
            &cli_sha,
            &root,
            None,
            &rolled_state,
            now + 60,
            opts,
        ),
        Err(CliCatalogError::SignatureInvalid(_))
    ));

    // Tampered cli_catalog signature fails closed with SignatureInvalid.
    let mut tampered = bundle;
    if let Some(env) = tampered.snapshot.targets_envelopes.get_mut(&cli_class)
        && let Some(sig) = env.signatures.first_mut()
    {
        sig.sig = "AAAA".to_owned();
    }
    let tampered_json = serde_json::to_vec(&tampered)?;
    assert!(matches!(
        srx_agent::verify_managed_cli_tuf_bundle(
            &tampered_json,
            "claude-code",
            "1.2.3",
            &cli_sha,
            &root,
            None,
            &state,
            now + 60,
            opts,
        ),
        Err(CliCatalogError::SignatureInvalid(_))
    ));

    // Empty bundle_json and non-positive now_utc_secs fail closed with InvalidInput.
    assert!(matches!(
        srx_agent::verify_managed_cli_tuf_bundle(
            b"",
            "claude-code",
            "1.2.3",
            &cli_sha,
            &root,
            None,
            &state,
            now + 60,
            opts,
        ),
        Err(CliCatalogError::InvalidInput(_))
    ));
    assert!(matches!(
        srx_agent::verify_managed_cli_tuf_bundle(
            &bundle_json,
            "claude-code",
            "1.2.3",
            &cli_sha,
            &root,
            None,
            &state,
            0,
            opts,
        ),
        Err(CliCatalogError::InvalidInput(_))
    ));

    // UnknownTool strips ANSI and BiDi control sequences.
    let dirty_slug = "evil\x1b[31m\u{202e}slug";
    let err = srx_agent::verify_managed_cli_tuf_bundle(
        &bundle_json,
        dirty_slug,
        "1.2.3",
        &cli_sha,
        &root,
        None,
        &state,
        now + 60,
        opts,
    );
    match err {
        Err(CliCatalogError::UnknownTool(s)) => {
            assert!(!s.contains('\x1b'));
            assert!(!s.contains('\u{202e}'));
            assert_eq!(s, "evilslug");
        }
        other => panic!("expected sanitized UnknownTool, got {other:?}"),
    }

    // Expired cli_catalog targets fail closed in Online mode (now past expires_utc_secs).
    assert!(matches!(
        srx_agent::verify_managed_cli_tuf_bundle(
            &bundle_json,
            "claude-code",
            "1.2.3",
            &cli_sha,
            &root,
            None,
            &state,
            now + 86_400 * 31,
            opts,
        ),
        Err(CliCatalogError::SignatureInvalid(_))
    ));

    Ok(())
}

#[test]
fn compute_cli_bundle_merkle_rejects_unsafe_and_duplicate_paths() {
    for bad in [
        "",
        "/abs/bin",
        "trailing/",
        "a\\b",
        "./bin",
        "a//b",
        "a/../b",
        "C:bin",
        "a\x1b[31mb",
        "a\u{202e}b",
    ] {
        assert!(
            matches!(
                srx_agent::compute_cli_bundle_merkle(&[(bad, b"x")]),
                Err(CliCatalogError::InvalidInput(_))
            ),
            "expected InvalidInput for path {bad:?}"
        );
    }
    assert!(matches!(
        srx_agent::compute_cli_bundle_merkle(&[("bin/a", b"1"), ("bin/a", b"2")]),
        Err(CliCatalogError::InvalidInput(_))
    ));
    assert!(srx_agent::compute_cli_bundle_merkle(&[("bin/a", b"1"), ("bin/b", b"2")]).is_ok());
}

#[test]
fn cve_advisory_2_of_3_expedites_age_gate_and_rejects_1_of_3_revoked_and_mismatch() -> TestResult {
    use srx_agent::{
        MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE, ManagedCliCveAdvisory,
        evaluate_managed_cli_install_with_advisory, verify_managed_cli_cve_advisory,
    };
    use srx_policy::sign_dsse_envelope;
    use srx_proto::{HUB_SNAPSHOT_SCHEMA_VERSION, TufRoleDelegation, TufRootMetadata};
    use std::collections::BTreeMap;

    let now = 1_800_000_000u64;
    let r_sks = [
        SigningKey::from_bytes(&[41u8; 32]),
        SigningKey::from_bytes(&[42u8; 32]),
        SigningKey::from_bytes(&[43u8; 32]),
    ];
    let hex_pk = |sk: &SigningKey| {
        let mut s = String::with_capacity(64);
        for b in sk.verifying_key().to_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    let root = TufRootMetadata {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        version: 2,
        expires_utc_secs: (now + 86_400 * 30) as i64,
        keys: BTreeMap::from([
            ("release-root-1".to_owned(), hex_pk(&r_sks[0])),
            ("release-root-2".to_owned(), hex_pk(&r_sks[1])),
            ("release-root-3".to_owned(), hex_pk(&r_sks[2])),
        ]),
        root: TufRoleDelegation {
            threshold: 2,
            key_ids: vec![
                "release-root-1".to_owned(),
                "release-root-2".to_owned(),
                "release-root-3".to_owned(),
            ],
        },
        timestamp: TufRoleDelegation {
            threshold: 1,
            key_ids: Vec::new(),
        },
        snapshot: TufRoleDelegation {
            threshold: 1,
            key_ids: Vec::new(),
        },
        revocation: TufRoleDelegation {
            threshold: 1,
            key_ids: Vec::new(),
        },
        targets: BTreeMap::new(),
    };

    let cand_seed = [44u8; 32];
    let sha = "e".repeat(64);
    let (candidate, cand_pk) = signed_candidate(
        "claude-code",
        "2.0.1",
        &sha,
        &cand_seed,
        vec![WitnessTimestamp {
            class: WitnessClass::TransparencyLog,
            observed_unix_secs: now,
        }],
        PluginCrlState::Fresh,
    )?;

    // Without advisory, 0 h candidate fails the 168 h witness hold.
    assert!(matches!(
        evaluate_managed_cli_install(
            &candidate,
            true,
            EgressTier::InternetRelay,
            "key-1",
            &cand_pk,
            now,
        ),
        Err(CliCatalogError::WitnessAgeHold { .. })
    ));

    let adv = ManagedCliCveAdvisory {
        schema_ver: 1,
        tool_id: "claude-code".to_owned(),
        patched_version: "2.0.1".to_owned(),
        cve_ids: vec!["CVE-2026-99999".to_owned()],
        min_release_age_secs: 0,
    };
    let adv_bytes = serde_json::to_vec(&adv)?;
    let empty_revoked = BTreeSet::new();

    // 1-of-3 signature fails closed.
    let env_1 = sign_dsse_envelope(
        MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE,
        &adv_bytes,
        &[("release-root-1", &r_sks[0])],
    )?;
    assert!(matches!(
        verify_managed_cli_cve_advisory(&env_1, &root, &empty_revoked, "claude-code", "2.0.1"),
        Err(CliCatalogError::SignatureInvalid(_))
    ));

    // 2-of-3 signature with one revoked signer fails closed.
    let env_2 = sign_dsse_envelope(
        MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE,
        &adv_bytes,
        &[("release-root-1", &r_sks[0]), ("release-root-2", &r_sks[1])],
    )?;
    let revoked_one = BTreeSet::from(["release-root-2".to_owned()]);
    assert!(matches!(
        verify_managed_cli_cve_advisory(&env_2, &root, &revoked_one, "claude-code", "2.0.1"),
        Err(CliCatalogError::SignatureInvalid(_))
    ));

    // Mismatched patched_version fails closed.
    assert!(matches!(
        verify_managed_cli_cve_advisory(&env_2, &root, &empty_revoked, "claude-code", "2.0.2"),
        Err(CliCatalogError::PayloadMismatch(_))
    ));

    // Invalid CVE ID format fails closed.
    let bad_adv = ManagedCliCveAdvisory {
        cve_ids: vec!["not-a-cve".to_owned()],
        ..adv.clone()
    };
    let bad_env = sign_dsse_envelope(
        MANAGED_CLI_CVE_DSSE_PAYLOAD_TYPE,
        &serde_json::to_vec(&bad_adv)?,
        &[("release-root-1", &r_sks[0]), ("release-root-2", &r_sks[1])],
    )?;
    assert!(matches!(
        verify_managed_cli_cve_advisory(&bad_env, &root, &empty_revoked, "claude-code", "2.0.1"),
        Err(CliCatalogError::PayloadMismatch(_))
    ));

    // Valid 2-of-3 CVE advisory expedites the 0 h install and preserves --ignore-scripts.
    let plan = evaluate_managed_cli_install_with_advisory(
        &candidate,
        true,
        EgressTier::InternetRelay,
        "key-1",
        &cand_pk,
        now,
        Some((&env_2, &root, &empty_revoked)),
    )?;
    assert_eq!(plan.slug, "claude-code");
    assert!(plan.args.iter().any(|a| a == "--ignore-scripts"));
    Ok(())
}
