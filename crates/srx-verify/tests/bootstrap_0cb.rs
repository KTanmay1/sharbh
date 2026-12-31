use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_store::{
    AuditCategory, AuditStore, BOOTSTRAP_ORG_SCOPE, BootstrapExtV1, BreakerConfig, KernelStore,
    OrgPolicyStateRow, OutboxRelay as _, SqliteOutboxRelay,
};
use srx_verify::{
    BootstrapBinaryDigest, BootstrapEvalPredicate, BootstrapManifestPredicate,
    SqliteNonceReplayStore, SupplyChainError, TrustRoot, TrustRootSigner,
    export_bootstrap_eval_bundle_json, export_bootstrap_manifest_json,
    verify_bootstrap_eval_bundle_json_persistent, verify_bootstrap_manifest_json_with_policy,
};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srx-bootstrap-0cb-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn sample_bins() -> Vec<BootstrapBinaryDigest> {
    vec![
        BootstrapBinaryDigest {
            name: "srx-flow".to_owned(),
            sha256_hex: "11".repeat(32),
            size_bytes: 100,
        },
        BootstrapBinaryDigest {
            name: "srx-verify".to_owned(),
            sha256_hex: "22".repeat(32),
            size_bytes: 200,
        },
        BootstrapBinaryDigest {
            name: "srx-xtask".to_owned(),
            sha256_hex: "33".repeat(32),
            size_bytes: 300,
        },
    ]
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn quorum_root(
    quorum_m: u16,
    signers: &[(&str, &str, &SigningKey)],
    revoked: &[&str],
) -> TrustRoot {
    TrustRoot {
        version: 2,
        not_before_ns: 0,
        expires_ns: 2_500_000_000_000_000_000,
        quorum_m,
        signers: signers
            .iter()
            .map(|(kid, principal, sk)| TrustRootSigner {
                key_id: (*kid).to_owned(),
                principal_nfc: (*principal).to_owned(),
                public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
            })
            .collect(),
        revoked_key_ids: revoked.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[test]
fn hub_dsse_quorum_m2_and_rejections() -> Result<(), Box<dyn std::error::Error>> {
    let now_ns = 1_760_000_000_000_000_000_i64;
    let sk1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let sk2 = SigningKey::from_bytes(&[0x22u8; 32]);
    let sk3 = SigningKey::from_bytes(&[0x33u8; 32]);
    let tr = quorum_root(
        2,
        &[
            ("maint-1", "alice@sharbh.dev", &sk1),
            ("maint-2", "bob@sharbh.dev", &sk2),
            ("maint-3", "carol@sharbh.dev", &sk3),
        ],
        &[],
    );
    let bins = sample_bins();
    let pred = BootstrapManifestPredicate {
        generation: 4,
        source_commit_oid: "aa".repeat(20),
        source_tree_oid: "bb".repeat(20),
        target_triple: "aarch64-apple-darwin".to_owned(),
        rustc_version: "rustc 1.92.0".to_owned(),
        built_utc: "2026-12-31T00:00:00Z".to_owned(),
        trust_root_version: 2,
        binaries: bins.clone(),
        eval_nonce: "bman-quorum-4".to_owned(),
    };

    // 2-of-3 passes.
    let bundle_2of3 =
        export_bootstrap_manifest_json(&pred, &tr, &[("maint-1", &sk1), ("maint-2", &sk2)])?;
    let (verified, q) = verify_bootstrap_manifest_json_with_policy(
        bundle_2of3.as_bytes(),
        &tr,
        &bins,
        4,
        2,
        0,
        now_ns,
    )?;
    assert_eq!(verified.generation, 4);
    assert_eq!(q, 2);

    // 1-of-3 fails closed.
    let bundle_1of3 = export_bootstrap_manifest_json(&pred, &tr, &[("maint-1", &sk1)])?;
    let err = verify_bootstrap_manifest_json_with_policy(
        bundle_1of3.as_bytes(),
        &tr,
        &bins,
        4,
        2,
        0,
        now_ns,
    )
    .err()
    .ok_or("expected 1-of-3 quorum failure")?;
    assert!(matches!(err, SupplyChainError::SodViolation(_)));

    // Duplicate principal fails closed even with 2 distinct keys.
    let dup_tr = quorum_root(
        2,
        &[
            ("maint-1", "alice@sharbh.dev", &sk1),
            ("maint-2", "Alice@sharbh.dev", &sk2),
        ],
        &[],
    );
    let bundle_dup =
        export_bootstrap_manifest_json(&pred, &dup_tr, &[("maint-1", &sk1), ("maint-2", &sk2)])?;
    let err = verify_bootstrap_manifest_json_with_policy(
        bundle_dup.as_bytes(),
        &dup_tr,
        &bins,
        4,
        2,
        0,
        now_ns,
    )
    .err()
    .ok_or("expected duplicate principal failure")?;
    assert!(matches!(err, SupplyChainError::SodViolation(_)));

    // Tampered base64 DSSE payload fails closed.
    let mut tampered_val: serde_json::Value = serde_json::from_str(&bundle_2of3)?;
    let orig_payload = tampered_val["envelope"]["payload"]
        .as_str()
        .ok_or("missing envelope.payload")?
        .to_owned();
    let mut payload_bytes = orig_payload.into_bytes();
    let idx = payload_bytes.len() / 2;
    payload_bytes[idx] = if payload_bytes[idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    tampered_val["envelope"]["payload"] =
        serde_json::Value::String(String::from_utf8(payload_bytes)?);
    let tampered = serde_json::to_string(&tampered_val)?;
    assert!(
        verify_bootstrap_manifest_json_with_policy(
            tampered.as_bytes(),
            &tr,
            &bins,
            4,
            2,
            0,
            now_ns,
        )
        .is_err()
    );

    // Revoked signer fails closed.
    let revoked_tr = quorum_root(
        2,
        &[
            ("maint-1", "alice@sharbh.dev", &sk1),
            ("maint-2", "bob@sharbh.dev", &sk2),
            ("maint-3", "carol@sharbh.dev", &sk3),
        ],
        &["maint-1"],
    );
    let err = verify_bootstrap_manifest_json_with_policy(
        bundle_2of3.as_bytes(),
        &revoked_tr,
        &bins,
        4,
        2,
        0,
        now_ns,
    )
    .err()
    .ok_or("expected revoked signer failure")?;
    assert!(matches!(err, SupplyChainError::RevokedSigner(_)));

    // SSHSIG key id is rejected.
    let ssh_tr = quorum_root(1, &[("ssh-ed25519-k1", "alice@sharbh.dev", &sk1)], &[]);
    assert!(export_bootstrap_manifest_json(&pred, &ssh_tr, &[("ssh-ed25519-k1", &sk1)]).is_err());

    Ok(())
}

#[test]
fn persistent_sqlite_nonce_replay_blocks_across_reopen() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("nonce-replay")?;
    let nonce_db = dir.join("nonce-replay.db");
    let now_ns = 1_760_000_000_000_000_000_i64;
    let sk1 = SigningKey::from_bytes(&[0x44u8; 32]);
    let sk2 = SigningKey::from_bytes(&[0x55u8; 32]);
    let tr = quorum_root(
        2,
        &[
            ("m1", "alice@sharbh.dev", &sk1),
            ("m2", "bob@sharbh.dev", &sk2),
        ],
        &[],
    );
    let manifest_sha = "cc".repeat(32);
    let pred = BootstrapEvalPredicate {
        generation: 2,
        manifest_sha256_hex: manifest_sha.clone(),
        base_oid: "aa".repeat(20),
        candidate_oid: "bb".repeat(20),
        candidate_tree_oid: "dd".repeat(20),
        protected_paths_hit: vec!["crates/srx-policy/src/hub.rs".to_owned()],
        walkthrough_required: true,
        static_gates_passed: true,
        sandbox_tests_passed: true,
        ademark_receipt_sha256: None,
        cagebench_receipt_sha256: None,
        eval_utc: "2026-12-31T00:00:00Z".to_owned(),
        replay_nonce: "beval-persistent-nonce-1".to_owned(),
    };
    let bundle = export_bootstrap_eval_bundle_json(&pred, &tr, &[("m1", &sk1), ("m2", &sk2)])?;

    {
        let mut store = SqliteNonceReplayStore::open(&nonce_db)?;
        let (verified, q) = verify_bootstrap_eval_bundle_json_persistent(
            bundle.as_bytes(),
            &tr,
            &manifest_sha,
            2,
            2,
            0,
            &mut store,
            now_ns,
        )?;
        assert_eq!(verified.generation, 2);
        assert_eq!(q, 2);
    }

    // Reopening the SQLite store must reject the replayed nonce.
    let mut reopened = SqliteNonceReplayStore::open(&nonce_db)?;
    let err = verify_bootstrap_eval_bundle_json_persistent(
        bundle.as_bytes(),
        &tr,
        &manifest_sha,
        2,
        2,
        0,
        &mut reopened,
        now_ns,
    )
    .err()
    .ok_or("expected replay rejection across reopen")?;
    assert!(matches!(err, SupplyChainError::ReplayDetected(_)));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_kernel_db_emits_audit_and_blocks_when_frozen() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("cli-audit")?;
    let bin_dir = dir.join("bins");
    std::fs::create_dir_all(&bin_dir)?;
    for name in srx_verify::BOOTSTRAP_BINARY_NAMES {
        let p = bin_dir.join(name);
        std::fs::write(&p, format!("bin-{name}"))?;
    }
    let sk1_seed = [0x61u8; 32];
    let sk2_seed = [0x62u8; 32];
    let sk1 = SigningKey::from_bytes(&sk1_seed);
    let sk2 = SigningKey::from_bytes(&sk2_seed);
    let tr = TrustRoot {
        version: 1,
        not_before_ns: 0,
        expires_ns: 2_500_000_000_000_000_000,
        quorum_m: 2,
        signers: vec![
            TrustRootSigner {
                key_id: "m1".to_owned(),
                principal_nfc: "alice@sharbh.dev".to_owned(),
                public_key_bytes: sk1.verifying_key().to_bytes().to_vec(),
            },
            TrustRootSigner {
                key_id: "m2".to_owned(),
                principal_nfc: "bob@sharbh.dev".to_owned(),
                public_key_bytes: sk2.verifying_key().to_bytes().to_vec(),
            },
        ],
        revoked_key_ids: BTreeSet::new(),
    };
    let tr_path = dir.join("trust-root.json");
    std::fs::write(&tr_path, serde_json::to_vec_pretty(&tr)?)?;
    let manifest_path = dir.join("bootstrap-manifest.dsse.json");
    let kernel_path = dir.join("srx-kernel.db");
    let audit_path = dir.join("srx-audit.db");
    drop(KernelStore::open_at(&kernel_path, 1_000)?);
    let exe = env!("CARGO_BIN_EXE_srx-verify");

    let emit_out = Command::new(exe)
        .args([
            "bootstrap-manifest",
            "--emit",
            "--generation",
            "1",
            "--source-commit",
            &"aa".repeat(20),
            "--source-tree",
            &"bb".repeat(20),
            "--target-triple",
            "aarch64-apple-darwin",
            "--rustc-version",
            "rustc 1.92.0",
            "--built-utc",
            "2026-12-31T00:00:00Z",
            "--dir",
        ])
        .arg(&bin_dir)
        .arg("--trust-root")
        .arg(&tr_path)
        .arg("--kernel-db")
        .arg(&kernel_path)
        .arg("--out")
        .arg(&manifest_path)
        .args([
            "--signing-key-hex-env",
            "m1=SRX_TEST_BOOT_SK1",
            "--signing-key-hex-env",
            "m2=SRX_TEST_BOOT_SK2",
        ])
        .env("SRX_TEST_BOOT_SK1", hex_lower(&sk1_seed))
        .env("SRX_TEST_BOOT_SK2", hex_lower(&sk2_seed))
        .output()?;
    assert!(
        emit_out.status.success(),
        "emit failed: {}",
        String::from_utf8_lossy(&emit_out.stderr)
    );

    let manifest_bytes = std::fs::read(&manifest_path)?;
    let expected_sha = sha256_hex(&manifest_bytes);

    let verify_out = Command::new(exe)
        .args(["bootstrap-manifest", "--verify"])
        .arg(&manifest_path)
        .arg("--trust-root")
        .arg(&tr_path)
        .args(["--min-generation", "1", "--min-quorum", "2", "--dir"])
        .arg(&bin_dir)
        .arg("--kernel-db")
        .arg(&kernel_path)
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Drain outbox to srx-audit.db v1 and assert both actions landed under srx_bootstrap_v1.
    let store = KernelStore::open_at(&kernel_path, 2_000)?;
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())?;
    let relay = SqliteOutboxRelay::new(&store, &audit);
    assert_eq!(relay.drain_batch(16, 2_100)?, 2);
    let events = audit.recent_events(10, Some(AuditCategory::PolicyDecision))?;
    assert_eq!(events.len(), 2);
    let actions: Vec<String> = events
        .iter()
        .filter_map(|r| {
            BootstrapExtV1::extract_from_ext_jcs(&r.payload_jcs)
                .ok()
                .flatten()
        })
        .map(|ext| {
            assert_eq!(ext.manifest_sha256.as_deref(), Some(expected_sha.as_str()));
            assert_eq!(ext.quorum_verified, 2);
            ext.action
        })
        .collect();
    assert_eq!(actions, vec!["manifest_emit", "manifest_verify"]);

    // Freezing 'bootstrap:selfhost' must block subsequent CLI verification fail-closed.
    store.upsert_org_policy_state(&OrgPolicyStateRow {
        org_scope: BOOTSTRAP_ORG_SCOPE.to_owned(),
        signer_set_epoch: 1,
        policy_epoch: 1,
        not_after_ns: 2_500_000_000_000_000_000,
        max_wall_ns: 2_000_000_000_000_000_000,
        elapsed_wall_ns: 0,
        freeze_active: true,
        freeze_epoch: 1,
        updated_ns: 2_500,
    })?;
    drop(store);

    let blocked = Command::new(exe)
        .args(["bootstrap-manifest", "--verify"])
        .arg(&manifest_path)
        .arg("--trust-root")
        .arg(&tr_path)
        .args(["--min-generation", "1", "--dir"])
        .arg(&bin_dir)
        .arg("--kernel-db")
        .arg(&kernel_path)
        .output()?;
    assert!(!blocked.status.success());
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("bootstrap:selfhost"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&blocked.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
