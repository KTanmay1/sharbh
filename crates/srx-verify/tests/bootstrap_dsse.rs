#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for Checkpoint `0C` Ed25519-only `DSSE` bootstrap manifests and eval receipts.

use ed25519_dalek::SigningKey;
use srx_verify::{
    BootstrapBinaryDigest, BootstrapEvalPredicate, BootstrapManifestPredicate, NonceReplayStore,
    OfflineProofBundle, SupplyChainError, TrustRoot, TrustRootSigner,
    export_bootstrap_eval_bundle_json, export_bootstrap_manifest_json,
    verify_bootstrap_eval_bundle_json, verify_bootstrap_manifest_json,
};
use std::collections::BTreeSet;

const NOW_NS: i64 = 1_800_000_000_000_000_000;
const EXP_NS: i64 = 2_000_000_000_000_000_000;

fn sample_bins() -> Vec<BootstrapBinaryDigest> {
    vec![
        BootstrapBinaryDigest {
            name: "srx-flow".to_owned(),
            sha256_hex: "11".repeat(32),
            size_bytes: 1024,
        },
        BootstrapBinaryDigest {
            name: "srx-verify".to_owned(),
            sha256_hex: "22".repeat(32),
            size_bytes: 2048,
        },
        BootstrapBinaryDigest {
            name: "srx-xtask".to_owned(),
            sha256_hex: "33".repeat(32),
            size_bytes: 4096,
        },
    ]
}

fn make_trust_root(
    version: u64,
    quorum_m: u16,
    signers: &[(&str, &SigningKey)],
    revoked: &[&str],
) -> TrustRoot {
    TrustRoot {
        version,
        not_before_ns: 0,
        expires_ns: EXP_NS,
        quorum_m,
        signers: signers
            .iter()
            .map(|(id, sk)| TrustRootSigner {
                key_id: (*id).to_owned(),
                principal_nfc: format!("{id}@sharbh.dev"),
                public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
            })
            .collect(),
        revoked_key_ids: revoked.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn sample_manifest(
    generation: u64,
    trust_root_version: u64,
    nonce: &str,
) -> BootstrapManifestPredicate {
    BootstrapManifestPredicate {
        generation,
        source_commit_oid: "aa".repeat(20),
        source_tree_oid: "bb".repeat(20),
        target_triple: "aarch64-apple-darwin".to_owned(),
        rustc_version: "rustc 1.100.0".to_owned(),
        built_utc: "2026-12-31T00:00:00Z".to_owned(),
        trust_root_version,
        binaries: sample_bins(),
        eval_nonce: nonce.to_owned(),
    }
}

fn sample_eval(generation: u64, manifest_sha: &str, nonce: &str) -> BootstrapEvalPredicate {
    BootstrapEvalPredicate {
        generation,
        manifest_sha256_hex: manifest_sha.to_owned(),
        base_oid: "aa".repeat(20),
        candidate_oid: "cc".repeat(20),
        candidate_tree_oid: "dd".repeat(20),
        protected_paths_hit: vec!["crates/srx-policy/src/paths.rs".to_owned()],
        walkthrough_required: true,
        static_gates_passed: true,
        sandbox_tests_passed: true,
        ademark_receipt_sha256: Some("ee".repeat(32)),
        cagebench_receipt_sha256: None,
        eval_utc: "2026-12-31T00:05:00Z".to_owned(),
        replay_nonce: nonce.to_owned(),
    }
}

#[test]
fn manifest_and_eval_round_trip_solo_and_quorum_two() {
    let sk1 = SigningKey::from_bytes(&[1u8; 32]);
    let sk2 = SigningKey::from_bytes(&[2u8; 32]);
    let tr_solo = make_trust_root(1, 1, &[("k1", &sk1)], &[]);
    let bins = sample_bins();

    let man_json = export_bootstrap_manifest_json(
        &sample_manifest(3, 1, "man-solo-1"),
        &tr_solo,
        &[("k1", &sk1)],
    )
    .unwrap_or_else(|e| panic!("export manifest: {e}"));
    let mut nonces = NonceReplayStore::new(16);
    let verified = verify_bootstrap_manifest_json(
        man_json.as_bytes(),
        &tr_solo,
        &bins,
        3,
        1,
        &mut nonces,
        NOW_NS,
    )
    .unwrap_or_else(|e| panic!("verify manifest: {e}"));
    assert_eq!(verified.generation, 3);

    // Replay nonce fails closed.
    assert!(
        verify_bootstrap_manifest_json(
            man_json.as_bytes(),
            &tr_solo,
            &bins,
            3,
            1,
            &mut nonces,
            NOW_NS,
        )
        .is_err()
    );

    // Quorum-2 manifest + eval bundle.
    let tr_q2 = make_trust_root(2, 2, &[("k1", &sk1), ("k2", &sk2)], &[]);
    let q2_man = export_bootstrap_manifest_json(
        &sample_manifest(4, 2, "man-q2-1"),
        &tr_q2,
        &[("k1", &sk1), ("k2", &sk2)],
    )
    .unwrap_or_else(|e| panic!("export q2 manifest: {e}"));
    let mut q2_nonces = NonceReplayStore::new(16);
    assert!(
        verify_bootstrap_manifest_json(
            q2_man.as_bytes(),
            &tr_q2,
            &bins,
            4,
            2,
            &mut q2_nonces,
            NOW_NS,
        )
        .is_ok()
    );

    let man_sha = "ff".repeat(32);
    let eval_json = export_bootstrap_eval_bundle_json(
        &sample_eval(4, &man_sha, "eval-q2-1"),
        &tr_q2,
        &[("k1", &sk1), ("k2", &sk2)],
    )
    .unwrap_or_else(|e| panic!("export eval: {e}"));
    let ev = verify_bootstrap_eval_bundle_json(
        eval_json.as_bytes(),
        &tr_q2,
        &man_sha,
        4,
        2,
        &mut q2_nonces,
        NOW_NS,
    )
    .unwrap_or_else(|e| panic!("verify eval: {e}"));
    assert!(ev.walkthrough_required);
    assert!(
        verify_bootstrap_eval_bundle_json(
            eval_json.as_bytes(),
            &tr_q2,
            &man_sha,
            4,
            2,
            &mut q2_nonces,
            NOW_NS,
        )
        .is_err()
    );
}

#[test]
fn rejects_revoked_rollback_attacker_trust_root_and_mismatched_binaries() {
    let sk1 = SigningKey::from_bytes(&[3u8; 32]);
    let sk_attacker = SigningKey::from_bytes(&[9u8; 32]);
    let tr = make_trust_root(2, 1, &[("k1", &sk1)], &[]);
    let bins = sample_bins();

    let man_json =
        export_bootstrap_manifest_json(&sample_manifest(5, 2, "man-sec-1"), &tr, &[("k1", &sk1)])
            .unwrap_or_else(|e| panic!("export: {e}"));
    let mut nonces = NonceReplayStore::new(16);

    // Revoked signer rejected.
    let tr_revoked = make_trust_root(2, 1, &[("k1", &sk1)], &["k1"]);
    assert!(matches!(
        verify_bootstrap_manifest_json(
            man_json.as_bytes(),
            &tr_revoked,
            &bins,
            5,
            2,
            &mut nonces,
            NOW_NS,
        ),
        Err(SupplyChainError::RevokedSigner(_))
    ));

    // min_generation rollback rejected.
    assert!(
        verify_bootstrap_manifest_json(man_json.as_bytes(), &tr, &bins, 6, 2, &mut nonces, NOW_NS,)
            .is_err()
    );

    // last_seen_trust_root_version rollback rejected.
    assert!(
        verify_bootstrap_manifest_json(man_json.as_bytes(), &tr, &bins, 5, 3, &mut nonces, NOW_NS,)
            .is_err()
    );

    // Digest mismatch, size mismatch, missing, and unknown binary rejected.
    let mut bad_digest = bins.clone();
    bad_digest[0].sha256_hex = "00".repeat(32);
    assert!(
        verify_bootstrap_manifest_json(
            man_json.as_bytes(),
            &tr,
            &bad_digest,
            5,
            2,
            &mut nonces,
            NOW_NS,
        )
        .is_err()
    );

    let mut bad_size = bins.clone();
    bad_size[0].size_bytes = 9999;
    assert!(
        verify_bootstrap_manifest_json(
            man_json.as_bytes(),
            &tr,
            &bad_size,
            5,
            2,
            &mut nonces,
            NOW_NS,
        )
        .is_err()
    );

    assert!(
        verify_bootstrap_manifest_json(
            man_json.as_bytes(),
            &tr,
            &bins[..2],
            5,
            2,
            &mut nonces,
            NOW_NS,
        )
        .is_err()
    );

    let mut bad_name = bins.clone();
    bad_name[0].name = "evil-bin".to_owned();
    assert!(
        verify_bootstrap_manifest_json(
            man_json.as_bytes(),
            &tr,
            &bad_name,
            5,
            2,
            &mut nonces,
            NOW_NS,
        )
        .is_err()
    );

    // Attacker swaps embedded trust_root with their own self-signed key.
    let tr_attacker = make_trust_root(2, 1, &[("k1", &sk_attacker)], &[]);
    let forged = export_bootstrap_manifest_json(
        &sample_manifest(5, 2, "man-forged-1"),
        &tr_attacker,
        &[("k1", &sk_attacker)],
    )
    .unwrap_or_else(|e| panic!("forged export: {e}"));
    assert!(
        verify_bootstrap_manifest_json(forged.as_bytes(), &tr, &bins, 5, 2, &mut nonces, NOW_NS,)
            .is_err()
    );
}

#[test]
fn rejects_sshsig_secrets_and_bidi_characters() {
    let sk = SigningKey::from_bytes(&[4u8; 32]);
    let tr = make_trust_root(1, 1, &[("k1", &sk)], &[]);
    let bins = sample_bins();

    // Secret in rustc_version rejected.
    let mut secret_man = sample_manifest(1, 1, "man-secret-1");
    secret_man.rustc_version = "token=ghp_0123456789abcdefghijklmnopqrstuvwxyz".to_owned();
    assert!(export_bootstrap_manifest_json(&secret_man, &tr, &[("k1", &sk)]).is_err());

    // BiDi override in target_triple rejected.
    let mut bidi_man = sample_manifest(1, 1, "man-bidi-1");
    bidi_man.target_triple = "aarch64\u{202E}-darwin".to_owned();
    assert!(export_bootstrap_manifest_json(&bidi_man, &tr, &[("k1", &sk)]).is_err());

    // SSHSIG key id and signature rejected.
    assert!(
        export_bootstrap_manifest_json(
            &sample_manifest(1, 1, "man-ssh-1"),
            &make_trust_root(1, 1, &[("ssh-k1", &sk)], &[]),
            &[("ssh-k1", &sk)],
        )
        .is_err()
    );

    let valid_json =
        export_bootstrap_manifest_json(&sample_manifest(1, 1, "man-ssh-2"), &tr, &[("k1", &sk)])
            .unwrap_or_else(|e| panic!("export: {e}"));
    let mut bundle: OfflineProofBundle =
        serde_json::from_str(&valid_json).unwrap_or_else(|e| panic!("parse bundle: {e}"));
    bundle.envelope.signatures[0].sig = "-----BEGIN SSH SIGNATURE-----\nabc".to_owned();
    let tampered = serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("ser: {e}"));
    let mut nonces = NonceReplayStore::new(16);
    assert!(
        verify_bootstrap_manifest_json(&tampered, &tr, &bins, 1, 1, &mut nonces, NOW_NS,).is_err()
    );

    let _unused: BTreeSet<String> = BTreeSet::new();
}
