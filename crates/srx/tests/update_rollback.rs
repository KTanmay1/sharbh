//! Tier 1 integration tests for `ADR-0043` Waves A + B updater trust, `N-1` rollback slot,
//! transient `Boot Watchdog`, `0600` custody, and five-table security rollback replay.

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_kernel::{AuditCategory, AuditOutboxEntry, BreakerConfig, OutboxSeq};
use srx_policy::{
    HubSnapshotSigningKeys, ReleaseVerifyMode, ReleaseVerifyOptions,
    build_signed_release_trust_bundle, release_artifact_class, sign_dsse_envelope,
    verify_release_trust_bundle,
};
use srx_proto::{
    HUB_DSSE_ROOT_PAYLOAD_TYPE, HubTargetDigest, PluginRevocationTargetKind,
    RELEASE_TARGET_METADATA_SCHEMA_VERSION, ReleaseTargetMetadata, TufClientState,
    TufRevocationMetadata, TufRoleDelegation, TufRootMetadata,
};
use srx_store::{
    AuditStore, ConsumedReceiptRecord, KERNEL_SCHEMA_VERSION, KernelStore, OrgPolicyStateRow,
    PluginRevocationRecord, PluginTapRecord, migration_backup_path_for,
    rollback_kernel_db_with_security_replay, security_rollback_journal_path,
    write_security_rollback_journal,
};
use srx_sys::{
    UPDATE_STATE_SCHEMA_VERSION, UpdatePhase, UpdateState, load_update_state, save_update_state,
    system_utc_secs, update_state_path,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const ALLOWED_DOWNLOAD_PREFIX: &str = "https://github.com/Tantrh/sharbh/releases/download/";

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "srx-update-rb-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

fn hex_pk(key: &SigningKey) -> String {
    let mut out = String::with_capacity(64);
    for b in key.verifying_key().to_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", not(target_env = "musl")))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
}

struct TestKeys {
    r1: SigningKey,
    r2: SigningKey,
    r3: SigningKey,
    ts: SigningKey,
    sn: SigningKey,
    rv: SigningKey,
    tg: SigningKey,
}

impl TestKeys {
    fn from_offset(off: u8) -> Self {
        Self {
            r1: SigningKey::from_bytes(&[10 + off; 32]),
            r2: SigningKey::from_bytes(&[20 + off; 32]),
            r3: SigningKey::from_bytes(&[30 + off; 32]),
            ts: SigningKey::from_bytes(&[40 + off; 32]),
            sn: SigningKey::from_bytes(&[50 + off; 32]),
            rv: SigningKey::from_bytes(&[60 + off; 32]),
            tg: SigningKey::from_bytes(&[70 + off; 32]),
        }
    }

    fn root(&self, version: u64, expires_utc_secs: i64) -> TufRootMetadata {
        let mut keys = BTreeMap::new();
        keys.insert(format!("r1-v{version}"), hex_pk(&self.r1));
        keys.insert(format!("r2-v{version}"), hex_pk(&self.r2));
        keys.insert(format!("r3-v{version}"), hex_pk(&self.r3));
        keys.insert("ts".to_owned(), hex_pk(&self.ts));
        keys.insert("sn".to_owned(), hex_pk(&self.sn));
        keys.insert("rv".to_owned(), hex_pk(&self.rv));
        keys.insert("tg".to_owned(), hex_pk(&self.tg));
        let mut targets = BTreeMap::new();
        targets.insert(
            release_artifact_class(),
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["tg".to_owned()],
            },
        );
        TufRootMetadata {
            schema_version: 1,
            version,
            expires_utc_secs,
            keys,
            root: TufRoleDelegation {
                threshold: 2,
                key_ids: vec![
                    format!("r1-v{version}"),
                    format!("r2-v{version}"),
                    format!("r3-v{version}"),
                ],
            },
            timestamp: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["ts".to_owned()],
            },
            snapshot: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["sn".to_owned()],
            },
            revocation: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["rv".to_owned()],
            },
            targets,
        }
    }
}

#[test]
fn release_trust_bundle_threshold_root_chain_and_freshness_checks() {
    let now = system_utc_secs();
    let k1 = TestKeys::from_offset(1);
    let k2 = TestKeys::from_offset(2);
    let k3 = TestKeys::from_offset(3);
    let r1 = k1.root(1, now + 30 * 24 * 3600);
    let r2 = k2.root(2, now + 30 * 24 * 3600);
    let r3 = k3.root(3, now + 30 * 24 * 3600);

    let target = current_target_triple();
    let mut release_targets = BTreeMap::new();
    release_targets.insert(
        format!("os_release/stable-{target}-9.9.9"),
        HubTargetDigest {
            sha256: "a".repeat(64),
            byte_size: 123,
            license_spdx: "Apache-2.0".to_owned(),
            release: Some(ReleaseTargetMetadata {
                schema_version: RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                channel: "stable".to_owned(),
                semver: "9.9.9".to_owned(),
                target: target.to_owned(),
                min_allowed_semver: Some("0.0.1".to_owned()),
                native_sig_kind: "linux_tuf_sigstore".to_owned(),
                allowed_ssh_key_sha256s: vec!["b".repeat(64)],
                rollout_cohorts: Vec::new(),
            }),
        },
    );
    let revocation = TufRevocationMetadata {
        epoch: 3,
        expires_utc_secs: now + 30 * 24 * 3600,
        revoked_key_ids: Vec::new(),
        revoked_manifest_sha256s: Vec::new(),
    };

    // 1. Single-signature root rejected when threshold is 2.
    let mut tg_single = BTreeMap::new();
    tg_single.insert(release_artifact_class(), vec![("tg", &k1.tg)]);
    let single_keys = HubSnapshotSigningKeys {
        root: vec![("r1-v1", &k1.r1)],
        timestamp: vec![("ts", &k1.ts)],
        snapshot: vec![("sn", &k1.sn)],
        revocation: vec![("rv", &k1.rv)],
        targets: tg_single,
    };
    let bad_bundle = build_signed_release_trust_bundle(
        &r1,
        Vec::new(),
        &revocation,
        release_targets.clone(),
        now,
        now + 3600,
        now + 7 * 24 * 3600,
        now + 30 * 24 * 3600,
        2,
        2,
        2,
        &single_keys,
    )
    .unwrap_or_else(|e| panic!("build bad bundle: {e}"));
    let bad_bytes = serde_json::to_vec(&bad_bundle).unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(
        verify_release_trust_bundle(
            &bad_bytes,
            &r1,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions::default(),
        )
        .is_err()
    );

    // 2. Sequential root_chain v1 -> v2 -> v3 accepted.
    let r2_bytes = serde_json::to_vec(&r2).unwrap_or_else(|e| panic!("ser r2: {e}"));
    let r3_bytes = serde_json::to_vec(&r3).unwrap_or_else(|e| panic!("ser r3: {e}"));
    let rot_1_2 = sign_dsse_envelope(
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &r2_bytes,
        &[
            ("r1-v1", &k1.r1),
            ("r2-v1", &k1.r2),
            ("r1-v2", &k2.r1),
            ("r2-v2", &k2.r2),
        ],
    )
    .unwrap_or_else(|e| panic!("sign 1->2: {e}"));
    let rot_2_3 = sign_dsse_envelope(
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &r3_bytes,
        &[
            ("r1-v2", &k2.r1),
            ("r2-v2", &k2.r2),
            ("r1-v3", &k3.r1),
            ("r2-v3", &k3.r2),
        ],
    )
    .unwrap_or_else(|e| panic!("sign 2->3: {e}"));
    let mut tg3 = BTreeMap::new();
    tg3.insert(release_artifact_class(), vec![("tg", &k3.tg)]);
    let k3_signers = HubSnapshotSigningKeys {
        root: vec![("r1-v3", &k3.r1), ("r2-v3", &k3.r2)],
        timestamp: vec![("ts", &k3.ts)],
        snapshot: vec![("sn", &k3.sn)],
        revocation: vec![("rv", &k3.rv)],
        targets: tg3,
    };
    let chain_bundle = build_signed_release_trust_bundle(
        &r3,
        vec![rot_1_2, rot_2_3.clone()],
        &revocation,
        release_targets.clone(),
        now,
        now + 3600,
        now + 7 * 24 * 3600,
        now + 30 * 24 * 3600,
        2,
        2,
        2,
        &k3_signers,
    )
    .unwrap_or_else(|e| panic!("build chain: {e}"));
    let chain_bytes = serde_json::to_vec(&chain_bundle).unwrap_or_else(|e| panic!("ser: {e}"));
    let ok = verify_release_trust_bundle(
        &chain_bytes,
        &r1,
        None,
        &TufClientState::default(),
        now,
        ReleaseVerifyOptions::default(),
    )
    .unwrap_or_else(|e| panic!("expected v1->v2->v3 chain accept: {e}"));
    assert_eq!(ok.active_root.version, 3);

    // 3. Skipped v1 -> v3 rejected.
    let mut tg3b = BTreeMap::new();
    tg3b.insert(release_artifact_class(), vec![("tg", &k3.tg)]);
    let k3_signers_b = HubSnapshotSigningKeys {
        root: vec![("r1-v3", &k3.r1), ("r2-v3", &k3.r2)],
        timestamp: vec![("ts", &k3.ts)],
        snapshot: vec![("sn", &k3.sn)],
        revocation: vec![("rv", &k3.rv)],
        targets: tg3b,
    };
    let skip_bundle = build_signed_release_trust_bundle(
        &r3,
        vec![rot_2_3],
        &revocation,
        release_targets.clone(),
        now,
        now + 3600,
        now + 7 * 24 * 3600,
        now + 30 * 24 * 3600,
        2,
        2,
        2,
        &k3_signers_b,
    )
    .unwrap_or_else(|e| panic!("build skip: {e}"));
    let skip_bytes = serde_json::to_vec(&skip_bundle).unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(
        verify_release_trust_bundle(
            &skip_bytes,
            &r1,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions::default(),
        )
        .is_err()
    );

    // 4. Expired online timestamp rejected; stale offline warns and succeeds when monotonic.
    let mut tg1 = BTreeMap::new();
    tg1.insert(release_artifact_class(), vec![("tg", &k1.tg)]);
    let k1_signers = HubSnapshotSigningKeys {
        root: vec![("r1-v1", &k1.r1), ("r2-v1", &k1.r2)],
        timestamp: vec![("ts", &k1.ts)],
        snapshot: vec![("sn", &k1.sn)],
        revocation: vec![("rv", &k1.rv)],
        targets: tg1,
    };
    let stale_bundle = build_signed_release_trust_bundle(
        &r1,
        Vec::new(),
        &revocation,
        release_targets,
        now - 10_000,
        now - 3_600,
        now + 7 * 24 * 3600,
        now + 30 * 24 * 3600,
        2,
        2,
        2,
        &k1_signers,
    )
    .unwrap_or_else(|e| panic!("build stale: {e}"));
    let stale_bytes = serde_json::to_vec(&stale_bundle).unwrap_or_else(|e| panic!("ser: {e}"));
    assert!(
        verify_release_trust_bundle(
            &stale_bytes,
            &r1,
            None,
            &TufClientState::default(),
            now,
            ReleaseVerifyOptions {
                mode: ReleaseVerifyMode::Online,
                ..ReleaseVerifyOptions::default()
            },
        )
        .is_err()
    );
    let offline_ok = verify_release_trust_bundle(
        &stale_bytes,
        &r1,
        None,
        &TufClientState::default(),
        now,
        ReleaseVerifyOptions {
            mode: ReleaseVerifyMode::OfflineFromDir,
            ..ReleaseVerifyOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("offline stale should warn and succeed: {e}"));
    assert!(!offline_ok.warnings.is_empty());

    // 5. Monotonic epoch rollback rejected.
    let newer_state = TufClientState {
        root_version: 1,
        timestamp_version: 2,
        snapshot_version: 2,
        revocation_epoch: 9,
        targets_versions: BTreeMap::new(),
    };
    assert!(
        verify_release_trust_bundle(
            &stale_bytes,
            &r1,
            None,
            &newer_state,
            now,
            ReleaseVerifyOptions {
                mode: ReleaseVerifyMode::OfflineFromDir,
                ..ReleaseVerifyOptions::default()
            },
        )
        .is_err()
    );
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn write_signed_release_dir(
    rel_dir: &Path,
    version: &str,
    keys: &TestKeys,
    root: &TufRootMetadata,
    ssh_key: &Path,
    ssh_pub_sha256: &str,
    tuf_ver: u64,
    tamper_bundle_sha: bool,
) {
    use std::os::unix::fs::PermissionsExt;

    let stage = rel_dir.join(format!("stage-{version}"));
    fs::create_dir_all(stage.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
    fs::create_dir_all(stage.join("libexec/sharbh"))
        .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
    let srx_bin = stage.join("bin/srx");
    let srxd_bin = stage.join("libexec/sharbh/srxd");
    fs::write(&srx_bin, format!("#!/bin/sh\necho 'srx {version}'\n"))
        .unwrap_or_else(|e| panic!("write srx: {e}"));
    fs::write(&srxd_bin, format!("#!/bin/sh\necho 'srxd {version}'\n"))
        .unwrap_or_else(|e| panic!("write srxd: {e}"));
    fs::set_permissions(&srx_bin, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod srx: {e}"));
    fs::set_permissions(&srxd_bin, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod srxd: {e}"));

    let target = current_target_triple();
    let archive_name = format!("sharbh-cli-v{version}-{target}.tar.gz");
    let archive_path = rel_dir.join(&archive_name);
    let tar = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(&stage)
        .args(["bin", "libexec"])
        .status()
        .unwrap_or_else(|e| panic!("tar: {e}"));
    assert!(tar.success());
    let _ = fs::remove_dir_all(&stage);

    let archive_bytes = fs::read(&archive_path).unwrap_or_else(|e| panic!("read arch: {e}"));
    let archive_sha = sha256_hex(&archive_bytes);
    let feed_name = "channel-stable.json";
    let feed_body = format!(
        "{{\"schema_version\":1,\"version\":\"{version}\",\"tag\":\"v{version}\",\"channel\":\"stable\",\"published_at\":\"2026-12-30\",\"artifacts\":[{{\"os\":\"macOS\",\"arch\":\"aarch64\",\"kind\":\"cli-archive\",\"target\":\"{target}\",\"filename\":\"{archive_name}\",\"bytes\":{},\"sha256\":\"{archive_sha}\",\"url\":\"{ALLOWED_DOWNLOAD_PREFIX}v{version}/{archive_name}\"}}]}}\n",
        archive_bytes.len()
    );
    fs::write(rel_dir.join(feed_name), &feed_body).unwrap_or_else(|e| panic!("write feed: {e}"));
    let feed_sha = sha256_hex(feed_body.as_bytes());
    let sums_body = format!("{archive_sha}  {archive_name}\n{feed_sha}  {feed_name}\n");
    let sums_path = rel_dir.join("SHA256SUMS");
    fs::write(&sums_path, &sums_body).unwrap_or_else(|e| panic!("write sums: {e}"));
    let _ = fs::remove_file(rel_dir.join("SHA256SUMS.sig"));
    let sign = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(ssh_key)
        .args(["-n", "file"])
        .arg(&sums_path)
        .status()
        .unwrap_or_else(|e| panic!("ssh-keygen sign: {e}"));
    assert!(sign.success());

    let now = system_utc_secs();
    let bundle_sha = if tamper_bundle_sha {
        "f".repeat(64)
    } else {
        archive_sha
    };
    let mut release_targets = BTreeMap::new();
    release_targets.insert(
        format!("os_release/stable-{target}-{version}"),
        HubTargetDigest {
            sha256: bundle_sha,
            byte_size: archive_bytes.len() as u64,
            license_spdx: "Apache-2.0".to_owned(),
            release: Some(ReleaseTargetMetadata {
                schema_version: RELEASE_TARGET_METADATA_SCHEMA_VERSION,
                channel: "stable".to_owned(),
                semver: version.to_owned(),
                target: target.to_owned(),
                min_allowed_semver: Some("0.0.1".to_owned()),
                native_sig_kind: "linux_tuf_sigstore".to_owned(),
                allowed_ssh_key_sha256s: vec![ssh_pub_sha256.to_owned()],
                rollout_cohorts: Vec::new(),
            }),
        },
    );
    let mut tg = BTreeMap::new();
    tg.insert(release_artifact_class(), vec![("tg", &keys.tg)]);
    let signers = HubSnapshotSigningKeys {
        root: vec![("r1-v1", &keys.r1), ("r2-v1", &keys.r2)],
        timestamp: vec![("ts", &keys.ts)],
        snapshot: vec![("sn", &keys.sn)],
        revocation: vec![("rv", &keys.rv)],
        targets: tg,
    };
    let rev = TufRevocationMetadata {
        epoch: tuf_ver,
        expires_utc_secs: now + 30 * 24 * 3600,
        revoked_key_ids: Vec::new(),
        revoked_manifest_sha256s: Vec::new(),
    };
    let bundle = build_signed_release_trust_bundle(
        root,
        Vec::new(),
        &rev,
        release_targets,
        now,
        now + 24 * 3600,
        now + 7 * 24 * 3600,
        now + 30 * 24 * 3600,
        tuf_ver,
        tuf_ver,
        tuf_ver,
        &signers,
    )
    .unwrap_or_else(|e| panic!("build bundle: {e}"));
    fs::write(
        rel_dir.join("ReleaseTrustBundle.json"),
        serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("ser bundle: {e}")),
    )
    .unwrap_or_else(|e| panic!("write bundle: {e}"));
}

#[cfg(unix)]
#[test]
fn guarded_prev_promotion_cross_envelope_reject_and_manual_rollback() {
    use std::os::unix::fs::PermissionsExt;

    let srx_exe = env!("CARGO_BIN_EXE_srx");
    let dir = tmp_dir("cli-slot");
    let prefix = dir.join("prefix");
    let state_dir = dir.join("state");
    let rel1 = dir.join("rel1");
    let rel2 = dir.join("rel2");
    let rel_bad = dir.join("rel-bad");
    for p in [
        prefix.join("bin"),
        prefix.join("libexec/sharbh"),
        state_dir.clone(),
        rel1.clone(),
        rel2.clone(),
        rel_bad.clone(),
    ] {
        fs::create_dir_all(&p).unwrap_or_else(|e| panic!("mkdir {}: {e}", p.display()));
    }
    fs::write(prefix.join("bin/srx"), b"#!/bin/sh\necho 'srx orig'\n")
        .unwrap_or_else(|e| panic!("write orig srx: {e}"));
    fs::write(
        prefix.join("libexec/sharbh/srxd"),
        b"#!/bin/sh\necho 'srxd orig'\n",
    )
    .unwrap_or_else(|e| panic!("write orig srxd: {e}"));

    let ssh_key = dir.join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&ssh_key)
            .status()
            .unwrap_or_else(|e| panic!("keygen: {e}"))
            .success()
    );
    let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
        .unwrap_or_else(|e| panic!("read pub: {e}"))
        .trim()
        .to_owned();
    let signers_path = dir.join("allowed_signers");
    fs::write(
        &signers_path,
        format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n"),
    )
    .unwrap_or_else(|e| panic!("write signers: {e}"));

    let b64_part = pub_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("bad pub line"));
    let blob = srx_policy::decode_base64_bounded(b64_part, 256)
        .unwrap_or_else(|e| panic!("decode pub blob: {e}"));
    let raw_pk = &blob[blob.len() - 32..];
    let ssh_raw_sha = sha256_hex(raw_pk);

    let keys = TestKeys::from_offset(5);
    let root_path = dir.join("release-root.json");
    let root = keys.root(1, system_utc_secs() + 30 * 24 * 3600);
    fs::write(
        &root_path,
        serde_json::to_vec(&root).unwrap_or_else(|e| panic!("ser root: {e}")),
    )
    .unwrap_or_else(|e| panic!("write root: {e}"));

    // Cross-envelope SHA-256 mismatch must fail closed.
    write_signed_release_dir(
        &rel_bad,
        "9.9.0",
        &keys,
        &root,
        &ssh_key,
        &ssh_raw_sha,
        1,
        true,
    );
    let bad_out = Command::new(srx_exe)
        .args(["update", "--channel", "stable", "--from-dir"])
        .arg(&rel_bad)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .arg("--yes")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx bad: {e}"));
    assert!(!bad_out.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("cross-envelope SHA-256 mismatch"),
        "expected cross-envelope mismatch error, got: {bad_stderr}"
    );

    // First apply (9.9.1) promotes orig -> .prev and enters Trial.
    write_signed_release_dir(
        &rel1,
        "9.9.1",
        &keys,
        &root,
        &ssh_key,
        &ssh_raw_sha,
        1,
        false,
    );
    let ok1 = Command::new(srx_exe)
        .args(["update", "--channel", "stable", "--from-dir"])
        .arg(&rel1)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .arg("--yes")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx 1: {e}"));
    assert!(
        ok1.status.success(),
        "apply 9.9.1 failed: {}",
        String::from_utf8_lossy(&ok1.stderr)
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_default()
            .contains("9.9.1")
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx.prev"))
            .unwrap_or_default()
            .contains("orig")
    );
    let mode = fs::symlink_metadata(update_state_path(&prefix))
        .unwrap_or_else(|e| panic!("stat state: {e}"))
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // Second apply (9.9.2) over uncommitted Trial MUST keep .prev pinned to orig!
    write_signed_release_dir(
        &rel2,
        "9.9.2",
        &keys,
        &root,
        &ssh_key,
        &ssh_raw_sha,
        2,
        false,
    );
    let ok2 = Command::new(srx_exe)
        .args(["update", "--channel", "stable", "--from-dir"])
        .arg(&rel2)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .arg("--yes")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx 2: {e}"));
    assert!(
        ok2.status.success(),
        "apply 9.9.2 failed: {}",
        String::from_utf8_lossy(&ok2.stderr)
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_default()
            .contains("9.9.2")
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx.prev"))
            .unwrap_or_default()
            .contains("orig"),
        "hotfix over uncommitted Trial must keep .prev pinned to original N-1"
    );

    // Manual rollback restores orig.
    let rb = Command::new(srx_exe)
        .args(["update", "rollback", "--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .arg("--force-below-floor")
        .output()
        .unwrap_or_else(|e| panic!("spawn rollback: {e}"));
    assert!(
        rb.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rb.stderr)
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_default()
            .contains("orig")
    );
    let st = load_update_state(&prefix)
        .unwrap_or_else(|e| panic!("load state: {e}"))
        .unwrap_or_else(|| panic!("expected Some(state)"));
    assert_eq!(st.phase, UpdatePhase::RolledBack);

    // Read-only srx --version must not bump boot_attempts.
    let mut trial = st;
    trial.phase = UpdatePhase::Trial;
    trial.boot_attempts = 0;
    trial.boot_healthy = false;
    save_update_state(&prefix, &trial).unwrap_or_else(|e| panic!("save trial: {e}"));
    let ver_out = Command::new(srx_exe)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("srx --version: {e}"));
    assert!(ver_out.status.success());
    let after_ver = load_update_state(&prefix)
        .unwrap_or_else(|e| panic!("reload: {e}"))
        .unwrap_or_else(|| panic!("missing state"));
    assert_eq!(after_ver.boot_attempts, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn boot_watchdog_rolls_back_after_three_crashes_and_skips_readonly_flags() {
    let srx_exe = PathBuf::from(env!("CARGO_BIN_EXE_srx"));
    let srxd_exe = srx_exe
        .parent()
        .map(|p| p.join("srxd"))
        .unwrap_or_else(|| PathBuf::from("srxd"));
    if !srxd_exe.is_file() {
        eprintln!(
            "skipping srxd spawn test (srxd binary not built at {})",
            srxd_exe.display()
        );
        return;
    }

    let dir = tmp_dir("watchdog");
    let prefix = dir.join("prefix");
    let state_dir = dir.join("state");
    for p in [
        prefix.join("bin"),
        prefix.join("libexec/sharbh"),
        prefix.join("libexec/sharbh.prev"),
        state_dir.clone(),
    ] {
        fs::create_dir_all(&p).unwrap_or_else(|e| panic!("mkdir {}: {e}", p.display()));
    }
    fs::write(prefix.join("bin/srx"), b"new-srx").unwrap_or_else(|e| panic!("write: {e}"));
    fs::write(prefix.join("bin/srx.prev"), b"old-srx").unwrap_or_else(|e| panic!("write: {e}"));
    fs::write(prefix.join("libexec/sharbh/srxd"), b"new-srxd")
        .unwrap_or_else(|e| panic!("write: {e}"));
    fs::write(prefix.join("libexec/sharbh.prev/srxd"), b"old-srxd")
        .unwrap_or_else(|e| panic!("write: {e}"));

    let state = UpdateState {
        schema_version: UPDATE_STATE_SCHEMA_VERSION,
        phase: UpdatePhase::Trial,
        active_version: "0.2.1".to_owned(),
        previous_version: Some("0.2.0".to_owned()),
        active_schema_version: KERNEL_SCHEMA_VERSION,
        previous_schema_version: KERNEL_SCHEMA_VERSION,
        boot_attempts: 0,
        first_trial_start_utc_secs: 0,
        boot_healthy: false,
        last_backup_path: None,
        last_rollback_reason: None,
        pending_audit_receipt: None,
        last_verified_utc_secs: system_utc_secs(),
        min_allowed_semver: Some("0.2.0".to_owned()),
        active_root_json: None,
        tuf_root_version: 1,
        tuf_timestamp_version: 1,
        tuf_snapshot_version: 1,
        tuf_revocation_epoch: 1,
        tuf_targets_version: 1,
        replaced_files: vec!["bin/srx".to_owned(), "libexec/sharbh".to_owned()],
        cohort_seed: None,
    };
    save_update_state(&prefix, &state).unwrap_or_else(|e| panic!("save state: {e}"));

    for args in [vec!["--version"], vec!["--help"]] {
        let out = Command::new(&srxd_exe)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("spawn srxd flag: {e}"));
        assert!(out.status.success());
    }
    let once = Command::new(&srxd_exe)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--install-prefix"])
        .arg(&prefix)
        .arg("--once-ready-print")
        .output()
        .unwrap_or_else(|e| panic!("spawn srxd once: {e}"));
    assert!(once.status.success());
    assert_eq!(
        load_update_state(&prefix)
            .unwrap_or_else(|e| panic!("load: {e}"))
            .unwrap_or_else(|| panic!("missing state"))
            .boot_attempts,
        0
    );

    let mut almost = state;
    almost.boot_attempts = 2;
    almost.first_trial_start_utc_secs = system_utc_secs();
    save_update_state(&prefix, &almost).unwrap_or_else(|e| panic!("save 2: {e}"));
    let third = Command::new(&srxd_exe)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--install-prefix"])
        .arg(&prefix)
        .output()
        .unwrap_or_else(|e| panic!("spawn srxd 3rd: {e}"));
    assert!(!third.status.success());
    assert_eq!(
        fs::read(prefix.join("bin/srx")).ok(),
        Some(b"old-srx".to_vec())
    );
    assert_eq!(
        fs::read(prefix.join("libexec/sharbh/srxd")).ok(),
        Some(b"old-srxd".to_vec())
    );
    let final_st = load_update_state(&prefix)
        .unwrap_or_else(|e| panic!("load final: {e}"))
        .unwrap_or_else(|| panic!("missing final state"));
    assert_eq!(final_st.phase, UpdatePhase::RolledBack);
    assert_eq!(final_st.active_version, "0.2.0");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn five_non_rewindable_tables_survive_rollback_and_journal_enforces_0600() {
    let dir = tmp_dir("db-replay");
    let dir = fs::canonicalize(&dir).unwrap_or_else(|e| panic!("canonicalize: {e}"));
    let db_path = dir.join("srx-kernel.db");
    let audit_path = dir.join("srx-audit.db");
    let bak_path = migration_backup_path_for(&db_path, KERNEL_SCHEMA_VERSION);

    {
        let audit = AuditStore::open(&audit_path, BreakerConfig::default())
            .unwrap_or_else(|e| panic!("open audit: {e}"));
        audit
            .append_event_with_ext(
                &AuditOutboxEntry {
                    outbox_seq: OutboxSeq(1),
                    event_id: uuid::Uuid::now_v7(),
                    category: AuditCategory::CheckpointEvent,
                    actor: "test".to_owned(),
                    payload_jcs: r#"{"event":"baseline"}"#.to_owned(),
                    created_ns: 1_000,
                },
                "{}",
            )
            .unwrap_or_else(|e| panic!("append audit: {e}"));
    }
    let audit_bytes_before = fs::read(&audit_path).unwrap_or_else(|e| panic!("read audit: {e}"));

    drop(KernelStore::open_at(&db_path, 1_000).unwrap_or_else(|e| panic!("open kernel: {e}")));
    fs::copy(&db_path, &bak_path).unwrap_or_else(|e| panic!("copy bak: {e}"));
    srx_sys::harden_regular_file_mode_0600(&bak_path, "test backup")
        .unwrap_or_else(|e| panic!("chmod bak: {e}"));

    let store = KernelStore::open_at(&db_path, 2_000).unwrap_or_else(|e| panic!("reopen: {e}"));
    store
        .upsert_plugin_revocation(
            &PluginRevocationRecord {
                target_kind: PluginRevocationTargetKind::BundleDigest,
                target_value: "a".repeat(64),
                epoch: 7,
                reason: "compromised".to_owned(),
                tap_id: "hub".to_owned(),
                revoked_at_ns: 2_000,
                expires_ns: None,
            },
            "test",
            2_000,
        )
        .unwrap_or_else(|e| panic!("revocation: {e}"));
    store
        .upsert_plugin_tap(&PluginTapRecord {
            tap_id: "hub".to_owned(),
            root_version: 3,
            snapshot_version: 9,
            timestamp_version: 12,
            crl_epoch: 7,
            last_verified_ns: 2_500,
            crl_expires_ns: 9_999,
            trust_root_sha256: "b".repeat(64),
        })
        .unwrap_or_else(|e| panic!("tap: {e}"));
    store
        .consume_export_receipt(&ConsumedReceiptRecord {
            receipt_id: "rcpt-1".to_owned(),
            manifest_commitment_hex: "c".repeat(96),
            issuer_key_id: "org-1".to_owned(),
            consumed_unix_ns: 2_600,
        })
        .unwrap_or_else(|e| panic!("receipt: {e}"));
    store
        .upsert_org_policy_state(&OrgPolicyStateRow {
            org_scope: "acme".to_owned(),
            signer_set_epoch: 4,
            policy_epoch: 8,
            not_after_ns: 9_000,
            max_wall_ns: 5_000,
            elapsed_wall_ns: 100,
            freeze_active: true,
            freeze_epoch: 2,
            updated_ns: 2_700,
        })
        .unwrap_or_else(|e| panic!("org state: {e}"));
    let dev_id = [0x11u8; 16];
    store
        .upsert_paired_device_key(dev_id, [0x22u8; 32], None, 1, 1, 1_500)
        .unwrap_or_else(|e| panic!("pair: {e}"));
    let _ = store
        .revoke_paired_device_key(dev_id, 2_800)
        .unwrap_or_else(|e| panic!("revoke device: {e}"));

    let snap = store
        .snapshot_non_rewindable_security_rows()
        .unwrap_or_else(|e| panic!("snap: {e}"));
    let journal_path =
        write_security_rollback_journal(&dir, &snap).unwrap_or_else(|e| panic!("write jrn: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&journal_path)
            .unwrap_or_else(|e| panic!("stat jrn: {e}"))
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(KernelStore::open_at(&db_path, 3_000).is_err());
    srx_store::clear_security_rollback_journal(&dir).unwrap_or_else(|e| panic!("clear jrn: {e}"));
    drop(store);

    let _ = rollback_kernel_db_with_security_replay(&db_path, &bak_path, KERNEL_SCHEMA_VERSION, 99)
        .unwrap_or_else(|e| panic!("rollback db: {e}"));
    assert!(!security_rollback_journal_path(&dir).exists());

    let restored = KernelStore::open_at(&db_path, 4_000).unwrap_or_else(|e| panic!("reopen: {e}"));
    let post = restored
        .snapshot_non_rewindable_security_rows()
        .unwrap_or_else(|e| panic!("post snap: {e}"));
    assert_eq!(post.plugin_revocations.len(), 1);
    assert_eq!(post.plugin_taps.len(), 1);
    assert_eq!(post.consumed_receipts.len(), 1);
    assert_eq!(post.org_policy_state.len(), 1);
    assert!(post.org_policy_state[0].freeze_active);
    assert_eq!(post.revoked_paired_devices.len(), 1);
    assert!(post.revoked_paired_devices[0].revoked);

    let audit_bytes_after = fs::read(&audit_path).unwrap_or_else(|e| panic!("read audit: {e}"));
    assert_eq!(audit_bytes_before, audit_bytes_after);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sign_release_emits_verified_bundle_consumed_by_offline_update() {
    use std::os::unix::fs::PermissionsExt;

    let srx_exe = env!("CARGO_BIN_EXE_srx");
    let dir = tmp_dir("sign-release-e2e");
    let rel_dir = dir.join("dist");
    let prefix = dir.join("prefix");
    let state_dir = dir.join("state");
    let key_dir = dir.join("keys");
    let stage = dir.join("stage");
    for p in [
        rel_dir.clone(),
        prefix.join("bin"),
        prefix.join("libexec/sharbh"),
        state_dir.clone(),
        key_dir.clone(),
        stage.join("bin"),
        stage.join("libexec/sharbh"),
    ] {
        fs::create_dir_all(&p).unwrap_or_else(|e| panic!("mkdir {}: {e}", p.display()));
    }

    fs::write(prefix.join("bin/srx"), b"#!/bin/sh\necho 'srx orig'\n")
        .unwrap_or_else(|e| panic!("write orig srx: {e}"));
    fs::write(
        prefix.join("libexec/sharbh/srxd"),
        b"#!/bin/sh\necho 'srxd orig'\n",
    )
    .unwrap_or_else(|e| panic!("write orig srxd: {e}"));
    let new_srx = stage.join("bin/srx");
    let new_srxd = stage.join("libexec/sharbh/srxd");
    fs::write(&new_srx, b"#!/bin/sh\necho 'srx 9.9.5'\n")
        .unwrap_or_else(|e| panic!("write new srx: {e}"));
    fs::write(&new_srxd, b"#!/bin/sh\necho 'srxd 9.9.5'\n")
        .unwrap_or_else(|e| panic!("write new srxd: {e}"));
    fs::set_permissions(&new_srx, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod new srx: {e}"));
    fs::set_permissions(&new_srxd, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod new srxd: {e}"));

    let target = current_target_triple();
    let archive_name = format!("sharbh-cli-v9.9.5-{target}.tar.gz");
    let archive_path = rel_dir.join(&archive_name);
    assert!(
        Command::new("tar")
            .args(["-czf"])
            .arg(&archive_path)
            .args(["-C"])
            .arg(&stage)
            .args(["bin", "libexec"])
            .status()
            .unwrap_or_else(|e| panic!("tar: {e}"))
            .success()
    );
    let archive_bytes = fs::read(&archive_path).unwrap_or_else(|e| panic!("read arch: {e}"));
    let archive_sha = sha256_hex(&archive_bytes);
    let feed_name = "channel-stable.json";
    let feed_body = format!(
        "{{\"schema_version\":1,\"version\":\"9.9.5\",\"tag\":\"v9.9.5\",\"channel\":\"stable\",\"published_at\":\"2026-12-31\",\"artifacts\":[{{\"os\":\"macOS\",\"arch\":\"aarch64\",\"kind\":\"cli-archive\",\"target\":\"{target}\",\"filename\":\"{archive_name}\",\"bytes\":{},\"sha256\":\"{archive_sha}\",\"url\":\"{ALLOWED_DOWNLOAD_PREFIX}v9.9.5/{archive_name}\"}}]}}\n",
        archive_bytes.len()
    );
    fs::write(rel_dir.join(feed_name), &feed_body).unwrap_or_else(|e| panic!("write feed: {e}"));
    let feed_sha = sha256_hex(feed_body.as_bytes());
    let sums_path = rel_dir.join("SHA256SUMS");
    fs::write(
        &sums_path,
        format!("{archive_sha}  {archive_name}\n{feed_sha}  {feed_name}\n"),
    )
    .unwrap_or_else(|e| panic!("write sums: {e}"));

    let ssh_key = key_dir.join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&ssh_key)
            .status()
            .unwrap_or_else(|e| panic!("keygen: {e}"))
            .success()
    );
    let pub_line = fs::read_to_string(key_dir.join("id_ed25519.pub"))
        .unwrap_or_else(|e| panic!("read pub: {e}"))
        .trim()
        .to_owned();
    let signers_path = key_dir.join("allowed_signers");
    fs::write(
        &signers_path,
        format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n"),
    )
    .unwrap_or_else(|e| panic!("write signers: {e}"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&ssh_key)
            .args(["-n", "file"])
            .arg(&sums_path)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen sign: {e}"))
            .success()
    );

    let keys = TestKeys::from_offset(9);
    let root = keys.root(1, system_utc_secs() + 30 * 24 * 3600);
    let root_path = key_dir.join("release-root.json");
    fs::write(
        &root_path,
        serde_json::to_vec(&root).unwrap_or_else(|e| panic!("ser root: {e}")),
    )
    .unwrap_or_else(|e| panic!("write root: {e}"));
    let write_seed = |name: &str, sk: &SigningKey, as_hex: bool| -> PathBuf {
        let p = key_dir.join(name);
        if as_hex {
            let mut hex = String::with_capacity(64);
            for b in sk.to_bytes() {
                hex.push_str(&format!("{b:02x}"));
            }
            fs::write(&p, format!("{hex}\n")).unwrap_or_else(|e| panic!("write seed: {e}"));
        } else {
            fs::write(&p, sk.to_bytes()).unwrap_or_else(|e| panic!("write raw seed: {e}"));
        }
        p
    };
    let r1_p = write_seed("r1.seed", &keys.r1, true);
    let r2_p = write_seed("r2.seed", &keys.r2, false);
    let ts_p = write_seed("ts.seed", &keys.ts, true);
    let sn_p = write_seed("sn.seed", &keys.sn, false);
    let rv_p = write_seed("rv.seed", &keys.rv, true);
    let tg_p = write_seed("tg.seed", &keys.tg, false);

    let sign_out = Command::new(srx_exe)
        .args(["update", "sign-release", "--dist-dir"])
        .arg(&rel_dir)
        .args(["--root"])
        .arg(&root_path)
        .args(["--root-key", &format!("r1-v1={}", r1_p.display())])
        .args(["--root-key", &format!("r2-v1={}", r2_p.display())])
        .args(["--timestamp-key", &format!("ts={}", ts_p.display())])
        .args(["--snapshot-key", &format!("sn={}", sn_p.display())])
        .args(["--revocation-key", &format!("rv={}", rv_p.display())])
        .args(["--targets-key", &format!("tg={}", tg_p.display())])
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--native-sig-kind", "linux_tuf_sigstore"])
        .args(["--min-allowed-semver", "0.0.1"])
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx sign-release: {e}"));
    assert!(
        sign_out.status.success(),
        "sign-release failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let bundle_path = rel_dir.join("ReleaseTrustBundle.json");
    assert!(bundle_path.is_file());
    let mode = fs::symlink_metadata(&bundle_path)
        .unwrap_or_else(|e| panic!("stat bundle: {e}"))
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);

    let upd_out = Command::new(srx_exe)
        .args(["update", "--channel", "stable", "--from-dir"])
        .arg(&rel_dir)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .arg("--yes")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx update: {e}"));
    assert!(
        upd_out.status.success(),
        "offline update after sign-release failed: {}",
        String::from_utf8_lossy(&upd_out.stderr)
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_default()
            .contains("9.9.5")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_check_airgap_default_hints_from_dir_and_allow_egress() {
    let dir = tmp_dir("airgap-hint");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap_or_else(|e| panic!("mkdir home: {e}"));
    let out = Command::new(env!("CARGO_BIN_EXE_srx"))
        .args(["update", "--check", "--state-dir"])
        .arg(&dir)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("run srx update --check failed: {e}"));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("inv-update-3-airgap-requires-from-dir"),
        "expected air-gap denial; combined={combined}"
    );
    assert!(
        combined.contains("--from-dir") && combined.contains("--allow-update-egress"),
        "missing next-step hint; combined={combined}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn offline_delta_update_applies_ocpatch_bundle_and_rolls_back() {
    use srx_sandbox::{
        DeltaOp, OCPATCH_BUNDLE_SCHEMA_VERSION, OcpatchBinaryEntry, OcpatchBundleManifest,
        OcpatchCompression, OcpatchManifest, encode_ocpatch_v1, sha256_bytes,
        sign_ocpatch_manifest,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = tmp_dir("delta-e2e");
    let home = dir.join("home");
    let prefix = dir.join("prefix");
    let state_dir = dir.join("state");
    let rel_dir = dir.join("rel");
    fs::create_dir_all(&home).unwrap_or_else(|e| panic!("mkdir home: {e}"));
    fs::create_dir_all(prefix.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
    fs::create_dir_all(prefix.join("libexec/sharbh"))
        .unwrap_or_else(|e| panic!("mkdir libexec: {e}"));
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    fs::create_dir_all(&rel_dir).unwrap_or_else(|e| panic!("mkdir rel: {e}"));

    // Seed v1.0.0 installed binaries.
    let srx_v1 = b"#!/bin/sh\necho 'srx 1.0.0'\n".to_vec();
    let srxd_v1 = b"#!/bin/sh\necho 'srxd 1.0.0'\n".to_vec();
    fs::write(prefix.join("bin/srx"), &srx_v1).unwrap_or_else(|e| panic!("write srx v1: {e}"));
    fs::write(prefix.join("libexec/sharbh/srxd"), &srxd_v1)
        .unwrap_or_else(|e| panic!("write srxd v1: {e}"));
    fs::set_permissions(prefix.join("bin/srx"), fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod srx v1: {e}"));
    fs::set_permissions(
        prefix.join("libexec/sharbh/srxd"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap_or_else(|e| panic!("chmod srxd v1: {e}"));

    let keys = TestKeys::from_offset(42);
    let now = system_utc_secs();
    let root = keys.root(1, now + 365 * 24 * 3600);
    let root_path = dir.join("release-root.json");
    fs::write(
        &root_path,
        serde_json::to_vec(&root).unwrap_or_else(|e| panic!("ser root: {e}")),
    )
    .unwrap_or_else(|e| panic!("write root: {e}"));

    let ssh_key = dir.join("id_ed25519");
    let keygen = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&ssh_key)
        .status()
        .unwrap_or_else(|e| panic!("ssh-keygen: {e}"));
    assert!(keygen.success());
    let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
        .unwrap_or_else(|e| panic!("read pub: {e}"))
        .trim()
        .to_owned();
    let signers_path = dir.join("allowed_signers");
    fs::write(
        &signers_path,
        format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n"),
    )
    .unwrap_or_else(|e| panic!("write signers: {e}"));
    let b64_part = pub_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("bad pub line"));
    let blob = srx_policy::decode_base64_bounded(b64_part, 256)
        .unwrap_or_else(|e| panic!("decode pub blob: {e}"));
    let raw_pk = &blob[blob.len() - 32..];
    let ssh_pub_sha = sha256_hex(raw_pk);

    let new_ver = "9.8.0";
    write_signed_release_dir(
        &rel_dir,
        new_ver,
        &keys,
        &root,
        &ssh_key,
        &ssh_pub_sha,
        1,
        false,
    );

    // Build signed ocpatch-bundle.json (Identity for bin/srx, Zstd for libexec/sharbh/srxd).
    let encode_zstd_raw = |payload: &[u8]| {
        // Window_Descriptor 0x38 => windowLog 17 => 128 KiB window (RFC 8878).
        let mut out = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
        let hdr = 1u32 | ((payload.len() as u32) << 3);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(payload);
        out
    };
    let srx_v2 = format!("#!/bin/sh\necho 'srx {new_ver}'\n").into_bytes();
    let srxd_v2 = format!("#!/bin/sh\necho 'srxd {new_ver}'\n").into_bytes();
    let mk_delta =
        |rel: &str, patch_name: &str, base: &[u8], tgt: &[u8], compression: OcpatchCompression| {
            let raw_patch = encode_ocpatch_v1(&[DeltaOp::Insert(tgt.to_vec())])
                .unwrap_or_else(|e| panic!("encode delta: {e}"));
            let patch = match compression {
                OcpatchCompression::Identity => raw_patch,
                OcpatchCompression::Zstd => encode_zstd_raw(&raw_patch),
            };
            fs::write(rel_dir.join(patch_name), &patch)
                .unwrap_or_else(|e| panic!("write patch: {e}"));
            let mut manifest = OcpatchManifest {
                version: new_ver.to_owned(),
                base_sha256: sha256_bytes(base),
                target_sha256: sha256_bytes(tgt),
                patch_sha256: sha256_bytes(&patch),
                target_len: tgt.len() as u64,
                compression,
                ed25519_sig: [0u8; 64],
            };
            sign_ocpatch_manifest(&mut manifest, &keys.tg);
            OcpatchBinaryEntry {
                rel_path: rel.to_owned(),
                patch_filename: patch_name.to_owned(),
                manifest,
            }
        };
    let delta_bundle = OcpatchBundleManifest {
        schema_version: OCPATCH_BUNDLE_SCHEMA_VERSION,
        version: new_ver.to_owned(),
        target: current_target_triple().to_owned(),
        entries: vec![
            mk_delta(
                "bin/srx",
                "srx.ocpatch",
                &srx_v1,
                &srx_v2,
                OcpatchCompression::Identity,
            ),
            mk_delta(
                "libexec/sharbh/srxd",
                "srxd.ocpatch",
                &srxd_v1,
                &srxd_v2,
                OcpatchCompression::Zstd,
            ),
        ],
    };
    fs::write(
        rel_dir.join("ocpatch-bundle.json"),
        serde_json::to_vec(&delta_bundle).unwrap_or_else(|e| panic!("ser delta: {e}")),
    )
    .unwrap_or_else(|e| panic!("write delta bundle: {e}"));

    // Fail closed if --delta is passed without --from-dir.
    let missing_dir = Command::new(env!("CARGO_BIN_EXE_srx"))
        .args(["update", "--delta", "--state-dir"])
        .arg(&state_dir)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("run --delta without from-dir: {e}"));
    assert!(!missing_dir.status.success());

    // Apply signed offline delta bundle.
    let apply = Command::new(env!("CARGO_BIN_EXE_srx"))
        .args(["update", "--from-dir"])
        .arg(&rel_dir)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--delta", "--yes"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("run srx update --delta --yes: {e}"));
    assert!(
        apply.status.success(),
        "delta update failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apply.stdout),
        String::from_utf8_lossy(&apply.stderr)
    );
    assert_eq!(
        fs::read_to_string(prefix.join("bin/srx")).unwrap_or_else(|e| panic!("read srx: {e}")),
        format!("#!/bin/sh\necho 'srx {new_ver}'\n")
    );
    assert_eq!(
        fs::read_to_string(prefix.join("bin/srx.prev"))
            .unwrap_or_else(|e| panic!("read srx.prev: {e}")),
        "#!/bin/sh\necho 'srx 1.0.0'\n"
    );

    // Rollback restores v1.0.0 cleanly.
    let rb = Command::new(env!("CARGO_BIN_EXE_srx"))
        .args(["update", "rollback", "--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("run rollback: {e}"));
    assert!(
        rb.status.success(),
        "rollback failed: stderr={}",
        String::from_utf8_lossy(&rb.stderr)
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_else(|e| panic!("read restored: {e}"))
            .contains("1.0.0")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_release_and_offline_update_enforce_staged_rollout_cohorts() {
    use std::os::unix::fs::PermissionsExt;

    let srx_exe = env!("CARGO_BIN_EXE_srx");
    let dir = tmp_dir("rollout-cohorts-e2e");
    let home = dir.join("home");
    let prefix = dir.join("prefix");
    let state_dir = dir.join("state");
    let rel_dir = dir.join("dist");
    let key_dir = dir.join("keys");
    let stage = dir.join("stage");
    for p in [
        &home,
        &prefix.join("bin"),
        &prefix.join("libexec/sharbh"),
        &state_dir,
        &rel_dir,
        &key_dir,
        &stage.join("bin"),
        &stage.join("libexec/sharbh"),
    ] {
        fs::create_dir_all(p).unwrap_or_else(|e| panic!("mkdir {}: {e}", p.display()));
    }
    fs::write(prefix.join("bin/srx"), b"#!/bin/sh\necho 'srx 1.0.0'\n")
        .unwrap_or_else(|e| panic!("write old srx: {e}"));
    fs::write(
        prefix.join("libexec/sharbh/srxd"),
        b"#!/bin/sh\necho 'srxd 1.0.0'\n",
    )
    .unwrap_or_else(|e| panic!("write old srxd: {e}"));
    fs::write(stage.join("bin/srx"), b"#!/bin/sh\necho 'srx 9.7.0'\n")
        .unwrap_or_else(|e| panic!("write new srx: {e}"));
    fs::write(
        stage.join("libexec/sharbh/srxd"),
        b"#!/bin/sh\necho 'srxd 9.7.0'\n",
    )
    .unwrap_or_else(|e| panic!("write new srxd: {e}"));
    fs::set_permissions(stage.join("bin/srx"), fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod new srx: {e}"));
    fs::set_permissions(
        stage.join("libexec/sharbh/srxd"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap_or_else(|e| panic!("chmod new srxd: {e}"));

    let target = current_target_triple();
    let archive_name = format!("sharbh-cli-v9.7.0-{target}.tar.gz");
    let archive_path = rel_dir.join(&archive_name);
    assert!(
        Command::new("tar")
            .args(["-czf"])
            .arg(&archive_path)
            .args(["-C"])
            .arg(&stage)
            .args(["bin", "libexec"])
            .status()
            .unwrap_or_else(|e| panic!("tar: {e}"))
            .success()
    );
    let archive_bytes = fs::read(&archive_path).unwrap_or_else(|e| panic!("read archive: {e}"));
    let archive_sha = sha256_hex(&archive_bytes);
    let feed_body = format!(
        "{{\"schema_version\":1,\"version\":\"9.7.0\",\"tag\":\"v9.7.0\",\"channel\":\"stable\",\"published_at\":\"2027-01-01\",\"artifacts\":[{{\"os\":\"macOS\",\"arch\":\"aarch64\",\"kind\":\"cli-archive\",\"target\":\"{target}\",\"filename\":\"{archive_name}\",\"bytes\":{},\"sha256\":\"{archive_sha}\",\"url\":\"{ALLOWED_DOWNLOAD_PREFIX}v9.7.0/{archive_name}\"}}]}}\n",
        archive_bytes.len()
    );
    fs::write(rel_dir.join("channel-stable.json"), &feed_body)
        .unwrap_or_else(|e| panic!("write feed: {e}"));
    let feed_sha = sha256_hex(feed_body.as_bytes());
    let sums_path = rel_dir.join("SHA256SUMS");
    fs::write(
        &sums_path,
        format!("{archive_sha}  {archive_name}\n{feed_sha}  channel-stable.json\n"),
    )
    .unwrap_or_else(|e| panic!("write sums: {e}"));

    let ssh_key = key_dir.join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&ssh_key)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen: {e}"))
            .success()
    );
    let pub_line = fs::read_to_string(key_dir.join("id_ed25519.pub"))
        .unwrap_or_else(|e| panic!("read pub: {e}"))
        .trim()
        .to_owned();
    let signers_path = key_dir.join("allowed_signers");
    fs::write(
        &signers_path,
        format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n"),
    )
    .unwrap_or_else(|e| panic!("write signers: {e}"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&ssh_key)
            .args(["-n", "file"])
            .arg(&sums_path)
            .status()
            .unwrap_or_else(|e| panic!("ssh-keygen sign: {e}"))
            .success()
    );

    let keys = TestKeys::from_offset(17);
    let now = system_utc_secs();
    let root = keys.root(1, now + 30 * 24 * 3600);
    let root_path = key_dir.join("release-root.json");
    fs::write(
        &root_path,
        serde_json::to_vec(&root).unwrap_or_else(|e| panic!("ser root: {e}")),
    )
    .unwrap_or_else(|e| panic!("write root: {e}"));
    let write_seed = |name: &str, sk: &SigningKey| -> PathBuf {
        let p = key_dir.join(name);
        fs::write(&p, sk.to_bytes()).unwrap_or_else(|e| panic!("write seed: {e}"));
        p
    };
    let r1_p = write_seed("r1.seed", &keys.r1);
    let r2_p = write_seed("r2.seed", &keys.r2);
    let ts_p = write_seed("ts.seed", &keys.ts);
    let sn_p = write_seed("sn.seed", &keys.sn);
    let rv_p = write_seed("rv.seed", &keys.rv);
    let tg_p = write_seed("tg.seed", &keys.tg);
    let future_utc = now + 7 * 24 * 3600;

    let sign_out = Command::new(srx_exe)
        .args(["update", "sign-release", "--dist-dir"])
        .arg(&rel_dir)
        .args(["--root"])
        .arg(&root_path)
        .args(["--root-key", &format!("r1-v1={}", r1_p.display())])
        .args(["--root-key", &format!("r2-v1={}", r2_p.display())])
        .args(["--timestamp-key", &format!("ts={}", ts_p.display())])
        .args(["--snapshot-key", &format!("sn={}", sn_p.display())])
        .args(["--revocation-key", &format!("rv={}", rv_p.display())])
        .args(["--targets-key", &format!("tg={}", tg_p.display())])
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--native-sig-kind", "linux_tuf_sigstore"])
        .args(["--min-allowed-semver", "0.0.1"])
        .args(["--rollout-cohort", "canary=100"])
        .args(["--rollout-cohort", "default=0"])
        .args(["--rollout-cohort", &format!("delayed=100:{future_utc}")])
        .output()
        .unwrap_or_else(|e| panic!("spawn sign-release: {e}"));
    assert!(
        sign_out.status.success(),
        "sign-release failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let run_upd = |cohort: &str, seed: Option<&str>| {
        let mut cmd = Command::new(srx_exe);
        cmd.args(["update", "--channel", "stable", "--from-dir"])
            .arg(&rel_dir)
            .args(["--signers"])
            .arg(&signers_path)
            .args(["--release-root"])
            .arg(&root_path)
            .args(["--install-prefix"])
            .arg(&prefix)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--cohort", cohort, "--yes"])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_STATE_HOME", home.join("state"));
        if let Some(s) = seed {
            cmd.args(["--cohort-seed", s]);
        }
        cmd.output().unwrap_or_else(|e| panic!("spawn update: {e}"))
    };

    // default (0%) is held by Cedar inv-update-4-forbid-rollout-held.
    let held_default = run_upd("default", Some("host-seed-1"));
    assert!(!held_default.status.success());
    let stderr_default = String::from_utf8_lossy(&held_default.stderr);
    assert!(
        stderr_default.contains("inv-update-4-forbid-rollout-held"),
        "expected inv-update-4 denial, got: {stderr_default}"
    );

    // delayed (future not_before_utc_secs) is held.
    let held_delayed = run_upd("delayed", Some("host-seed-1"));
    assert!(!held_delayed.status.success());
    assert!(
        String::from_utf8_lossy(&held_delayed.stderr).contains("held until UTC epoch"),
        "expected future hold message"
    );

    // canary (100%) succeeds and persists cohort_seed in .srx-update-state.toml.
    let ok_canary = run_upd("canary", Some("host-seed-1"));
    assert!(
        ok_canary.status.success(),
        "canary update failed: {}",
        String::from_utf8_lossy(&ok_canary.stderr)
    );
    assert!(
        fs::read_to_string(prefix.join("bin/srx"))
            .unwrap_or_default()
            .contains("9.7.0")
    );
    let saved_state = load_update_state(&prefix)
        .unwrap_or_else(|e| panic!("load state: {e}"))
        .unwrap_or_else(|| panic!("expected UpdateState"));
    assert_eq!(saved_state.cohort_seed.as_deref(), Some("host-seed-1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_require_pqc_and_invalid_cpu_budget_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmp_dir("pqc-fail-closed");
    let home = dir.join("home");
    let prefix = dir.join("prefix");
    let state_dir = dir.join("state");
    let rel_dir = dir.join("rel");
    fs::create_dir_all(&home).unwrap_or_else(|e| panic!("mkdir home: {e}"));
    fs::create_dir_all(prefix.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    fs::create_dir_all(&rel_dir).unwrap_or_else(|e| panic!("mkdir rel: {e}"));

    let srx_exe = env!("CARGO_BIN_EXE_srx");

    // Invalid CPU cost cap 0 fails closed before reading any bundle.
    let bad_budget = Command::new(srx_exe)
        .args(["update", "--from-dir"])
        .arg(&rel_dir)
        .args(["--max-pqc-cpu-cost", "0", "--state-dir"])
        .arg(&state_dir)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("spawn bad budget: {e}"));
    assert!(!bad_budget.status.success());
    assert!(
        String::from_utf8_lossy(&bad_budget.stderr).contains("--max-pqc-cpu-cost"),
        "expected budget error, got: {}",
        String::from_utf8_lossy(&bad_budget.stderr)
    );

    // Build a valid classical-only signed release bundle.
    let target = if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
        "aarch64-apple-darwin"
    } else if cfg!(target_os = "macos") && cfg!(target_arch = "x86_64") {
        "x86_64-apple-darwin"
    } else if cfg!(target_os = "linux") && cfg!(target_arch = "aarch64") {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let pkg = dir.join("pkg");
    fs::create_dir_all(pkg.join("bin")).unwrap_or_else(|e| panic!("mkdir pkg/bin: {e}"));
    fs::create_dir_all(pkg.join("libexec/sharbh"))
        .unwrap_or_else(|e| panic!("mkdir pkg/libexec: {e}"));
    fs::write(pkg.join("bin/srx"), "#!/bin/sh\necho 'srx 9.8.0'\n")
        .unwrap_or_else(|e| panic!("write srx: {e}"));
    fs::write(
        pkg.join("libexec/sharbh/srxd"),
        "#!/bin/sh\necho 'srxd 9.8.0'\n",
    )
    .unwrap_or_else(|e| panic!("write srxd: {e}"));
    fs::set_permissions(pkg.join("bin/srx"), fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod srx: {e}"));
    fs::set_permissions(
        pkg.join("libexec/sharbh/srxd"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap_or_else(|e| panic!("chmod srxd: {e}"));

    let archive_name = format!("sharbh-cli-v9.8.0-{target}.tar.gz");
    let archive_path = rel_dir.join(&archive_name);
    let tar = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(&pkg)
        .args(["bin", "libexec"])
        .status()
        .unwrap_or_else(|e| panic!("tar: {e}"));
    assert!(tar.success());
    let archive_bytes = fs::read(&archive_path).unwrap_or_else(|e| panic!("read archive: {e}"));
    let archive_sha = srx_policy::sha256_hex_lower(&archive_bytes);

    let feed_name = "channel-stable.json";
    let feed = serde_json::json!({
        "schema_version": 1,
        "version": "9.8.0",
        "tag": "v9.8.0",
        "channel": "stable",
        "published_at": "2027-01-01",
        "artifacts": [{
            "os": "macOS",
            "arch": "aarch64",
            "kind": "cli-archive",
            "target": target,
            "filename": archive_name,
            "bytes": archive_bytes.len() as u64,
            "sha256": archive_sha,
            "url": format!("https://github.com/Tantrh/sharbh/releases/download/v9.8.0/{archive_name}")
        }]
    });
    let feed_bytes = serde_json::to_vec_pretty(&feed).unwrap_or_else(|e| panic!("ser feed: {e}"));
    fs::write(rel_dir.join(feed_name), &feed_bytes).unwrap_or_else(|e| panic!("write feed: {e}"));
    let feed_sha = srx_policy::sha256_hex_lower(&feed_bytes);
    let sums = format!("{archive_sha}  {archive_name}\n{feed_sha}  {feed_name}\n");
    fs::write(rel_dir.join("SHA256SUMS"), &sums).unwrap_or_else(|e| panic!("write sums: {e}"));

    let ssh_key = dir.join("id_ed25519");
    let keygen = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&ssh_key)
        .status()
        .unwrap_or_else(|e| panic!("ssh-keygen: {e}"));
    assert!(keygen.success());
    let sign = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&ssh_key)
        .args(["-n", "file"])
        .arg(rel_dir.join("SHA256SUMS"))
        .status()
        .unwrap_or_else(|e| panic!("ssh-keygen sign: {e}"));
    assert!(sign.success());
    let pub_line = fs::read_to_string(dir.join("id_ed25519.pub"))
        .unwrap_or_else(|e| panic!("read pub: {e}"))
        .trim()
        .to_owned();
    let signers_path = dir.join("allowed_signers");
    fs::write(
        &signers_path,
        format!("sarvex@sharbh namespaces=\"file,git\" {pub_line}\n"),
    )
    .unwrap_or_else(|e| panic!("write signers: {e}"));

    let keys = TestKeys::from_offset(91);
    let now = system_utc_secs();
    let root = keys.root(1, now + 365 * 24 * 3600);
    let root_path = dir.join("release-root.json");
    fs::write(
        &root_path,
        serde_json::to_vec(&root).unwrap_or_else(|e| panic!("ser root: {e}")),
    )
    .unwrap_or_else(|e| panic!("write root: {e}"));

    let write_seed = |name: &str, sk: &SigningKey| -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, sk.to_bytes()).unwrap_or_else(|e| panic!("write {name}: {e}"));
        p
    };
    let r1_p = write_seed("r1.seed", &keys.r1);
    let r2_p = write_seed("r2.seed", &keys.r2);
    let ts_p = write_seed("ts.seed", &keys.ts);
    let sn_p = write_seed("sn.seed", &keys.sn);
    let rv_p = write_seed("rv.seed", &keys.rv);
    let tg_p = write_seed("tg.seed", &keys.tg);

    let sign_out = Command::new(srx_exe)
        .args(["update", "sign-release", "--dist-dir"])
        .arg(&rel_dir)
        .args(["--root"])
        .arg(&root_path)
        .args(["--root-key", &format!("r1-v1={}", r1_p.display())])
        .args(["--root-key", &format!("r2-v1={}", r2_p.display())])
        .args(["--timestamp-key", &format!("ts={}", ts_p.display())])
        .args(["--snapshot-key", &format!("sn={}", sn_p.display())])
        .args(["--revocation-key", &format!("rv={}", rv_p.display())])
        .args(["--targets-key", &format!("tg={}", tg_p.display())])
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--native-sig-kind", "linux_tuf_sigstore"])
        .output()
        .unwrap_or_else(|e| panic!("spawn sign-release: {e}"));
    assert!(
        sign_out.status.success(),
        "sign-release failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    // --require-pqc fails closed on a bundle without ReleasePqcEnvelope.
    let req_pqc = Command::new(srx_exe)
        .args(["update", "--channel", "stable", "--from-dir"])
        .arg(&rel_dir)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--require-pqc", "--check"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("spawn require-pqc: {e}"));
    assert!(!req_pqc.status.success());
    let req_stderr = String::from_utf8_lossy(&req_pqc.stderr);
    assert!(
        req_stderr.contains("ReleasePqcEnvelope") || req_stderr.contains("PQC"),
        "expected PQC required failure, got: {req_stderr}"
    );

    // Without --require-pqc, classical check succeeds with pqc_verified: false.
    let classical_ok = Command::new(srx_exe)
        .args(["update", "--channel", "stable", "--from-dir"])
        .arg(&rel_dir)
        .args(["--signers"])
        .arg(&signers_path)
        .args(["--release-root"])
        .arg(&root_path)
        .args(["--install-prefix"])
        .arg(&prefix)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--check", "--json"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap_or_else(|e| panic!("spawn classical check: {e}"));
    assert!(
        classical_ok.status.success(),
        "classical check failed: {}",
        String::from_utf8_lossy(&classical_ok.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&classical_ok.stdout)
        .unwrap_or_else(|e| panic!("parse report JSON: {e}"));
    assert_eq!(report["pqc_verified"], serde_json::json!(false));
    assert_eq!(report["pqc_verify_ops"], serde_json::json!(0));
    assert_eq!(report["pqc_cost_units"], serde_json::json!(0));

    let _ = fs::remove_dir_all(&dir);
}
