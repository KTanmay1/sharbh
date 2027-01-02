#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-remote` (`FF-110..113`, `FF-118`, `FF-122`, `TC-32..34`).

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_policy::LinearSecretMatcher;
use srx_proto::{ConfigLayer, EgressTier, ProtoVersion, Sha256Digest};
use srx_remote::{
    CloudLeaseManager, CloudVmApproval, FederatedDispatchRouter, FederatedHostSpec,
    HostOAuthBroker, HostOAuthBrokerConfig, ManagedRemoteServer, RemoteError, RemoteServerPlan,
    TransactionalSshActivator, WslAuthChallenge, WslDistroSpec, WslTransportBinding,
    compute_pkce_s256_challenge, parse_environment_recipes, sanitize_and_validate_layout,
    sign_remote_server_plan, sign_wsl_challenge, verify_wsl_challenge, verify_wsl_launch,
};
use srx_store::KernelStore;
use uuid::Uuid;

fn sha256(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

#[test]
fn tc_32_wsl_vsock_digest_profile_and_mutual_auth() -> Result<(), Box<dyn std::error::Error>> {
    let bin = b"srx-wsl-relay-binary-v1";
    let digest = sha256(bin);

    // Block login shell profile.
    let profile_spec = WslDistroSpec {
        name: "Ubuntu-24.04".to_owned(),
        relay_binary_path: "/usr/local/bin/srx-wsl".into(),
        expected_sha256: digest,
        binding: WslTransportBinding::Vsock { cid: 2, port: 7842 },
        run_login_shell_profile: true,
    };
    assert!(matches!(
        verify_wsl_launch(&profile_spec, bin),
        Err(RemoteError::ShellProfileBlocked)
    ));

    // Reject unauthenticated TCP loopback bind.
    let tcp_spec = WslDistroSpec {
        binding: WslTransportBinding::TcpLoopback(7842),
        run_login_shell_profile: false,
        ..profile_spec.clone()
    };
    assert!(matches!(
        verify_wsl_launch(&tcp_spec, bin),
        Err(RemoteError::VsockRequired(_))
    ));

    // Reject tampered guest relay digest.
    let ok_spec = WslDistroSpec {
        run_login_shell_profile: false,
        ..profile_spec
    };
    assert!(matches!(
        verify_wsl_launch(&ok_spec, b"tampered-binary"),
        Err(RemoteError::DigestMismatch(_))
    ));
    assert_eq!(verify_wsl_launch(&ok_spec, bin)?, (2, 7842));

    // Mutual Ed25519 + HMAC challenge-response.
    let sk = SigningKey::from_bytes(&[0x31; 32]);
    let secret = b"vsock-shared-secret";
    let ch = WslAuthChallenge {
        nonce: [0x99; 32],
        cid: 2,
        port: 7842,
    };
    let resp = sign_wsl_challenge(&sk, secret, &ch)?;
    verify_wsl_challenge(&sk.verifying_key(), secret, &ch, &resp)?;

    let mut bad_hmac = resp.clone();
    bad_hmac.hmac_sha256[0] ^= 0xff;
    assert!(matches!(
        verify_wsl_challenge(&sk.verifying_key(), secret, &ch, &bad_hmac),
        Err(RemoteError::SignatureInvalid(_))
    ));
    let mut bad_sig = resp;
    bad_sig.ed25519_sig[0] ^= 0xff;
    assert!(matches!(
        verify_wsl_challenge(&sk.verifying_key(), secret, &ch, &bad_sig),
        Err(RemoteError::SignatureInvalid(_))
    ));
    Ok(())
}

#[test]
fn tc_33_transactional_ssh_activation_downgrade_and_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x41; 32]);
    let host_ver = ProtoVersion { major: 1, minor: 2 };
    let act = TransactionalSshActivator::new(
        sk.verifying_key().to_bytes(),
        host_ver,
        "releases/v1",
        1_000,
    );

    let bin_v2 = b"srxd-v2-release";
    act.upload_candidate_bytes("prod-1", bin_v2.to_vec())?;

    // Reject epoch downgrade.
    let downgrade = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "prod-1".to_owned(),
            binary_sha256: sha256(bin_v2),
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 0 },
            release_epoch_ns: 999,
            health_timeout_ms: 5_000,
        },
    );
    let err = pollster_block(act.stage_and_verify(&downgrade));
    assert!(matches!(err, Err(RemoteError::DowngradeRejected { .. })));

    // Reject protocol version newer than host.
    let too_new = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            min_protocol_ver: ProtoVersion { major: 2, minor: 0 },
            release_epoch_ns: 2_000,
            ..downgrade.clone()
        },
    );
    let err = pollster_block(act.stage_and_verify(&too_new));
    assert!(matches!(err, Err(RemoteError::ProtocolTooOld { .. })));

    // Valid stage, but failing health probe must roll back atomically.
    let valid_v2 = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            release_epoch_ns: 2_000,
            ..downgrade
        },
    );
    let staged = pollster_block(act.stage_and_verify(&valid_v2))?;
    act.set_health_probe_outcome(false)?;
    let probe_err = pollster_block(act.activate_with_rollback(&valid_v2, &staged));
    assert!(matches!(probe_err, Err(RemoteError::HealthProbeFailed(_))));
    assert_eq!(act.active_ref()?, "releases/v1");
    assert_eq!(act.active_epoch_ns()?, 1_000);

    // Passing health probe commits atomically.
    act.set_health_probe_outcome(true)?;
    pollster_block(act.activate_with_rollback(&valid_v2, &staged))?;
    assert_eq!(act.active_ref()?, staged);
    assert_eq!(act.active_epoch_ns()?, 2_000);
    Ok(())
}

/// Minimal zero-dep poll helper for synchronous `Ready` futures in tests.
fn pollster_block<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut pinned = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediate future completion"),
    }
}

#[test]
fn ff_112_cloud_vm_recipes_opt_in_and_lease_reap() -> Result<(), Box<dyn std::error::Error>> {
    let toml_src = r#"
[environment_recipes.devbox]
provider = "hetzner"
region = "eu-central"
image = "ubuntu-24.04"
cpu_cores = 4
memory_mib = 8192
default_ttl_secs = 3600
max_spend_micro_usd = 500000
"#;
    assert!(matches!(
        parse_environment_recipes(toml_src, ConfigLayer::Cli),
        Err(RemoteError::UntrustedConfigLayer(_))
    ));
    let recipes = parse_environment_recipes(toml_src, ConfigLayer::TrustedRepoHead)?;
    assert_eq!(recipes.len(), 1);
    let recipe = &recipes[0];

    let store = KernelStore::open_in_memory()?;
    let mgr = CloudLeaseManager::new(&store);

    // Requires UserGlobal opt-in and sufficient cost/TTL approval.
    assert!(matches!(
        mgr.provision_lease(
            recipe,
            CloudVmApproval {
                user_global_opt_in: false,
                operator_approved_cost_micro_usd: 1_000_000,
                operator_approved_ttl_secs: 7_200,
            },
            "tok-1",
            1_000
        ),
        Err(RemoteError::OptInRequired)
    ));
    assert!(matches!(
        mgr.provision_lease(
            recipe,
            CloudVmApproval {
                user_global_opt_in: true,
                operator_approved_cost_micro_usd: 100,
                operator_approved_ttl_secs: 7_200,
            },
            "tok-2",
            1_000
        ),
        Err(RemoteError::ApprovalRequired(_))
    ));

    let lease = mgr.provision_lease(
        recipe,
        CloudVmApproval {
            user_global_opt_in: true,
            operator_approved_cost_micro_usd: 500_000,
            operator_approved_ttl_secs: 3_600,
        },
        "tok-3",
        1_000,
    )?;
    assert!(mgr.activate_lease(lease.lease_id, "vm-123")?);
    assert_eq!(store.list_active_cloud_leases()?.len(), 1);

    let reaped = mgr.reap_expired_leases(lease.expires_ns)?;
    assert_eq!(reaped, vec![lease.lease_id]);
    assert!(store.list_active_cloud_leases()?.is_empty());
    Ok(())
}

#[test]
fn tc_34_layout_snapshot_rejects_commands_and_secrets() -> Result<(), Box<dyn std::error::Error>> {
    let matcher = LinearSecretMatcher::new();
    let bad_cmd = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "sharbh",
        "panes": [{"pane_id": "p1", "title": "Term", "weight_pct": 100, "command": "rm -rf /"}]
    }"#;
    assert!(matches!(
        sanitize_and_validate_layout(bad_cmd, &matcher),
        Err(RemoteError::SecretRejected(_))
    ));

    let bad_secret = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "ghp_1234567890abcdefghijklmnop",
        "panes": []
    }"#;
    assert!(matches!(
        sanitize_and_validate_layout(bad_secret, &matcher),
        Err(RemoteError::SecretRejected(_))
    ));

    let ok = r#"{
        "schema_version": 1,
        "host_id": "dev-1",
        "workspace_name": "sharbh",
        "active_pane_id": "p1",
        "captured_ns": 100,
        "panes": [{
            "pane_id": "p1",
            "title": "Editor",
            "weight_pct": 60,
            "split": "horizontal",
            "children": [{"pane_id": "p2", "title": "Terminal", "weight_pct": 40}]
        }]
    }"#;
    let snap = sanitize_and_validate_layout(ok, &matcher)?;
    assert_eq!(snap.panes.len(), 1);
    assert_eq!(snap.panes[0].children.len(), 1);
    Ok(())
}

#[test]
fn ff_118_and_ff_122_pkce_broker_and_federated_dispatch() -> Result<(), Box<dyn std::error::Error>>
{
    let bad_cfg = HostOAuthBrokerConfig {
        bind_addr: "0.0.0.0:8080".parse()?,
        state_ttl_secs: 120,
        max_pending_states: 16,
    };
    assert!(matches!(
        HostOAuthBroker::new(bad_cfg),
        Err(RemoteError::LoopbackRequired(_))
    ));

    let mut broker = HostOAuthBroker::new(HostOAuthBrokerConfig {
        bind_addr: "127.0.0.1:48080".parse()?,
        state_ttl_secs: 120,
        max_pending_states: 16,
    })?;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = compute_pkce_s256_challenge(verifier)?;
    assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");

    broker.begin_session("st-1", &challenge, "github.com", 1_000)?;
    assert_eq!(
        broker.complete_exchange("st-1", verifier, 1_050)?,
        "github.com"
    );
    // Replay rejected.
    assert!(matches!(
        broker.complete_exchange("st-1", verifier, 1_051),
        Err(RemoteError::NonceReplayed)
    ));

    // Wrong verifier rejected and state consumed.
    broker.begin_session("st-2", &challenge, "github.com", 1_000)?;
    assert!(matches!(
        broker.complete_exchange("st-2", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1_010),
        Err(RemoteError::PkceMismatch)
    ));

    // Expired state rejected.
    broker.begin_session("st-3", &challenge, "github.com", 1_000)?;
    assert!(matches!(
        broker.complete_exchange("st-3", verifier, 2_000),
        Err(RemoteError::StateExpired)
    ));

    // Federated dispatch routing (--on <server>).
    let mut router = FederatedDispatchRouter::new();
    router.register_host(FederatedHostSpec {
        host_id: "gpu-box-1".to_owned(),
        transport: "ssh".to_owned(),
        healthy: true,
        egress_required: EgressTier::LanVpnMesh,
    })?;
    router.register_host(FederatedHostSpec {
        host_id: "down-box".to_owned(),
        transport: "ssh".to_owned(),
        healthy: false,
        egress_required: EgressTier::LanVpnMesh,
    })?;

    let tid = Uuid::now_v7();
    assert!(matches!(
        router.route_dispatch(tid, "gpu-box-1", EgressTier::AirgapLocal, 100),
        Err(RemoteError::AirgapBlocked(_))
    ));
    assert!(matches!(
        router.route_dispatch(tid, "down-box", EgressTier::LanVpnMesh, 100),
        Err(RemoteError::HostNotFound(_))
    ));
    assert!(matches!(
        router.route_dispatch(tid, "missing", EgressTier::LanVpnMesh, 100),
        Err(RemoteError::HostNotFound(_))
    ));
    let assigned = router.route_dispatch(tid, "gpu-box-1", EgressTier::LanVpnMesh, 100)?;
    assert_eq!(assigned.target_host_id, "gpu-box-1");
    assert_eq!(assigned.task_id, tid);
    Ok(())
}

#[test]
fn cli_wsl_check_and_layout_check_enforce_ff110_and_ff113() -> Result<(), Box<dyn std::error::Error>>
{
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-remote");
    let raw_dir = std::env::temp_dir().join(format!(
        "srx-rem-wsl-lay-{}-{}",
        std::process::id(),
        Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&raw_dir)?;
    let dir = std::fs::canonicalize(&raw_dir)?;
    let relay_path = dir.join("srx-wsl-relay");
    let payload = b"srx-wsl-relay-cli-test-bytes";
    std::fs::write(&relay_path, payload)?;
    let sha_hex = format!("{:x}", Sha256::digest(payload));
    let wrong_sha = "b".repeat(64);
    let relay_str = relay_path.to_string_lossy().into_owned();

    let ok_wsl = Command::new(bin)
        .args([
            "wsl-check",
            "--distro",
            "Ubuntu-24.04",
            "--binary",
            &relay_str,
            "--sha256",
            &sha_hex,
            "--cid",
            "2",
            "--port",
            "7842",
            "--json",
        ])
        .output()?;
    assert!(
        ok_wsl.status.success(),
        "wsl-check failed: {}",
        String::from_utf8_lossy(&ok_wsl.stderr)
    );
    let wj: serde_json::Value = serde_json::from_slice(&ok_wsl.stdout)?;
    assert_eq!(wj["verified"].as_bool(), Some(true));
    assert_eq!(wj["transport"].as_str(), Some("vsock"));
    assert_eq!(wj["vsock_handshake"].as_str(), Some("verified"));

    for bad_args in [
        vec![
            "wsl-check",
            "--distro",
            "Ubuntu-24.04",
            "--binary",
            &relay_str,
            "--sha256",
            &wrong_sha,
            "--cid",
            "2",
            "--port",
            "7842",
        ],
        vec![
            "wsl-check",
            "--distro",
            "Ubuntu-24.04",
            "--binary",
            &relay_str,
            "--sha256",
            &sha_hex,
            "--tcp-loopback",
            "7842",
        ],
        vec![
            "wsl-check",
            "--distro",
            "Ubuntu-24.04",
            "--binary",
            &relay_str,
            "--sha256",
            &sha_hex,
            "--cid",
            "2",
            "--port",
            "7842",
            "--login-shell",
        ],
    ] {
        let out = Command::new(bin).args(&bad_args).output()?;
        assert!(
            !out.status.success(),
            "expected failure for {bad_args:?}, got stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[cfg(unix)]
    {
        let sym_bin = dir.join("srx-wsl-sym");
        std::os::unix::fs::symlink(&relay_path, &sym_bin)?;
        let out = Command::new(bin)
            .args([
                "wsl-check",
                "--distro",
                "Ubuntu-24.04",
                "--binary",
                &sym_bin.to_string_lossy(),
                "--sha256",
                &sha_hex,
                "--cid",
                "2",
                "--port",
                "7842",
            ])
            .output()?;
        assert!(!out.status.success(), "expected symlink binary rejection");
    }

    let ok_layout = dir.join("layout-ok.json");
    std::fs::write(
        &ok_layout,
        r#"{
            "schema_version": 1,
            "host_id": "dev-1",
            "workspace_name": "sharbh",
            "active_pane_id": "p1",
            "captured_ns": 100,
            "panes": [{
                "pane_id": "p1",
                "title": "Editor",
                "weight_pct": 60,
                "split": "horizontal",
                "children": [{"pane_id": "p2", "title": "Terminal", "weight_pct": 40}]
            }]
        }"#,
    )?;
    let ok_lay_out = Command::new(bin)
        .args([
            "layout-check",
            "--file",
            &ok_layout.to_string_lossy(),
            "--json",
        ])
        .output()?;
    assert!(
        ok_lay_out.status.success(),
        "layout-check failed: {}",
        String::from_utf8_lossy(&ok_lay_out.stderr)
    );
    let lj: serde_json::Value = serde_json::from_slice(&ok_lay_out.stdout)?;
    assert_eq!(lj["valid"].as_bool(), Some(true));
    assert_eq!(lj["pane_count"].as_u64(), Some(2));

    let bad_cmd = dir.join("layout-cmd.json");
    std::fs::write(
        &bad_cmd,
        r#"{"schema_version":1,"host_id":"dev-1","workspace_name":"sharbh","captured_ns":100,"panes":[{"pane_id":"p1","title":"Term","weight_pct":100,"command":"rm -rf /"}]}"#,
    )?;
    assert!(
        !Command::new(bin)
            .args(["layout-check", "--file", &bad_cmd.to_string_lossy()])
            .output()?
            .status
            .success()
    );

    let bad_secret = dir.join("layout-secret.json");
    std::fs::write(
        &bad_secret,
        r#"{"schema_version":1,"host_id":"dev-1","workspace_name":"sk-proj-1234567890abcdefghijklmnop","captured_ns":100,"panes":[]}"#,
    )?;
    assert!(
        !Command::new(bin)
            .args(["layout-check", "--file", &bad_secret.to_string_lossy()])
            .output()?
            .status
            .success()
    );

    #[cfg(unix)]
    {
        let sym_lay = dir.join("layout-sym.json");
        std::os::unix::fs::symlink(&ok_layout, &sym_lay)?;
        assert!(
            !Command::new(bin)
                .args(["layout-check", "--file", &sym_lay.to_string_lossy()])
                .output()?
                .status
                .success()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_ssh_check_and_oauth_check_enforce_ff111_and_ff118() -> Result<(), Box<dyn std::error::Error>>
{
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-remote");
    let raw_dir = std::env::temp_dir().join(format!(
        "srx-rem-ssh-oauth-{}-{}",
        std::process::id(),
        Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&raw_dir)?;
    let dir = std::fs::canonicalize(&raw_dir)?;

    let sk = SigningKey::from_bytes(&[0x51; 32]);
    let vk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let wrong_vk_hex: String = SigningKey::from_bytes(&[0x52; 32])
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let bin_path = dir.join("srxd-v2");
    let bin_bytes = b"srxd-v2-signed-release";
    std::fs::write(&bin_path, bin_bytes)?;
    let bad_bin_path = dir.join("srxd-tampered");
    std::fs::write(&bad_bin_path, b"tampered-release")?;

    let plan = sign_remote_server_plan(
        &sk,
        RemoteServerPlan {
            target_id: "prod-1".to_owned(),
            binary_sha256: sha256(bin_bytes),
            ed25519_sig: [0u8; 64],
            min_protocol_ver: ProtoVersion { major: 1, minor: 2 },
            release_epoch_ns: 2_000,
            health_timeout_ms: 5_000,
        },
    );
    let plan_path = dir.join("plan.json");
    std::fs::write(&plan_path, serde_json::to_vec(&plan)?)?;

    let bin_str = bin_path.to_string_lossy().into_owned();
    let bad_bin_str = bad_bin_path.to_string_lossy().into_owned();
    let plan_str = plan_path.to_string_lossy().into_owned();

    let ok_ssh = Command::new(bin)
        .args([
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "1000",
            "--json",
        ])
        .output()?;
    assert!(
        ok_ssh.status.success(),
        "ssh-check failed: {}",
        String::from_utf8_lossy(&ok_ssh.stderr)
    );
    let sj: serde_json::Value = serde_json::from_slice(&ok_ssh.stdout)?;
    assert_eq!(sj["activated"].as_bool(), Some(true));
    assert_eq!(sj["active_epoch_ns"].as_i64(), Some(2_000));

    for bad_args in [
        // Epoch downgrade rejected.
        vec![
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "2000",
        ],
        // Protocol floor mismatch rejected.
        vec![
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.0",
            "--active-epoch-ns",
            "1000",
        ],
        // Health probe failure rolls back and exits non-zero.
        vec![
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "1000",
            "--simulate-probe-fail",
        ],
        // Tampered binary rejected.
        vec![
            "ssh-check",
            "--binary",
            &bad_bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "1000",
        ],
        // Wrong verifying key rejected.
        vec![
            "ssh-check",
            "--binary",
            &bin_str,
            "--plan",
            &plan_str,
            "--verifying-key",
            &wrong_vk_hex,
            "--host-proto",
            "1.2",
            "--active-epoch-ns",
            "1000",
        ],
    ] {
        let out = Command::new(bin).args(&bad_args).output()?;
        assert!(
            !out.status.success(),
            "expected ssh-check failure for {bad_args:?}"
        );
    }

    #[cfg(unix)]
    {
        let sym_plan = dir.join("plan-sym.json");
        std::os::unix::fs::symlink(&plan_path, &sym_plan)?;
        assert!(
            !Command::new(bin)
                .args([
                    "ssh-check",
                    "--binary",
                    &bin_str,
                    "--plan",
                    &sym_plan.to_string_lossy(),
                    "--verifying-key",
                    &vk_hex,
                ])
                .output()?
                .status
                .success()
        );
    }

    let ok_oauth = Command::new(bin)
        .args([
            "oauth-check",
            "--bind",
            "127.0.0.1:48080",
            "--provider-host",
            "github.com",
            "--ttl-secs",
            "120",
            "--json",
        ])
        .output()?;
    assert!(
        ok_oauth.status.success(),
        "oauth-check failed: {}",
        String::from_utf8_lossy(&ok_oauth.stderr)
    );
    let oj: serde_json::Value = serde_json::from_slice(&ok_oauth.stdout)?;
    assert_eq!(oj["verified"].as_bool(), Some(true));
    assert_eq!(oj["pkce_method"].as_str(), Some("S256"));
    assert_eq!(oj["replay_blocked"].as_bool(), Some(true));

    for bad_oauth in [
        vec![
            "oauth-check",
            "--bind",
            "0.0.0.0:48080",
            "--provider-host",
            "github.com",
        ],
        vec![
            "oauth-check",
            "--bind",
            "127.0.0.1:0",
            "--provider-host",
            "github.com",
        ],
        vec![
            "oauth-check",
            "--bind",
            "127.0.0.1:48080",
            "--provider-host",
            "github.com",
            "--ttl-secs",
            "901",
        ],
        vec![
            "oauth-check",
            "--bind",
            "127.0.0.1:48080",
            "--provider-host",
            "bad..host",
        ],
    ] {
        let out = Command::new(bin).args(&bad_oauth).output()?;
        assert!(
            !out.status.success(),
            "expected oauth-check failure for {bad_oauth:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_devcontainer_check_and_cloud_leases_enforce_ff162_and_ff112()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-remote");
    let raw_dir =
        std::env::temp_dir().join(format!("srx-remote-devc-cloud-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&raw_dir)?;
    let dir = std::fs::canonicalize(&raw_dir)?;

    // FF-162 / FF-164: DevContainer JSONC without hooks passes without trust grant.
    let no_hook_path = dir.join("devcontainer-plain.jsonc");
    std::fs::write(
        &no_hook_path,
        r#"{
            // line comment
            "name": "sharbh-dev",
            /* block comment */
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "forwardPorts": [3000, 8080],
            "workspaceFolder": "/workspaces/sharbh"
        }"#,
    )?;
    let no_hook_str = no_hook_path.to_string_lossy().into_owned();
    let ok_plain = Command::new(bin)
        .args(["devcontainer-check", "--file", &no_hook_str, "--json"])
        .output()?;
    assert!(
        ok_plain.status.success(),
        "plain devcontainer-check failed: {}",
        String::from_utf8_lossy(&ok_plain.stderr)
    );
    let pj: serde_json::Value = serde_json::from_slice(&ok_plain.stdout)?;
    assert_eq!(pj["valid"].as_bool(), Some(true));
    assert_eq!(pj["approved_hook_count"].as_u64(), Some(0));
    assert_eq!(pj["hooks_allowed"].as_bool(), Some(false));

    // Lifecycle hook requires explicit --trust-grant with approver and digest.
    let hook_path = dir.join("devcontainer-hook.jsonc");
    std::fs::write(
        &hook_path,
        r#"{
            "name": "sharbh-hooks",
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "postCreateCommand": ["cargo", "--version"]
        }"#,
    )?;
    let hook_str = hook_path.to_string_lossy().into_owned();
    for bad_dc in [
        vec!["devcontainer-check", "--file", &hook_str],
        vec![
            "devcontainer-check",
            "--file",
            &hook_str,
            "--approved-by",
            "sarvex",
        ],
    ] {
        let out = Command::new(bin).args(&bad_dc).output()?;
        assert!(
            !out.status.success(),
            "expected devcontainer-check failure for {bad_dc:?}"
        );
    }

    let ok_hook = Command::new(bin)
        .args([
            "devcontainer-check",
            "--file",
            &hook_str,
            "--trust-grant",
            "--approved-by",
            "sarvex",
            "--workspace-digest",
            "sha256:abcd",
            "--json",
        ])
        .output()?;
    assert!(
        ok_hook.status.success(),
        "trusted devcontainer-check failed: {}",
        String::from_utf8_lossy(&ok_hook.stderr)
    );
    let hj: serde_json::Value = serde_json::from_slice(&ok_hook.stdout)?;
    assert_eq!(hj["approved_hook_count"].as_u64(), Some(1));
    assert_eq!(hj["hooks_allowed"].as_bool(), Some(true));

    // Dangerous mount (docker.sock) and --privileged must fail closed.
    let bad_mount = dir.join("devcontainer-sock.json");
    std::fs::write(
        &bad_mount,
        r#"{
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "mounts": ["/var/run/docker.sock:/var/run/docker.sock"]
        }"#,
    )?;
    assert!(
        !Command::new(bin)
            .args([
                "devcontainer-check",
                "--file",
                bad_mount.to_string_lossy().as_ref(),
            ])
            .output()?
            .status
            .success()
    );
    let bad_priv = dir.join("devcontainer-priv.json");
    std::fs::write(
        &bad_priv,
        r#"{
            "image": "mcr.microsoft.com/devcontainers/rust:1",
            "runArgs": ["--privileged"]
        }"#,
    )?;
    assert!(
        !Command::new(bin)
            .args([
                "devcontainer-check",
                "--file",
                bad_priv.to_string_lossy().as_ref(),
            ])
            .output()?
            .status
            .success()
    );

    // FF-112: Ephemeral cloud VM recipes & persistent SQLite cloud_leases lifecycle.
    let recipes_path = dir.join("recipes.toml");
    std::fs::write(
        &recipes_path,
        r#"[environment_recipes.dev]
provider = "hetzner"
region = "eu-central"
image = "ubuntu-24.04"
cpu_cores = 4
memory_mib = 8192
default_ttl_secs = 60
max_spend_micro_usd = 500000
"#,
    )?;
    let recipes_str = recipes_path.to_string_lossy().into_owned();
    let state_dir = dir.join("cloud-state");
    let state_str = state_dir.to_string_lossy().into_owned();

    // Fail-closed guards: untrusted layer, missing opt-in, cost cap, TTL.
    for bad_cloud in [
        vec![
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "dev",
            "--layer",
            "user-global",
            "--user-global-opt-in",
            "--approved-cost-micro-usd",
            "500000",
            "--approved-ttl-secs",
            "60",
        ],
        vec![
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "dev",
            "--approved-cost-micro-usd",
            "500000",
            "--approved-ttl-secs",
            "60",
        ],
        vec![
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "dev",
            "--user-global-opt-in",
            "--approved-cost-micro-usd",
            "499999",
            "--approved-ttl-secs",
            "60",
        ],
        vec![
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "dev",
            "--user-global-opt-in",
            "--approved-cost-micro-usd",
            "500000",
            "--approved-ttl-secs",
            "59",
        ],
    ] {
        let out = Command::new(bin).args(&bad_cloud).output()?;
        assert!(
            !out.status.success(),
            "expected cloud-provision failure for {bad_cloud:?}"
        );
    }

    let start_ns: i64 = 1_000_000_000_000;
    let expiry_ns: i64 = start_ns + 60 * 1_000_000_000;
    let prov = Command::new(bin)
        .args([
            "cloud-provision",
            "--recipes",
            &recipes_str,
            "--recipe",
            "dev",
            "--user-global-opt-in",
            "--approved-cost-micro-usd",
            "500000",
            "--approved-ttl-secs",
            "120",
            "--client-token",
            "secret-tok-123",
            "--activate-instance",
            "vm-42",
            "--state-dir",
            &state_str,
            "--now-ns",
            &start_ns.to_string(),
            "--json",
        ])
        .output()?;
    assert!(
        prov.status.success(),
        "cloud-provision failed: {}",
        String::from_utf8_lossy(&prov.stderr)
    );
    let prov_stdout = String::from_utf8_lossy(&prov.stdout);
    assert!(
        !prov_stdout.contains("secret-tok-123"),
        "cloud-provision leaked client_token: {prov_stdout}"
    );
    let pv: serde_json::Value = serde_json::from_str(&prov_stdout)?;
    let lease_id = pv["lease_id"]
        .as_str()
        .ok_or("missing lease_id")?
        .to_owned();
    assert_eq!(pv["state"].as_str(), Some("active"));
    assert_eq!(pv["instance_id"].as_str(), Some("vm-42"));
    assert_eq!(pv["persisted"].as_bool(), Some(true));

    let list1 = Command::new(bin)
        .args(["cloud-list", "--state-dir", &state_str, "--json"])
        .output()?;
    assert!(
        list1.status.success(),
        "cloud-list failed: {}",
        String::from_utf8_lossy(&list1.stderr)
    );
    let list1_stdout = String::from_utf8_lossy(&list1.stdout);
    assert!(
        !list1_stdout.contains("secret-tok-123"),
        "cloud-list leaked client_token: {list1_stdout}"
    );
    let lv1: serde_json::Value = serde_json::from_str(&list1_stdout)?;
    assert_eq!(lv1["count"].as_u64(), Some(1));
    assert_eq!(
        lv1["leases"][0]["lease_id"].as_str(),
        Some(lease_id.as_str())
    );
    assert_eq!(lv1["leases"][0]["state"].as_str(), Some("active"));
    assert_eq!(lv1["leases"][0]["instance_id"].as_str(), Some("vm-42"));

    let reap_early = Command::new(bin)
        .args([
            "cloud-reap",
            "--state-dir",
            &state_str,
            "--now-ns",
            &(expiry_ns - 1).to_string(),
            "--json",
        ])
        .output()?;
    assert!(reap_early.status.success());
    let re1: serde_json::Value = serde_json::from_slice(&reap_early.stdout)?;
    assert_eq!(re1["count"].as_u64(), Some(0));

    let reap_due = Command::new(bin)
        .args([
            "cloud-reap",
            "--state-dir",
            &state_str,
            "--now-ns",
            &expiry_ns.to_string(),
            "--json",
        ])
        .output()?;
    assert!(reap_due.status.success());
    let re2: serde_json::Value = serde_json::from_slice(&reap_due.stdout)?;
    assert_eq!(re2["count"].as_u64(), Some(1));
    assert_eq!(re2["reaped"][0].as_str(), Some(lease_id.as_str()));

    let list2 = Command::new(bin)
        .args(["cloud-list", "--state-dir", &state_str, "--json"])
        .output()?;
    assert!(list2.status.success());
    let lv2: serde_json::Value = serde_json::from_slice(&list2.stdout)?;
    assert_eq!(lv2["count"].as_u64(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cli_dispatch_check_and_archive_roundtrip_enforce_ff122_and_mesh_caps()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-remote");
    let raw_dir =
        std::env::temp_dir().join(format!("srx-remote-disp-arch-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&raw_dir)?;
    let dir = std::fs::canonicalize(&raw_dir)?;

    // FF-122: fail-closed dispatch defaults and Cargo offload validation.
    for bad_dispatch in [
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--required-egress",
            "internet",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--unhealthy",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "tcp",
            "--host-egress",
            "lan",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--cargo-arg",
            "--config",
            "--isolated-target-dir",
            "/var/cache/srx/target",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--cargo-arg",
            "-Z",
            "--isolated-target-dir",
            "/var/cache/srx/target",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--cargo-arg",
            "+nightly",
            "--isolated-target-dir",
            "/var/cache/srx/target",
        ],
        vec![
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--cargo-arg",
            "--target-dir",
            "--isolated-target-dir",
            "/var/cache/srx/target",
        ],
    ] {
        let out = Command::new(bin).args(&bad_dispatch).output()?;
        assert!(
            !out.status.success(),
            "expected dispatch-check failure for {bad_dispatch:?}"
        );
    }

    let ok_disp = Command::new(bin)
        .args([
            "dispatch-check",
            "--host-id",
            "build-eu",
            "--transport",
            "iroh",
            "--host-egress",
            "lan",
            "--required-egress",
            "lan",
            "--cargo-arg",
            "test",
            "--cargo-arg",
            "--release",
            "--isolated-target-dir",
            "/var/cache/srx/target",
            "--json",
        ])
        .output()?;
    assert!(
        ok_disp.status.success(),
        "dispatch-check failed: {}",
        String::from_utf8_lossy(&ok_disp.stderr)
    );
    let dj: serde_json::Value = serde_json::from_slice(&ok_disp.stdout)?;
    assert_eq!(dj["verified"].as_bool(), Some(true));
    assert_eq!(dj["cargo_offload_validated"].as_bool(), Some(true));
    assert_eq!(
        dj["phase1_fetch_args"],
        serde_json::json!(["fetch", "--locked"])
    );
    let p2 = dj["phase2_offline_args"]
        .as_array()
        .ok_or("missing phase2_offline_args")?;
    assert!(p2.iter().any(|v| v.as_str() == Some("--offline")));

    // Deterministic archive pack/verify roundtrip.
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("sub"))?;
    std::fs::write(src.join("a.txt"), "alpha\n")?;
    std::fs::write(src.join("sub/b.txt"), "beta\n")?;
    let tar1 = dir.join("out1.tar");
    let tar2 = dir.join("out2.tar");

    let p1 = Command::new(bin)
        .args([
            "archive-pack",
            "--dir",
            src.to_string_lossy().as_ref(),
            "--out",
            tar1.to_string_lossy().as_ref(),
            "--json",
        ])
        .output()?;
    assert!(
        p1.status.success(),
        "archive-pack 1 failed: {}",
        String::from_utf8_lossy(&p1.stderr)
    );
    let p2_out = Command::new(bin)
        .args([
            "archive-pack",
            "--dir",
            src.to_string_lossy().as_ref(),
            "--out",
            tar2.to_string_lossy().as_ref(),
            "--json",
        ])
        .output()?;
    assert!(
        p2_out.status.success(),
        "archive-pack 2 failed: {}",
        String::from_utf8_lossy(&p2_out.stderr)
    );
    let pj1: serde_json::Value = serde_json::from_slice(&p1.stdout)?;
    let pj2: serde_json::Value = serde_json::from_slice(&p2_out.stdout)?;
    let sha1 = pj1["sha256"].as_str().ok_or("missing sha256")?.to_owned();
    assert_eq!(Some(sha1.as_str()), pj2["sha256"].as_str());
    assert_eq!(std::fs::read(&tar1)?, std::fs::read(&tar2)?);

    let ok_ver = Command::new(bin)
        .args([
            "archive-verify",
            "--file",
            tar1.to_string_lossy().as_ref(),
            "--expected-sha256",
            &sha1,
            "--json",
        ])
        .output()?;
    assert!(
        ok_ver.status.success(),
        "archive-verify failed: {}",
        String::from_utf8_lossy(&ok_ver.stderr)
    );
    let vj: serde_json::Value = serde_json::from_slice(&ok_ver.stdout)?;
    assert_eq!(vj["valid"].as_bool(), Some(true));
    assert_eq!(vj["digest_verified"].as_bool(), Some(true));
    assert_eq!(vj["file_count"].as_u64(), Some(2));

    let wrong_sha = "d".repeat(64);
    assert!(
        !Command::new(bin)
            .args([
                "archive-verify",
                "--file",
                tar1.to_string_lossy().as_ref(),
                "--expected-sha256",
                &wrong_sha,
            ])
            .output()?
            .status
            .success()
    );
    assert!(
        !Command::new(bin)
            .args([
                "archive-verify",
                "--file",
                tar1.to_string_lossy().as_ref(),
                "--max-file-count",
                "1",
            ])
            .output()?
            .status
            .success()
    );
    let mut tampered = std::fs::read(&tar1)?;
    tampered[0] ^= 0xFF;
    let tampered_path = dir.join("tampered.tar");
    std::fs::write(&tampered_path, tampered)?;
    assert!(
        !Command::new(bin)
            .args([
                "archive-verify",
                "--file",
                tampered_path.to_string_lossy().as_ref(),
            ])
            .output()?
            .status
            .success()
    );

    #[cfg(unix)]
    {
        let sym_src = dir.join("src-sym");
        std::fs::create_dir_all(&sym_src)?;
        std::os::unix::fs::symlink(src.join("a.txt"), sym_src.join("link.txt"))?;
        let sym_out = dir.join("sym.tar");
        assert!(
            !Command::new(bin)
                .args([
                    "archive-pack",
                    "--dir",
                    sym_src.to_string_lossy().as_ref(),
                    "--out",
                    sym_out.to_string_lossy().as_ref(),
                ])
                .output()?
                .status
                .success()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
