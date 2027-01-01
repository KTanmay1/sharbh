use srx_proto::{
    AutonomyMode, ClientHello, EgressTier, HandshakeAuth, RpcEnvelope, SandboxTier, SessionId,
    SocketPlane,
};
use srxd::{CMD_HOOK_STATUS, DAEMON_PROTO_VERSION, DaemonConfig, DaemonRuntime, HookStatusUpdate};

fn temp_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "srxd-test-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ))
}

#[test]
fn handshake_accepts_current_and_previous_minor_clients() -> Result<(), Box<dyn std::error::Error>>
{
    use srx_proto::ProtoVersion;

    let hello = |ver: ProtoVersion| ClientHello {
        min_ver: ver,
        max_ver: ver,
        plane: SocketPlane::Client,
        client_nonce: [1u8; 32],
        client_caps: 0,
        auth: HandshakeAuth::OsPeerCredOnly,
    };
    let current = ProtoVersion::CURRENT;
    let (sh, ready) = DaemonRuntime::handshake(&hello(current))?;
    assert_eq!(sh.negotiated, current);
    assert_eq!(ready.negotiated, current);

    if let Some(minor) = current.minor.checked_sub(1) {
        let previous = ProtoVersion { minor, ..current };
        let (sh, _) = DaemonRuntime::handshake(&hello(previous))?;
        assert_eq!(sh.negotiated, previous);
    }

    let too_new = ProtoVersion {
        minor: current.minor + 2,
        ..current
    };
    assert!(DaemonRuntime::handshake(&hello(too_new)).is_err());
    let other_major = ProtoVersion {
        major: current.major + 1,
        ..current
    };
    assert!(DaemonRuntime::handshake(&hello(other_major)).is_err());
    Ok(())
}

#[test]
fn handshake_nonce_version_range_symlink_state_dir_and_hook_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let hello = ClientHello {
        min_ver: DAEMON_PROTO_VERSION,
        max_ver: DAEMON_PROTO_VERSION,
        plane: SocketPlane::Client,
        client_nonce: [1u8; 32],
        client_caps: 1,
        auth: HandshakeAuth::OsPeerCredOnly,
    };
    let (sh1, _) = DaemonRuntime::handshake(&hello)?;
    let (sh2, _) = DaemonRuntime::handshake(&hello)?;
    assert_ne!(sh1.daemon_nonce, [0u8; 32]);
    assert_ne!(sh1.daemon_nonce, sh2.daemon_nonce);

    let mut caps_probe = hello.clone();
    caps_probe.client_caps = srx_proto::CapFlags::EXT_TLV_V1.bits()
        | srx_proto::CapFlags::MORPH_FIDELITY_V1.bits()
        | (1u64 << 63)
        | (1u64 << 24);
    let (sh_caps, _) = DaemonRuntime::handshake(&caps_probe)?;
    assert_eq!(
        sh_caps.session_caps,
        srx_proto::CapFlags::EXT_TLV_V1.bits() | srx_proto::CapFlags::MORPH_FIDELITY_V1.bits()
    );

    let mut inverted = hello.clone();
    inverted.min_ver = srx_proto::ProtoVersion { major: 1, minor: 2 };
    inverted.max_ver = srx_proto::ProtoVersion { major: 1, minor: 0 };
    assert!(DaemonRuntime::handshake(&inverted).is_err());

    let mut too_high = hello;
    too_high.min_ver = srx_proto::ProtoVersion { major: 1, minor: 5 };
    too_high.max_ver = srx_proto::ProtoVersion { major: 1, minor: 5 };
    assert!(DaemonRuntime::handshake(&too_high).is_err());

    let state_dir = temp_dir("hook-state");
    let workspace = temp_dir("hook-ws");
    std::fs::create_dir_all(&workspace)?;
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    let bad_hook = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind: CMD_HOOK_STATUS,
        body_bytes: serde_json::to_vec(&HookStatusUpdate {
            session_id: SessionId([9u8; 16]),
            state: "running\nforged".to_owned(),
            recorded_ns: 1,
        })?,
        ext_bytes: Vec::new(),
    };
    assert!(rt.handle_rpc(SocketPlane::Client, &bad_hook).is_err());
    drop(rt);

    #[cfg(unix)]
    {
        let link_dir = temp_dir("state-link");
        let _ = std::fs::remove_file(&link_dir);
        std::os::unix::fs::symlink(&state_dir, &link_dir)?;
        assert!(
            DaemonRuntime::open(DaemonConfig::zero_config(
                link_dir.clone(),
                workspace.clone(),
            ))
            .is_err()
        );
        let _ = std::fs::remove_file(&link_dir);
    }

    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

struct StubMdmLoader(String);

impl srx_kernel::MdmPolicyLoader for StubMdmLoader {
    fn load_org_policy(&self) -> Result<Option<String>, srx_kernel::KernelError> {
        Ok(Some(self.0.clone()))
    }
}

#[test]
fn daemon_status_surfaces_policy_mdm_and_advisory_digests() -> Result<(), Box<dyn std::error::Error>>
{
    let state_dir = temp_dir("digests-state");
    let workspace = temp_dir("digests-ws");
    std::fs::create_dir_all(&workspace)?;

    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    let initial = rt.status()?;
    assert_eq!(initial.policy_bundle_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(initial.policy_bundle_sha256.len(), 64);
    assert_eq!(initial.org_mdm_sha256, None);
    assert_eq!(initial.advisory_db_sha256, None);

    // Placing a regular srx-advisory.db updates DaemonStatus live without restart.
    let adv_path = state_dir.join("srx-advisory.db");
    let adv_bytes = b"srx-advisory-fixture-v1";
    std::fs::write(&adv_path, adv_bytes)?;
    let with_adv = rt.status()?;
    assert_eq!(
        with_adv.advisory_db_sha256,
        Some(srx_policy::sha256_hex_lower(adv_bytes))
    );

    // Replacing srx-advisory.db with a symlink fails closed.
    #[cfg(unix)]
    {
        let target = workspace.join("real-adv.db");
        std::fs::write(&target, b"real")?;
        std::fs::remove_file(&adv_path)?;
        std::os::unix::fs::symlink(&target, &adv_path)?;
        assert!(rt.status().is_err());
        std::fs::remove_file(&adv_path)?;
    }
    drop(rt);

    // Explicit OrgMdm tightens axes and reports exact org_mdm_sha256.
    let mdm_json = r#"{"autonomy":"Manual","sandbox":"Tier1MicroVm","egress":"AirgapLocal"}"#;
    let mdm_state = temp_dir("mdm-state");
    let mdm_rt = DaemonRuntime::open_with_mdm(
        DaemonConfig::zero_config(mdm_state.clone(), workspace.clone()),
        &StubMdmLoader(mdm_json.to_owned()),
    )?;
    let mdm_status = mdm_rt.status()?;
    assert_eq!(mdm_status.autonomy_mode, AutonomyMode::Manual);
    assert_eq!(mdm_status.sandbox_tier, SandboxTier::Tier1MicroVm);
    assert_eq!(mdm_status.egress_tier, EgressTier::AirgapLocal);
    assert_eq!(
        mdm_status.org_mdm_sha256,
        Some(srx_policy::sha256_hex_lower(mdm_json.as_bytes()))
    );
    drop(mdm_rt);

    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&mdm_state);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn daemon_audit_export_and_diag_bundle_enforce_plane_redaction_and_allowlist()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_kernel::{AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, OutboxSeq};
    use srx_store::AuditStore;
    use srxd::{AuditExportReq, AuditExportResp, CMD_AUDIT_EXPORT, CMD_DIAG_BUNDLE, DiagBundleDto};

    const CANARY_OPENAI: &str = "sk-live-canary-999999999999999999999999";
    const CANARY_PATH: &str = "/Users/alice/secret-repo/payroll.rs";
    const CANARY_PROMPT: &str = "CONFIDENTIAL_PROMPT_CANARY_42";

    let state_dir = temp_dir("ipc-audit-state");
    let workspace = temp_dir("ipc-audit-ws");
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&workspace)?;

    {
        let store = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
        store.append_idempotent(&AuditOutboxEntry {
            outbox_seq: OutboxSeq(1),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: "agent".to_owned(),
            payload_jcs: format!(
                r#"{{"note":"{CANARY_PROMPT}","path":"{CANARY_PATH}","token":"{CANARY_OPENAI}"}}"#
            ),
            created_ns: 1_000,
        })?;
    }

    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    let export_env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind: CMD_AUDIT_EXPORT,
        body_bytes: serde_json::to_vec(&AuditExportReq {
            tables: Vec::new(),
            since_seq: 1,
            until_seq: None,
            change_id_hex: None,
            max_rows: 100,
        })?,
        ext_bytes: Vec::new(),
    };
    let diag_env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind: CMD_DIAG_BUNDLE,
        body_bytes: Vec::new(),
        ext_bytes: Vec::new(),
    };

    // Worker plane must be rejected for both RPCs.
    assert!(matches!(
        rt.handle_rpc(SocketPlane::Worker, &export_env),
        Err(srxd::DaemonError::UnauthorizedPlane(CMD_AUDIT_EXPORT))
    ));
    assert!(matches!(
        rt.handle_rpc(SocketPlane::Worker, &diag_env),
        Err(srxd::DaemonError::UnauthorizedPlane(CMD_DIAG_BUNDLE))
    ));

    // Client plane export succeeds, verifies all 7 chains, and scrubs secrets.
    let (export_bytes, stop) = rt.handle_rpc(SocketPlane::Client, &export_env)?;
    assert!(!stop);
    let export_text = String::from_utf8_lossy(&export_bytes);
    assert!(!export_text.contains(CANARY_OPENAI));
    let resp: AuditExportResp = serde_json::from_slice(&export_bytes)?;
    assert_eq!(resp.tables.len(), 7);
    assert_eq!(resp.rows.len(), 1);

    // Client plane diag bundle enforces strict allowlist (zero secret/path/prompt leaks).
    let (diag_bytes, stop) = rt.handle_rpc(SocketPlane::Client, &diag_env)?;
    assert!(!stop);
    let diag_text = String::from_utf8_lossy(&diag_bytes);
    for canary in [CANARY_OPENAI, CANARY_PATH, CANARY_PROMPT] {
        assert!(!diag_text.contains(canary), "diag bundle leaked {canary}");
    }
    let diag: DiagBundleDto = serde_json::from_slice(&diag_bytes)?;
    assert_eq!(diag.schema_version, 1);
    assert!(diag.audit_db_present);
    assert!(diag.audit_chain_ok);
    assert_eq!(diag.policy_bundle_sha256.len(), 64);

    drop(rt);
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn ui_pressure_publish_assigns_monotonic_seq_and_caches_last()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("ui-press-state");
    let workspace = temp_dir("ui-press-ws");
    std::fs::create_dir_all(&workspace)?;
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;

    let (empty_last, mut rx) = rt.subscribe_ui_pressure();
    assert!(empty_last.is_none());

    rt.publish_ui_pressure(srx_proto::UiPressurePush {
        seq: 0,
        pressure: srx_proto::PressureLevel::Elevated,
        psi_some_avg10_bps: 750,
        available_bytes: 2 * 1024 * 1024 * 1024,
        llm_active: true,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
    });
    let ev1 = rx.try_recv()?;
    assert_eq!(ev1.seq, 1);
    assert!(ev1.llm_active);
    assert_eq!(ev1.psi_some_avg10_bps, 750);

    rt.publish_ui_pressure(srx_proto::UiPressurePush {
        seq: 0,
        pressure: srx_proto::PressureLevel::Nominal,
        psi_some_avg10_bps: 10,
        available_bytes: 10 * 1024 * 1024 * 1024,
        llm_active: false,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
    });
    let ev2 = rx.try_recv()?;
    assert_eq!(ev2.seq, 2);
    let (cached, _rx2) = rt.subscribe_ui_pressure();
    assert_eq!(cached, Some(ev2));

    drop(rt);
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn handshake_negotiates_pty_cursor_v1_and_emits_distinct_csprng_nonces()
-> Result<(), Box<dyn std::error::Error>> {
    let hello = ClientHello {
        min_ver: srx_proto::ProtoVersion::CURRENT,
        max_ver: srx_proto::ProtoVersion::CURRENT,
        plane: SocketPlane::Client,
        client_nonce: [7u8; 32],
        client_caps: srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
        auth: HandshakeAuth::OsPeerCredOnly,
    };
    let (s1, _) = DaemonRuntime::handshake(&hello)?;
    let (s2, _) = DaemonRuntime::handshake(&hello)?;
    assert_ne!(s1.daemon_nonce, [0u8; 32]);
    assert_ne!(s2.daemon_nonce, [0u8; 32]);
    assert_ne!(s1.daemon_nonce, s2.daemon_nonce);
    assert_ne!(
        s1.session_caps & srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
        0
    );
    Ok(())
}

#[test]
fn orchestration_store_enforces_custody_lock_and_0600_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("orch-custody");
    let workspace = temp_dir("orch-custody-ws");
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&workspace)?;

    let s1 = srxd::orchestration::OrchestrationStore::open(&state_dir, workspace.clone())?;
    let s2 = srxd::orchestration::OrchestrationStore::open(&state_dir, workspace.clone());
    assert!(
        s2.is_err(),
        "second writer on srx-orchestration.db must fail"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in [
            "srx-orchestration.db",
            "srx-orchestration.db-wal",
            "srx-orchestration.db-shm",
            "srx-orchestration.db.lock",
        ] {
            let p = state_dir.join(name);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                assert_eq!(
                    meta.permissions().mode() & 0o777,
                    0o600,
                    "{} must be mode 0600",
                    p.display()
                );
            }
        }
    }

    drop(s1);
    let _s3 = srxd::orchestration::OrchestrationStore::open(&state_dir, workspace.clone())?;
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn handle_rpc_dispatches_cmd_session_read_v2() -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = temp_dir("read-v2-state");
    let workspace = temp_dir("read-v2-ws");
    std::fs::create_dir_all(&workspace)?;
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        workspace.clone(),
    ))?;
    let req = srx_proto::SessionReadV2Req {
        session_id: "missing-session".to_owned(),
        after_seq: 0,
        expected_generation: None,
        max_bytes: None,
    };
    let env = RpcEnvelope {
        proto_version: srx_proto::ProtoVersion::CURRENT,
        kind: srx_proto::CMD_SESSION_READ_V2,
        body_bytes: serde_json::to_vec(&req)?,
        ext_bytes: Vec::new(),
    };
    match rt.handle_rpc(SocketPlane::Client, &env) {
        Ok(_) => panic!("unknown session must return BadRequest, not Ok"),
        Err(err) => assert!(
            err.to_string().contains("session not found"),
            "unexpected error: {err}"
        ),
    }
    let _ = srxd::pty_utf8_carry_flushes_total();
    drop(rt);
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn krn_ff_06_concurrent_profile_roots_isolate_and_reject_traversal()
-> Result<(), Box<dyn std::error::Error>> {
    for bad in ["../escape", "a/b", "..", "default", ""] {
        assert!(
            srx_store::validate_profile_slug(bad).is_err(),
            "expected profile slug rejection for `{bad}`"
        );
    }

    let base = temp_dir("ff06-base");
    let workspace = temp_dir("ff06-ws");
    std::fs::create_dir_all(&base)?;
    std::fs::create_dir_all(&workspace)?;

    assert!(srx_store::resolve_profile_state_dir(&base, "../escape").is_err());

    let alpha_dir = srx_store::resolve_profile_state_dir(&base, "alpha")?;
    let beta_dir = srx_store::resolve_profile_state_dir(&base, "beta")?;
    assert_ne!(alpha_dir, beta_dir);
    assert_ne!(
        srx_sys::windows_named_pipe_path_stub(&alpha_dir, "client"),
        srx_sys::windows_named_pipe_path_stub(&beta_dir, "client")
    );

    let rt_alpha = DaemonRuntime::open(DaemonConfig::zero_config(alpha_dir, workspace.clone()))?;
    let rt_beta = DaemonRuntime::open(DaemonConfig::zero_config(beta_dir, workspace.clone()))?;
    assert_ne!(rt_alpha.client_sock, rt_beta.client_sock);
    assert_ne!(rt_alpha.admin_sock, rt_beta.admin_sock);

    drop(rt_alpha);
    drop(rt_beta);
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&workspace);
    Ok(())
}

#[test]
fn check_state_dir_socket_length_rejects_a_too_long_path_and_names_the_fix() {
    // A Unix socket path must fit in sun_path. A state directory this long makes client.sock
    // exceed the limit, so the serving daemon must refuse it before it opens any database.
    let long = temp_dir("sunlen").join("x".repeat(160));
    match srxd::server::check_state_dir_socket_length(&long) {
        Err(srxd::DaemonError::Config(msg)) => assert!(
            msg.contains("too long") && msg.contains("--state-dir"),
            "message must state the problem and the fix; got: {msg}"
        ),
        Ok(()) => panic!("a too-long state directory must be rejected"),
        Err(other) => panic!("expected DaemonError::Config, got: {other}"),
    }
    // A short state directory is accepted.
    assert!(srxd::server::check_state_dir_socket_length(std::path::Path::new("/tmp/s")).is_ok());
}

#[cfg(unix)]
#[test]
fn check_state_dir_socket_length_uses_the_platform_sun_path_limit() {
    // sun_path has 108 bytes on Linux and Android, and 104 bytes on macOS and the BSD
    // systems. The longest socket path that fits is one byte shorter.
    let capacity = if cfg!(any(target_os = "linux", target_os = "android")) {
        108usize
    } else {
        104usize
    };

    // Build a state directory whose <dir>/worker.sock path is exactly capacity - 1 bytes.
    // "/" (1) + dir body + "/worker.sock" (12) == capacity - 1.
    let body = capacity - 1 - 1 - "/worker.sock".len();
    let ok_dir = std::path::PathBuf::from(format!("/{}", "a".repeat(body)));
    assert_eq!(
        ok_dir.join("worker.sock").as_os_str().len(),
        capacity - 1,
        "test should build a path at the accept boundary"
    );
    assert!(
        srxd::server::check_state_dir_socket_length(&ok_dir).is_ok(),
        "a socket path of capacity - 1 bytes must be accepted"
    );

    // One byte longer must be refused and must name the problem and the fix.
    let long_dir = std::path::PathBuf::from(format!("/{}", "a".repeat(body + 1)));
    assert_eq!(
        long_dir.join("worker.sock").as_os_str().len(),
        capacity,
        "test should build a path one byte over the limit"
    );
    match srxd::server::check_state_dir_socket_length(&long_dir) {
        Err(srxd::DaemonError::Config(msg)) => assert!(
            msg.contains("too long") && msg.contains("--state-dir"),
            "message must state the problem and the fix; got: {msg}"
        ),
        Ok(()) => panic!("a socket path of capacity bytes must be refused"),
        Err(other) => panic!("expected DaemonError::Config, got: {other}"),
    }
}
