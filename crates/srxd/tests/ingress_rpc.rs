//! External Tier 1 integration tests for `EXT_CAP_EDGE_INGRESS_V1` (`0x0148..=0x014F`, `ADR-0046`).

use ed25519_dalek::SigningKey;
use rusqlite::{Connection, OpenFlags};
use srx_kernel::{ScheduledGrantV1, SignedScheduledGrantV1, derive_scheduled_grant_id};
use srx_proto::{
    CliCatalogEntryDto, CliCatalogStatusReq, ClientHello, EXT_CAP_EDGE_INGRESS_V1,
    EXT_TAG_CAP_EXT_V2, EdgeAuthScheme, EdgeEndpointDeleteReq, EdgeEndpointDto,
    EdgeEndpointListReq, EdgeEndpointUpsertReq, EgressTier, ExtTlvEntry, FrameFlags,
    GrantExplainDto, GrantExplainReq, GrantListReq, GrantMintReq, GrantReserveReq,
    GrantReserveResp, GrantRevokeReq, GrantSettleReq, HandshakeAuth, KIND_CLIENT_HELLO, KIND_READY,
    KIND_SERVER_HELLO, ProtoVersion, Ready, RpcEnvelope, SandboxTier, ScheduledGrantDepClass,
    ScheduledGrantDto, ServerHello, SocketPlane, StreamSeqTracker, decode_cap_ext_v2,
    decode_ext_tlv, decode_frame, encode_cap_ext_v2, encode_ext_tlv, encode_frame, rpc_kind,
};
use srx_sys::{OsClock, SystemClock};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDaemon {
    rt: Arc<DaemonRuntime>,
    dir: PathBuf,
}

impl TempDaemon {
    fn open() -> Result<Self, Box<dyn std::error::Error>> {
        let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..32];
        let dir = std::env::temp_dir().join(format!("srxi-{short_id}"));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(dir.clone(), ws))?;
        Ok(Self {
            rt: Arc::new(rt),
            dir,
        })
    }
}

impl Drop for TempDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn call_with_caps<Req: serde::Serialize>(
    rt: &DaemonRuntime,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    caps: &[String],
) -> Result<Vec<u8>, DaemonError> {
    let body_bytes = serde_json::to_vec(req)
        .map_err(|e| DaemonError::BadRequest(format!("encode req failed: {e}")))?;
    let env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        body_bytes,
        ext_bytes: Vec::new(),
    };
    rt.handle_rpc_with_caps(plane, &env, caps).map(|(b, _)| b)
}

async fn write_lp_frame(
    writer: &mut (impl AsyncWriteExt + Unpin),
    plane: SocketPlane,
    seq: u64,
    env: &RpcEnvelope,
    is_handshake: bool,
) -> TestResult {
    let raw = encode_frame(plane, FrameFlags::empty(), seq, env, is_handshake)?;
    let len = u32::try_from(raw.len())?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(&raw).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_lp_frame_env(
    reader: &mut (impl AsyncReadExt + Unpin),
    is_handshake: bool,
    seq: &mut StreamSeqTracker,
) -> Result<RpcEnvelope, Box<dyn std::error::Error>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let (_hdr, env) = decode_frame(&buf, is_handshake, seq)?;
    Ok(env)
}

#[test]
fn ingress_rpcs_require_cap_enforce_planes_and_persist_audit_and_bots_v3() -> TestResult {
    let td = TempDaemon::open()?;
    let caps = vec![EXT_CAP_EDGE_INGRESS_V1.to_owned()];
    let now_ns = SystemClock.now_ns();

    // Without EXT_CAP_EDGE_INGRESS_V1, RPCs fail closed.
    let list_req = GrantListReq {
        automation_id: None,
        include_revoked: true,
        limit: 16,
    };
    assert!(
        call_with_caps(
            &td.rt,
            SocketPlane::Client,
            rpc_kind::CMD_GRANT_LIST,
            &list_req,
            &[]
        )
        .is_err()
    );

    // Build a valid Ed25519-signed ScheduledGrantV1.
    let sk = SigningKey::from_bytes(&[13u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let auto_id = [0x22; 16];
    let ws_id = [0x33; 16];
    let prompt_hash = [0x44; 32];
    let tools_hash = [0x55; 32];
    let not_before_ns = now_ns - 60_000_000_000;
    let expires_ns = now_ns + 3_600_000_000_000;
    let derived_id = derive_scheduled_grant_id(
        &auto_id,
        &ws_id,
        &prompt_hash,
        &tools_hash,
        not_before_ns,
        expires_ns,
        &pk,
    );
    let grant = ScheduledGrantV1 {
        grant_id: derived_id,
        automation_id: auto_id,
        workspace_id: ws_id,
        grant_kind: srx_proto::ScheduledGrantKind::Timer,
        dep_class: ScheduledGrantDepClass::RepoScoped,
        issuer_key_id: "op-key-1".to_owned(),
        revocation_epoch: 0,
        repo_root_blake3: [0u8; 32],
        repo_head_oid: vec![0xAB; 20],
        scoped_paths_blake3: [0u8; 32],
        allow_head_drift: false,
        prompt_blake3: prompt_hash,
        allowed_tools_blake3: tools_hash,
        allowed_endpoint_ids: Vec::new(),
        model_allowlist: Vec::new(),
        max_action_risk: 0,
        max_runs: 5,
        max_usd_per_day_micro_usd: 1_000_000,
        max_usd_total_micro_usd: 2_000_000,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        not_before_ns,
        expires_ns,
    };
    let signed = SignedScheduledGrantV1::sign(grant, &sk)?;
    let mint_req = GrantMintReq {
        grant_id: None,
        automation_id: auto_id,
        workspace_id: ws_id,
        dep_class: ScheduledGrantDepClass::RepoScoped,
        issuer_key_id: "op-key-1".to_owned(),
        repo_head_oid: vec![0xAB; 20],
        allow_head_drift: false,
        prompt_blake3: prompt_hash,
        allowed_tools_blake3: tools_hash,
        max_runs: 5,
        max_usd_per_day_micro_usd: 1_000_000,
        max_usd_total_micro_usd: 2_000_000,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        not_before_ns,
        expires_ns,
        issuer_pubkey: pk,
        signature: signed.signature,
    };

    // Worker plane is denied mint (BIOMETRIC_REQUIRED).
    let worker_err = call_with_caps(
        &td.rt,
        SocketPlane::Worker,
        rpc_kind::CMD_GRANT_MINT,
        &mint_req,
        &caps,
    );
    assert!(
        matches!(worker_err, Err(DaemonError::Policy(msg)) if msg.contains("BIOMETRIC_REQUIRED"))
    );

    // Client plane mints successfully and writes audit ext_jcs.
    let mint_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_GRANT_MINT,
        &mint_req,
        &caps,
    )?;
    let minted: ScheduledGrantDto = serde_json::from_slice(&mint_bytes)?;
    assert_eq!(minted.grant_id, derived_id);

    // List and explain show active grant.
    let list_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_GRANT_LIST,
        &list_req,
        &caps,
    )?;
    let list: Vec<ScheduledGrantDto> = serde_json::from_slice(&list_bytes)?;
    assert_eq!(list.len(), 1);

    let explain_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_GRANT_EXPLAIN,
        &GrantExplainReq {
            grant_id: derived_id,
        },
        &caps,
    )?;
    let explain: GrantExplainDto = serde_json::from_slice(&explain_bytes)?;
    assert!(explain.active);
    assert_eq!(explain.remaining_runs, 5);

    // Revoke succeeds once, fails with ALREADY_REVOKED second time.
    let revoke_req = GrantRevokeReq {
        grant_id: derived_id,
        reason: Some("done".to_owned()),
        revoke_all_for_workspace: None,
    };
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_GRANT_REVOKE,
        &revoke_req,
        &caps,
    )?;
    let dup_revoke = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_GRANT_REVOKE,
        &revoke_req,
        &caps,
    );
    assert!(
        matches!(dup_revoke, Err(DaemonError::BadRequest(msg)) if msg.contains("ALREADY_REVOKED"))
    );

    let explain_after_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_GRANT_EXPLAIN,
        &GrantExplainReq {
            grant_id: derived_id,
        },
        &caps,
    )?;
    let explain_after: GrantExplainDto = serde_json::from_slice(&explain_after_bytes)?;
    assert!(!explain_after.active);

    // Verify frozen srx-audit.db stayed v1 (7 tables, 14 triggers) and recorded Mint + Revoke.
    let audit_path = td.dir.join("srx-audit.db");
    let ro = Connection::open_with_flags(&audit_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = ro.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 1);
    let tables: i64 = ro.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(tables, 7);
    let grant_audit_rows: i64 = ro.query_row(
        "SELECT COUNT(*) FROM audit_events WHERE ext_jcs LIKE '%srx_scheduled_grant_v1%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(grant_audit_rows, 2);

    // Edge endpoints CRUD in srx-bots.db v3.
    let ep_req = EdgeEndpointUpsertReq {
        endpoint_id: [0x99; 16],
        provider: "github".to_owned(),
        auth_scheme: EdgeAuthScheme::Ed25519,
        key_ref: "keychain://edge/github".to_owned(),
        rule_id: "rule-pr".to_owned(),
        enabled: true,
        max_body_bytes: 65_536,
        replay_window_s: 300,
    };
    let mut bad_ep = ep_req.clone();
    bad_ep.key_ref = "sk-proj-1234567890abcdefghijklmnop".to_owned();
    assert!(
        call_with_caps(
            &td.rt,
            SocketPlane::Client,
            rpc_kind::CMD_EDGE_ENDPOINT_UPSERT,
            &bad_ep,
            &caps,
        )
        .is_err()
    );
    let up_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_EDGE_ENDPOINT_UPSERT,
        &ep_req,
        &caps,
    )?;
    let up: EdgeEndpointDto = serde_json::from_slice(&up_bytes)?;
    assert_eq!(up.endpoint_id, [0x99; 16]);
    let list_ep_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_EDGE_ENDPOINT_LIST,
        &EdgeEndpointListReq {
            provider: Some("github".to_owned()),
            only_enabled: true,
        },
        &caps,
    )?;
    let eps: Vec<EdgeEndpointDto> = serde_json::from_slice(&list_ep_bytes)?;
    assert_eq!(eps.len(), 1);
    let del_req = EdgeEndpointDeleteReq {
        endpoint_id: [0x99; 16],
    };
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_EDGE_ENDPOINT_DELETE,
        &del_req,
        &caps,
    )?;
    let del_again = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_EDGE_ENDPOINT_DELETE,
        &del_req,
        &caps,
    );
    assert!(matches!(del_again, Err(DaemonError::BadRequest(msg)) if msg.contains("NOT_FOUND")));

    // Managed CLI catalog returns 31 disabled airgap-blocked entries.
    let cat_bytes = call_with_caps(
        &td.rt,
        SocketPlane::Client,
        rpc_kind::CMD_CLI_CATALOG_STATUS,
        &CliCatalogStatusReq {
            tool_slug: None,
            include_disabled: true,
        },
        &caps,
    )?;
    let cat: Vec<CliCatalogEntryDto> = serde_json::from_slice(&cat_bytes)?;
    assert_eq!(cat.len(), 31);
    assert!(cat.iter().all(|c| !c.enabled_by_opt_in && c.airgap_blocked));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uds_handshake_echoes_edge_ingress_cap_v1() -> TestResult {
    let td = TempDaemon::open()?;
    let shutdown = Arc::new(Notify::new());
    let rt_srv = Arc::clone(&td.rt);
    let sd_srv = Arc::clone(&shutdown);
    let client_sock = td.rt.client_sock.clone();
    let server = tokio::spawn(async move {
        let _ = srxd::server::serve_daemon(rt_srv, sd_srv).await;
    });
    for _ in 0..50 {
        if client_sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let mut stream = UnixStream::connect(&client_sock).await?;
    let (mut reader, mut writer) = stream.split();
    let mut recv_seq = StreamSeqTracker::new();
    let cap_val = encode_cap_ext_v2(&[EXT_CAP_EDGE_INGRESS_V1])?;
    let hello_ext = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_CAP_EXT_V2,
        flags: 0,
        value: cap_val,
    }])?;
    let hello = ClientHello {
        min_ver: DAEMON_PROTO_VERSION,
        max_ver: ProtoVersion::CURRENT,
        plane: SocketPlane::Client,
        client_nonce: [0x77; 32],
        client_caps: 0,
        auth: HandshakeAuth::OsPeerCredOnly,
    };
    write_lp_frame(
        &mut writer,
        SocketPlane::Client,
        0,
        &RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind: KIND_CLIENT_HELLO,
            body_bytes: postcard::to_allocvec(&hello)?,
            ext_bytes: hello_ext,
        },
        true,
    )
    .await?;
    let sh_env = read_lp_frame_env(&mut reader, true, &mut recv_seq).await?;
    assert_eq!(sh_env.kind, KIND_SERVER_HELLO);
    let sh: ServerHello = postcard::from_bytes(&sh_env.body_bytes)?;
    let entries = decode_ext_tlv(&sh_env.ext_bytes, &[EXT_TAG_CAP_EXT_V2])?;
    let cap_entry = entries
        .iter()
        .find(|e| e.tag == EXT_TAG_CAP_EXT_V2)
        .ok_or("missing EXT_TAG_CAP_EXT_V2")?;
    let echoed = decode_cap_ext_v2(&cap_entry.value)?;
    assert_eq!(echoed, vec![EXT_CAP_EDGE_INGRESS_V1.to_owned()]);

    write_lp_frame(
        &mut writer,
        SocketPlane::Client,
        1,
        &RpcEnvelope {
            proto_version: sh.negotiated,
            kind: KIND_READY,
            body_bytes: postcard::to_allocvec(&Ready {
                negotiated: sh.negotiated,
                reconnect_mac: None,
            })?,
            ext_bytes: Vec::new(),
        },
        true,
    )
    .await?;
    shutdown.notify_waiters();
    let _ = server.await;
    Ok(())
}

fn build_signed_mint_req(
    sk_byte: u8,
    auto_id: [u8; 16],
    ws_id: [u8; 16],
    now_ns: i64,
) -> Result<([u8; 16], GrantMintReq), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[sk_byte; 32]);
    let pk = sk.verifying_key().to_bytes();
    let prompt_hash = [0x44; 32];
    let tools_hash = [0x55; 32];
    let not_before_ns = now_ns - 60_000_000_000;
    let expires_ns = now_ns + 3_600_000_000_000;
    let derived_id = derive_scheduled_grant_id(
        &auto_id,
        &ws_id,
        &prompt_hash,
        &tools_hash,
        not_before_ns,
        expires_ns,
        &pk,
    );
    let grant = ScheduledGrantV1 {
        grant_id: derived_id,
        automation_id: auto_id,
        workspace_id: ws_id,
        grant_kind: srx_proto::ScheduledGrantKind::Timer,
        dep_class: ScheduledGrantDepClass::RepoScoped,
        issuer_key_id: "op-key-1".to_owned(),
        revocation_epoch: 0,
        repo_root_blake3: [0u8; 32],
        repo_head_oid: vec![0xAB; 20],
        scoped_paths_blake3: [0u8; 32],
        allow_head_drift: false,
        prompt_blake3: prompt_hash,
        allowed_tools_blake3: tools_hash,
        allowed_endpoint_ids: Vec::new(),
        model_allowlist: Vec::new(),
        max_action_risk: 0,
        max_runs: 3,
        max_usd_per_day_micro_usd: 1_000_000,
        max_usd_total_micro_usd: 2_000_000,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        not_before_ns,
        expires_ns,
    };
    let signed = SignedScheduledGrantV1::sign(grant, &sk)?;
    let req = GrantMintReq {
        grant_id: None,
        automation_id: auto_id,
        workspace_id: ws_id,
        dep_class: ScheduledGrantDepClass::RepoScoped,
        issuer_key_id: "op-key-1".to_owned(),
        repo_head_oid: vec![0xAB; 20],
        allow_head_drift: false,
        prompt_blake3: prompt_hash,
        allowed_tools_blake3: tools_hash,
        max_runs: 3,
        max_usd_per_day_micro_usd: 1_000_000,
        max_usd_total_micro_usd: 2_000_000,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        not_before_ns,
        expires_ns,
        issuer_pubkey: pk,
        signature: signed.signature,
    };
    Ok((derived_id, req))
}

#[test]
fn grant_reserve_settle_and_revoke_all_enforce_planes_and_audit() -> TestResult {
    let td = TempDaemon::open()?;
    let caps = vec![EXT_CAP_EDGE_INGRESS_V1.to_owned()];
    let now_ns = SystemClock.now_ns();
    let ws_id = [0x77; 16];

    let (gid1, mint1) = build_signed_mint_req(21, [0xA1; 16], ws_id, now_ns)?;
    let (gid2, mint2) = build_signed_mint_req(22, [0xA2; 16], ws_id, now_ns)?;
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Admin,
        rpc_kind::CMD_GRANT_MINT,
        &mint1,
        &caps,
    )?;
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Admin,
        rpc_kind::CMD_GRANT_MINT,
        &mint2,
        &caps,
    )?;

    let reserve_req = GrantReserveReq {
        grant_id: gid1,
        request_id: "req-idem-1".to_owned(),
        reserve_micro_usd: 250_000,
    };
    // Client plane is rejected on CMD_GRANT_RESERVE.
    assert!(matches!(
        call_with_caps(
            &td.rt,
            SocketPlane::Client,
            rpc_kind::CMD_GRANT_RESERVE,
            &reserve_req,
            &caps,
        ),
        Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_GRANT_RESERVE))
    ));

    // Worker plane reserves and idempotent retry returns same leg_id without double-charging runs_used.
    let res1: GrantReserveResp = serde_json::from_slice(&call_with_caps(
        &td.rt,
        SocketPlane::Worker,
        rpc_kind::CMD_GRANT_RESERVE,
        &reserve_req,
        &caps,
    )?)?;
    assert!(res1.granted);
    assert_eq!(res1.runs_used, 1);

    let res_dup: GrantReserveResp = serde_json::from_slice(&call_with_caps(
        &td.rt,
        SocketPlane::Worker,
        rpc_kind::CMD_GRANT_RESERVE,
        &reserve_req,
        &caps,
    )?)?;
    assert_eq!(res_dup.leg_id, res1.leg_id);
    assert_eq!(res_dup.runs_used, 1);

    // Client plane is rejected on CMD_GRANT_SETTLE.
    let settle_req = GrantSettleReq {
        leg_id: res1.leg_id.clone(),
        actual_micro_usd: 100_000,
        release: false,
    };
    assert!(matches!(
        call_with_caps(
            &td.rt,
            SocketPlane::Client,
            rpc_kind::CMD_GRANT_SETTLE,
            &settle_req,
            &caps,
        ),
        Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_GRANT_SETTLE))
    ));

    // Worker settles once; second settle fails with ALREADY_SETTLED.
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Worker,
        rpc_kind::CMD_GRANT_SETTLE,
        &settle_req,
        &caps,
    )?;
    let dup_settle = call_with_caps(
        &td.rt,
        SocketPlane::Worker,
        rpc_kind::CMD_GRANT_SETTLE,
        &settle_req,
        &caps,
    );
    assert!(
        matches!(dup_settle, Err(DaemonError::BadRequest(msg)) if msg.contains("ALREADY_SETTLED"))
    );

    // Admin reserves & releases on gid2.
    let res2: GrantReserveResp = serde_json::from_slice(&call_with_caps(
        &td.rt,
        SocketPlane::Admin,
        rpc_kind::CMD_GRANT_RESERVE,
        &GrantReserveReq {
            grant_id: gid2,
            request_id: "req-release-1".to_owned(),
            reserve_micro_usd: 50_000,
        },
        &caps,
    )?)?;
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Admin,
        rpc_kind::CMD_GRANT_SETTLE,
        &GrantSettleReq {
            leg_id: res2.leg_id,
            actual_micro_usd: 0,
            release: true,
        },
        &caps,
    )?;

    // Workspace-wide revoke requires Admin plane.
    let revoke_all = GrantRevokeReq {
        grant_id: [0u8; 16],
        reason: Some("incident".to_owned()),
        revoke_all_for_workspace: Some(ws_id),
    };
    for denied_plane in [SocketPlane::Client, SocketPlane::Worker] {
        let err = call_with_caps(
            &td.rt,
            denied_plane,
            rpc_kind::CMD_GRANT_REVOKE,
            &revoke_all,
            &caps,
        );
        assert!(matches!(err, Err(DaemonError::Policy(msg)) if msg.contains("BIOMETRIC_REQUIRED")));
    }
    let _ = call_with_caps(
        &td.rt,
        SocketPlane::Admin,
        rpc_kind::CMD_GRANT_REVOKE,
        &revoke_all,
        &caps,
    )?;

    for gid in [gid1, gid2] {
        let ex: GrantExplainDto = serde_json::from_slice(&call_with_caps(
            &td.rt,
            SocketPlane::Client,
            rpc_kind::CMD_GRANT_EXPLAIN,
            &GrantExplainReq { grant_id: gid },
            &caps,
        )?)?;
        assert!(!ex.active);
        assert!(ex.grant.revoked_ns.is_some());
    }

    // Check frozen srx-audit.db contains Reserve, Settle, Release, and RevokeAll receipts.
    let ro = Connection::open_with_flags(
        td.dir.join("srx-audit.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut stmt = ro.prepare(
        "SELECT ext_jcs FROM audit_events WHERE ext_jcs LIKE '%srx_scheduled_grant_v1%'",
    )?;
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let joined = rows.join("\n");
    for needle in ["Reserve", "Settle", "Release", "RevokeAll"] {
        assert!(
            joined.contains(needle),
            "missing audit event kind {needle} in {joined}"
        );
    }
    Ok(())
}
