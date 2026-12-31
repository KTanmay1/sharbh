#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 external tests for `srxd` reload drain, wakeups, draft cron, loopback probe, and env control (`ADR-0044`).

use rusqlite::{Connection, params};
use srx_kernel::SilentCheckPredicate;
use srx_proto::{
    AutopilotExplainDto, AutopilotExplainReq, CMD_AUTOPILOT_EXPLAIN, CMD_DAEMON_DRAIN_RELOAD,
    CMD_ENV_CONTROL, CMD_WAKEUP_DELETE, CMD_WAKEUP_EXPLAIN, CMD_WAKEUP_LIST, CMD_WAKEUP_UPSERT,
    CapFlags, DrainReloadReq, DrainReloadResp, EnvAction, EnvControlReq, EnvControlResp,
    RpcEnvelope, SocketPlane, WakeupDeleteReq, WakeupExplainDto, WakeupExplainReq, WakeupListReq,
    WakeupRuleDto, WakeupUpsertReq,
};
use srx_store::{KernelStore, LocalAutomationRecord};
use srxd::workflow_parity::{WakeupTriggerEvent, probe_loopback_http10_ready};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonRuntime};
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use uuid::Uuid;

fn open_test_daemon() -> (std::path::PathBuf, DaemonRuntime) {
    let root = std::env::temp_dir().join(format!("srxd-mva-test-{}", Uuid::now_v7()));
    let state = root.join("state");
    let ws = root.join("ws");
    std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))
        .unwrap_or_else(|e| panic!("open daemon: {e}"));
    (root, rt)
}

fn call_json<T: serde::Serialize>(
    rt: &DaemonRuntime,
    plane: SocketPlane,
    kind: u16,
    req: &T,
) -> Result<Vec<u8>, srxd::DaemonError> {
    let body_bytes = serde_json::to_vec(req).unwrap_or_else(|e| panic!("encode req: {e}"));
    let (resp, _) = rt.handle_rpc(
        plane,
        &RpcEnvelope {
            proto_version: DAEMON_PROTO_VERSION,
            kind,
            body_bytes,
            ext_bytes: Vec::new(),
        },
    )?;
    Ok(resp)
}

fn seed_task(state_dir: &std::path::Path, task_id: [u8; 16]) {
    let db = state_dir.join("srx-kernel.db");
    let conn = Connection::open(&db).unwrap_or_else(|e| panic!("open db: {e}"));
    let cid = *Uuid::now_v7().as_bytes();
    let change_id = *Uuid::now_v7().as_bytes();
    let payload_sha256 = [0x01u8; 32];
    conn.execute(
        "INSERT INTO dag_nodes (
            task_id, campaign_id, change_id, kind, state, generation, attempt,
            max_generations, max_attempts_per_generation, priority, payload_sha256,
            created_ns, updated_ns
         ) VALUES (?1, ?2, ?3, 'Worker', 'Pending', 1, 0, 3, 2, 1, ?4, 100, 100)",
        params![
            task_id.as_slice(),
            cid.as_slice(),
            change_id.as_slice(),
            payload_sha256.as_slice(),
        ],
    )
    .unwrap_or_else(|e| panic!("seed task: {e}"));
}

#[test]
fn daemon_reload_advertises_cap_validates_deadline_and_increments_gen() {
    assert!(DaemonRuntime::DAEMON_SUPPORTED_CAPS.contains(CapFlags::WORKFLOW_PARITY_V1));
    let (root, rt) = open_test_daemon();

    let dry: DrainReloadResp = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Admin,
            CMD_DAEMON_DRAIN_RELOAD,
            &DrainReloadReq {
                dry_run: true,
                deadline_ms: 150,
                force: false,
            },
        )
        .unwrap_or_else(|e| panic!("dry reload: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode dry: {e}"));
    assert_eq!(dry.reload_gen, 0);
    assert!(!dry.force_required);

    assert!(
        call_json(
            &rt,
            SocketPlane::Admin,
            CMD_DAEMON_DRAIN_RELOAD,
            &DrainReloadReq {
                dry_run: true,
                deadline_ms: 10,
                force: false,
            },
        )
        .is_err()
    );

    let live: DrainReloadResp = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Admin,
            CMD_DAEMON_DRAIN_RELOAD,
            &DrainReloadReq {
                dry_run: false,
                deadline_ms: 150,
                force: false,
            },
        )
        .unwrap_or_else(|e| panic!("live reload: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode live: {e}"));
    assert_eq!(live.reload_gen, 1);

    drop(rt);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wakeup_crud_breaker_pause_human_reset_and_draft_cron_explain() {
    let (root, rt) = open_test_daemon();
    let ws_id = Uuid::now_v7();
    let task_id = Uuid::now_v7();
    seed_task(&rt.config.state_dir, *task_id.as_bytes());
    let pred_hex = "ab".repeat(32);
    let pred = serde_json::to_string(&SilentCheckPredicate::FileDigestEquals {
        path_rel: "src/lib.rs".to_owned(),
        blake3_hex: pred_hex.clone(),
    })
    .unwrap_or_else(|e| panic!("encode pred: {e}"));

    let created: WakeupRuleDto = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_WAKEUP_UPSERT,
            &WakeupUpsertReq {
                wakeup_id: None,
                workspace_id: ws_id.to_string(),
                task_id: task_id.to_string(),
                trigger_kind: "file_digest".to_owned(),
                predicate_jcs: pred.clone(),
                max_fires: 5,
                cooldown_secs: 15,
                deadline_ns: None,
                enabled: true,
                human_confirmed_reset: false,
            },
        )
        .unwrap_or_else(|e| panic!("wakeup upsert: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode wakeup: {e}"));

    let listed: Vec<WakeupRuleDto> = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_WAKEUP_LIST,
            &WakeupListReq {
                workspace_id: ws_id.to_string(),
            },
        )
        .unwrap_or_else(|e| panic!("wakeup list: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode list: {e}"));
    assert_eq!(listed.len(), 1);

    // 3 matching events trip the breaker pause.
    let ev = WakeupTriggerEvent::FileDigestChanged {
        workspace_id: *ws_id.as_bytes(),
        path_rel: "src/lib.rs".to_owned(),
        blake3_hex: pred_hex,
    };
    for i in 0..3_i64 {
        let now = 1_000_000_000_000_i64 + i * 20_000_000_000_i64;
        let out = rt
            .evaluate_wakeup_rules(&ev, now)
            .unwrap_or_else(|e| panic!("eval {i}: {e}"));
        assert_eq!(out[0].1, "Fired");
    }

    let exp: WakeupExplainDto = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_WAKEUP_EXPLAIN,
            &WakeupExplainReq {
                wakeup_id: created.wakeup_id.clone(),
            },
        )
        .unwrap_or_else(|e| panic!("wakeup explain: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode explain: {e}"));
    assert!(exp.breaker_paused);
    assert_eq!(exp.pass_count, 3);

    // Re-enable without human_confirmed_reset fails closed.
    assert!(
        call_json(
            &rt,
            SocketPlane::Client,
            CMD_WAKEUP_UPSERT,
            &WakeupUpsertReq {
                wakeup_id: Some(created.wakeup_id.clone()),
                workspace_id: ws_id.to_string(),
                task_id: task_id.to_string(),
                trigger_kind: "file_digest".to_owned(),
                predicate_jcs: pred.clone(),
                max_fires: 5,
                cooldown_secs: 15,
                deadline_ns: None,
                enabled: true,
                human_confirmed_reset: false,
            },
        )
        .is_err()
    );
    // With human_confirmed_reset clears breaker_paused.
    let reset: WakeupRuleDto = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_WAKEUP_UPSERT,
            &WakeupUpsertReq {
                wakeup_id: Some(created.wakeup_id.clone()),
                workspace_id: ws_id.to_string(),
                task_id: task_id.to_string(),
                trigger_kind: "file_digest".to_owned(),
                predicate_jcs: pred,
                max_fires: 5,
                cooldown_secs: 15,
                deadline_ns: None,
                enabled: true,
                human_confirmed_reset: true,
            },
        )
        .unwrap_or_else(|e| panic!("reset wakeup: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode reset: {e}"));
    assert!(!reset.breaker_paused);

    let _ = call_json(
        &rt,
        SocketPlane::Client,
        CMD_WAKEUP_DELETE,
        &WakeupDeleteReq {
            wakeup_id: created.wakeup_id,
        },
    )
    .unwrap_or_else(|e| panic!("delete wakeup: {e}"));

    // Draft cron tick + autopilot explain.
    let aid_ok = *Uuid::now_v7().as_bytes();
    let aid_tz = *Uuid::now_v7().as_bytes();
    {
        let db = KernelStore::open_read_only(&rt.config.state_dir.join("srx-kernel.db"));
        drop(db);
        let conn = Connection::open(rt.config.state_dir.join("srx-kernel.db"))
            .unwrap_or_else(|e| panic!("open db: {e}"));
        conn.execute(
            "INSERT INTO local_automations (automation_id, repo_root, cron_expr, prompt_text, autonomy_mode, egress_tier, enabled, created_ns, timezone)
             VALUES (?1, '/repo', '0 * * * *', 'utc check', 1, 0, 1, 100, '+05:30')",
            params![aid_ok.as_slice()],
        )
        .unwrap_or_else(|e| panic!("insert auto ok: {e}"));
        conn.execute(
            "INSERT INTO local_automations (automation_id, repo_root, cron_expr, prompt_text, autonomy_mode, egress_tier, enabled, created_ns, timezone)
             VALUES (?1, '/repo', '0 * * * *', 'ny check', 1, 0, 1, 100, 'America/New_York')",
            params![aid_tz.as_slice()],
        )
        .unwrap_or_else(|e| panic!("insert auto tz: {e}"));
    }
    let _ = std::mem::size_of::<LocalAutomationRecord>();
    let tick = rt
        .tick_due_draft_schedules(60_000_000_000)
        .unwrap_or_else(|e| panic!("tick draft: {e}"));
    assert_eq!(tick.enqueued, vec![aid_ok]);
    assert_eq!(tick.paused.len(), 1);
    assert_eq!(tick.paused[0].0, aid_tz);

    let auto_exp: AutopilotExplainDto = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_AUTOPILOT_EXPLAIN,
            &AutopilotExplainReq {
                automation_id: Uuid::from_bytes(aid_tz).to_string(),
            },
        )
        .unwrap_or_else(|e| panic!("autopilot explain: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode autopilot explain: {e}"));
    assert!(auto_exp.draft_only);
    assert!(auto_exp.paused_reason.is_some());

    drop(rt);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn loopback_ready_probe_accepts_200_and_rejects_redirect_and_500() {
    for (status, expected_ok) in [("200 OK", true), ("302 Found", false), ("500 Err", false)] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf);
                let resp = format!("HTTP/1.0 {status}\r\nContent-Length: 2\r\n\r\nok");
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let res = probe_loopback_http10_ready(port, "/health");
        assert_eq!(res.is_ok(), expected_ok, "status={status} res={res:?}");
        let _ = handle.join();
    }
}

#[test]
fn env_control_enforces_digest_approval_start_list_and_stop() {
    let (root, rt) = open_test_daemon();
    let digest = "cd".repeat(32);

    // Unapproved start fails closed.
    assert!(
        call_json(
            &rt,
            SocketPlane::Client,
            CMD_ENV_CONTROL,
            &EnvControlReq {
                action: EnvAction::Start,
                workspace_id: "ws-1".to_owned(),
                env_name: Some("api".to_owned()),
                manifest_blake3_hex: Some(digest.clone()),
            },
        )
        .is_err()
    );

    let _ = call_json(
        &rt,
        SocketPlane::Client,
        CMD_ENV_CONTROL,
        &EnvControlReq {
            action: EnvAction::Approve,
            workspace_id: "ws-1".to_owned(),
            env_name: Some("api".to_owned()),
            manifest_blake3_hex: Some(digest.clone()),
        },
    )
    .unwrap_or_else(|e| panic!("approve env: {e}"));

    let started: EnvControlResp = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_ENV_CONTROL,
            &EnvControlReq {
                action: EnvAction::Start,
                workspace_id: "ws-1".to_owned(),
                env_name: Some("api".to_owned()),
                manifest_blake3_hex: Some(digest),
            },
        )
        .unwrap_or_else(|e| panic!("start env: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode start: {e}"));
    assert_eq!(started.envs.len(), 1);
    assert!(started.envs[0].running);
    assert!((20_000..=29_999).contains(&started.envs[0].ports[0]));

    let listed: EnvControlResp = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_ENV_CONTROL,
            &EnvControlReq {
                action: EnvAction::List,
                workspace_id: "ws-1".to_owned(),
                env_name: None,
                manifest_blake3_hex: None,
            },
        )
        .unwrap_or_else(|e| panic!("list env: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode list: {e}"));
    assert_eq!(listed.envs.len(), 1);

    let stopped: EnvControlResp = serde_json::from_slice(
        &call_json(
            &rt,
            SocketPlane::Client,
            CMD_ENV_CONTROL,
            &EnvControlReq {
                action: EnvAction::Stop,
                workspace_id: "ws-1".to_owned(),
                env_name: Some("api".to_owned()),
                manifest_blake3_hex: None,
            },
        )
        .unwrap_or_else(|e| panic!("stop env: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode stop: {e}"));
    assert!(!stopped.envs[0].running);

    drop(rt);
    let _ = std::fs::remove_dir_all(&root);
}
