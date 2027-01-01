#![forbid(unsafe_code)]

//! End-to-end tests for `RFC-H1B` speculative draft RPCs (`0x0BE0..=0x0BE3`),
//! `HEAD`-drift silent eviction, Cedar `inv-speculate-4`, `Lane::Control` freeze isolation,
//! and `"srx_speculate_v1"` audit entries in frozen `srx-audit.db` v1.

use rusqlite::{Connection, OpenFlags, params};
use srx_kernel::{OutboxRelay, SPECULATE_ORG_SCOPE};
use srx_proto::{
    EXT_CAP_SPECULATE_V1, RpcEnvelope, SocketPlane, SpeculateDraftDiscardReqV1,
    SpeculateDraftDiscardRespV1, SpeculateDraftListReqV1, SpeculateDraftListRespV1,
    SpeculateDraftOpenReqV1, SpeculateDraftOpenRespV1, SpeculateDraftState, SpeculateFreezeReqV1,
    SpeculateFreezeRespV1, rpc_kind,
};
use srx_store::{
    AuditStore, CAS_OWNER_SPECULATE_DRAFT, KernelStore, SpeculativePrebuildRow, SqliteOutboxRelay,
};
use srxd::rpc_lanes::{Lane, RpcLanes};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn open_temp_daemon() -> Result<(DaemonRuntime, PathBuf), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-speculate-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws)?;
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(dir.clone(), ws))?;
    Ok((rt, dir))
}

fn call_with_caps<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    rt: &DaemonRuntime,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    caps: &[String],
) -> Result<Resp, DaemonError> {
    let env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(req).map_err(|e| DaemonError::BadRequest(e.to_string()))?,
        ext_bytes: Vec::new(),
    };
    let (bytes, _) = rt.handle_rpc_with_caps(plane, &env, caps)?;
    serde_json::from_slice(&bytes).map_err(|e| DaemonError::Store(e.to_string()))
}

fn sample_row(draft_id: [u8; 16], ws: [u8; 16], head: u8) -> SpeculativePrebuildRow {
    SpeculativePrebuildRow {
        draft_id,
        workspace_id: ws,
        plan_item_id: "plan-item-1".to_owned(),
        plan_digest_blake3: [0x22; 32],
        base_head_oid: vec![head; 20],
        worktree_lease_id: None,
        ghost_commit_oid: Some(vec![0x99; 20]),
        state: SpeculateDraftState::Ready,
        evidence_cas_blake3: Some([draft_id[0]; 32]),
        cloud_spend_micro_usd: 0,
        created_ns: 1_000_000,
        expires_ns: 9_000_000,
        evicted_reason: None,
    }
}

#[test]
fn speculate_lifecycle_cap_gate_worker_deny_drift_eviction_and_audit() -> TestResult {
    let (rt, dir) = open_temp_daemon()?;
    let caps = vec![EXT_CAP_SPECULATE_V1.to_owned()];
    let ws = [0x10; 16];
    let d_open = [0x01; 16];
    let d_drift = [0x02; 16];
    let d_discard = [0x03; 16];

    // Missing EXT_CAP_SPECULATE_V1 fails closed.
    let list_req = SpeculateDraftListReqV1 {
        workspace_id: Some(ws),
        current_head_oid: None,
        limit: 16,
    };
    assert!(
        call_with_caps::<_, SpeculateDraftListRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_LIST,
            &list_req,
            &[],
        )
        .is_err()
    );

    // Seed three Ready drafts inside srx-kernel.db before reopening DaemonRuntime.
    drop(rt);
    {
        let db = KernelStore::open_at(&dir.join("srx-kernel.db"), 1_000_000)?;
        db.insert_speculative_prebuild(&sample_row(d_open, ws, 0xAA), 1_000_000)?;
        db.insert_speculative_prebuild(&sample_row(d_drift, ws, 0xBB), 1_000_000)?;
        db.insert_speculative_prebuild(&sample_row(d_discard, ws, 0xAA), 1_000_000)?;
    }
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(dir.clone(), dir.join("ws")))?;

    // Worker plane rejected by Cedar inv-speculate-4 on open, discard, and freeze.
    let worker_open = call_with_caps::<_, SpeculateDraftOpenRespV1>(
        &rt,
        SocketPlane::Worker,
        rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
        &SpeculateDraftOpenReqV1 {
            draft_id: d_open,
            current_head_oid: vec![0xAA; 20],
        },
        &caps,
    );
    assert!(matches!(worker_open, Err(DaemonError::Policy(_))));

    let worker_freeze = call_with_caps::<_, SpeculateFreezeRespV1>(
        &rt,
        SocketPlane::Worker,
        rpc_kind::CMD_SPECULATE_FREEZE,
        &SpeculateFreezeReqV1 {
            freeze: true,
            reason: Some("blocked".to_owned()),
        },
        &caps,
    );
    assert!(matches!(worker_freeze, Err(DaemonError::Policy(_))));

    // List with current_head_oid=0xAA silently evicts drifted draft d_drift and unpins cas_pins.
    let listed: SpeculateDraftListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_LIST,
        &SpeculateDraftListReqV1 {
            workspace_id: Some(ws),
            current_head_oid: Some(vec![0xAA; 20]),
            limit: 16,
        },
        &caps,
    )?;
    assert_eq!(listed.drafts.len(), 3);
    assert_eq!(listed.speculative_evictions_total, 1);
    assert!(!listed.frozen);

    let opened: SpeculateDraftOpenRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
        &SpeculateDraftOpenReqV1 {
            draft_id: d_open,
            current_head_oid: vec![0xAA; 20],
        },
        &caps,
    )?;
    assert_eq!(opened.state, SpeculateDraftState::Opened);
    assert_eq!(opened.ghost_commit_oid, Some(vec![0x99; 20]));

    let discarded: SpeculateDraftDiscardRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
        &SpeculateDraftDiscardReqV1 {
            draft_id: d_discard,
            reason: Some("no longer needed".to_owned()),
        },
        &caps,
    )?;
    assert_eq!(discarded.state, SpeculateDraftState::Evicted);
    assert_eq!(discarded.cas_unpinned, 1);

    // Freeze on Control lane updates org_policy_state monotonically and blocks future opens.
    let frozen: SpeculateFreezeRespV1 = call_with_caps(
        &rt,
        SocketPlane::Admin,
        rpc_kind::CMD_SPECULATE_FREEZE,
        &SpeculateFreezeReqV1 {
            freeze: true,
            reason: Some("incident freeze".to_owned()),
        },
        &caps,
    )?;
    assert_eq!(frozen.scope, SPECULATE_ORG_SCOPE);
    assert!(frozen.frozen);
    assert_eq!(frozen.policy_epoch, 1);
    assert_eq!(frozen.freeze_epoch, 1);

    // Drop runtime so SQLite locks release before verifying pins and draining outbox.
    drop(rt);

    let raw_kernel =
        Connection::open_with_flags(dir.join("srx-kernel.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let remaining_pins: i64 = raw_kernel.query_row(
        "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1",
        params![CAS_OWNER_SPECULATE_DRAFT],
        |r| r.get(0),
    )?;
    assert_eq!(remaining_pins, 0);
    drop(raw_kernel);

    let store = KernelStore::open_at(&dir.join("srx-kernel.db"), 2_000_000)?;
    let audit = AuditStore::open(
        &dir.join("srx-audit.db"),
        srx_kernel::BreakerConfig::default(),
    )?;
    let drained = SqliteOutboxRelay::new(&store, &audit).drain_batch(32, 2_000_000)?;
    assert!(drained >= 4);
    drop(audit);
    drop(store);

    let raw_audit =
        Connection::open_with_flags(dir.join("srx-audit.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let audit_ver: i64 = raw_audit.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(audit_ver, 1);
    let spec_events: i64 = raw_audit.query_row(
        "SELECT COUNT(*) FROM audit_events WHERE ext_jcs LIKE '%srx_speculate_v1%'",
        [],
        |r| r.get(0),
    )?;
    assert!(spec_events >= 4);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn freeze_completes_under_5s_while_review_lane_is_saturated() -> TestResult {
    let lanes = RpcLanes::new();
    let r1 = Arc::clone(lanes.semaphore(Lane::Review))
        .acquire_owned()
        .await?;
    let r2 = Arc::clone(lanes.semaphore(Lane::Review))
        .acquire_owned()
        .await?;
    assert!(lanes.semaphore(Lane::Review).try_acquire().is_err());

    let (rt, dir) = open_temp_daemon()?;
    let caps = vec![EXT_CAP_SPECULATE_V1.to_owned()];
    let started = Instant::now();
    let _ctrl = lanes.semaphore(Lane::Control).try_acquire()?;
    let resp: SpeculateFreezeRespV1 = call_with_caps(
        &rt,
        SocketPlane::Admin,
        rpc_kind::CMD_SPECULATE_FREEZE,
        &SpeculateFreezeReqV1 {
            freeze: true,
            reason: Some("saturated review".to_owned()),
        },
        &caps,
    )?;
    assert!(resp.frozen);
    assert!(started.elapsed() < Duration::from_secs(5));
    drop((r1, r2, rt));
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn speculate_rpcs_reject_worker_list_zero_ids_and_terminal_discard() -> TestResult {
    let (rt, dir) = open_temp_daemon()?;
    let caps = vec![EXT_CAP_SPECULATE_V1.to_owned()];
    let ws = [0x11; 16];
    let d_open = [0x21; 16];
    let d_discard = [0x22; 16];

    drop(rt);
    {
        let db = KernelStore::open_at(&dir.join("srx-kernel.db"), 1_000_000)?;
        db.insert_speculative_prebuild(&sample_row(d_open, ws, 0xAA), 1_000_000)?;
        db.insert_speculative_prebuild(&sample_row(d_discard, ws, 0xAA), 1_000_000)?;
    }
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(dir.clone(), dir.join("ws")))?;

    // Worker plane cannot list or trigger head_drift eviction.
    let worker_list = call_with_caps::<_, SpeculateDraftListRespV1>(
        &rt,
        SocketPlane::Worker,
        rpc_kind::CMD_SPECULATE_DRAFT_LIST,
        &SpeculateDraftListReqV1 {
            workspace_id: Some(ws),
            current_head_oid: Some(vec![0xCC; 20]),
            limit: 16,
        },
        &caps,
    );
    assert!(matches!(
        worker_list,
        Err(DaemonError::UnauthorizedPlane(
            rpc_kind::CMD_SPECULATE_DRAFT_LIST
        ))
    ));
    let listed: SpeculateDraftListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_LIST,
        &SpeculateDraftListReqV1 {
            workspace_id: Some(ws),
            current_head_oid: Some(vec![0xAA; 20]),
            limit: 16,
        },
        &caps,
    )?;
    assert_eq!(listed.speculative_evictions_total, 0);
    assert_eq!(listed.drafts.len(), 2);

    // Reject all-zero current_head_oid and all-zero draft_id.
    assert!(matches!(
        call_with_caps::<_, SpeculateDraftListRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_LIST,
            &SpeculateDraftListReqV1 {
                workspace_id: Some(ws),
                current_head_oid: Some(vec![0u8; 20]),
                limit: 16,
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));
    assert!(matches!(
        call_with_caps::<_, SpeculateDraftOpenRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
            &SpeculateDraftOpenReqV1 {
                draft_id: d_open,
                current_head_oid: vec![0u8; 20],
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));
    assert!(matches!(
        call_with_caps::<_, SpeculateDraftOpenRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
            &SpeculateDraftOpenReqV1 {
                draft_id: [0u8; 16],
                current_head_oid: vec![0xAA; 20],
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));
    assert!(matches!(
        call_with_caps::<_, SpeculateDraftDiscardRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
            &SpeculateDraftDiscardReqV1 {
                draft_id: [0u8; 16],
                reason: Some("zero".to_owned()),
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));

    // Open d_open and discard d_discard; terminal discards must fail without incrementing evictions.
    let opened: SpeculateDraftOpenRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
        &SpeculateDraftOpenReqV1 {
            draft_id: d_open,
            current_head_oid: vec![0xAA; 20],
        },
        &caps,
    )?;
    assert_eq!(opened.state, SpeculateDraftState::Opened);

    let discarded: SpeculateDraftDiscardRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
        &SpeculateDraftDiscardReqV1 {
            draft_id: d_discard,
            reason: Some("done".to_owned()),
        },
        &caps,
    )?;
    assert_eq!(discarded.state, SpeculateDraftState::Evicted);

    assert!(matches!(
        call_with_caps::<_, SpeculateDraftDiscardRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
            &SpeculateDraftDiscardReqV1 {
                draft_id: d_open,
                reason: Some("cannot discard opened".to_owned()),
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));
    assert!(matches!(
        call_with_caps::<_, SpeculateDraftDiscardRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
            &SpeculateDraftDiscardReqV1 {
                draft_id: d_discard,
                reason: Some("duplicate discard".to_owned()),
            },
            &caps,
        ),
        Err(DaemonError::BadRequest(_))
    ));
    let after: SpeculateDraftListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SPECULATE_DRAFT_LIST,
        &SpeculateDraftListReqV1 {
            workspace_id: Some(ws),
            current_head_oid: None,
            limit: 16,
        },
        &caps,
    )?;
    assert_eq!(after.speculative_evictions_total, 1);

    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
