#![forbid(unsafe_code)]

//! End-to-end tests for `RFC-C2` stateful runtime twin RPCs (`0x0D99..=0x0D9C`),
//! `Lane::Control` teardown isolation, stale `SIGKILL` lease reaping, and `srx_twin_v1` audits.

use rusqlite::{Connection, OpenFlags, params};
use srx_kernel::{TWIN_EXT_JCS_KEY, TwinExtV1};
use srx_proto::{
    EXT_CAP_TWIN_V1, EgressTier, RpcEnvelope, SocketPlane, TwinBackendKind, TwinDiffVerdict,
    TwinLifecycleState, TwinReplayStepReq, TwinSnapshotDiffReq, TwinSpawnReq, TwinTeardownReq,
    rpc_kind,
};
use srx_sandbox::{
    RuntimeTwinProvider, TwinInfraError, TwinProviderHandle, TwinSnapshotArtifact,
    TwinSpawnRequest, TwinStepRequest, TwinStepResult, format_runtime_twin_lease_path,
};
use srx_store::CAS_OWNER_RUNTIME_TWIN;
use srxd::rpc_lanes::{Lane, RpcLanes};
use srxd::twin::{reap_stale_runtime_twins, require_twin_cap};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

struct FakeTwinProvider {
    next_gen: AtomicU8,
    fail_first_step: bool,
}

impl RuntimeTwinProvider for FakeTwinProvider {
    fn probe_twin_backend(
        &self,
        requested: TwinBackendKind,
    ) -> Result<TwinBackendKind, TwinInfraError> {
        Ok(match requested {
            TwinBackendKind::Auto => TwinBackendKind::Mandrh,
            other => other,
        })
    }

    fn spawn_twin(&self, req: &TwinSpawnRequest) -> Result<TwinProviderHandle, TwinInfraError> {
        let g = self
            .next_gen
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        Ok(TwinProviderHandle {
            twin_id: req.twin_id,
            backend: TwinBackendKind::Mandrh,
            vm_gen_id: [g; 16],
            prng_reseeded: true,
            memory_mib: req.memory_mib,
            pid: std::process::id(),
            worktree_path: format_runtime_twin_lease_path(req.twin_id),
        })
    }

    fn replay_step(
        &self,
        handle: &TwinProviderHandle,
        step: &TwinStepRequest,
    ) -> Result<TwinStepResult, TwinInfraError> {
        let is_base = handle.vm_gen_id[0] == 1;
        let exit_code = if self.fail_first_step && is_base {
            1
        } else {
            0
        };
        let mut h = blake3::Hasher::new();
        h.update(&handle.vm_gen_id);
        h.update(&step.step_seq.to_be_bytes());
        Ok(TwinStepResult {
            exit_code,
            state_digest: *h.finalize().as_bytes(),
            infra_diverged: false,
            detail: if exit_code == 0 {
                "ok".to_owned()
            } else {
                "reproduced".to_owned()
            },
        })
    }

    fn capture_snapshot(
        &self,
        handle: &TwinProviderHandle,
    ) -> Result<TwinSnapshotArtifact, TwinInfraError> {
        let mut entries = BTreeMap::new();
        entries.insert("vm.gen".to_owned(), format!("{}", handle.vm_gen_id[0]));
        Ok(TwinSnapshotArtifact {
            twin_id: handle.twin_id,
            state_digest: [handle.vm_gen_id[0]; 32],
            entries,
        })
    }

    fn teardown_twin(
        &self,
        _handle: &TwinProviderHandle,
        _force_sigkill: bool,
    ) -> Result<(), TwinInfraError> {
        Ok(())
    }
}

fn open_temp_daemon(
    provider: Option<Arc<dyn RuntimeTwinProvider>>,
) -> Result<(DaemonRuntime, PathBuf), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-twin-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws)?;
    let mut rt = DaemonRuntime::open(DaemonConfig::zero_config(dir.clone(), ws))?;
    if let Some(p) = provider {
        rt = rt.with_twin_provider(p);
    }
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

#[tokio::test]
async fn twin_lanes_caps_and_control_teardown_bypasses_saturated_sandbox()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(Lane::for_kind(rpc_kind::CMD_MN_TWIN_SPAWN), Lane::Sandbox);
    assert_eq!(
        Lane::for_kind(rpc_kind::CMD_MN_TWIN_REPLAY_STEP),
        Lane::Sandbox
    );
    assert_eq!(
        Lane::for_kind(rpc_kind::CMD_MN_TWIN_SNAPSHOT_DIFF),
        Lane::Review
    );
    assert_eq!(
        Lane::for_kind(rpc_kind::CMD_MN_TWIN_TEARDOWN),
        Lane::Control
    );
    assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_TWIN_V1));
    assert!(require_twin_cap(&[EXT_CAP_TWIN_V1.to_owned()]).is_ok());
    assert!(require_twin_cap(&["repro_v1".to_owned()]).is_err());

    let lanes = RpcLanes::new();
    let p1 = lanes
        .semaphore(Lane::Sandbox)
        .clone()
        .acquire_owned()
        .await?;
    let p2 = lanes
        .semaphore(Lane::Sandbox)
        .clone()
        .acquire_owned()
        .await?;
    let started = Instant::now();
    let ctrl = tokio::time::timeout(
        Duration::from_millis(250),
        lanes.semaphore(Lane::Control).clone().acquire_owned(),
    )
    .await??;
    assert!(started.elapsed() < Duration::from_millis(250));
    drop((ctrl, p1, p2));
    Ok(())
}

#[test]
fn twin_lifecycle_audit_single_vm_and_stale_sigkill_reap() -> Result<(), Box<dyn std::error::Error>>
{
    let skel_json = r#"{"trace_id":"abcd","spans":[]}"#.to_owned();
    let skel_digest = *blake3::hash(skel_json.as_bytes()).as_bytes();
    let caps = vec![EXT_CAP_TWIN_V1.to_owned()];

    // Unconfigured default provider must fail with TwinInfraDiverged, never downgrade.
    let (rt_unconf, dir_u) = open_temp_daemon(None)?;
    let spawn_req = TwinSpawnReq {
        repro_id: [0x11; 16],
        skeleton_blake3: skel_digest,
        skeleton_json: Some(skel_json),
        backend: TwinBackendKind::Auto,
        memory_mib: 512,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc123".to_owned(),
    };
    match rt_unconf.handle_twin_spawn(SocketPlane::Client, "operator", &spawn_req) {
        Err(err) => assert!(err.to_string().contains("TwinInfraDiverged")),
        Ok(_) => return Err("expected TwinInfraDiverged on unconfigured provider".into()),
    }
    let _ = std::fs::remove_dir_all(&dir_u);

    // Configured fake provider exercises spawn -> single-vm block -> teardown -> spawn -> diff.
    let provider = Arc::new(FakeTwinProvider {
        next_gen: AtomicU8::new(0),
        fail_first_step: true,
    });
    let (rt, dir) = open_temp_daemon(Some(provider))?;

    // Missing EXT_CAP_TWIN_V1 rejected at RPC dispatch.
    let missing_cap: Result<srx_proto::TwinSpawnResp, _> = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_SPAWN,
        &spawn_req,
        &[],
    );
    assert!(missing_cap.is_err());

    // Worker plane denied.
    assert!(
        rt.handle_twin_spawn(SocketPlane::Worker, "worker", &spawn_req)
            .is_err()
    );

    // Non-AirgapLocal denied by inv-twin-airgap.
    let mut bad_egress = spawn_req.clone();
    bad_egress.egress_tier = EgressTier::InternetRelay;
    assert!(
        rt.handle_twin_spawn(SocketPlane::Client, "operator", &bad_egress)
            .is_err()
    );

    let base_spawn = call_with_caps::<_, srx_proto::TwinSpawnResp>(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_SPAWN,
        &spawn_req,
        &caps,
    )?;
    assert!(base_spawn.prng_reseeded);
    assert_ne!(base_spawn.vm_gen_id, [0u8; 16]);

    // Second concurrent VM twin blocked by inv-twin-single-vm.
    assert!(
        rt.handle_twin_spawn(SocketPlane::Client, "operator", &spawn_req)
            .is_err()
    );

    let base_step: srx_proto::TwinReplayStepResp = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_REPLAY_STEP,
        &TwinReplayStepReq {
            twin_id: base_spawn.twin_id,
            step_seq: 1,
            command: "srx-replay".to_owned(),
            args: vec![],
            timeout_ms: 5_000,
        },
        &caps,
    )?;
    assert_eq!(base_step.exit_code, 1);

    let td1: srx_proto::TwinTeardownResp = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_TEARDOWN,
        &TwinTeardownReq {
            twin_id: base_spawn.twin_id,
            reason: "done base".to_owned(),
            force_sigkill: false,
        },
        &caps,
    )?;
    assert!(td1.released_lease);
    assert_eq!(td1.unpinned_cas, 1);
    assert_eq!(td1.terminated_state, TwinLifecycleState::Stopped);

    // Spawn candidate twin, step passes -> diff classifies FixedGreen.
    let cand_spawn: srx_proto::TwinSpawnResp = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_SPAWN,
        &spawn_req,
        &caps,
    )?;
    let cand_step: srx_proto::TwinReplayStepResp = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_REPLAY_STEP,
        &TwinReplayStepReq {
            twin_id: cand_spawn.twin_id,
            step_seq: 1,
            command: "srx-replay".to_owned(),
            args: vec![],
            timeout_ms: 5_000,
        },
        &caps,
    )?;
    assert_eq!(cand_step.exit_code, 0);

    let diff: srx_proto::TwinSnapshotDiffResp = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_MN_TWIN_SNAPSHOT_DIFF,
        &TwinSnapshotDiffReq {
            base_twin_id: base_spawn.twin_id,
            candidate_twin_id: cand_spawn.twin_id,
            repro_id: Some([0x11; 16]),
            skeleton_blake3: skel_digest,
        },
        &caps,
    )?;
    assert_eq!(diff.verdict, TwinDiffVerdict::FixedGreen);
    assert_eq!(diff.changed_keys, vec!["vm.gen".to_owned()]);

    rt.handle_twin_teardown(
        SocketPlane::Client,
        "operator",
        &TwinTeardownReq {
            twin_id: cand_spawn.twin_id,
            reason: "cleanup".to_owned(),
            force_sigkill: true,
        },
    )?;

    // Drain outbox and verify frozen srx-audit.db v1 contains srx_twin_v1 events.
    let drained = rt.drain_outbox()?;
    assert!(drained >= 5);
    let audit_conn =
        Connection::open_with_flags(dir.join("srx-audit.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let user_ver: u32 = audit_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(user_ver, 1);
    let mut stmt = audit_conn.prepare("SELECT ext_jcs FROM audit_events ORDER BY seq ASC")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut twin_events = 0usize;
    for row in rows {
        let ext = row?;
        if ext.contains(TWIN_EXT_JCS_KEY) {
            assert!(TwinExtV1::extract_from_ext_jcs(&ext)?.is_some());
            twin_events += 1;
        }
    }
    assert!(twin_events >= 5);

    // Real SQLite SIGKILL simulation: insert dead-PID worktree_lease + runtime_twin cas_pin.
    let stale_twin_id = [0x99u8; 16];
    let stale_lease_id = [0x88u8; 16];
    let stale_path = format_runtime_twin_lease_path(stale_twin_id);
    let kconn = Connection::open(dir.join("srx-kernel.db"))?;
    kconn.execute(
        "INSERT INTO worktree_leases (lease_id, pid, start_time_ns, worktree_path, created_ns, released_ns)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        params![stale_lease_id.as_slice(), 999_999i64, 1i64, stale_path, 1_000i64],
    )?;
    kconn.execute(
        "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            skel_digest.as_slice(),
            CAS_OWNER_RUNTIME_TWIN,
            stale_twin_id.as_slice(),
            1_000i64
        ],
    )?;

    reap_stale_runtime_twins(&rt);

    let released: Option<i64> = kconn.query_row(
        "SELECT released_ns FROM worktree_leases WHERE lease_id = ?1",
        params![stale_lease_id.as_slice()],
        |r| r.get(0),
    )?;
    assert!(released.is_some());
    let pin_count: i64 = kconn.query_row(
        "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
        params![CAS_OWNER_RUNTIME_TWIN, stale_twin_id.as_slice()],
        |r| r.get(0),
    )?;
    assert_eq!(pin_count, 0);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

struct FailingTeardownProvider {
    next_gen: AtomicU8,
}

impl RuntimeTwinProvider for FailingTeardownProvider {
    fn probe_twin_backend(
        &self,
        requested: TwinBackendKind,
    ) -> Result<TwinBackendKind, TwinInfraError> {
        Ok(match requested {
            TwinBackendKind::Auto => TwinBackendKind::Mandrh,
            other => other,
        })
    }

    fn spawn_twin(&self, req: &TwinSpawnRequest) -> Result<TwinProviderHandle, TwinInfraError> {
        let g = self
            .next_gen
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        Ok(TwinProviderHandle {
            twin_id: req.twin_id,
            backend: TwinBackendKind::Mandrh,
            vm_gen_id: [g; 16],
            prng_reseeded: true,
            memory_mib: req.memory_mib,
            pid: std::process::id(),
            worktree_path: format_runtime_twin_lease_path(req.twin_id),
        })
    }

    fn replay_step(
        &self,
        _handle: &TwinProviderHandle,
        _step: &TwinStepRequest,
    ) -> Result<TwinStepResult, TwinInfraError> {
        Ok(TwinStepResult {
            exit_code: 1,
            state_digest: [0x22; 32],
            infra_diverged: false,
            detail: "reproduced".to_owned(),
        })
    }

    fn capture_snapshot(
        &self,
        handle: &TwinProviderHandle,
    ) -> Result<TwinSnapshotArtifact, TwinInfraError> {
        Ok(TwinSnapshotArtifact {
            twin_id: handle.twin_id,
            state_digest: [0x22; 32],
            entries: BTreeMap::new(),
        })
    }

    fn teardown_twin(
        &self,
        _handle: &TwinProviderHandle,
        _force_sigkill: bool,
    ) -> Result<(), TwinInfraError> {
        Err(TwinInfraError::TeardownFailed("stuck guest".to_owned()))
    }
}

#[test]
fn twin_hardening_blocks_unexecuted_diff_self_diff_secret_skeleton_and_tracks_failed_teardown()
-> Result<(), Box<dyn std::error::Error>> {
    let provider = Arc::new(FailingTeardownProvider {
        next_gen: AtomicU8::new(0),
    });
    let (rt, dir) = open_temp_daemon(Some(provider))?;

    let secret_skel = r#"{"note":"sk-1234567890abcdefghijklmnop"}"#.to_owned();
    let secret_req = TwinSpawnReq {
        repro_id: [0x22; 16],
        skeleton_blake3: *blake3::hash(secret_skel.as_bytes()).as_bytes(),
        skeleton_json: Some(secret_skel),
        backend: TwinBackendKind::Auto,
        memory_mib: 512,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc123".to_owned(),
    };
    assert!(matches!(
        rt.handle_twin_spawn(SocketPlane::Client, "operator", &secret_req),
        Err(DaemonError::Policy(_))
    ));

    let skel_json = r#"{"trace_id":"1234","spans":[]}"#.to_owned();
    let skel_digest = *blake3::hash(skel_json.as_bytes()).as_bytes();
    let spawn_req = TwinSpawnReq {
        repro_id: [0x22; 16],
        skeleton_blake3: skel_digest,
        skeleton_json: Some(skel_json),
        backend: TwinBackendKind::Auto,
        memory_mib: 512,
        egress_tier: EgressTier::AirgapLocal,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc123".to_owned(),
    };

    let base = rt.handle_twin_spawn(SocketPlane::Client, "operator", &spawn_req)?;
    let _ = rt.handle_twin_replay_step(
        SocketPlane::Client,
        "operator",
        &TwinReplayStepReq {
            twin_id: base.twin_id,
            step_seq: 1,
            command: "srx-replay".to_owned(),
            args: vec![],
            timeout_ms: 5_000,
        },
    )?;

    // Self-diff rejected.
    assert!(matches!(
        rt.handle_twin_snapshot_diff(
            SocketPlane::Client,
            "operator",
            &TwinSnapshotDiffReq {
                base_twin_id: base.twin_id,
                candidate_twin_id: base.twin_id,
                repro_id: Some([0x22; 16]),
                skeleton_blake3: skel_digest,
            }
        ),
        Err(DaemonError::BadRequest(_))
    ));

    // Failing teardown updates registry status to InfraDiverged.
    let td = rt.handle_twin_teardown(
        SocketPlane::Client,
        "operator",
        &TwinTeardownReq {
            twin_id: base.twin_id,
            reason: "stop".to_owned(),
            force_sigkill: true,
        },
    )?;
    assert_eq!(td.terminated_state, TwinLifecycleState::InfraDiverged);
    let base_status = rt
        .list_twin_statuses()
        .into_iter()
        .find(|s| s.twin_id == base.twin_id)
        .ok_or("missing base twin status")?;
    assert_eq!(base_status.state, TwinLifecycleState::InfraDiverged);

    // Spawn candidate without executing any replay step -> diff MUST be rejected.
    let cand = rt.handle_twin_spawn(SocketPlane::Client, "operator", &spawn_req)?;
    assert!(matches!(
        rt.handle_twin_snapshot_diff(
            SocketPlane::Client,
            "operator",
            &TwinSnapshotDiffReq {
                base_twin_id: base.twin_id,
                candidate_twin_id: cand.twin_id,
                repro_id: Some([0x22; 16]),
                skeleton_blake3: skel_digest,
            }
        ),
        Err(DaemonError::BadRequest(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
