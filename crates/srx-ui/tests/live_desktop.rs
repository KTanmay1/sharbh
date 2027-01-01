#[cfg(unix)]
mod unix_desktop_tests {
    use srx_icons::theme::ThemeId;
    use srx_kit::SurfaceError;
    use srx_proto::{
        ActionRisk, ApprovalDecideReq, CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_INDEX_STATUS,
        CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
        CMD_MCP_STATUS, CMD_PAIR_CREATE, CMD_PAIR_LIST, CMD_PING, CMD_PLAN_GRAPH, CMD_RELAY_PROBE,
        CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SESSION_KILL,
        CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN,
        CMD_SESSION_WRITE, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_WORKTREE_APPLY_PATCH,
        CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST, CMD_WORKTREE_REMOVE,
        CMD_WORKTREE_UPDATE_CARD, ContentDigest, EgressTier, FrameFlags, IndexStatusResp,
        KIND_CLIENT_HELLO, KIND_SERVER_HELLO, LiveSessionInfo, MapRpcNode, MapRpcRequest,
        MapRpcResponse, McpCallResp, McpGrantDto, McpGrantsListResp, McpProbeResp, McpRevokeResp,
        McpServerStatusDto, McpStatusResp, McpToolStubDto, PairCreateReq, PairedDeviceRecord,
        PendingApprovalRecord, PlanItemId, PlanKind, PlanListItem, PlanListResponse,
        PlanMutationOp, PlanMutationResponse, PlanOp, PlanProposalApplyResponse, PlanProposalBatch,
        PlanProposalEntry, PlanProposeRequest, PlanProposeResponse, ProtoVersion, RelayProbeResp,
        RelayStatusResp, RpcEnvelope, RunCreateReq, RunRecord, RunUpdateReq, ServerHello,
        SessionKillReq, SessionReadReq, SessionReadResp, SessionResizeReq, SessionSpawnReq,
        SessionWriteReq, SocketPlane, StreamSeqTracker, TrustRank, VerifySelfTestResp,
        VerifyStatusResp, WorktreeApplyPatchReq, WorktreeApplyPatchResp, WorktreeCardState,
        WorktreeCardUpdateReq, WorktreeCreateReq, WorktreeDiffReq, WorktreeDiffResp,
        WorktreeRecord, WorktreeRemoveReq, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use srx_ui::{DesktopLiveAction, DesktopLiveResult, DesktopShell, HeadlessDesktopBackend};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000_000;
        let dir = std::env::temp_dir().join(format!("srx-{tag}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    #[derive(Default)]
    struct MockSessionState {
        alive: bool,
        spawned: bool,
        cols: u16,
        rows: u16,
        chunks: Vec<(u64, String)>,
        next_seq: u64,
    }

    struct MockOrchState {
        worktrees: Vec<WorktreeRecord>,
        runs: Vec<RunRecord>,
        plan_items: Vec<PlanListItem>,
        swarm_events: Vec<srx_proto::SwarmPushEvent>,
        next_wt: u32,
        next_run: u32,
    }

    impl MockOrchState {
        fn new(initial_wt_path: &str) -> Self {
            Self {
                worktrees: vec![WorktreeRecord {
                    id: "wt-1".to_owned(),
                    slug: "alpha".to_owned(),
                    branch: "task/alpha".to_owned(),
                    path: initial_wt_path.to_owned(),
                    base_ref: "HEAD".to_owned(),
                    card_state: WorktreeCardState::InProgress,
                    created_ns: 1,
                    updated_ns: 1,
                }],
                runs: Vec::new(),
                plan_items: vec![
                    PlanListItem {
                        key: "t-alpha".to_owned(),
                        kind: "task".to_owned(),
                        title: "Alpha foundation".to_owned(),
                        status: "done".to_owned(),
                        priority: "p0".to_owned(),
                        epic: None,
                        depends_on: Vec::new(),
                        labels: Vec::new(),
                        content_blake3_hex: "1".repeat(64),
                    },
                    PlanListItem {
                        key: "t-beta".to_owned(),
                        kind: "task".to_owned(),
                        title: "Beta wiring".to_owned(),
                        status: "in_progress".to_owned(),
                        priority: "p1".to_owned(),
                        epic: None,
                        depends_on: vec!["t-alpha".to_owned()],
                        labels: Vec::new(),
                        content_blake3_hex: "2".repeat(64),
                    },
                    PlanListItem {
                        key: "t-gamma".to_owned(),
                        kind: "task".to_owned(),
                        title: "Gamma verify".to_owned(),
                        status: "todo".to_owned(),
                        priority: "p2".to_owned(),
                        epic: None,
                        depends_on: vec!["t-beta".to_owned()],
                        labels: Vec::new(),
                        content_blake3_hex: "3".repeat(64),
                    },
                ],
                swarm_events: vec![srx_proto::SwarmPushEvent {
                    seq: 1,
                    run_id: [3u8; 16],
                    kind: "work_task_done".to_owned(),
                    task_key: "t-ui".to_owned(),
                    wave_index: 0,
                    generation: 1,
                    attempt: 0,
                    status: "passed".to_owned(),
                    exit_code: Some(0),
                    summary: "ok".to_owned(),
                    timestamp_ns: 1,
                }],
                next_wt: 2,
                next_run: 1,
            }
        }
    }

    fn spawn_mock_daemon(state_dir: PathBuf) {
        spawn_mock_daemon_with_worktree(state_dir, "/tmp/alpha".to_owned());
    }

    fn spawn_mock_daemon_with_worktree(state_dir: PathBuf, initial_wt_path: String) {
        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let session_state = Arc::new(Mutex::new(MockSessionState::default()));
        let orch_state = Arc::new(Mutex::new(MockOrchState::new(&initial_wt_path)));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let session_state = Arc::clone(&session_state);
                let orch_state = Arc::clone(&orch_state);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [3u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_PING => serde_json::json!({ "ok": true }).to_string().into_bytes(),
                            CMD_PLAN_GRAPH => {
                                let guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let mut lines =
                                    vec!["```mermaid".to_owned(), "flowchart TD".to_owned()];
                                for it in &guard.plan_items {
                                    let nid = it.key.replace('-', "_");
                                    lines.push(format!(
                                        "    {nid}[\"[{}] {}\"]",
                                        it.status.to_ascii_uppercase(),
                                        it.title
                                    ));
                                }
                                for it in &guard.plan_items {
                                    let to_id = it.key.replace('-', "_");
                                    for dep in &it.depends_on {
                                        let from_id = dep.replace('-', "_");
                                        lines.push(format!("    {from_id} --> {to_id}"));
                                    }
                                }
                                lines.push("```".to_owned());
                                lines.join("\n").into_bytes()
                            }
                            rpc_kind::PLAN_LIST => {
                                let guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                serde_json::to_vec(&PlanListResponse {
                                    items: guard.plan_items.clone(),
                                    diagnostics: Vec::new(),
                                })
                                .unwrap_or_default()
                            }
                            rpc_kind::PLAN_MUTATE => {
                                let op: PlanMutationOp = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(PlanMutationOp::SetStatus {
                                        key: "t-alpha".to_owned(),
                                        status: "done".to_owned(),
                                        expected_blake3_hex: None,
                                    });
                                let mut guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let mut deleted = false;
                                let (item, ev_kind, ev_summary) = match op {
                                    PlanMutationOp::CreateTask { key, title, .. } => {
                                        let rec = PlanListItem {
                                            key: key.clone(),
                                            kind: "task".to_owned(),
                                            title: title.clone(),
                                            status: "todo".to_owned(),
                                            priority: "p2".to_owned(),
                                            epic: None,
                                            depends_on: Vec::new(),
                                            labels: Vec::new(),
                                            content_blake3_hex: "9".repeat(64),
                                        };
                                        guard.plan_items.push(rec.clone());
                                        (
                                            rec,
                                            "plan_task_created",
                                            format!("Created task {key} ({title})"),
                                        )
                                    }
                                    PlanMutationOp::SetStatus { key, status, .. } => {
                                        let rec = if let Some(it) =
                                            guard.plan_items.iter_mut().find(|i| i.key == key)
                                        {
                                            it.status = status.clone();
                                            it.clone()
                                        } else {
                                            guard.plan_items[0].clone()
                                        };
                                        (
                                            rec,
                                            "plan_status_changed",
                                            format!("Set {key} status to {status}"),
                                        )
                                    }
                                    PlanMutationOp::AddDep {
                                        key, blocker_key, ..
                                    } => {
                                        let rec = if let Some(it) =
                                            guard.plan_items.iter_mut().find(|i| i.key == key)
                                        {
                                            if !it.depends_on.contains(&blocker_key) {
                                                it.depends_on.push(blocker_key.clone());
                                            }
                                            it.clone()
                                        } else {
                                            guard.plan_items[0].clone()
                                        };
                                        (
                                            rec,
                                            "plan_dep_added",
                                            format!("Added dep {blocker_key} -> {key}"),
                                        )
                                    }
                                    PlanMutationOp::RemoveDep {
                                        key, blocker_key, ..
                                    } => {
                                        let rec = if let Some(it) =
                                            guard.plan_items.iter_mut().find(|i| i.key == key)
                                        {
                                            it.depends_on.retain(|d| d != &blocker_key);
                                            it.clone()
                                        } else {
                                            guard.plan_items[0].clone()
                                        };
                                        (
                                            rec,
                                            "plan_dep_removed",
                                            format!("Removed dep {blocker_key} -> {key}"),
                                        )
                                    }
                                    PlanMutationOp::UpdateTask {
                                        key,
                                        title,
                                        priority,
                                        ..
                                    } => {
                                        let rec = if let Some(it) =
                                            guard.plan_items.iter_mut().find(|i| i.key == key)
                                        {
                                            if let Some(t) = title {
                                                it.title = t;
                                            }
                                            if let Some(p) = priority {
                                                it.priority = p;
                                            }
                                            it.clone()
                                        } else {
                                            guard.plan_items[0].clone()
                                        };
                                        (rec, "plan_task_updated", format!("Updated task {key}"))
                                    }
                                    PlanMutationOp::DeleteTask { key, .. } => {
                                        let rec = if let Some(pos) =
                                            guard.plan_items.iter().position(|i| i.key == key)
                                        {
                                            deleted = true;
                                            guard.plan_items.remove(pos)
                                        } else {
                                            guard.plan_items[0].clone()
                                        };
                                        (rec, "plan_task_deleted", format!("Deleted task {key}"))
                                    }
                                };
                                let next_seq = guard
                                    .swarm_events
                                    .last()
                                    .map_or(1, |e| e.seq.saturating_add(1));
                                guard.swarm_events.push(srx_proto::SwarmPushEvent {
                                    seq: next_seq,
                                    run_id: [0u8; 16],
                                    kind: ev_kind.to_owned(),
                                    task_key: item.key.clone(),
                                    wave_index: 0,
                                    generation: 0,
                                    attempt: 0,
                                    status: item.status.clone(),
                                    exit_code: None,
                                    summary: ev_summary,
                                    timestamp_ns: next_seq as i64,
                                });
                                serde_json::to_vec(&PlanMutationResponse {
                                    item,
                                    diagnostics: Vec::new(),
                                    readme_synced: true,
                                    deleted,
                                })
                                .unwrap_or_default()
                            }
                            rpc_kind::PLAN_GET => {
                                let req: srx_proto::PlanGetRequest = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(srx_proto::PlanGetRequest {
                                    key: "t-alpha".to_owned(),
                                });
                                let guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let item = guard
                                    .plan_items
                                    .iter()
                                    .find(|i| i.key == req.key)
                                    .cloned()
                                    .unwrap_or_else(|| guard.plan_items[0].clone());
                                serde_json::to_vec(&srx_proto::PlanGetResponse {
                                    item,
                                    body_markdown: format!("# {}\nMock Markdown body.", req.key),
                                    truncated: false,
                                })
                                .unwrap_or_default()
                            }
                            CMD_WORKTREE_LIST => {
                                let guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                serde_json::to_vec(&guard.worktrees).unwrap_or_default()
                            }
                            CMD_WORKTREE_CREATE => {
                                let req: WorktreeCreateReq = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(WorktreeCreateReq {
                                    slug: "fallback".to_owned(),
                                    branch: None,
                                    base_ref: None,
                                    cow_seed: false,
                                });
                                let mut guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let id_num = guard.next_wt;
                                guard.next_wt = guard.next_wt.saturating_add(1);
                                let wt = WorktreeRecord {
                                    id: format!("wt-{id_num}"),
                                    slug: req.slug.clone(),
                                    branch: req
                                        .branch
                                        .unwrap_or_else(|| format!("task/{}", req.slug)),
                                    path: format!("/tmp/{}", req.slug),
                                    base_ref: "HEAD".to_owned(),
                                    card_state: WorktreeCardState::Todo,
                                    created_ns: i64::from(id_num),
                                    updated_ns: i64::from(id_num),
                                };
                                guard.worktrees.push(wt.clone());
                                serde_json::to_vec(&wt).unwrap_or_default()
                            }
                            CMD_WORKTREE_UPDATE_CARD => {
                                let req: WorktreeCardUpdateReq = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(WorktreeCardUpdateReq {
                                    id: "wt-1".to_owned(),
                                    card_state: WorktreeCardState::InProgress,
                                });
                                let mut guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(wt) =
                                    guard.worktrees.iter_mut().find(|w| w.id == req.id)
                                {
                                    wt.card_state = req.card_state;
                                    wt.updated_ns = wt.updated_ns.saturating_add(1);
                                    serde_json::to_vec(wt).unwrap_or_default()
                                } else {
                                    b"{}".to_vec()
                                }
                            }
                            CMD_WORKTREE_REMOVE => {
                                let req: WorktreeRemoveReq = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(WorktreeRemoveReq {
                                    id: String::new(),
                                    force: false,
                                });
                                let mut guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.worktrees.retain(|w| w.id != req.id);
                                b"{\"removed\":true}".to_vec()
                            }
                            CMD_RUN_CREATE => {
                                let req: RunCreateReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(RunCreateReq {
                                        name: "run-fallback".to_owned(),
                                        worktree_id: None,
                                        max_depth: None,
                                    });
                                let mut guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let id_num = guard.next_run;
                                guard.next_run = guard.next_run.saturating_add(1);
                                let run = RunRecord {
                                    id: format!("run-{id_num}"),
                                    name: req.name,
                                    worktree_id: req.worktree_id,
                                    max_depth: req.max_depth.unwrap_or(4),
                                    status: "active".to_owned(),
                                    created_ns: i64::from(id_num),
                                };
                                guard.runs.push(run.clone());
                                serde_json::to_vec(&run).unwrap_or_default()
                            }
                            CMD_RUN_UPDATE => {
                                let req: RunUpdateReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(RunUpdateReq {
                                        run_id: String::new(),
                                        status: "stopped".to_owned(),
                                    });
                                let mut guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(run) =
                                    guard.runs.iter_mut().find(|r| r.id == req.run_id)
                                {
                                    run.status = req.status;
                                    serde_json::to_vec(run).unwrap_or_default()
                                } else {
                                    b"{}".to_vec()
                                }
                            }
                            CMD_RUN_LIST => {
                                let guard = orch_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                serde_json::to_vec(&guard.runs).unwrap_or_default()
                            }
                            CMD_PAIR_LIST => b"[]".to_vec(),
                            CMD_SESSION_LIST => {
                                let guard = session_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if guard.spawned {
                                    let info = LiveSessionInfo {
                                        session_id: "sess-1".to_owned(),
                                        worktree_id: Some("wt-1".to_owned()),
                                        cwd: "/tmp".to_owned(),
                                        program: "/bin/sh".to_owned(),
                                        pid: 4242,
                                        cols: if guard.cols == 0 { 120 } else { guard.cols },
                                        rows: if guard.rows == 0 { 36 } else { guard.rows },
                                        last_seq: guard.next_seq,
                                        alive: guard.alive,
                                        exit_code: if guard.alive { None } else { Some(0) },
                                        created_ns: 1,
                                    };
                                    serde_json::to_vec(&vec![info]).unwrap_or_default()
                                } else {
                                    b"[]".to_vec()
                                }
                            }
                            CMD_SESSION_SPAWN => {
                                let req: SessionSpawnReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(SessionSpawnReq {
                                        worktree_id: None,
                                        cwd: None,
                                        program: None,
                                        args: Vec::new(),
                                        cols: None,
                                        rows: None,
                                    });
                                let mut guard = session_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.spawned = true;
                                guard.alive = true;
                                let info = LiveSessionInfo {
                                    session_id: "sess-1".to_owned(),
                                    worktree_id: req
                                        .worktree_id
                                        .or_else(|| Some("wt-1".to_owned())),
                                    cwd: req.cwd.unwrap_or_else(|| "/tmp".to_owned()),
                                    program: req.program.unwrap_or_else(|| "/bin/sh".to_owned()),
                                    pid: 4242,
                                    cols: req.cols.unwrap_or(if guard.cols == 0 {
                                        120
                                    } else {
                                        guard.cols
                                    }),
                                    rows: req.rows.unwrap_or(if guard.rows == 0 {
                                        36
                                    } else {
                                        guard.rows
                                    }),
                                    last_seq: guard.next_seq,
                                    alive: true,
                                    exit_code: None,
                                    created_ns: 1,
                                };
                                serde_json::to_vec(&info).unwrap_or_default()
                            }
                            CMD_SESSION_WRITE => {
                                let req: SessionWriteReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(SessionWriteReq {
                                        session_id: "sess-1".to_owned(),
                                        data_utf8: String::new(),
                                    });
                                let mut guard = session_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.next_seq = guard.next_seq.saturating_add(1);
                                let seq = guard.next_seq;
                                let echoed = if req.data_utf8.contains("SHARBH_STREAM_OK") {
                                    "SHARBH_STREAM_OK\n".to_owned()
                                } else {
                                    req.data_utf8
                                };
                                guard.chunks.push((seq, echoed));
                                b"{}".to_vec()
                            }
                            CMD_SESSION_READ => {
                                let req: SessionReadReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(SessionReadReq {
                                        session_id: "sess-1".to_owned(),
                                        after_seq: 0,
                                        max_bytes: None,
                                    });
                                let guard = session_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let mut out = String::new();
                                for (seq, text) in &guard.chunks {
                                    if *seq > req.after_seq {
                                        out.push_str(text);
                                    }
                                }
                                let resp = SessionReadResp {
                                    session_id: req.session_id,
                                    next_seq: guard.next_seq,
                                    data_utf8: out,
                                    alive: guard.alive,
                                    exit_code: if guard.alive { None } else { Some(0) },
                                };
                                serde_json::to_vec(&resp).unwrap_or_default()
                            }
                            CMD_SESSION_RESIZE => {
                                let req: SessionResizeReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(SessionResizeReq {
                                        session_id: "sess-1".to_owned(),
                                        cols: 120,
                                        rows: 36,
                                    });
                                let mut guard = session_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.cols = req.cols;
                                guard.rows = req.rows;
                                serde_json::to_vec(&serde_json::json!({
                                    "ok": true,
                                    "cols": req.cols,
                                    "rows": req.rows,
                                }))
                                .unwrap_or_default()
                            }
                            CMD_SESSION_KILL => {
                                let _req: SessionKillReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(SessionKillReq {
                                        session_id: "sess-1".to_owned(),
                                    });
                                let mut guard = session_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.alive = false;
                                b"{}".to_vec()
                            }
                            CMD_WORKTREE_DIFF => {
                                let req: WorktreeDiffReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(WorktreeDiffReq {
                                        id: "wt-1".to_owned(),
                                        cached: false,
                                    });
                                let maybe_path = {
                                    let guard = orch_state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    guard
                                        .worktrees
                                        .iter()
                                        .find(|w| w.id == req.id)
                                        .map(|w| w.path.clone())
                                };
                                let diff_utf8 = if let Some(ref wt_path) = maybe_path
                                    && Path::new(wt_path).join(".git").exists()
                                {
                                    let mut cmd = std::process::Command::new("git");
                                    cmd.arg("-C").arg(wt_path).args([
                                        "diff",
                                        "--no-color",
                                        "--unified=3",
                                    ]);
                                    if req.cached {
                                        cmd.arg("--cached");
                                    }
                                    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
                                        .output()
                                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                                        .unwrap_or_default()
                                } else if req.cached {
                                    "diff --git a/src/staged_diff.rs b/src/staged_diff.rs\n--- a/src/staged_diff.rs\n+++ b/src/staged_diff.rs\n@@ -1,2 +1,2 @@\n-old_staged\n+new_staged_line\n ctx\n".to_owned()
                                } else {
                                    "diff --git a/src/daemon_diff.rs b/src/daemon_diff.rs\n--- a/src/daemon_diff.rs\n+++ b/src/daemon_diff.rs\n@@ -1,2 +1,2 @@\n-old_line\n+new_daemon_line\n ctx\n".to_owned()
                                };
                                serde_json::to_vec(&WorktreeDiffResp {
                                    worktree_id: req.id,
                                    diff_utf8,
                                    truncated: false,
                                })
                                .unwrap_or_default()
                            }
                            CMD_WORKTREE_APPLY_PATCH => {
                                use std::io::Write as _;
                                let req: WorktreeApplyPatchReq = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(WorktreeApplyPatchReq {
                                    id: "wt-1".to_owned(),
                                    patch_utf8: String::new(),
                                    cached: false,
                                    reverse: false,
                                    session_id: None,
                                });
                                let maybe_path = {
                                    let guard = orch_state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    guard
                                        .worktrees
                                        .iter()
                                        .find(|w| w.id == req.id)
                                        .map(|w| w.path.clone())
                                };
                                if let Some(ref wt_path) = maybe_path
                                    && Path::new(wt_path).join(".git").exists()
                                {
                                    let mut cmd = std::process::Command::new("git");
                                    cmd.arg("-C").arg(wt_path).args(["apply", "--unidiff-zero"]);
                                    if req.cached {
                                        cmd.arg("--cached");
                                    }
                                    if req.reverse {
                                        cmd.arg("--reverse");
                                    }
                                    let mut child = cmd
                                        .arg("-")
                                        .stdin(std::process::Stdio::piped())
                                        .stdout(std::process::Stdio::piped())
                                        .stderr(std::process::Stdio::piped())
                                        .env("GIT_CONFIG_NOSYSTEM", "1")
                                        .spawn()
                                        .unwrap_or_else(|e| panic!("mock git apply spawn: {e}"));
                                    if let Some(mut stdin) = child.stdin.take() {
                                        let _ = stdin.write_all(req.patch_utf8.as_bytes());
                                    }
                                    let out = child
                                        .wait_with_output()
                                        .unwrap_or_else(|e| panic!("mock git apply wait: {e}"));
                                    assert!(
                                        out.status.success(),
                                        "mock git apply failed: {}",
                                        String::from_utf8_lossy(&out.stderr)
                                    );
                                }
                                serde_json::to_vec(&WorktreeApplyPatchResp {
                                    worktree_id: req.id,
                                    applied: true,
                                })
                                .unwrap_or_default()
                            }
                            CMD_APPROVAL_LIST => {
                                let ap = PendingApprovalRecord {
                                    id: "ap-1".to_owned(),
                                    session_id: Some("s-1".to_owned()),
                                    title: "Run cargo test".to_owned(),
                                    scope: "exec".to_owned(),
                                    status: "pending".to_owned(),
                                    created_ns: 1,
                                    decided_ns: None,
                                    thread_id: None,
                                    action_digest: None,
                                    action_risk: None,
                                    payload_blake3: None,
                                    assurance_ext: None,
                                };
                                serde_json::to_vec(&vec![ap]).unwrap_or_default()
                            }
                            CMD_APPROVAL_DECIDE => {
                                let req: ApprovalDecideReq = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(ApprovalDecideReq {
                                    approval_id: "ap-1".to_owned(),
                                    allow: true,
                                    actor: "desktop".to_owned(),
                                    note: None,
                                    payload_blake3: None,
                                });
                                let ap = PendingApprovalRecord {
                                    id: req.approval_id,
                                    session_id: Some("s-1".to_owned()),
                                    title: "Run cargo test".to_owned(),
                                    scope: "exec".to_owned(),
                                    status: if req.allow { "allowed" } else { "denied" }.to_owned(),
                                    created_ns: 1,
                                    decided_ns: Some(2),
                                    thread_id: None,
                                    action_digest: None,
                                    action_risk: None,
                                    payload_blake3: req.payload_blake3,
                                    assurance_ext: None,
                                };
                                serde_json::to_vec(&ap).unwrap_or_default()
                            }
                            CMD_INDEX_STATUS => serde_json::to_vec(&IndexStatusResp {
                                worker_found: true,
                                db_present: true,
                                chunks: 128,
                                vecs: 64,
                                status_line: "index ready".to_owned(),
                            })
                            .unwrap_or_default(),
                            CMD_VERIFY_STATUS => serde_json::to_vec(&VerifyStatusResp {
                                worker_found: true,
                                worker_version: Some("0.0.1".to_owned()),
                                cache_db_present: true,
                                advisory_db_present: true,
                            })
                            .unwrap_or_default(),
                            CMD_VERIFY_SELF_TEST => serde_json::to_vec(&VerifySelfTestResp {
                                ok: true,
                                worker_found: true,
                                summary: "verify self-test ok".to_owned(),
                                elapsed_ms: 12,
                            })
                            .unwrap_or_default(),
                            CMD_RELAY_STATUS => serde_json::to_vec(&RelayStatusResp {
                                worker_found: true,
                                worker_version: Some("0.0.1".to_owned()),
                                egress_tier: EgressTier::AirgapLocal,
                                relay_allowed: false,
                                paired_devices: 1,
                            })
                            .unwrap_or_default(),
                            CMD_RELAY_PROBE => serde_json::to_vec(&RelayProbeResp {
                                ok: true,
                                worker_found: true,
                                egress_tier: EgressTier::AirgapLocal,
                                summary: "airgap local only".to_owned(),
                            })
                            .unwrap_or_default(),
                            CMD_MCP_STATUS => serde_json::to_vec(&McpStatusResp {
                                protocol_version: "2025-03-26".to_owned(),
                                server_count: 1,
                                healthy_count: 1,
                                total_tools: 1,
                                servers: vec![McpServerStatusDto {
                                    server_id: "demo-mcp".to_owned(),
                                    pinned: true,
                                    binary_present: true,
                                    lifecycle: "ok".to_owned(),
                                    tool_count: 1,
                                    last_probe_ok: Some(true),
                                    last_elapsed_ms: Some(5),
                                    last_error: None,
                                    stderr_tail: Some("boot ok".to_owned()),
                                }],
                                tools: vec![McpToolStubDto {
                                    server_id: "demo-mcp".to_owned(),
                                    name: "echo_tool".to_owned(),
                                    description: "Echo helper".to_owned(),
                                }],
                                last_diagnostic: Some("probed 1/1 healthy".to_owned()),
                            })
                            .unwrap_or_default(),
                            CMD_MCP_PROBE => serde_json::to_vec(&McpProbeResp {
                                ok: true,
                                protocol_version: "2025-03-26".to_owned(),
                                probed_count: 1,
                                healthy_count: 1,
                                total_tools: 1,
                                elapsed_ms: 6,
                                summary: "probed 1/1 healthy (1 tools, 6 ms)".to_owned(),
                                servers: vec![McpServerStatusDto {
                                    server_id: "demo-mcp".to_owned(),
                                    pinned: true,
                                    binary_present: true,
                                    lifecycle: "ok".to_owned(),
                                    tool_count: 1,
                                    last_probe_ok: Some(true),
                                    last_elapsed_ms: Some(6),
                                    last_error: None,
                                    stderr_tail: Some("boot ok".to_owned()),
                                }],
                                tools: vec![McpToolStubDto {
                                    server_id: "demo-mcp".to_owned(),
                                    name: "echo_tool".to_owned(),
                                    description: "Echo helper".to_owned(),
                                }],
                            })
                            .unwrap_or_default(),
                            CMD_MCP_GRANT => serde_json::to_vec(&McpGrantDto {
                                session_id: "desktop-session".to_owned(),
                                server_id: "demo-mcp".to_owned(),
                                tool_name: "echo_tool".to_owned(),
                                schema_digest_hex: "a".repeat(64),
                                tool_fingerprint_hex: "b".repeat(64),
                                max_risk: ActionRisk::ReadOnly,
                                granted_ns: 100,
                                expires_ns: 200,
                            })
                            .unwrap_or_default(),
                            CMD_MCP_GRANTS_LIST => serde_json::to_vec(&McpGrantsListResp {
                                grants: vec![McpGrantDto {
                                    session_id: "desktop-session".to_owned(),
                                    server_id: "demo-mcp".to_owned(),
                                    tool_name: "echo_tool".to_owned(),
                                    schema_digest_hex: "a".repeat(64),
                                    tool_fingerprint_hex: "b".repeat(64),
                                    max_risk: ActionRisk::ReadOnly,
                                    granted_ns: 100,
                                    expires_ns: 200,
                                }],
                            })
                            .unwrap_or_default(),
                            CMD_MCP_CALL => serde_json::to_vec(&McpCallResp {
                                ok: true,
                                server_id: "demo-mcp".to_owned(),
                                tool_name: "echo_tool".to_owned(),
                                session_id: "desktop-session".to_owned(),
                                schema_digest_hex: "a".repeat(64),
                                tool_fingerprint_hex: "b".repeat(64),
                                trust_rank: TrustRank::ToolOutput,
                                policy_verdict: "Permit".to_owned(),
                                result_json: r#"{"msg":"ok token=sk-1234567890abcdefghijklmnop"}"#
                                    .to_owned(),
                                truncated: false,
                                redacted_secrets: 1,
                                elapsed_ms: 5,
                                error: None,
                                stderr_tail: None,
                            })
                            .unwrap_or_default(),
                            CMD_MCP_REVOKE => serde_json::to_vec(&McpRevokeResp {
                                revoked_count: 1,
                                remaining_grants: 0,
                            })
                            .unwrap_or_default(),
                            CMD_PAIR_CREATE => {
                                let req: PairCreateReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or(PairCreateReq {
                                        surface: "mobile".to_owned(),
                                        ttl_secs: Some(60),
                                    });
                                let pair = PairedDeviceRecord {
                                    id: "dev-1".to_owned(),
                                    surface: req.surface,
                                    ticket_code: "SRX-DESK-1".to_owned(),
                                    revoked: false,
                                    approved: false,
                                    created_ns: 1,
                                    expires_ns: 100,
                                };
                                serde_json::to_vec(&pair).unwrap_or_default()
                            }
                            rpc_kind::SWARM_WORK_DISPATCH => {
                                let req: Option<srx_proto::WorkDispatchRequest> =
                                    serde_json::from_slice(&env.body_bytes).ok();
                                let (dry_run, waves) = match req {
                                    Some(r) => {
                                        let keys: Vec<String> =
                                            r.manifest.tasks.into_iter().map(|t| t.key).collect();
                                        let waves = if keys.is_empty() {
                                            vec![vec!["t-ui".to_owned()]]
                                        } else {
                                            vec![keys]
                                        };
                                        (r.dry_run, waves)
                                    }
                                    None => (false, vec![vec!["t-ui".to_owned()]]),
                                };
                                serde_json::to_vec(&srx_proto::WorkDispatchResponse {
                                    run_id: [3u8; 16],
                                    valid: true,
                                    dry_run,
                                    concurrency_cap: 2,
                                    low_memory_warning: false,
                                    waves,
                                    task_results: vec![srx_proto::WorkTaskExecutionDto {
                                        task_key: "t-ui".to_owned(),
                                        wave_index: 0,
                                        passed: true,
                                        exit_code: 0,
                                        duration_ms: 3,
                                        summary: "ok".to_owned(),
                                    }],
                                    error: None,
                                })
                                .unwrap_or_default()
                            }
                            rpc_kind::SWARM_LOOP_START => {
                                let req: Option<srx_proto::LoopStartRequest> =
                                    serde_json::from_slice(&env.body_bytes).ok();
                                let (
                                    task_key,
                                    max_generations,
                                    max_attempts_per_generation,
                                    dry_run,
                                ) = match req {
                                    Some(r) => (
                                        r.task_key,
                                        r.config.max_generations,
                                        r.config.max_attempts_per_generation,
                                        r.dry_run,
                                    ),
                                    None => ("t-ui".to_owned(), 10, 3, false),
                                };
                                serde_json::to_vec(&srx_proto::LoopStartResponse {
                                    run_id: [4u8; 16],
                                    session_id: [5u8; 16],
                                    task_key,
                                    generation: 1,
                                    max_generations,
                                    max_attempts_per_generation,
                                    dry_run,
                                    accepted: true,
                                    converged: true,
                                    ticks_executed: 1,
                                    final_exit_code: Some(0),
                                    status: "converged".to_owned(),
                                    error: None,
                                })
                                .unwrap_or_default()
                            }
                            rpc_kind::SWARM_EVENT_SUBSCRIBE => {
                                let req: srx_proto::SwarmEventSubscribeRequest =
                                    serde_json::from_slice(&env.body_bytes).unwrap_or_default();
                                let ack = RpcEnvelope {
                                    proto_version: ProtoVersion::CURRENT,
                                    kind: env.kind,
                                    body_bytes: br#"{"subscribed":true}"#.to_vec(),
                                    ext_bytes: Vec::new(),
                                };
                                if write_wire_frame(
                                    &mut stream,
                                    SocketPlane::Client,
                                    FrameFlags::RESPONSE,
                                    send_seq,
                                    &ack,
                                    false,
                                )
                                .is_err()
                                {
                                    break;
                                }
                                send_seq = send_seq.saturating_add(1);
                                let events: Vec<srx_proto::SwarmPushEvent> = {
                                    let guard = orch_state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let limit = if req.max_events == 0 {
                                        guard.swarm_events.len()
                                    } else {
                                        req.max_events as usize
                                    };
                                    guard.swarm_events.iter().take(limit).cloned().collect()
                                };
                                for ev in events {
                                    let push = RpcEnvelope {
                                        proto_version: ProtoVersion::CURRENT,
                                        kind: rpc_kind::SWARM_EVENT_PUSH,
                                        body_bytes: serde_json::to_vec(&ev).unwrap_or_default(),
                                        ext_bytes: Vec::new(),
                                    };
                                    let _ = write_wire_frame(
                                        &mut stream,
                                        SocketPlane::Client,
                                        FrameFlags::empty(),
                                        send_seq,
                                        &push,
                                        false,
                                    );
                                    send_seq = send_seq.saturating_add(1);
                                }
                                continue;
                            }
                            rpc_kind::CMD_UI_PRESSURE_SUBSCRIBE => {
                                let ack = RpcEnvelope {
                                    proto_version: ProtoVersion::CURRENT,
                                    kind: env.kind,
                                    body_bytes: br#"{"subscribed":true}"#.to_vec(),
                                    ext_bytes: Vec::new(),
                                };
                                if write_wire_frame(
                                    &mut stream,
                                    SocketPlane::Client,
                                    FrameFlags::RESPONSE,
                                    send_seq,
                                    &ack,
                                    false,
                                )
                                .is_err()
                                {
                                    break;
                                }
                                send_seq = send_seq.saturating_add(1);
                                let push_ev = srx_proto::UiPressurePush {
                                    seq: 1,
                                    pressure: srx_proto::PressureLevel::Critical,
                                    psi_some_avg10_bps: 3_000,
                                    available_bytes: 512 * 1024 * 1024,
                                    llm_active: true,
                                    vram_budget_bytes: None,
                                    vram_usage_bytes: None,
                                };
                                let push = RpcEnvelope {
                                    proto_version: ProtoVersion::CURRENT,
                                    kind: rpc_kind::CMD_UI_PRESSURE_PUSH,
                                    body_bytes: serde_json::to_vec(&push_ev).unwrap_or_default(),
                                    ext_bytes: Vec::new(),
                                };
                                let _ = write_wire_frame(
                                    &mut stream,
                                    SocketPlane::Client,
                                    FrameFlags::empty(),
                                    send_seq,
                                    &push,
                                    false,
                                );
                                send_seq = send_seq.saturating_add(1);
                                continue;
                            }
                            rpc_kind::CMD_UI_EFFECTS_YIELD => {
                                let ack_body =
                                    serde_json::from_slice::<srx_proto::UiEffectsYieldAck>(
                                        &env.body_bytes,
                                    )
                                    .and_then(|ack| serde_json::to_vec(&ack))
                                    .unwrap_or_default();
                                let resp = RpcEnvelope {
                                    proto_version: ProtoVersion::CURRENT,
                                    kind: env.kind,
                                    body_bytes: ack_body,
                                    ext_bytes: Vec::new(),
                                };
                                if write_wire_frame(
                                    &mut stream,
                                    SocketPlane::Client,
                                    FrameFlags::RESPONSE,
                                    send_seq,
                                    &resp,
                                    false,
                                )
                                .is_err()
                                {
                                    break;
                                }
                                send_seq = send_seq.saturating_add(1);
                                continue;
                            }
                            rpc_kind::PLAN_PROPOSE => {
                                let req: PlanProposeRequest = serde_json::from_slice(
                                    &env.body_bytes,
                                )
                                .unwrap_or(PlanProposeRequest {
                                    topic: "fallback".to_owned(),
                                    epic: None,
                                    budget_micro_usd: None,
                                    max_rounds: None,
                                    dry_run: false,
                                    council: false,
                                    batch: None,
                                });
                                let batch = PlanProposalBatch {
                                    entries: vec![PlanProposalEntry {
                                        expected_blake3: None,
                                        op: PlanOp::CreateTask {
                                            id: PlanItemId([2u8; 16]),
                                            key: "t-ui".to_owned(),
                                            kind: PlanKind::Task,
                                            title: req.topic,
                                            priority: None,
                                            epic: req.epic,
                                            depends_on: vec![],
                                            labels: vec![],
                                            body_cas: None,
                                        },
                                    }],
                                    tainted_sources: vec![],
                                    bundle_blake3: ContentDigest([0x77; 32]),
                                };
                                serde_json::to_vec(&PlanProposeResponse {
                                    run_id: [2u8; 16],
                                    dry_run: req.dry_run,
                                    availability_hold: true,
                                    valid: true,
                                    conflicts: vec![],
                                    batch,
                                })
                                .unwrap_or_default()
                            }
                            rpc_kind::PLAN_PROPOSE_APPLY => {
                                serde_json::to_vec(&PlanProposalApplyResponse::Applied {
                                    applied_count: 1,
                                    bundle_blake3: ContentDigest([0x77; 32]),
                                })
                                .unwrap_or_default()
                            }
                            rpc_kind::INDEX_RANGE_START => serde_json::to_vec(&MapRpcResponse {
                                completeness: "Partial".to_owned(),
                                offline_capable: true,
                                total_scanned: 5,
                                nodes: vec![MapRpcNode {
                                    file_path: "src/auth.rs".to_owned(),
                                    kind: "file".to_owned(),
                                    line: 1,
                                }],
                            })
                            .unwrap_or_default(),
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::RESPONSE,
                            send_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });
    }

    #[test]
    fn desktop_shell_syncs_and_dispatches_live_actions_with_kiosk_guard() {
        let dir = temp_dir("desktop");
        spawn_mock_daemon(dir.clone());

        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(dir.clone());

        let state = shell
            .sync_daemon()
            .unwrap_or_else(|e| panic!("sync failed: {e}"));
        assert!(state.connected);
        assert_eq!(state.worktrees.len(), 1);
        assert_eq!(state.pending_approval_count, 1);

        let created = shell
            .dispatch_live_action(DesktopLiveAction::CreateWorktree(WorktreeCreateReq {
                slug: "beta".to_owned(),
                branch: None,
                base_ref: None,
                cow_seed: false,
            }))
            .unwrap_or_else(|e| panic!("create worktree: {e}"));
        assert!(matches!(created, DesktopLiveResult::Worktree(w) if w.slug == "beta"));

        let paired = shell
            .dispatch_live_action(DesktopLiveAction::CreatePair(PairCreateReq {
                surface: "mobile".to_owned(),
                ttl_secs: Some(60),
            }))
            .unwrap_or_else(|e| panic!("create pair: {e}"));
        assert!(matches!(paired, DesktopLiveResult::Pair(p) if p.ticket_code == "SRX-DESK-1"));

        let decided = shell
            .dispatch_live_action(DesktopLiveAction::DecideApproval(ApprovalDecideReq {
                approval_id: "ap-1".to_owned(),
                allow: true,
                actor: "desktop".to_owned(),
                note: None,
                payload_blake3: None,
            }))
            .unwrap_or_else(|e| panic!("decide approval: {e}"));
        assert!(matches!(decided, DesktopLiveResult::Approval(a) if a.status == "allowed"));

        // TV kiosk mode allows Refresh, rejects every mutating live action.
        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::ShunyaDark,
        );
        kiosk.attach_daemon(dir.clone());
        assert!(
            kiosk
                .dispatch_live_action(DesktopLiveAction::Refresh)
                .is_ok()
        );
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::CreateWorktree(WorktreeCreateReq {
                slug: "blocked".to_owned(),
                branch: None,
                base_ref: None,
                cow_seed: false,
            })),
            Err(SurfaceError::TvKioskReadOnly)
        ));
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::DecideApproval(ApprovalDecideReq {
                approval_id: "ap-1".to_owned(),
                allow: true,
                actor: "tv".to_owned(),
                note: None,
                payload_blake3: None,
            })),
            Err(SurfaceError::TvKioskReadOnly)
        ));
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::SpawnSession(SessionSpawnReq {
                worktree_id: None,
                cwd: None,
                program: None,
                args: vec![],
                cols: None,
                rows: None,
            })),
            Err(SurfaceError::TvKioskReadOnly)
        ));
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::CreatePair(PairCreateReq {
                surface: "tv".to_owned(),
                ttl_secs: Some(60),
            })),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_shell_live_swarm_propose_apply_map_and_kiosk_guard() {
        let dir = temp_dir("sw");
        spawn_mock_daemon(dir.clone());

        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(dir.clone());

        let prop = shell
            .dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                topic: "Plan auth".to_owned(),
                epic: Some("e-ui".to_owned()),
                budget_micro_usd: Some(500_000),
                max_rounds: Some(3),
                dry_run: false,
                council: false,
                batch: None,
            }))
            .unwrap_or_else(|e| panic!("propose failed: {e}"));
        assert!(matches!(prop, DesktopLiveResult::PlanProposal(r) if r.valid));
        assert!(shell.proposal_review.is_some());

        // Tainted proposal fails closed before IPC.
        if let Some(rev) = shell.proposal_review.as_mut() {
            rev.batch.tainted_sources.push(ContentDigest([0xCC; 32]));
        }
        assert!(shell.apply_active_proposal(None).is_err());

        // Clean proposal applies and clears proposal_review.
        if let Some(rev) = shell.proposal_review.as_mut() {
            rev.batch.tainted_sources.clear();
        }
        let applied = shell
            .apply_active_proposal(None)
            .unwrap_or_else(|e| panic!("apply failed: {e}"));
        assert_eq!(
            applied,
            PlanProposalApplyResponse::Applied {
                applied_count: 1,
                bundle_blake3: ContentDigest([0x77; 32]),
            }
        );
        assert!(shell.proposal_review.is_none());

        let map = shell
            .dispatch_live_action(DesktopLiveAction::QueryMap(MapRpcRequest {
                query: "auth".to_owned(),
                max_depth: 4,
            }))
            .unwrap_or_else(|e| panic!("map failed: {e}"));
        assert!(matches!(
            map,
            DesktopLiveResult::Map(r) if r.completeness == "Partial" && r.offline_capable
        ));

        // TV kiosk allows read-only QueryMap and dry-run ProposePlan, denies mutations.
        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::ShunyaDark,
        );
        kiosk.attach_daemon(dir.clone());
        assert!(
            kiosk
                .dispatch_live_action(DesktopLiveAction::QueryMap(MapRpcRequest {
                    query: "auth".to_owned(),
                    max_depth: 2,
                }))
                .is_ok()
        );
        assert!(
            kiosk
                .dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                    topic: "Read only".to_owned(),
                    epic: None,
                    budget_micro_usd: None,
                    max_rounds: None,
                    dry_run: true,
                    council: false,
                    batch: None,
                }))
                .is_ok()
        );
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::ProposePlan(PlanProposeRequest {
                topic: "Mutating".to_owned(),
                epic: None,
                budget_micro_usd: None,
                max_rounds: None,
                dry_run: false,
                council: false,
                batch: None,
            })),
            Err(SurfaceError::TvKioskReadOnly)
        ));
        assert!(matches!(
            kiosk.apply_active_proposal(None),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        // Live DispatchWork and StartLoop plus TV kiosk read-only enforcement.
        let wd_req = srx_proto::WorkDispatchRequest {
            manifest: srx_proto::WorkDispatchManifest {
                epic_key: "e-ui".to_owned(),
                tasks: vec![srx_proto::WorkTaskSpec {
                    key: "t-ui".to_owned(),
                    depends_on: vec![],
                    owned_globs: vec!["crates/srx-ui/**".to_owned()],
                    verify_cmd: "cargo test -p srx-ui".to_owned(),
                }],
                max_concurrency: 2,
                budget_micro_usd: 500_000,
            },
            dry_run: false,
            preset: Some("balanced".to_owned()),
        };
        let wd_res = shell
            .dispatch_live_action(DesktopLiveAction::DispatchWork(wd_req.clone()))
            .unwrap_or_else(|e| panic!("dispatch work failed: {e}"));
        assert!(matches!(
            wd_res,
            DesktopLiveResult::WorkDispatched(r) if r.valid && r.waves.len() == 1
        ));
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::DispatchWork(wd_req)),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        // Read-only WorktreeDiff succeeds on both desktop and TV kiosk shells.
        let diff_req = WorktreeDiffReq {
            id: "wt-1".to_owned(),
            cached: false,
        };
        assert!(matches!(
            shell.dispatch_live_action(DesktopLiveAction::WorktreeDiff(diff_req.clone())),
            Ok(DesktopLiveResult::WorktreeDiff(r)) if r.diff_utf8.contains("+new_daemon_line") && !r.truncated
        ));
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::WorktreeDiff(diff_req)),
            Ok(DesktopLiveResult::WorktreeDiff(r)) if r.diff_utf8.contains("+new_daemon_line")
        ));

        // Read-only TV kiosk can subscribe to live swarm push events.
        let sub_res = kiosk
            .dispatch_live_action(DesktopLiveAction::SubscribeSwarmEvents(
                srx_proto::SwarmEventSubscribeRequest {
                    run_id: None,
                    max_events: 1,
                },
            ))
            .unwrap_or_else(|e| panic!("kiosk subscribe failed: {e}"));
        match sub_res {
            DesktopLiveResult::SwarmEvents(events) => {
                assert_eq!(events.len(), 1);
                for ev in events {
                    kiosk.apply_swarm_push(ev);
                }
            }
            other => panic!("expected SwarmEvents, got {other:?}"),
        }
        assert_eq!(kiosk.swarm_events.len(), 1);
        assert_eq!(kiosk.swarm_events[0].kind, "work_task_done");

        let lp_req = srx_proto::LoopStartRequest {
            task_key: "t-ui".to_owned(),
            config: srx_proto::LoopConfigDto {
                verify_cmd: "cargo test -p srx-ui".to_owned(),
                max_generations: 10,
                max_attempts_per_generation: 3,
                max_stalls: 3,
                task_usd_cap_micros: 500_000,
            },
            dry_run: false,
            preset: Some("local-airgap".to_owned()),
        };
        let lp_res = shell
            .dispatch_live_action(DesktopLiveAction::StartLoop(lp_req.clone()))
            .unwrap_or_else(|e| panic!("start loop failed: {e}"));
        assert!(matches!(
            lp_res,
            DesktopLiveResult::LoopStarted(r) if r.accepted && r.generation == 1
        ));
        assert!(matches!(
            kiosk.dispatch_live_action(DesktopLiveAction::StartLoop(lp_req)),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_streams_incremental_pty_output_and_clears_without_replay() {
        use srx_ui::gpui_app::SharbhDesktopView;

        let dir = temp_dir("gs");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.terminal_drawer_open = true;
        assert!(view.spawn_shell_session().is_ok());
        assert_eq!(view.selected_session.as_deref(), Some("sess-1"));
        assert_eq!(view.stream_interval_ms(), Some(50));

        assert!(
            view.send_session_input("echo SHARBH_STREAM_OK\n".to_owned())
                .is_ok()
        );
        assert!(view.active_session_text().contains("SHARBH_STREAM_OK"));
        let cursor_after_first = *view.session_cursors.get("sess-1").unwrap_or(&0);
        assert!(cursor_after_first >= 1);

        // No new output past cursor -> poll returns Ok(false).
        assert_eq!(view.poll_selected_session_incremental(), Ok(false));

        // Clear scrollback without rewinding cursor -> cleared lines must not replay.
        view.clear_selected_session_output();
        assert!(view.active_session_text().is_empty());
        assert_eq!(view.poll_selected_session_incremental(), Ok(false));
        assert!(view.active_session_text().is_empty());

        // Subsequent write advances cursor strictly and appends only new output.
        assert!(view.send_session_input("SECOND_LINE\n".to_owned()).is_ok());
        let cursor_after_second = *view.session_cursors.get("sess-1").unwrap_or(&0);
        assert!(cursor_after_second > cursor_after_first);
        assert!(!view.active_session_text().contains("SHARBH_STREAM_OK"));
        assert!(view.active_session_text().contains("SECOND_LINE"));

        // Pause streaming drops interval to None.
        assert!(!view.toggle_streaming());
        assert_eq!(view.stream_interval_ms(), None);

        assert!(view.kill_selected_session().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_proposes_applies_and_queries_map_over_live_ipc() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gp");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Proposals);

        assert!(view.query_workspace_map("src".to_owned()).is_ok());
        let map = view
            .last_map
            .as_ref()
            .unwrap_or_else(|| panic!("expected /map snapshot"));
        assert!(map.total_scanned > 0);
        assert!(!map.nodes.is_empty());

        assert!(
            view.propose_plan_dry_run("gpui-ipc-test".to_owned())
                .is_ok()
        );
        assert!(view.shell.proposal_review.is_some());

        assert!(view.apply_active_proposal().is_ok());
        assert!(view.shell.proposal_review.is_none());

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert!(kiosk.query_workspace_map("src".to_owned()).is_ok());
        assert!(kiosk.propose_plan_dry_run("kiosk-dry".to_owned()).is_ok());
        assert!(kiosk.shell.proposal_review.is_some());
        assert_eq!(
            kiosk.apply_active_proposal(),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert!(kiosk.shell.proposal_review.is_some());
        kiosk.discard_active_proposal();
        assert!(kiosk.shell.proposal_review.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_worktree_runs_and_live_git_diff_hunks() {
        use srx_ui::gpui_app::SharbhDesktopView;
        use std::process::Command;

        let dir = temp_dir("gl");
        let repo = temp_dir("gr");
        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["config", "user.name", "Sharbh Test"]);
        run_git(&["config", "user.email", "test@sharbh.dev"]);

        let base_lines: Vec<String> = (1..=20).map(|i| format!("line-{i:02}")).collect();
        let base_content = format!("{}\n", base_lines.join("\n"));
        let sample_path = repo.join("sample.txt");
        std::fs::write(&sample_path, &base_content).unwrap_or_else(|e| panic!("write: {e}"));
        run_git(&["add", "sample.txt"]);
        run_git(&["commit", "-m", "init"]);

        spawn_mock_daemon_with_worktree(dir.clone(), repo.to_string_lossy().into_owned());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        assert_eq!(view.selected_worktree.as_deref(), Some("wt-1"));

        // Worktree lifecycle: create -> select -> transition Kanban states -> remove.
        assert!(view.create_quick_worktree().is_ok());
        assert_eq!(view.selected_worktree.as_deref(), Some("wt-2"));
        assert!(
            view.update_worktree_card_state("wt-2".to_owned(), WorktreeCardState::InProgress)
                .is_ok()
        );
        assert!(
            view.update_worktree_card_state("wt-2".to_owned(), WorktreeCardState::InReview)
                .is_ok()
        );
        assert!(
            view.update_worktree_card_state("wt-2".to_owned(), WorktreeCardState::Completed)
                .is_ok()
        );
        assert!(
            view.shell
                .live_state()
                .worktrees
                .iter()
                .any(|w| w.id == "wt-2" && w.card_state == WorktreeCardState::Completed)
        );
        assert!(view.remove_selected_worktree(false).is_ok());
        assert!(
            !view
                .shell
                .live_state()
                .worktrees
                .iter()
                .any(|w| w.id == "wt-2")
        );

        // Run lifecycle: start -> active -> stop -> stopped.
        let run = view
            .start_run(Some("wave-ui".to_owned()))
            .unwrap_or_else(|e| panic!("start_run: {e}"));
        assert_eq!(run.status, "active");
        let stopped = view
            .stop_selected_run()
            .unwrap_or_else(|e| panic!("stop_selected_run: {e}"))
            .unwrap_or_else(|| panic!("expected stopped run"));
        assert_eq!(stopped.status, "stopped");
        assert!(
            view.shell
                .live_state()
                .runs
                .iter()
                .any(|r| r.id == run.id && r.status == "stopped")
        );

        // TV kiosk read-only blocks all mutating worktree/run/hunk calls.
        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(
            kiosk.create_quick_worktree(),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.update_worktree_card_state("wt-1".to_owned(), WorktreeCardState::Completed),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.remove_selected_worktree(false),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(kiosk.start_run(None), Err(SurfaceError::TvKioskReadOnly));
        assert_eq!(
            kiosk.stop_run(run.id.clone()),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.reject_selected_hunk(),
            Err(SurfaceError::TvKioskReadOnly)
        );

        // Switch back to real Git worktree and test live stage + single hunk reject.
        let _ = view.open_tool(srx_kit::ToolId::Review);
        view.select_worktree("wt-1".to_owned());
        let mut lines = base_lines.clone();
        lines[1] = "line-02-staged".to_owned();
        lines[18] = "line-19-rejected".to_owned();
        std::fs::write(&sample_path, format!("{}\n", lines.join("\n")))
            .unwrap_or_else(|e| panic!("write: {e}"));
        let count = view
            .load_selected_worktree_diff()
            .unwrap_or_else(|e| panic!("load diff: {e}"));
        assert_eq!(count, 2);

        assert!(view.accept_selected_hunk().is_ok());
        assert_eq!(view.shell.diff_review.hunks.len(), 1);
        let cached = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["diff", "--cached"])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap_or_else(|e| panic!("git diff --cached: {e}"));
        let cached_str = String::from_utf8_lossy(&cached.stdout);
        assert!(cached_str.contains("+line-02-staged"));

        assert!(view.reject_selected_hunk().is_ok());
        let after_reject = std::fs::read_to_string(&sample_path)
            .unwrap_or_else(|e| panic!("read sample.txt: {e}"));
        assert!(after_reject.contains("line-19\n"));
        assert!(!after_reject.contains("line-19-rejected"));

        // Reset index and test reject_all_agent_hunks (preserving human edit) + undo_reject_all.
        run_git(&["reset", "--hard", "HEAD"]);
        let mut lines2 = base_lines;
        lines2[4] = "line-05-agent".to_owned();
        lines2[14] = "line-15-human".to_owned();
        std::fs::write(&sample_path, format!("{}\n", lines2.join("\n")))
            .unwrap_or_else(|e| panic!("write: {e}"));
        let count2 = view
            .load_selected_worktree_diff()
            .unwrap_or_else(|e| panic!("load diff 2: {e}"));
        assert_eq!(count2, 2);
        view.shell.diff_review.hunks[1].is_human_edit = true;

        // Direct single-hunk reject on human edit is refused (INV-SURF-17).
        view.select_next_hunk();
        assert!(view.reject_selected_hunk().is_err());

        assert!(view.reject_all_agent_hunks().is_ok());
        assert_eq!(view.shell.diff_review.hunks.len(), 1);
        assert!(view.shell.diff_review.hunks[0].is_human_edit);
        let after_reject_all = std::fs::read_to_string(&sample_path)
            .unwrap_or_else(|e| panic!("read sample.txt: {e}"));
        assert!(after_reject_all.contains("line-05\n"));
        assert!(!after_reject_all.contains("line-05-agent"));
        assert!(after_reject_all.contains("line-15-human"));

        assert!(view.undo_reject_all().is_ok());
        assert_eq!(view.shell.diff_review.hunks.len(), 2);
        let after_undo = std::fs::read_to_string(&sample_path)
            .unwrap_or_else(|e| panic!("read sample.txt: {e}"));
        assert!(after_undo.contains("line-05-agent"));
        assert!(after_undo.contains("line-15-human"));

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_dispatches_swarm_work_loop_council_and_blocks_kiosk_mutations() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gsw");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Proposals);

        let plan_summary = view
            .dispatch_swarm_slash("/hyperplan --dry-run --council desktop-council")
            .unwrap_or_else(|e| panic!("hyperplan --council: {e}"));
        assert!(plan_summary.contains("council=true"));
        assert!(view.shell.proposal_review.is_some());

        let review_summary = view
            .dispatch_swarm_slash("/plan-review")
            .unwrap_or_else(|e| panic!("plan-review: {e}"));
        assert!(!review_summary.trim().is_empty());

        assert!(view.dispatch_swarm_slash("/map auth").is_ok());
        assert!(view.last_map.is_some());

        assert!(
            view.dispatch_swarm_slash(
                "/work --epic e-ui --verify cargo_test --preset balanced t-ui"
            )
            .is_ok()
        );
        let work = view
            .last_work_dispatch
            .as_ref()
            .unwrap_or_else(|| panic!("expected work dispatch response"));
        assert!(work.valid);
        assert!(!work.dry_run);
        assert_eq!(work.waves, vec![vec!["t-ui".to_owned()]]);

        assert!(
            view.dispatch_swarm_slash(
                "/loop --verify cargo_test --max-rounds 4 --preset local-airgap t-ui"
            )
            .is_ok()
        );
        let lp = view
            .last_loop_start
            .as_ref()
            .unwrap_or_else(|| panic!("expected loop start response"));
        assert!(lp.accepted);
        assert!(!lp.dry_run);
        assert_eq!(lp.generation, 1);
        assert_eq!(lp.max_generations, 4);
        assert_eq!(lp.task_key, "t-ui");

        assert!(view.dispatch_swarm_slash("/goal --dry-run t-goal").is_ok());
        let goal = view
            .last_loop_start
            .as_ref()
            .unwrap_or_else(|| panic!("expected goal loop response"));
        assert!(goal.dry_run);
        assert_eq!(goal.task_key, "t-goal");

        assert!(
            view.dispatch_swarm_slash("/work --autonomy full t-bad")
                .is_err()
        );

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(
            kiosk.dispatch_swarm_slash("/work --epic e-ui t-ui"),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.dispatch_swarm_slash("/loop --verify cargo_test t-ui"),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert!(
            kiosk
                .dispatch_swarm_slash("/work --dry-run --epic e-ui t-ui")
                .is_ok()
        );
        assert!(kiosk.dispatch_swarm_slash("/goal --dry-run t-goal").is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_loads_worktree_diff_and_staged_diff_over_live_ipc() {
        use srx_ui::gpui_app::SharbhDesktopView;

        let dir = temp_dir("gwtd");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        let _ = view.open_tool(srx_kit::ToolId::Review);

        let unstaged = view
            .load_selected_worktree_diff_via_daemon(false)
            .unwrap_or_else(|e| panic!("daemon diff: {e}"));
        assert_eq!(unstaged, 1);
        assert_eq!(view.shell.diff_review.hunks[0].path, "src/daemon_diff.rs");
        assert!(
            view.shell.diff_review.hunks[0]
                .text
                .contains("+new_daemon_line")
        );

        let staged = view
            .load_selected_worktree_diff_via_daemon(true)
            .unwrap_or_else(|e| panic!("staged diff: {e}"));
        assert_eq!(staged, 1);
        assert_eq!(view.shell.diff_review.hunks[0].path, "src/staged_diff.rs");
        assert!(
            view.shell.diff_review.hunks[0]
                .text
                .contains("+new_staged_line")
        );

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(kiosk.load_selected_worktree_diff_via_daemon(false), Ok(1));
        assert_eq!(kiosk.load_selected_worktree_diff_via_daemon(true), Ok(1));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_loads_and_lays_out_mermaid_plan_roadmap() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("grmap");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Roadmap);
        assert_eq!(view.active_stage_overlay, Some(MainStageOverlay::Roadmap));

        let count = view
            .load_plan_graph()
            .unwrap_or_else(|e| panic!("load plan graph: {e}"));
        assert_eq!(count, 3);
        assert_eq!(view.shell.plan_board.edges.len(), 2);
        let layout = view
            .plan_layout
            .as_ref()
            .unwrap_or_else(|| panic!("expected plan layout"));
        assert_eq!(layout.cycle_edges, 0);
        assert_eq!(layout.nodes[0].layer, 0);
        assert_eq!(layout.nodes[1].layer, 1);
        assert_eq!(layout.nodes[2].layer, 2);
        assert!(view.toggle_plan_direction());
        assert!(!view.toggle_plan_direction());

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(kiosk.load_plan_graph(), Ok(3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_polls_worker_diagnostics_and_probes_over_live_ipc() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gwd");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Report);

        assert!(view.refresh_worker_diagnostics().is_ok());
        assert_eq!(view.last_index_status.as_ref().map(|r| r.chunks), Some(128));
        assert_eq!(
            view.last_verify_status
                .as_ref()
                .map(|r| r.advisory_db_present),
            Some(true)
        );
        assert_eq!(
            view.last_relay_status.as_ref().map(|r| r.paired_devices),
            Some(1)
        );

        let st = view
            .run_verify_self_test()
            .unwrap_or_else(|e| panic!("verify self-test: {e}"));
        assert!(st.ok);
        let probe = view
            .run_relay_probe()
            .unwrap_or_else(|e| panic!("relay probe: {e}"));
        assert!(probe.ok);
        assert_eq!(probe.egress_tier, EgressTier::AirgapLocal);
        assert_eq!(
            view.last_mcp_status.as_ref().map(|m| m.healthy_count),
            Some(1)
        );
        assert_eq!(
            view.last_mcp_status.as_ref().map(|m| m.total_tools),
            Some(1)
        );
        let mcp_probe = view
            .run_mcp_probe(None)
            .unwrap_or_else(|e| panic!("mcp probe: {e}"));
        assert!(mcp_probe.ok);
        assert_eq!(mcp_probe.tools.len(), 1);

        let granted = view
            .grant_mcp_tool(srx_proto::McpGrantReq {
                session_id: "desktop-session".to_owned(),
                server_id: "demo-mcp".to_owned(),
                tool_name: "echo_tool".to_owned(),
                max_risk: Some(ActionRisk::ReadOnly),
                ttl_secs: Some(60),
            })
            .unwrap_or_else(|e| panic!("mcp grant: {e}"));
        assert_eq!(granted.tool_name, "echo_tool");
        assert_eq!(view.last_mcp_grants.len(), 1);

        let called = view
            .call_mcp_tool(srx_proto::McpCallReq {
                session_id: "desktop-session".to_owned(),
                server_id: "demo-mcp".to_owned(),
                tool_name: "echo_tool".to_owned(),
                arguments_json: Some("{}".to_owned()),
                agent_mode: Some("build".to_owned()),
                action_risk: None,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                human_approved: false,
                expected_schema_digest_hex: None,
            })
            .unwrap_or_else(|e| panic!("mcp call: {e}"));
        assert!(called.ok);
        assert!(!called.result_json.contains("sk-1234567890abcdefghijklmnop"));
        assert!(view.last_mcp_call.is_some());

        let revoked = view
            .revoke_mcp_tool(srx_proto::McpRevokeReq {
                session_id: "desktop-session".to_owned(),
                server_id: Some("demo-mcp".to_owned()),
                tool_name: Some("echo_tool".to_owned()),
            })
            .unwrap_or_else(|e| panic!("mcp revoke: {e}"));
        assert_eq!(revoked.revoked_count, 1);

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert!(kiosk.refresh_worker_diagnostics().is_ok());
        assert!(kiosk.refresh_mcp_grants(None, None).is_ok());
        assert!(kiosk.run_verify_self_test().is_ok());
        assert!(kiosk.run_relay_probe().is_ok());
        assert!(kiosk.run_mcp_probe(None).is_err());
        assert!(
            kiosk
                .grant_mcp_tool(srx_proto::McpGrantReq {
                    session_id: "desktop-session".to_owned(),
                    server_id: "demo-mcp".to_owned(),
                    tool_name: "echo_tool".to_owned(),
                    max_risk: None,
                    ttl_secs: None,
                })
                .is_err()
        );
        assert!(
            kiosk
                .call_mcp_tool(srx_proto::McpCallReq {
                    session_id: "desktop-session".to_owned(),
                    server_id: "demo-mcp".to_owned(),
                    tool_name: "echo_tool".to_owned(),
                    arguments_json: Some("{}".to_owned()),
                    agent_mode: None,
                    action_risk: None,
                    tainted_by_untrusted_read: false,
                    action_consumes_tainted_input: false,
                    human_approved: false,
                    expected_schema_digest_hex: None,
                })
                .is_err()
        );
        assert!(
            kiosk
                .revoke_mcp_tool(srx_proto::McpRevokeReq {
                    session_id: "desktop-session".to_owned(),
                    server_id: None,
                    tool_name: None,
                })
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_polls_live_swarm_push_events_and_allows_kiosk_read() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gse");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Proposals);

        assert_eq!(view.poll_swarm_events(8), Ok(1));
        assert_eq!(view.shell.swarm_events.len(), 1);
        let ev = &view.shell.swarm_events[0];
        assert_eq!(ev.kind, "work_task_done");
        assert_eq!(ev.task_key, "t-ui");
        assert_eq!(ev.status, "passed");

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(kiosk.poll_swarm_events(8), Ok(1));
        assert_eq!(kiosk.shell.swarm_events.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_creates_transitions_and_edits_plan_dependencies_with_kiosk_guard() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gpmut");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Roadmap);
        assert_eq!(view.load_plan_graph(), Ok(3));
        assert_eq!(view.plan_items.len(), 3);

        let created = view
            .create_plan_task("t-delta".to_owned(), "Delta task".to_owned())
            .unwrap_or_else(|e| panic!("create task: {e}"));
        assert_eq!(created.key, "t-delta");
        assert_eq!(view.selected_plan_key.as_deref(), Some("t-delta"));

        let updated = view
            .set_plan_task_status("t-delta".to_owned(), "in_progress")
            .unwrap_or_else(|e| panic!("set status: {e}"));
        assert_eq!(updated.status, "in_progress");

        let with_dep = view
            .add_plan_dependency("t-delta".to_owned(), "t-alpha".to_owned())
            .unwrap_or_else(|e| panic!("add dep: {e}"));
        assert_eq!(with_dep.depends_on, vec!["t-alpha".to_owned()]);

        let no_dep = view
            .remove_plan_dependency("t-delta".to_owned(), "t-alpha".to_owned())
            .unwrap_or_else(|e| panic!("remove dep: {e}"));
        assert!(no_dep.depends_on.is_empty());

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(kiosk.load_plan_graph(), Ok(4));
        assert_eq!(
            kiosk.create_quick_plan_task(),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.set_plan_task_status("t-alpha".to_owned(), "todo"),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.add_plan_dependency("t-delta".to_owned(), "t-alpha".to_owned()),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.remove_plan_dependency("t-beta".to_owned(), "t-alpha".to_owned()),
            Err(SurfaceError::TvKioskReadOnly)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_auto_refreshes_roadmap_on_live_plan_push_events_and_deduplicates() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gpau");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Roadmap);

        // First poll receives seeded seq=1; immediate second poll deduplicates to 0.
        assert_eq!(view.poll_swarm_events(8), Ok(1));
        assert_eq!(view.poll_swarm_events(8), Ok(0));
        assert_eq!(view.shell.swarm_events.len(), 1);
        assert!(view.plan_mermaid.is_none());

        // Mutate from a separate operator view, then poll from a TV kiosk view.
        let mut operator =
            SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        let created = operator
            .create_plan_task("t-live-sync".to_owned(), "Live sync task".to_owned())
            .unwrap_or_else(|e| panic!("operator create: {e}"));
        assert_eq!(created.key, "t-live-sync");

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(kiosk.poll_swarm_events(8), Ok(2));
        assert_eq!(kiosk.shell.swarm_events.len(), 2);
        assert!(
            kiosk
                .plan_items
                .iter()
                .any(|item| item.key == "t-live-sync"),
            "expected kiosk roadmap to auto-refresh on plan_task_created"
        );
        assert!(
            kiosk
                .plan_mermaid
                .as_deref()
                .is_some_and(|m| m.contains("t_live_sync")),
            "expected kiosk mermaid DAG to include new task"
        );
        // Re-polling deduplicates cleanly.
        assert_eq!(kiosk.poll_swarm_events(8), Ok(0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_previews_edits_and_deletes_plan_tasks_with_kiosk_guard() {
        use srx_ui::gpui_app::{MainStageOverlay, SharbhDesktopView};

        let dir = temp_dir("gped");
        spawn_mock_daemon(dir.clone());

        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        view.open_stage_overlay(MainStageOverlay::Roadmap);
        assert_eq!(view.load_plan_graph(), Ok(3));

        view.select_plan_item("t-gamma".to_owned());
        assert!(
            view.selected_plan_detail
                .as_ref()
                .is_some_and(|d| d.body_markdown.contains("Mock Markdown body."))
        );

        let edited = view
            .update_plan_task(
                "t-gamma".to_owned(),
                Some("Gamma Renamed".to_owned()),
                Some("p0".to_owned()),
                Some("# Edited\nNew body.".to_owned()),
            )
            .unwrap_or_else(|e| panic!("edit task: {e}"));
        assert_eq!(edited.title, "Gamma Renamed");
        assert_eq!(edited.priority, "p0");

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(kiosk.load_plan_graph(), Ok(3));
        kiosk.select_plan_item("t-gamma".to_owned());
        assert!(kiosk.selected_plan_detail.is_some());
        assert_eq!(
            kiosk.update_plan_task("t-gamma".to_owned(), Some("No".to_owned()), None, None),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.delete_plan_task("t-gamma".to_owned()),
            Err(SurfaceError::TvKioskReadOnly)
        );

        let deleted = view
            .delete_plan_task("t-gamma".to_owned())
            .unwrap_or_else(|e| panic!("delete task: {e}"));
        assert_eq!(deleted.key, "t-gamma");
        assert!(!view.plan_items.iter().any(|i| i.key == "t-gamma"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "gpui-native")]
    #[test]
    fn gpui_view_resizes_pty_session_over_live_ipc_and_blocks_kiosk() {
        use srx_ui::gpui_app::SharbhDesktopView;
        use srx_ui::{MIN_TERM_COLS, MIN_TERM_ROWS};

        let dir = temp_dir("ui-live-resize");
        spawn_mock_daemon(dir.clone());
        let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
        assert!(view.shell.sync_daemon().is_ok());
        assert!(view.spawn_shell_session().is_ok());

        assert!(view.resize_selected_session(140, 42).is_ok());
        let emu = view
            .terminal_emulators
            .get("sess-1")
            .unwrap_or_else(|| panic!("expected sess-1 emulator"));
        assert_eq!(emu.cols(), 140);
        assert_eq!(emu.rows(), 42);
        assert!(view.shell.sync_daemon().is_ok());
        let info = view
            .shell
            .live_state()
            .sessions
            .iter()
            .find(|s| s.session_id == "sess-1")
            .unwrap_or_else(|| panic!("expected sess-1 in live_state"));
        assert_eq!(info.cols, 140);
        assert_eq!(info.rows, 42);

        // Below-minimum sizes clamp cleanly to MIN_TERM_COLS / MIN_TERM_ROWS.
        assert!(view.resize_selected_session(5, 2).is_ok());
        let emu = view
            .terminal_emulators
            .get("sess-1")
            .unwrap_or_else(|| panic!("expected sess-1 emulator"));
        assert_eq!(emu.cols(), MIN_TERM_COLS);
        assert_eq!(emu.rows(), MIN_TERM_ROWS);

        let mut kiosk = SharbhDesktopView::new(Some(dir.clone()), true, ThemeId::SharbhDark, false);
        assert_eq!(
            kiosk.resize_selected_session(100, 30),
            Err(SurfaceError::TvKioskReadOnly)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_shell_polls_live_ui_pressure_push_over_uds() {
        let dir = temp_dir("ui-live-pressure");
        spawn_mock_daemon(dir.clone());
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(dir.clone());
        let applied = shell
            .poll_ui_pressure(std::time::Duration::from_millis(200), 1_000)
            .unwrap_or_else(|e| panic!("poll_ui_pressure failed: {e}"));
        assert_eq!(applied, 1);
        assert_eq!(shell.last_ui_pressure.as_ref().map(|p| p.seq), Some(1));
        assert_eq!(
            shell.morph_engine.active_profile(),
            srx_proto::FidelityProfile::Flat
        );
        // Re-polling the identical seq=1 push is deduplicated.
        let dup = shell
            .poll_ui_pressure(std::time::Duration::from_millis(200), 1_100)
            .unwrap_or_else(|e| panic!("second poll failed: {e}"));
        assert_eq!(dup, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_shell_reports_live_ui_effects_yield_ack_over_uds() {
        let dir = temp_dir("ui-live-effects-yield");
        spawn_mock_daemon(dir.clone());
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(dir.clone());
        shell.offscreen_targets.allocate(8 * 1024 * 1024);

        let req = srx_proto::UiEffectsYieldRequest {
            seq: 5,
            reclaim_offscreen_targets: true,
            reason: "llm_vram_pressure".to_owned(),
        };
        let ack = shell
            .report_ui_effects_yield(&req, 2_000)
            .unwrap_or_else(|e| panic!("report_ui_effects_yield failed: {e}"));
        assert_eq!(ack.seq, 5);
        assert_eq!(ack.reclaimed_bytes, 8 * 1024 * 1024);
        assert_eq!(ack.active_profile, srx_proto::FidelityProfile::Flat);
        assert!(ack.effects_paused);
        assert_eq!(shell.offscreen_targets.allocated_bytes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_workbench_live_backend_driver_streams_chat_over_uds() {
        use srx_proto::{
            BackendTrustTier, CMD_CHAT_BACKEND_LIST, CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT,
            CMD_EVENTS_SUBSCRIBE, ChatBackendEntry, ChatBackendListResp, ChatPromptReq,
            ChatPromptResp, ChatStreamEvent, ChatStreamEventKind, ClientHello, DaemonEventFrame,
            InboxDeliveryMode,
        };
        use srx_ui::{
            BackendDriver, DesktopDaemonClient, LiveDaemonBackendDriver,
            main_thread_ipc_calls_total,
        };
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = temp_dir("ui-live-chat-stream");
        let sock_path = dir.join("client.sock");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (push_tx, push_rx) = std::sync::mpsc::channel::<ChatStreamEvent>();
        let push_rx = Arc::new(Mutex::new(push_rx));

        let server_handle = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let mut conns = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ =
                            stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                        let stop_c = Arc::clone(&stop_srv);
                        let push_tx_c = push_tx.clone();
                        let push_rx_c = Arc::clone(&push_rx);
                        conns.push(std::thread::spawn(move || {
                            let mut recv_seq = StreamSeqTracker::new();
                            let Ok((_h, env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                            else {
                                return;
                            };
                            if env.kind != KIND_CLIENT_HELLO {
                                return;
                            }
                            let Ok(_ch) = postcard::from_bytes::<ClientHello>(&env.body_bytes)
                            else {
                                return;
                            };
                            let sh = ServerHello {
                                negotiated: ProtoVersion::CURRENT,
                                daemon_nonce: [7u8; 32],
                                requires_reconnect_mac: false,
                                session_caps: 0,
                            };
                            let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                                return;
                            };
                            let sh_env = RpcEnvelope {
                                proto_version: ProtoVersion::CURRENT,
                                kind: KIND_SERVER_HELLO,
                                body_bytes: sh_bytes,
                                ext_bytes: Vec::new(),
                            };
                            if write_wire_frame(
                                &mut stream,
                                SocketPlane::Client,
                                FrameFlags::empty(),
                                0,
                                &sh_env,
                                true,
                            )
                            .is_err()
                            {
                                return;
                            }
                            if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                                return;
                            }
                            let mut send_seq = 1u64;
                            while !stop_c.load(Ordering::Acquire) {
                                let req = match read_wire_frame(&mut stream, false, &mut recv_seq) {
                                    Ok((_hdr, req)) => req,
                                    Err(err) => {
                                        let msg = err.to_string().to_ascii_lowercase();
                                        if msg.contains("timed out") || msg.contains("would block")
                                        {
                                            continue;
                                        }
                                        break;
                                    }
                                };
                                match req.kind {
                                    CMD_CHAT_BACKEND_LIST => {
                                        let resp = ChatBackendListResp {
                                            egress_tier: EgressTier::AirgapLocal,
                                            backends: vec![ChatBackendEntry {
                                                profile_id: "local-ollama".to_owned(),
                                                label: "Ollama Local".to_owned(),
                                                provider_id: "ollama".to_owned(),
                                                trust_tier: BackendTrustTier::NativeLocal,
                                                available: true,
                                                models: vec!["qwen2.5-coder".to_owned()],
                                                keyring_ref: None,
                                                detail: Some("loopback".to_owned()),
                                            }],
                                        };
                                        let body = serde_json::to_vec(&resp).unwrap_or_default();
                                        let out = RpcEnvelope {
                                            proto_version: ProtoVersion::CURRENT,
                                            kind: CMD_CHAT_BACKEND_LIST,
                                            body_bytes: body,
                                            ext_bytes: Vec::new(),
                                        };
                                        let _ = write_wire_frame(
                                            &mut stream,
                                            SocketPlane::Client,
                                            FrameFlags::empty(),
                                            send_seq,
                                            &out,
                                            false,
                                        );
                                        send_seq += 1;
                                    }
                                    CMD_CHAT_PROMPT => {
                                        let p: ChatPromptReq =
                                            serde_json::from_slice(&req.body_bytes)
                                                .unwrap_or_else(|e| panic!("prompt req: {e}"));
                                        let _ = push_tx_c.send(ChatStreamEvent {
                                            seq: 0,
                                            session_id: p.session_id.clone(),
                                            turn_id: "t-1".to_owned(),
                                            trust_tier: BackendTrustTier::NativeLocal,
                                            kind: ChatStreamEventKind::ReasoningDelta {
                                                text: "checking files".to_owned(),
                                            },
                                        });
                                        let _ = push_tx_c.send(ChatStreamEvent {
                                            seq: 0,
                                            session_id: p.session_id.clone(),
                                            turn_id: "t-1".to_owned(),
                                            trust_tier: BackendTrustTier::NativeLocal,
                                            kind: ChatStreamEventKind::TextDelta {
                                                text: "# Hello\n\n```rs\nfn main() {}\n```\n"
                                                    .to_owned(),
                                            },
                                        });
                                        let _ = push_tx_c.send(ChatStreamEvent {
                                            seq: 0,
                                            session_id: p.session_id.clone(),
                                            turn_id: "t-1".to_owned(),
                                            trust_tier: BackendTrustTier::NativeLocal,
                                            kind: ChatStreamEventKind::ToolCallOutput {
                                                call_id: "c1".to_owned(),
                                                inline_output: Some("ok".to_owned()),
                                                cas_digest: None,
                                                total_bytes: 2,
                                            },
                                        });
                                        let _ = push_tx_c.send(ChatStreamEvent {
                                            seq: 0,
                                            session_id: p.session_id.clone(),
                                            turn_id: "t-1".to_owned(),
                                            trust_tier: BackendTrustTier::NativeLocal,
                                            kind: ChatStreamEventKind::TurnCompleted {
                                                tokens_in: 4,
                                                tokens_out: 8,
                                                ttft_ms: 12,
                                            },
                                        });
                                        let resp = ChatPromptResp {
                                            session_id: p.session_id,
                                            inbox_id: None,
                                            delivery: "steer".to_owned(),
                                            btw: false,
                                            assistant_text: "ok".to_owned(),
                                            turn_index: Some(1),
                                            model_id: "qwen2.5-coder".to_owned(),
                                            tainted: false,
                                        };
                                        let body = serde_json::to_vec(&resp).unwrap_or_default();
                                        let out = RpcEnvelope {
                                            proto_version: ProtoVersion::CURRENT,
                                            kind: CMD_CHAT_PROMPT,
                                            body_bytes: body,
                                            ext_bytes: Vec::new(),
                                        };
                                        let _ = write_wire_frame(
                                            &mut stream,
                                            SocketPlane::Client,
                                            FrameFlags::empty(),
                                            send_seq,
                                            &out,
                                            false,
                                        );
                                        send_seq += 1;
                                    }
                                    CMD_CHAT_INTERRUPT => {
                                        let _ = push_tx_c.send(ChatStreamEvent {
                                            seq: 0,
                                            session_id: "s-live".to_owned(),
                                            turn_id: "t-1".to_owned(),
                                            trust_tier: BackendTrustTier::NativeLocal,
                                            kind: ChatStreamEventKind::TurnCancelled,
                                        });
                                        let out = RpcEnvelope {
                                            proto_version: ProtoVersion::CURRENT,
                                            kind: CMD_CHAT_INTERRUPT,
                                            body_bytes: b"{}".to_vec(),
                                            ext_bytes: Vec::new(),
                                        };
                                        let _ = write_wire_frame(
                                            &mut stream,
                                            SocketPlane::Client,
                                            FrameFlags::empty(),
                                            send_seq,
                                            &out,
                                            false,
                                        );
                                        send_seq += 1;
                                    }
                                    CMD_EVENTS_SUBSCRIBE => {
                                        let ack = RpcEnvelope {
                                            proto_version: ProtoVersion::CURRENT,
                                            kind: CMD_EVENTS_SUBSCRIBE,
                                            body_bytes:
                                                br#"{"subscribed":true,"resync_required":false}"#
                                                    .to_vec(),
                                            ext_bytes: Vec::new(),
                                        };
                                        if write_wire_frame(
                                            &mut stream,
                                            SocketPlane::Client,
                                            FrameFlags::empty(),
                                            send_seq,
                                            &ack,
                                            false,
                                        )
                                        .is_err()
                                        {
                                            break;
                                        }
                                        send_seq += 1;
                                        let mut ev_seq = 1u64;
                                        while !stop_c.load(Ordering::Acquire) {
                                            let next = push_rx_c.lock().ok().and_then(|rx| {
                                                rx.recv_timeout(std::time::Duration::from_millis(
                                                    50,
                                                ))
                                                .ok()
                                            });
                                            let Some(ev) = next else {
                                                continue;
                                            };
                                            let frame = DaemonEventFrame {
                                                seq: ev_seq,
                                                topic: "chat".to_owned(),
                                                payload_json: serde_json::to_string(&ev)
                                                    .unwrap_or_default(),
                                            };
                                            ev_seq += 1;
                                            let body =
                                                serde_json::to_vec(&frame).unwrap_or_default();
                                            let push = RpcEnvelope {
                                                proto_version: ProtoVersion::CURRENT,
                                                kind: CMD_EVENTS_SUBSCRIBE,
                                                body_bytes: body,
                                                ext_bytes: Vec::new(),
                                            };
                                            if write_wire_frame(
                                                &mut stream,
                                                SocketPlane::Client,
                                                FrameFlags::empty(),
                                                send_seq,
                                                &push,
                                                false,
                                            )
                                            .is_err()
                                            {
                                                break;
                                            }
                                            send_seq += 1;
                                        }
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for h in conns {
                let _ = h.join();
            }
        });

        let client = DesktopDaemonClient::new(dir.clone());
        let driver = LiveDaemonBackendDriver::new(client);
        let backends = driver
            .list_backends()
            .unwrap_or_else(|e| panic!("list_backends: {e}"));
        assert_eq!(backends.backends.len(), 1);
        assert_eq!(backends.backends[0].profile_id, "local-ollama");

        let wakeups = Arc::new(AtomicUsize::new(0));
        let wakeups_cb = Arc::clone(&wakeups);
        let received = Arc::new(Mutex::new(Vec::<ChatStreamEvent>::new()));
        let received_cb = Arc::clone(&received);
        let before_ipc = main_thread_ipc_calls_total();

        driver
            .subscribe_events(
                0,
                Box::new(move |ev| {
                    received_cb
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(ev);
                }),
                Some(Arc::new(move || {
                    wakeups_cb.fetch_add(1, Ordering::Relaxed);
                })),
            )
            .unwrap_or_else(|e| panic!("subscribe_events: {e}"));
        assert_eq!(main_thread_ipc_calls_total(), before_ipc);

        let _ = driver
            .start_turn(&ChatPromptReq {
                session_id: "s-live".to_owned(),
                prompt: "say hi".to_owned(),
                delivery: InboxDeliveryMode::Steer,
                agent_mode: "Agent".to_owned(),
                model_id: Some("qwen2.5-coder".to_owned()),
                attachments: Vec::new(),
                btw: false,
            })
            .unwrap_or_else(|e| panic!("start_turn: {e}"));

        driver
            .cancel_turn("s-live", "t-1")
            .unwrap_or_else(|e| panic!("cancel_turn: {e}"));

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if received.lock().unwrap_or_else(|e| e.into_inner()).len() >= 5 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let events = received.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(events.len(), 5, "expected 5 pushed events, got {events:?}");
        assert!(events.iter().any(|e| e.seq == 1));
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, ChatStreamEventKind::TurnCancelled))
        );
        assert_eq!(wakeups.load(Ordering::Relaxed), 5);

        #[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
        {
            let mut view =
                srx_ui::gpui_app::SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
            for (i, ev) in events.into_iter().enumerate() {
                let _ = view.chat_stream.push_event(ev, (i as u64) * 50);
            }
            let drained = view.drain_chat_stream_into_timeline();
            assert!(drained.events.len() >= 5);
            assert!(view.chat_timeline.block_count() >= 4);
        }

        drop(driver);
        stop.store(true, Ordering::Release);
        let _ = server_handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct SrxdChildGuard(std::process::Child);

    impl Drop for SrxdChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn find_srxd() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join("srxd");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    #[test]
    fn live_srxd_desktop_quota_pool_sync_rotation_and_kiosk_guard() {
        use srx_proto::LocalRpcClient;

        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping live_desktop quota test: sibling srxd binary not yet built");
            return;
        };

        let state_dir = temp_dir("dtq-s");
        let work_dir = temp_dir("dtq-w");
        let _srxd = SrxdChildGuard(
            std::process::Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    state_dir.to_string_lossy().as_ref(),
                    "--workspace",
                    work_dir.to_string_lossy().as_ref(),
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let client_sock = state_dir.join("client.sock");
        let admin_sock = state_dir.join("admin.sock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline
            && (!client_sock.exists() || !admin_sock.exists())
        {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            client_sock.exists() && admin_sock.exists(),
            "srxd sockets missing"
        );

        let mut admin = LocalRpcClient::connect(&admin_sock, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));
        for (label, kref) in [
            ("work-seat", "keychain:srx-desktop-e2e-work"),
            ("backup-seat", "keychain:srx-desktop-e2e-backup"),
        ] {
            let body = serde_json::to_vec(&srx_proto::AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some(label.to_owned()),
                keyring_ref: Some(kref.to_owned()),
            })
            .unwrap_or_else(|e| panic!("encode auth add: {e}"));
            let _ = admin
                .call_raw(srx_proto::CMD_AUTH_PROVIDER, body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER {label}: {e}"));
        }

        let hydrate_bytes = admin
            .call_raw(rpc_kind::CMD_LLM_POOL_HYDRATE, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_HYDRATE: {e}"));
        let hydrated: srx_proto::LlmPoolHydrateResp = serde_json::from_slice(&hydrate_bytes)
            .unwrap_or_else(|e| panic!("decode hydrate: {e}"));
        let work_id = srx_proto::canonical_account_id("openai", "work-seat");
        let work_fp = srx_proto::account_fingerprint(work_id);
        let backup_id = srx_proto::canonical_account_id("openai", "backup-seat");
        let backup_fp = srx_proto::account_fingerprint(backup_id);

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_000_000_000);
        let sync_payload = serde_json::json!({
            "account_id": work_id,
            "account_fp": work_fp,
            "provider": "openai",
            "handle_label": "work-seat",
            "auth_kind": "oauth",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0u8,
            "retry_wall_ms": 0u64,
            "cooldown_until_ns": null,
            "weight": 100u32,
            "trust_ring": "org_zdr",
            "draining": false,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "quota_pack",
                "trust_ring": "org_zdr",
                "source": "official_header",
                "draining": false,
                "limit_requests": 100u64,
                "remaining_requests": 80u64,
                "limit_tokens": null,
                "remaining_tokens": null,
                "reset_at_ns": now_ns + 3_600_000_000_000i64,
                "pool_epoch": hydrated.pool_epoch,
                "header_parse_fallbacks": 0u32
            }
        });
        let sync_body =
            serde_json::to_vec(&sync_payload).unwrap_or_else(|e| panic!("encode sync: {e}"));
        let _ = admin
            .call_raw(rpc_kind::CMD_LLM_POOL_SYNC, sync_body)
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));
        drop(admin);

        let mut client = LocalRpcClient::connect(&client_sock, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client: {e}"));
        let switch_body = serde_json::to_vec(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "openai".to_owned(),
            account_fp: work_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: None,
            session_id: None,
        })
        .unwrap_or_else(|e| panic!("encode switch: {e}"));
        let _ = client
            .call_raw(rpc_kind::CMD_POOL_ACTION, switch_body)
            .unwrap_or_else(|e| panic!("CMD_POOL_ACTION switch: {e}"));
        drop(client);

        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(state_dir.clone());
        let live = shell
            .sync_daemon()
            .unwrap_or_else(|e| panic!("sync_daemon: {e}"));
        let qsum = live
            .quota_summary
            .as_ref()
            .unwrap_or_else(|| panic!("expected quota_summary"));
        assert_eq!(qsum.active_account_fp.as_deref(), Some(work_fp.as_str()));
        assert!(qsum.windows.iter().any(|w| {
            w.account_fp == work_fp
                && w.window_kind == "rolling_5h"
                && w.remaining_requests == Some(80)
        }));
        let pstat = live
            .pool_status
            .as_ref()
            .unwrap_or_else(|| panic!("expected pool_status"));
        assert_eq!(pstat.accounts.len(), 2);
        assert!(pstat.accounts.iter().all(|a| a.status == "healthy"));
        assert!(
            pstat
                .accounts
                .iter()
                .all(|a| !a.auth_kind.contains("srx-desktop-e2e"))
        );

        let switched = shell
            .dispatch_live_action(DesktopLiveAction::PoolAction(srx_proto::PoolActionReq {
                action: "switch".to_owned(),
                provider: "openai".to_owned(),
                account_fp: backup_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            }))
            .unwrap_or_else(|e| panic!("desktop switch to backup: {e}"));
        assert!(matches!(
            switched,
            DesktopLiveResult::PoolAction(r) if r.ok && r.account_fp == backup_fp
        ));
        let after = shell
            .sync_daemon()
            .unwrap_or_else(|e| panic!("sync_daemon after switch: {e}"));
        assert_eq!(
            after
                .quota_summary
                .as_ref()
                .and_then(|q| q.active_account_fp.as_deref()),
            Some(backup_fp.as_str())
        );

        // Daemon-side fail-closed guard rejects tv_kiosk pool mutations even from non-kiosk shell.
        let kiosk_denied =
            shell.dispatch_live_action(DesktopLiveAction::PoolAction(srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("tv_kiosk".to_owned()),
                scope: None,
                session_id: None,
            }));
        assert!(kiosk_denied.is_err(), "srxd must deny tv_kiosk pool action");

        #[cfg(any(feature = "gpui-native", feature = "gpui-headless"))]
        {
            let mut view = srx_ui::gpui_app::SharbhDesktopView::new(
                Some(state_dir.clone()),
                false,
                ThemeId::SharbhDark,
                false,
            );
            view.refresh_daemon();
            view.observe_quota_rotation();
            assert!(view.rotation_notice.is_none());

            view.run_scoped_quota_switch("openai", &work_fp);
            view.observe_quota_rotation();
            let notice = view
                .rotation_notice
                .as_ref()
                .unwrap_or_else(|| panic!("expected rotation_notice after switch"));
            assert_eq!(notice.from_account_fp, backup_fp);
            assert_eq!(notice.to_account_fp, work_fp);

            let mut kiosk_view = srx_ui::gpui_app::SharbhDesktopView::new(
                Some(state_dir.clone()),
                true,
                ThemeId::ShunyaDark,
                false,
            );
            kiosk_view.run_quota_pool_action("drain", "openai", &work_fp);
            assert!(kiosk_view.status_message.contains("TV kiosk"));
        }

        drop(_srxd);
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn desktop_workbench_live_srxd_backend_list_and_chat_session_over_uds() {
        use srx_proto::{ChatPromptReq, ChatSessionCreateReq, EgressTier, InboxDeliveryMode};
        use srx_ui::{BackendDriver, DesktopDaemonClient, LiveDaemonBackendDriver};

        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping live_desktop workbench srxd test: sibling srxd binary not built");
            return;
        };

        let state_dir = temp_dir("wb-live-s");
        let work_dir = temp_dir("wb-live-w");
        let _srxd = SrxdChildGuard(
            std::process::Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    state_dir.to_string_lossy().as_ref(),
                    "--workspace",
                    work_dir.to_string_lossy().as_ref(),
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let client_sock = state_dir.join("client.sock");
        let admin_sock = state_dir.join("admin.sock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline
            && (!client_sock.exists() || !admin_sock.exists())
        {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            client_sock.exists() && admin_sock.exists(),
            "srxd sockets missing"
        );

        let client = DesktopDaemonClient::new(state_dir.clone());
        let driver = LiveDaemonBackendDriver::new(DesktopDaemonClient::new(state_dir.clone()));

        let backends = driver
            .list_backends()
            .unwrap_or_else(|e| panic!("list_backends failed: {e}"));
        assert_eq!(backends.egress_tier, EgressTier::AirgapLocal);

        let session = client
            .create_chat_session(&ChatSessionCreateReq {
                repo_id: None,
                title: Some("Workbench Live".to_owned()),
                agent_mode: None,
                parent_session_id: None,
                worktree_id: None,
            })
            .unwrap_or_else(|e| panic!("create_chat_session failed: {e}"));
        assert!(!session.session_id.is_empty());

        let seen_events = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen_events);
        driver
            .subscribe_events(
                0,
                Box::new(move |ev| {
                    seen_cb.lock().unwrap_or_else(|e| e.into_inner()).push(ev);
                }),
                None,
            )
            .unwrap_or_else(|e| panic!("subscribe_events failed: {e}"));

        let resp = driver
            .start_turn(&ChatPromptReq {
                session_id: session.session_id.clone(),
                prompt: "hello live srxd".to_owned(),
                delivery: InboxDeliveryMode::Steer,
                agent_mode: "Build".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: false,
            })
            .unwrap_or_else(|e| panic!("send_prompt failed: {e}"));
        assert_eq!(resp.session_id, session.session_id);

        drop(driver);
        drop(_srxd);
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn tasks_runner_prompts_before_running_and_spawns_pty_after_trust() {
        use srx_ui::UiTaskDispatchOutcome;

        let state_dir = temp_dir("tasks-runner-state");
        let ws_dir = temp_dir("tasks-runner-ws");
        let srx_dir = ws_dir.join(".srx");
        let vscode_dir = ws_dir.join(".vscode");
        std::fs::create_dir_all(&srx_dir).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(&vscode_dir).unwrap_or_else(|e| panic!("mkdir .vscode: {e}"));
        std::fs::write(
            srx_dir.join("tasks.toml"),
            r#"
version = 1

[[tasks]]
label = "echo-check"
command = "/bin/echo"
args = ["SHARBH_TASK_LIVE"]
group = "build"
"#,
        )
        .unwrap_or_else(|e| panic!("write tasks.toml: {e}"));
        std::fs::write(
            vscode_dir.join("tasks.json"),
            r#"{
  "version": "2.0.0",
  "tasks": [
    { "label": "vs-check", "command": "/bin/echo", "args": ["VS_OK"], "group": "test" }
  ]
}"#,
        )
        .unwrap_or_else(|e| panic!("write tasks.json: {e}"));

        spawn_mock_daemon(state_dir.clone());
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(state_dir.clone());

        let loaded = shell
            .load_workspace_tasks(&ws_dir)
            .unwrap_or_else(|e| panic!("load_workspace_tasks: {e}"));
        assert_eq!(loaded, 2);
        assert!(!shell.workspace_trusted());
        assert!(shell.live_state().sessions.is_empty());

        // Untrusted repo prompts first and spawns zero PTY sessions.
        let outcome = shell
            .run_ui_task("echo-check", Some(&ws_dir), None, 80, 24)
            .unwrap_or_else(|e| panic!("run_ui_task untrusted: {e}"));
        assert!(matches!(
            outcome,
            UiTaskDispatchOutcome::PromptRequired(ref p) if p.task_label == "echo-check"
        ));
        shell
            .sync_daemon()
            .unwrap_or_else(|e| panic!("sync_daemon: {e}"));
        assert!(shell.live_state().sessions.is_empty());

        // Dismiss leaves workspace untrusted and spawns zero PTY sessions.
        shell
            .dismiss_ui_task_trust_prompt()
            .unwrap_or_else(|e| panic!("dismiss: {e}"));
        assert!(!shell.workspace_trusted());
        assert!(shell.subsystems().tasks.pending_trust_prompt.is_none());

        // Confirming prompt grants trust and spawns the confined PTY session via srxd.
        let _ = shell
            .run_ui_task("echo-check", Some(&ws_dir), None, 80, 24)
            .unwrap_or_else(|e| panic!("re-request: {e}"));
        let info = shell
            .confirm_ui_task_trust_and_run(Some(&ws_dir), None, 80, 24)
            .unwrap_or_else(|e| panic!("confirm: {e}"));
        assert!(shell.workspace_trusted());
        assert_eq!(info.program, "/bin/echo");
        assert_eq!(shell.subsystems().tasks.runs.len(), 1);
        assert_eq!(shell.subsystems().tasks.runs[0].session_id, info.session_id);

        // Imported VS Code task remains gated behind explicit review.
        let vs_outcome = shell
            .run_ui_task("vs-check", Some(&ws_dir), None, 80, 24)
            .unwrap_or_else(|e| panic!("vs-check run: {e}"));
        assert!(matches!(
            vs_outcome,
            UiTaskDispatchOutcome::PromptRequired(ref p) if p.task_label == "vs-check"
        ));

        // TV kiosk mode rejects all mutating task operations fail-closed.
        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::SharbhDark,
        );
        assert_eq!(
            kiosk.load_workspace_tasks(&ws_dir),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.run_ui_task("echo-check", Some(&ws_dir), None, 80, 24),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.confirm_ui_task_trust_and_run(Some(&ws_dir), None, 80, 24),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.dismiss_ui_task_trust_prompt(),
            Err(SurfaceError::TvKioskReadOnly)
        );

        let _ = std::fs::remove_dir_all(&ws_dir);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn test_explorer_runs_reruns_and_filters_under_trust_and_kiosk_guards() {
        use srx_editor::TestCaseStatus;
        use srx_ui::TestRunScope;

        let state_dir = temp_dir("test-exp-state");
        let ws_dir = temp_dir("test-exp-ws");
        let src_dir = ws_dir.join("src");
        std::fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        std::fs::write(
            src_dir.join("lib.rs"),
            "#[test]\nfn test_alpha() {}\n#[test]\nfn test_beta() {}\n",
        )
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));

        spawn_mock_daemon(state_dir.clone());
        let mut shell = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            false,
            ThemeId::SharbhDark,
        );
        shell.attach_daemon(state_dir.clone());

        let count = shell
            .discover_workspace_rust_tests(&ws_dir)
            .unwrap_or_else(|e| panic!("discover: {e}"));
        assert_eq!(count, 2);

        // Untrusted workspace blocks test execution and spawns zero PTY sessions.
        assert!(
            shell
                .run_rust_tests(TestRunScope::All, &ws_dir, None, 80, 24)
                .is_err()
        );
        shell
            .sync_daemon()
            .unwrap_or_else(|e| panic!("sync_daemon: {e}"));
        assert!(shell.live_state().sessions.is_empty());

        // Grant trust and launch cargo test.
        shell.set_workspace_trusted(true);
        let info = shell
            .run_rust_tests(TestRunScope::All, &ws_dir, None, 80, 24)
            .unwrap_or_else(|e| panic!("run_rust_tests: {e}"));
        assert_eq!(info.program, "cargo");
        assert!(
            shell
                .subsystems()
                .tests
                .active_run
                .as_ref()
                .is_some_and(|r| r.session_id == info.session_id)
        );

        // Streamed libtest output updates case statuses and failure peek.
        let updates = shell.subsystems_mut().tests.ingest_stream_chunk(
            &info.session_id,
            "test tests::test_alpha ... ok\ntest tests::test_beta ... FAILED\n---- tests::test_beta stdout ----\n  left: 1\n right: 2\n",
            false,
            Some(101),
        );
        assert_eq!(updates, 2);
        shell
            .subsystems_mut()
            .tests
            .set_status_filter(Some(TestCaseStatus::Failed));
        let failed = shell.subsystems().tests.visible_cases();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].name, "test_beta");

        shell.subsystems_mut().tests.set_status_filter(None);
        shell.subsystems_mut().tests.set_filter_query("alpha");
        let filtered = shell.subsystems().tests.visible_cases();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "test_alpha");

        // Run failed and rerun last.
        let failed_info = shell
            .run_rust_tests(TestRunScope::FailedOnly, &ws_dir, None, 80, 24)
            .unwrap_or_else(|e| panic!("run failed: {e}"));
        assert_eq!(failed_info.program, "cargo");
        let rerun_info = shell
            .rerun_last_rust_tests(&ws_dir, None, 80, 24)
            .unwrap_or_else(|e| panic!("rerun last: {e}"));
        assert_eq!(rerun_info.program, "cargo");

        // TV kiosk allows discovery and blocks execution.
        let mut kiosk = DesktopShell::new(
            Box::new(HeadlessDesktopBackend::default()),
            true,
            ThemeId::SharbhDark,
        );
        assert_eq!(kiosk.discover_workspace_rust_tests(&ws_dir), Ok(2));
        assert_eq!(
            kiosk.run_rust_tests(TestRunScope::All, &ws_dir, None, 80, 24),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            kiosk.rerun_last_rust_tests(&ws_dir, None, 80, 24),
            Err(SurfaceError::TvKioskReadOnly)
        );

        let _ = std::fs::remove_dir_all(&ws_dir);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    // Connection-loss recovery for the live chat event subscriber (task/fix-chat-connection-loss).
    #[cfg(unix)]
    mod chat_loss_tests {
        use super::*;
        use srx_proto::{
            BackendTrustTier, CMD_CHAT_PROMPT, CMD_EVENTS_SUBSCRIBE, ChatPromptReq,
            ChatStreamEvent, ChatStreamEventKind, ClientHello, DaemonEventFrame,
            EventsSubscribeReq, InboxDeliveryMode,
        };
        use srx_ui::{BackendDriver, DesktopDaemonClient, LiveDaemonBackendDriver};
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        // How the probe connection answers CMD_PING for this reconnect.
        #[derive(Clone, Copy, Default, PartialEq)]
        enum PingMode {
            #[default]
            Answer, // reply with uptime_ms
            Silent,   // never reply (client probe times out -> None)
            Late,     // reply after the client probe timeout (client already gave up -> None)
            NoUptime, // reply without an uptime_ms field (-> None)
        }

        // One logical reconnect. The subscriber opens two connections per reconnect: a short probe
        // (CMD_PING, answered per ping/uptime_ms) and the subscription (CMD_EVENTS_SUBSCRIBE, which
        // streams events). Scripts are consumed in order by the subscription connections only.
        #[derive(Clone, Default)]
        struct ConnScript {
            events: Vec<ChatStreamEvent>,
            hang: bool,
            prompt_close: bool,
            // Uptime (milliseconds) the probe reports. Climbs across reconnects for one process; a
            // drop marks a restart.
            uptime_ms: u64,
            ping: PingMode,
        }

        fn ev(turn: &str, kind: ChatStreamEventKind) -> ChatStreamEvent {
            evs("s-live", turn, kind)
        }

        fn evs(session: &str, turn: &str, kind: ChatStreamEventKind) -> ChatStreamEvent {
            ChatStreamEvent {
                seq: 0,
                session_id: session.to_owned(),
                turn_id: turn.to_owned(),
                trust_tier: BackendTrustTier::NativeLocal,
                kind,
            }
        }

        // Spawns a fake srxd over UDS. The subscriber opens two connections per reconnect: a probe
        // (first command CMD_PING) and the subscription (first command CMD_EVENTS_SUBSCRIBE). The
        // Nth subscription runs `scripts[N]`; its probe reports `scripts[N].uptime_ms`. Once every
        // script is consumed, later connections drop before the handshake, modelling a stopped
        // daemon so reconnect attempts fail and stay bounded.
        fn spawn_fake_srxd(
            dir: &std::path::Path,
            scripts: Vec<ConnScript>,
        ) -> (
            Arc<AtomicBool>,
            std::thread::JoinHandle<()>,
            Arc<Mutex<Vec<u64>>>,
        ) {
            let sock_path = dir.join("client.sock");
            let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
            let _ = listener.set_nonblocking(true);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            // Records the `last_seq` of every CMD_EVENTS_SUBSCRIBE, in subscription order.
            let subscribed_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
            let subscribed_seqs_srv = Arc::clone(&subscribed_seqs);
            let scripts = Arc::new(scripts);
            // Index of the next subscription's script. Probes peek it; subscriptions consume it.
            let sub_idx = Arc::new(AtomicUsize::new(0));
            let handle = std::thread::spawn(move || {
                let mut handles = Vec::new();
                while !stop_srv.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                            // Every script consumed: model a stopped daemon by dropping the
                            // connection before the handshake, so the client's connect fails.
                            if sub_idx.load(Ordering::Acquire) >= scripts.len() {
                                continue;
                            }
                            let stop_c = Arc::clone(&stop_srv);
                            let seqs_c = Arc::clone(&subscribed_seqs_srv);
                            let scripts_c = Arc::clone(&scripts);
                            let sub_idx_c = Arc::clone(&sub_idx);
                            handles.push(std::thread::spawn(move || {
                                let mut recv_seq = StreamSeqTracker::new();
                                let Ok((_h, env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                                else {
                                    return;
                                };
                                if env.kind != KIND_CLIENT_HELLO {
                                    return;
                                }
                                if postcard::from_bytes::<ClientHello>(&env.body_bytes).is_err() {
                                    return;
                                }
                                let sh = ServerHello {
                                    negotiated: ProtoVersion::CURRENT,
                                    daemon_nonce: [9u8; 32],
                                    requires_reconnect_mac: false,
                                    session_caps: 0,
                                };
                                let sh_env = RpcEnvelope {
                                    proto_version: ProtoVersion::CURRENT,
                                    kind: KIND_SERVER_HELLO,
                                    body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                                    ext_bytes: Vec::new(),
                                };
                                if write_wire_frame(
                                    &mut stream,
                                    SocketPlane::Client,
                                    FrameFlags::empty(),
                                    0,
                                    &sh_env,
                                    true,
                                )
                                .is_err()
                                {
                                    return;
                                }
                                if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                                    return;
                                }
                                let mut send_seq = 1u64;
                                loop {
                                    if stop_c.load(Ordering::Acquire) {
                                        return;
                                    }
                                    let req = match read_wire_frame(&mut stream, false, &mut recv_seq)
                                    {
                                        Ok((_hdr, r)) => r,
                                        Err(e) => {
                                            let m = e.to_string().to_ascii_lowercase();
                                            if m.contains("timed out") || m.contains("would block") {
                                                continue;
                                            }
                                            return;
                                        }
                                    };
                                    match req.kind {
                                        CMD_CHAT_PROMPT => {
                                            let close = scripts_c
                                                .get(sub_idx_c.load(Ordering::Acquire))
                                                .is_some_and(|s| s.prompt_close);
                                            if close {
                                                return;
                                            }
                                        }
                                        CMD_PING => {
                                            // Probe connection: report the NEXT subscription's
                                            // uptime (peek, do not consume a script).
                                            let (mode, uptime) = scripts_c
                                                .get(sub_idx_c.load(Ordering::Acquire))
                                                .map_or((PingMode::Answer, 0u64), |s| {
                                                    (s.ping, s.uptime_ms)
                                                });
                                            if mode == PingMode::Silent {
                                                continue;
                                            }
                                            if mode == PingMode::Late {
                                                // Reply after the client's probe timeout; it has
                                                // already given up and treats the probe as None.
                                                std::thread::sleep(Duration::from_millis(700));
                                            }
                                            let body = if mode == PingMode::NoUptime {
                                                b"{}".to_vec()
                                            } else {
                                                format!("{{\"uptime_ms\":{uptime}}}").into_bytes()
                                            };
                                            let resp = RpcEnvelope {
                                                proto_version: ProtoVersion::CURRENT,
                                                kind: CMD_PING,
                                                body_bytes: body,
                                                ext_bytes: Vec::new(),
                                            };
                                            if write_wire_frame(
                                                &mut stream,
                                                SocketPlane::Client,
                                                FrameFlags::empty(),
                                                send_seq,
                                                &resp,
                                                false,
                                            )
                                            .is_err()
                                            {
                                                return;
                                            }
                                            send_seq += 1;
                                        }
                                        CMD_EVENTS_SUBSCRIBE => {
                                            // Subscription connection: consume the next script.
                                            let idx = sub_idx_c.fetch_add(1, Ordering::AcqRel);
                                            let Some(script) = scripts_c.get(idx).cloned() else {
                                                return;
                                            };
                                            if let Ok(sub) = serde_json::from_slice::<
                                                EventsSubscribeReq,
                                            >(
                                                &req.body_bytes
                                            ) {
                                                seqs_c
                                                    .lock()
                                                    .unwrap_or_else(|p| p.into_inner())
                                                    .push(sub.last_seq);
                                            }
                                            let ack = RpcEnvelope {
                                                proto_version: ProtoVersion::CURRENT,
                                                kind: CMD_EVENTS_SUBSCRIBE,
                                                body_bytes:
                                                    br#"{"subscribed":true,"resync_required":false}"#
                                                        .to_vec(),
                                                ext_bytes: Vec::new(),
                                            };
                                            if write_wire_frame(
                                                &mut stream,
                                                SocketPlane::Client,
                                                FrameFlags::empty(),
                                                send_seq,
                                                &ack,
                                                false,
                                            )
                                            .is_err()
                                            {
                                                return;
                                            }
                                            send_seq += 1;
                                            for (ev_seq, e) in (1u64..).zip(script.events.iter()) {
                                                let frame = DaemonEventFrame {
                                                    seq: ev_seq,
                                                    topic: "chat".to_owned(),
                                                    payload_json: serde_json::to_string(e)
                                                        .unwrap_or_default(),
                                                };
                                                let push = RpcEnvelope {
                                                    proto_version: ProtoVersion::CURRENT,
                                                    kind: CMD_EVENTS_SUBSCRIBE,
                                                    body_bytes: serde_json::to_vec(&frame)
                                                        .unwrap_or_default(),
                                                    ext_bytes: Vec::new(),
                                                };
                                                if write_wire_frame(
                                                    &mut stream,
                                                    SocketPlane::Client,
                                                    FrameFlags::empty(),
                                                    send_seq,
                                                    &push,
                                                    false,
                                                )
                                                .is_err()
                                                {
                                                    return;
                                                }
                                                send_seq += 1;
                                            }
                                            if script.hang {
                                                while !stop_c.load(Ordering::Acquire) {
                                                    std::thread::sleep(Duration::from_millis(20));
                                                }
                                            } else {
                                                // Stay up briefly so the client reads the scripted
                                                // events cleanly before this connection closes.
                                                std::thread::sleep(Duration::from_millis(200));
                                            }
                                            // Close the socket to model a srxd stop/restart.
                                            return;
                                        }
                                        _ => {}
                                    }
                                }
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                for h in handles {
                    let _ = h.join();
                }
            });
            (stop, handle, subscribed_seqs)
        }

        fn subscribe(
            dir: &std::path::Path,
        ) -> (LiveDaemonBackendDriver, Arc<Mutex<Vec<ChatStreamEvent>>>) {
            let driver = LiveDaemonBackendDriver::new(DesktopDaemonClient::new(dir.to_path_buf()));
            let received = Arc::new(Mutex::new(Vec::<ChatStreamEvent>::new()));
            let sink = Arc::clone(&received);
            driver
                .subscribe_events(
                    0,
                    Box::new(move |e| sink.lock().unwrap_or_else(|p| p.into_inner()).push(e)),
                    None,
                )
                .unwrap_or_else(|e| panic!("subscribe_events: {e}"));
            (driver, received)
        }

        fn wait_until<F: Fn(&[ChatStreamEvent]) -> bool>(
            received: &Arc<Mutex<Vec<ChatStreamEvent>>>,
            ms: u64,
            pred: F,
        ) -> Vec<ChatStreamEvent> {
            let deadline = Instant::now() + Duration::from_millis(ms);
            loop {
                let snap = received.lock().unwrap_or_else(|p| p.into_inner()).clone();
                if pred(&snap) || Instant::now() >= deadline {
                    return snap;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn is_stream_reset(e: &ChatStreamEvent) -> bool {
            matches!(
                &e.kind,
                ChatStreamEventKind::TurnFailed { code, .. }
                    if *code == srx_proto::ChatErrorCode::StreamReset
            )
        }

        // A mid-turn disconnect must synthesize one TurnFailed(StreamReset) for the live turn, so
        // the existing recovery path can stop the spinning tool row and raise the banner.
        #[test]
        fn midturn_disconnect_emits_stream_reset() {
            let dir = temp_dir("chat-loss-close");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    events: vec![
                        ev(
                            "t-1",
                            ChatStreamEventKind::TextDelta {
                                text: "Let me look.".into(),
                            },
                        ),
                        ev(
                            "t-1",
                            ChatStreamEventKind::ToolCallStart {
                                call_id: "c-1".into(),
                                name: "read_file".into(),
                                args_preview: String::new(),
                            },
                        ),
                    ],
                    ..Default::default()
                }],
            );
            // The daemon stops (one script, then connections are refused): the quick reconnect
            // attempts run out, so the live turn is terminated with a StreamReset.
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 10_000, |evs| evs.iter().any(is_stream_reset));
            assert!(
                got.iter()
                    .any(|e| matches!(e.kind, ChatStreamEventKind::ToolCallStart { .. })),
                "tool start should arrive first: {got:?}"
            );
            let Some(reset) = got.iter().find(|e| is_stream_reset(e)) else {
                panic!("expected a synthetic TurnFailed(StreamReset): {got:?}");
            };
            assert_eq!(reset.turn_id, "t-1", "reset must target the live turn");
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // A normal end of turn must raise no false alarm when the socket later closes.
        #[test]
        fn no_stream_reset_after_turn_completed() {
            let dir = temp_dir("chat-loss-complete");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    events: vec![
                        ev(
                            "t-1",
                            ChatStreamEventKind::TextDelta {
                                text: "done".into(),
                            },
                        ),
                        ev(
                            "t-1",
                            ChatStreamEventKind::TurnCompleted {
                                tokens_in: 1,
                                tokens_out: 1,
                                ttft_ms: 1,
                            },
                        ),
                    ],
                    ..Default::default()
                }],
            );
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 1_500, |evs| {
                evs.iter()
                    .any(|e| matches!(e.kind, ChatStreamEventKind::TurnCompleted { .. }))
            });
            assert!(
                got.iter()
                    .any(|e| matches!(e.kind, ChatStreamEventKind::TurnCompleted { .. })),
                "turn completed should arrive: {got:?}"
            );
            assert!(
                !got.iter().any(is_stream_reset),
                "a completed turn must not raise a StreamReset: {got:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // A socket that stays open but stops answering is the daemon's idle-timeout job, not a lost
        // connection: the subscriber must not synthesize a terminal event for a live socket.
        #[test]
        fn no_stream_reset_while_socket_idle() {
            let dir = temp_dir("chat-loss-idle");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    events: vec![ev(
                        "t-1",
                        ChatStreamEventKind::TextDelta {
                            text: "working".into(),
                        },
                    )],
                    hang: true,
                    ..Default::default()
                }],
            );
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 1_200, |evs| {
                evs.iter()
                    .any(|e| matches!(e.kind, ChatStreamEventKind::TextDelta { .. }))
            });
            assert!(
                got.iter()
                    .any(|e| matches!(e.kind, ChatStreamEventKind::TextDelta { .. })),
                "a text delta should arrive: {got:?}"
            );
            assert!(
                !got.iter().any(is_stream_reset),
                "a live idle socket must not raise a StreamReset: {got:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // After the socket drops, the subscriber must reconnect and deliver new events without an
        // app restart.
        #[test]
        fn resumes_events_after_reconnect() {
            let dir = temp_dir("chat-loss-reconnect");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![
                    ConnScript {
                        events: vec![ev(
                            "t-1",
                            ChatStreamEventKind::TextDelta {
                                text: "first".into(),
                            },
                        )],
                        uptime_ms: 50_000,
                        ..Default::default()
                    },
                    ConnScript {
                        events: vec![ev(
                            "t-2",
                            ChatStreamEventKind::TextDelta {
                                text: "after restart".into(),
                            },
                        )],
                        hang: true,
                        uptime_ms: 50_300,
                        ..Default::default()
                    },
                ],
            );
            // Same daemon (uptime kept climbing), connection broke then came back quickly: the
            // subscriber resumes and delivers new events with no false StreamReset.
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 6_000, |evs| {
                evs.iter().any(|e| {
                    matches!(&e.kind, ChatStreamEventKind::TextDelta { text } if text == "after restart")
                })
            });
            assert!(
                got.iter().any(|e| matches!(
                    &e.kind,
                    ChatStreamEventKind::TextDelta { text } if text == "after restart"
                )),
                "the subscriber must receive events after reconnect: {got:?}"
            );
            assert!(
                !got.iter().any(is_stream_reset),
                "a recovered transient blip must not raise a StreamReset: {got:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Measures the blocking prompt RPC when srxd drops the connection without replying.
        #[test]
        fn blocking_prompt_errors_on_disconnect() {
            let dir = temp_dir("chat-loss-prompt");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    prompt_close: true,
                    ..Default::default()
                }],
            );
            let driver = LiveDaemonBackendDriver::new(DesktopDaemonClient::new(dir.clone()));
            let done = Arc::new(AtomicBool::new(false));
            let done_c = Arc::clone(&done);
            let res = Arc::new(Mutex::new(None::<bool>));
            let res_c = Arc::clone(&res);
            let worker = std::thread::spawn(move || {
                let r = driver.start_turn(&ChatPromptReq {
                    session_id: "s-live".to_owned(),
                    prompt: "hi".to_owned(),
                    delivery: InboxDeliveryMode::Steer,
                    agent_mode: "Agent".to_owned(),
                    model_id: None,
                    attachments: Vec::new(),
                    btw: false,
                });
                *res_c.lock().unwrap_or_else(|p| p.into_inner()) = Some(r.is_err());
                done_c.store(true, Ordering::Release);
            });
            let deadline = Instant::now() + Duration::from_secs(3);
            while !done.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            let returned = done.load(Ordering::Acquire);
            assert!(
                returned,
                "blocking prompt RPC must not hang on a dropped connection"
            );
            assert_eq!(
                *res.lock().unwrap_or_else(|p| p.into_inner()),
                Some(true),
                "blocking prompt RPC must return Err on a dropped connection"
            );
            let _ = worker.join();
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        fn reset_turns(evs: &[ChatStreamEvent]) -> Vec<String> {
            evs.iter()
                .filter(|e| is_stream_reset(e))
                .map(|e| e.turn_id.clone())
                .collect()
        }

        fn recorded_subscribe_seqs(seqs: &Arc<Mutex<Vec<u64>>>, want: usize) -> Vec<u64> {
            let deadline = Instant::now() + Duration::from_millis(1_000);
            loop {
                let v = seqs.lock().unwrap_or_else(|p| p.into_inner()).clone();
                if v.len() >= want || Instant::now() >= deadline {
                    return v;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        // Same daemon (uptime kept climbing): the reconnect resumes from the highest seen seq, so
        // the server replays only unseen events (no loss, nothing twice).
        #[test]
        fn same_process_reconnect_resumes_from_highest_seq() {
            let dir = temp_dir("chat-loss-same-process");
            let (stop, h, seqs) = spawn_fake_srxd(
                &dir,
                vec![
                    ConnScript {
                        events: vec![
                            ev("t-1", ChatStreamEventKind::TextDelta { text: "a".into() }),
                            ev("t-1", ChatStreamEventKind::TextDelta { text: "b".into() }),
                            ev("t-1", ChatStreamEventKind::TextDelta { text: "c".into() }),
                        ],
                        uptime_ms: 50_000,
                        ..Default::default()
                    },
                    ConnScript {
                        events: vec![ev(
                            "t-2",
                            ChatStreamEventKind::TextDelta {
                                text: "resumed".into(),
                            },
                        )],
                        hang: true,
                        uptime_ms: 50_300,
                        ..Default::default()
                    },
                ],
            );
            let (driver, received) = subscribe(&dir);
            wait_until(&received, 6_000, |evs| {
                evs.iter().any(|e| {
                    matches!(&e.kind, ChatStreamEventKind::TextDelta { text } if text == "resumed")
                })
            });
            let recorded = recorded_subscribe_seqs(&seqs, 2);
            assert_eq!(
                recorded.first().copied(),
                Some(0),
                "first subscribe at 0: {recorded:?}"
            );
            assert_eq!(
                recorded.get(1).copied(),
                Some(3),
                "same-daemon reconnect resumes from the highest seq: {recorded:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Restart (uptime reset near 0): the subscriber resubscribes from 0 so the new process's
        // events (numbered from 1) arrive, and it terminates the old live turn.
        #[test]
        fn restart_reconnect_resets_to_zero_and_delivers() {
            let dir = temp_dir("chat-loss-restart");
            let (stop, h, seqs) = spawn_fake_srxd(
                &dir,
                vec![
                    ConnScript {
                        events: vec![
                            ev("t-1", ChatStreamEventKind::TextDelta { text: "a".into() }),
                            ev("t-1", ChatStreamEventKind::TextDelta { text: "b".into() }),
                            ev("t-1", ChatStreamEventKind::TextDelta { text: "c".into() }),
                        ],
                        uptime_ms: 60_000,
                        ..Default::default()
                    },
                    ConnScript {
                        events: vec![ev(
                            "t-2",
                            ChatStreamEventKind::TextDelta {
                                text: "after restart".into(),
                            },
                        )],
                        hang: true,
                        uptime_ms: 5,
                        ..Default::default()
                    },
                ],
            );
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 6_000, |evs| {
                evs.iter().any(|e| {
                    matches!(&e.kind, ChatStreamEventKind::TextDelta { text } if text == "after restart")
                })
            });
            assert!(
                got.iter().any(|e| matches!(
                    &e.kind,
                    ChatStreamEventKind::TextDelta { text } if text == "after restart"
                )),
                "events from the restarted daemon must arrive: {got:?}"
            );
            assert_eq!(
                reset_turns(&got),
                vec!["t-1".to_owned()],
                "the restart must terminate the old live turn exactly once: {got:?}"
            );
            let recorded = recorded_subscribe_seqs(&seqs, 2);
            assert_eq!(
                recorded.first().copied(),
                Some(0),
                "first subscribe at 0: {recorded:?}"
            );
            assert_eq!(
                recorded.get(1).copied(),
                Some(0),
                "a restart must resubscribe from 0, not the stale seq: {recorded:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // A restart inside the daemon's first second: the uptime drops from 1,200 ms to 100 ms, a
        // 1,100 ms fall that the direct drop check catches even though the session anchor (a short
        // reconnect ago) has barely aged. The old live turn is terminated and events from the new
        // daemon arrive.
        #[test]
        fn restart_within_first_second_is_detected() {
            let dir = temp_dir("chat-loss-early-restart");
            let (stop, h, seqs) = spawn_fake_srxd(
                &dir,
                vec![
                    ConnScript {
                        events: vec![ev(
                            "t-1",
                            ChatStreamEventKind::TextDelta { text: "a".into() },
                        )],
                        uptime_ms: 1_200,
                        ..Default::default()
                    },
                    ConnScript {
                        events: vec![ev(
                            "t-2",
                            ChatStreamEventKind::TextDelta {
                                text: "after early restart".into(),
                            },
                        )],
                        hang: true,
                        uptime_ms: 100,
                        ..Default::default()
                    },
                ],
            );
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 6_000, |evs| {
                evs.iter().any(|e| {
                    matches!(
                        &e.kind,
                        ChatStreamEventKind::TextDelta { text } if text == "after early restart"
                    )
                })
            });
            assert!(
                got.iter().any(|e| matches!(
                    &e.kind,
                    ChatStreamEventKind::TextDelta { text } if text == "after early restart"
                )),
                "an early restart must not leave the chat silent: {got:?}"
            );
            assert_eq!(
                reset_turns(&got),
                vec!["t-1".to_owned()],
                "the early restart must terminate the old live turn once: {got:?}"
            );
            let recorded = recorded_subscribe_seqs(&seqs, 2);
            assert_eq!(
                recorded.get(1).copied(),
                Some(0),
                "an early restart must resubscribe from 0, not the stale seq: {recorded:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // A probe that never answers, answers after the client timeout, or answers without an
        // uptime leaves the uptime unknown. The subscriber must still subscribe on its own fresh
        // connection and keep streaming (no broken pipe, no desync), treating the reconnect as the
        // same process and resuming without a false reset.
        #[test]
        fn probe_failures_do_not_break_the_stream() {
            for mode in [PingMode::Silent, PingMode::Late, PingMode::NoUptime] {
                let dir = temp_dir("chat-loss-probe-fail");
                let (stop, h, _seqs) = spawn_fake_srxd(
                    &dir,
                    vec![
                        ConnScript {
                            events: vec![ev(
                                "t-1",
                                ChatStreamEventKind::TextDelta {
                                    text: "first".into(),
                                },
                            )],
                            uptime_ms: 50_000,
                            ping: mode,
                            ..Default::default()
                        },
                        ConnScript {
                            events: vec![ev(
                                "t-2",
                                ChatStreamEventKind::TextDelta {
                                    text: "resumed".into(),
                                },
                            )],
                            hang: true,
                            uptime_ms: 50_300,
                            ping: mode,
                            ..Default::default()
                        },
                    ],
                );
                let (driver, received) = subscribe(&dir);
                let got = wait_until(&received, 6_000, |evs| {
                    evs.iter().any(|e| {
                        matches!(
                            &e.kind,
                            ChatStreamEventKind::TextDelta { text } if text == "resumed"
                        )
                    })
                });
                assert!(
                    got.iter().any(|e| matches!(
                        &e.kind,
                        ChatStreamEventKind::TextDelta { text } if text == "resumed"
                    )),
                    "an unanswered/late/uptimeless probe must not break the stream (mode {:?}): {got:?}",
                    mode as u8
                );
                assert!(
                    !got.iter().any(is_stream_reset),
                    "an ambiguous probe must resume, not raise a false reset (mode {:?}): {got:?}",
                    mode as u8
                );
                drop(driver);
                stop.store(true, Ordering::Release);
                let _ = h.join();
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        // Two sessions each have a live turn: a lost connection must terminate both, not only one.
        #[test]
        fn two_live_sessions_each_reset_on_disconnect() {
            let dir = temp_dir("chat-loss-two-sessions");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    events: vec![
                        evs(
                            "s-A",
                            "t-1",
                            ChatStreamEventKind::TextDelta { text: "A".into() },
                        ),
                        evs(
                            "s-B",
                            "t-2",
                            ChatStreamEventKind::TextDelta { text: "B".into() },
                        ),
                    ],
                    ..Default::default()
                }],
            );
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 10_000, |evs| {
                evs.iter().filter(|e| is_stream_reset(e)).count() >= 2
            });
            let mut turns = reset_turns(&got);
            turns.sort();
            assert_eq!(
                turns,
                vec!["t-1".to_owned(), "t-2".to_owned()],
                "both live turns must be terminated: {got:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // An approval that is answered and whose turn completes leaves no live turn: a later
        // disconnect raises no reset.
        #[test]
        fn approval_then_complete_raises_no_reset() {
            let dir = temp_dir("chat-loss-approval-done");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    events: vec![
                        ev(
                            "t-1",
                            ChatStreamEventKind::ApprovalRequired {
                                approval_id: "a-1".into(),
                                summary: "approve?".into(),
                            },
                        ),
                        ev(
                            "t-1",
                            ChatStreamEventKind::TurnCompleted {
                                tokens_in: 1,
                                tokens_out: 1,
                                ttft_ms: 1,
                            },
                        ),
                    ],
                    ..Default::default()
                }],
            );
            let (driver, received) = subscribe(&dir);
            // Wait past the quick-reconnect give-up window so a stale entry would have fired.
            let got = wait_until(&received, 5_000, |evs| {
                evs.iter()
                    .any(|e| matches!(e.kind, ChatStreamEventKind::TurnCompleted { .. }))
            });
            std::thread::sleep(Duration::from_millis(4_000));
            let got = {
                let mut all = got;
                all.extend(
                    received
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .iter()
                        .cloned(),
                );
                all
            };
            assert!(
                !got.iter().any(is_stream_reset),
                "an answered, completed turn must not be reset: {got:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        // An approval whose turn never ends is still live: a lost connection terminates it.
        #[test]
        fn approval_without_terminal_is_reset() {
            let dir = temp_dir("chat-loss-approval-live");
            let (stop, h, _seqs) = spawn_fake_srxd(
                &dir,
                vec![ConnScript {
                    events: vec![ev(
                        "t-1",
                        ChatStreamEventKind::ApprovalRequired {
                            approval_id: "a-1".into(),
                            summary: "approve?".into(),
                        },
                    )],
                    ..Default::default()
                }],
            );
            let (driver, received) = subscribe(&dir);
            let got = wait_until(&received, 10_000, |evs| evs.iter().any(is_stream_reset));
            assert_eq!(
                reset_turns(&got),
                vec!["t-1".to_owned()],
                "a live approval turn must be terminated on connection loss: {got:?}"
            );
            drop(driver);
            stop.store(true, Ordering::Release);
            let _ = h.join();
            let _ = std::fs::remove_dir_all(&dir);
        }

        fn wait_for_sock(sock: &std::path::Path) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !sock.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(25));
            }
            assert!(sock.exists(), "srxd client.sock did not appear");
        }

        fn count_completed(evs: &[ChatStreamEvent]) -> usize {
            evs.iter()
                .filter(|e| matches!(e.kind, ChatStreamEventKind::TurnCompleted { .. }))
                .count()
        }

        fn delta_texts(evs: &[ChatStreamEvent]) -> Vec<String> {
            evs.iter()
                .filter_map(|e| match &e.kind {
                    ChatStreamEventKind::TextDelta { text } => Some(text.clone()),
                    _ => None,
                })
                .collect()
        }

        // A UDS proxy between the chat subscriber and a real srxd. Raising the cut generation drops
        // the in-flight proxied connection (shutdown both ends) to model a connection loss; the
        // subscriber then reconnects through the proxy to the SAME srxd.
        fn spawn_cutting_proxy(
            front: PathBuf,
            back: PathBuf,
        ) -> (Arc<AtomicU64>, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
            let listener = UnixListener::bind(&front).unwrap_or_else(|e| panic!("proxy bind: {e}"));
            let _ = listener.set_nonblocking(true);
            let stop = Arc::new(AtomicBool::new(false));
            let cut_gen = Arc::new(AtomicU64::new(0));
            let stop_s = Arc::clone(&stop);
            let gen_s = Arc::clone(&cut_gen);
            let handle = std::thread::spawn(move || {
                let mut pairs = Vec::new();
                while !stop_s.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let Ok(srxd) = UnixStream::connect(&back) else {
                                continue;
                            };
                            let _ = client.set_read_timeout(Some(Duration::from_millis(50)));
                            let _ = srxd.set_read_timeout(Some(Duration::from_millis(50)));
                            let gen_at_start = gen_s.load(Ordering::Acquire);
                            let (Ok(c_rd), Ok(s_wr)) = (client.try_clone(), srxd.try_clone())
                            else {
                                continue;
                            };
                            let g1 = Arc::clone(&gen_s);
                            let st1 = Arc::clone(&stop_s);
                            let g2 = Arc::clone(&gen_s);
                            let st2 = Arc::clone(&stop_s);
                            let t1 =
                                std::thread::spawn(move || pump(c_rd, s_wr, g1, gen_at_start, st1));
                            let t2 = std::thread::spawn(move || {
                                pump(srxd, client, g2, gen_at_start, st2)
                            });
                            pairs.push((t1, t2));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
                for (t1, t2) in pairs {
                    let _ = t1.join();
                    let _ = t2.join();
                }
            });
            (cut_gen, stop, handle)
        }

        // Copies one direction until stop, a cut (generation change), or either end closes.
        fn pump(
            mut from: UnixStream,
            mut to: UnixStream,
            cut_gen: Arc<AtomicU64>,
            gen_at_start: u64,
            stop: Arc<AtomicBool>,
        ) {
            let mut buf = [0u8; 8192];
            loop {
                if stop.load(Ordering::Acquire) || cut_gen.load(Ordering::Acquire) != gen_at_start {
                    let _ = from.shutdown(std::net::Shutdown::Both);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                    return;
                }
                match from.read(&mut buf) {
                    Ok(0) => {
                        let _ = to.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                    Ok(n) => {
                        if to.write_all(&buf[..n]).is_err() {
                            return;
                        }
                        let _ = to.flush();
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => {
                        let _ = to.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                }
            }
        }

        // End-to-end proof against a REAL srxd that a fake server cannot show: a new daemon numbers
        // events from 1, so the subscriber must resubscribe from 0 (not the stale seq) and still
        // deliver the next turn. Also exercises the long-outage park: the subscriber parks while
        // the daemon is down, and the prompt send path (notify_resubscribe) reconnects it.
        #[test]
        fn real_srxd_restart_delivers_next_turn_events() {
            use std::process::Command;
            let Some(srxd_bin) = find_srxd() else {
                panic!("sibling srxd binary not built (cargo build -p srxd --no-default-features)");
            };
            let state_dir = temp_dir("chat-restart-s");
            let work_dir = temp_dir("chat-restart-w");
            let spawn_srxd = |bin: &std::path::Path| {
                SrxdChildGuard(
                    Command::new(bin)
                        .args([
                            "--state-dir",
                            state_dir.to_string_lossy().as_ref(),
                            "--workspace",
                            work_dir.to_string_lossy().as_ref(),
                        ])
                        .spawn()
                        .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
                )
            };

            // Daemon #1: run one turn and confirm the real subscriber sees its events.
            let srxd1 = spawn_srxd(&srxd_bin);
            let sock = state_dir.join("client.sock");
            wait_for_sock(&sock);
            let (driver, received) = subscribe(&state_dir);
            let client = DesktopDaemonClient::new(state_dir.clone());
            let created = client
                .create_chat_session(&srx_proto::ChatSessionCreateReq::default())
                .unwrap_or_else(|e| panic!("create_chat_session: {e}"));
            let sid = created.session_id.clone();
            let send = |c: &DesktopDaemonClient, session: &str, text: &str| {
                let _ = c.send_chat_prompt(&ChatPromptReq {
                    session_id: session.to_owned(),
                    prompt: text.to_owned(),
                    delivery: InboxDeliveryMode::Steer,
                    agent_mode: "Build".to_owned(),
                    model_id: None,
                    attachments: Vec::new(),
                    btw: false,
                });
            };
            send(&client, &sid, "first turn");
            let before = wait_until(&received, 10_000, |evs| count_completed(evs) >= 1);
            assert!(
                count_completed(&before) >= 1,
                "the first turn must stream a TurnCompleted: {before:?}"
            );
            let completed_before = count_completed(&before);

            // Stop daemon #1 and stay down long enough that the subscriber parks (past the quick
            // reconnect window), modelling a laptop sleep or an update. Remove the stale socket
            // that a hard kill leaves behind so daemon #2 binds a fresh one.
            drop(srxd1);
            let _ = std::fs::remove_file(&sock);
            std::thread::sleep(Duration::from_millis(4_000));

            // Daemon #2 on the SAME state dir: a fresh process with a new nonce and seq from 1.
            let srxd2 = spawn_srxd(&srxd_bin);
            let client2 = DesktopDaemonClient::new(state_dir.clone());
            // Retry connect until daemon #2 binds and accepts (readiness, not just a socket file).
            let created2 = {
                let deadline = Instant::now() + Duration::from_secs(12);
                loop {
                    match client2.create_chat_session(&srx_proto::ChatSessionCreateReq::default()) {
                        Ok(record) => break record,
                        Err(_) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        Err(e) => panic!("create_chat_session 2: {e}"),
                    }
                }
            };
            // The prompt send path wakes the parked subscriber now that daemon #2 is up.
            driver.notify_resubscribe();
            let sid2 = created2.session_id.clone();
            send(&client2, &sid2, "second turn");

            let after = wait_until(&received, 12_000, |evs| {
                count_completed(evs) > completed_before
            });
            assert!(
                count_completed(&after) > completed_before,
                "after a real restart the subscriber must deliver the next turn's events \
                 (got {} completed, had {} before): {after:?}",
                count_completed(&after),
                completed_before
            );

            drop(driver);
            drop(srxd2);
            let _ = std::fs::remove_dir_all(&state_dir);
            let _ = std::fs::remove_dir_all(&work_dir);
        }

        // End-to-end proof against a REAL srxd that the prior build could not pass: a same-process
        // connection cut around a turn must NOT re-deliver the earlier turn (no doubling) and must
        // deliver the next turn once with no StreamReset, so the view shows no banner. The old
        // nonce-based build treated every reconnect as a restart, resubscribed from 0, replayed the
        // first turn's text twice, and raised a false StreamReset. The zero-config native-local
        // backend emits one TextDelta plus one TurnCompleted per turn (identical canned text for
        // every prompt here), so "exactly once" means a 1:1 delta-to-completion count: a replay of
        // the first turn would raise the delta and completion counts to three.
        #[test]
        fn real_srxd_midturn_cut_delivers_turn_once_without_reset() {
            use std::process::Command;
            let Some(srxd_bin) = find_srxd() else {
                panic!("sibling srxd binary not built (cargo build -p srxd --no-default-features)");
            };
            let state_dir = temp_dir("chat-cut-s");
            let work_dir = temp_dir("chat-cut-w");
            let proxy_dir = temp_dir("chat-cut-p");
            let _srxd = SrxdChildGuard(
                Command::new(&srxd_bin)
                    .args([
                        "--state-dir",
                        state_dir.to_string_lossy().as_ref(),
                        "--workspace",
                        work_dir.to_string_lossy().as_ref(),
                    ])
                    .spawn()
                    .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
            );
            let srxd_sock = state_dir.join("client.sock");
            wait_for_sock(&srxd_sock);

            let proxy_sock = proxy_dir.join("client.sock");
            let (cut_gen, pstop, ph) = spawn_cutting_proxy(proxy_sock.clone(), srxd_sock.clone());
            wait_for_sock(&proxy_sock);

            // The subscriber connects THROUGH the proxy; session and prompt traffic goes direct, so
            // the cut hits only the event stream.
            let (driver, received) = subscribe(&proxy_dir);
            let ctl = DesktopDaemonClient::new(state_dir.clone());
            let created = ctl
                .create_chat_session(&srx_proto::ChatSessionCreateReq::default())
                .unwrap_or_else(|e| panic!("create_chat_session: {e}"));
            let sid = created.session_id.clone();
            let send = |text: &str| {
                let _ = ctl.send_chat_prompt(&ChatPromptReq {
                    session_id: sid.clone(),
                    prompt: text.to_owned(),
                    delivery: InboxDeliveryMode::Steer,
                    agent_mode: "Build".to_owned(),
                    model_id: None,
                    attachments: Vec::new(),
                    btw: false,
                });
            };

            // Turn 1: the subscriber sees one delta and one completion; the highest seq advances.
            send("first turn");
            wait_until(&received, 10_000, |evs| count_completed(evs) >= 1);
            let after_first = received.lock().unwrap_or_else(|p| p.into_inner()).clone();
            assert_eq!(
                count_completed(&after_first),
                1,
                "turn 1 must complete before the cut: {after_first:?}"
            );

            // Cut the subscriber's connection and run turn 2 so the loss spans the turn. The
            // subscriber reconnects to the SAME srxd (uptime kept climbing) and resumes from the
            // highest seq, so the server replays nothing already seen.
            cut_gen.fetch_add(1, Ordering::Release);
            send("second turn");
            let all = wait_until(&received, 15_000, |evs| count_completed(evs) >= 2);

            assert!(
                !all.iter().any(is_stream_reset),
                "a same-process cut must raise no StreamReset (so no banner): {all:?}"
            );
            assert_eq!(
                count_completed(&all),
                2,
                "both turns must complete exactly once: {all:?}"
            );
            let deltas = delta_texts(&all);
            assert_eq!(
                deltas.len(),
                2,
                "exactly one text delta per turn, none replayed after the cut: {deltas:?}"
            );

            pstop.store(true, Ordering::Release);
            drop(driver);
            let _ = ph.join();
            drop(_srxd);
            let _ = std::fs::remove_dir_all(&state_dir);
            let _ = std::fs::remove_dir_all(&work_dir);
            let _ = std::fs::remove_dir_all(&proxy_dir);
        }
    }
}
