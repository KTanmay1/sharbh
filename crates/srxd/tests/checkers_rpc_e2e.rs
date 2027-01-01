#![forbid(unsafe_code)]

//! End-to-end tests for `RFC-H1C` checker lifecycle and symbol OCC RPCs (`0x0DF6..=0x0DF8`).

use rusqlite::{Connection, OpenFlags};
use srx_proto::{
    CheckerLibListReqV1, CheckerLibListRespV1, CheckerLifecycleState, CheckerMutateOp,
    CheckerMutateReqV1, CheckerMutateRespV1, EXT_CAP_CHECKER_LIB_V1, GraphCompleteness,
    RpcEnvelope, SocketPlane, SymbolLeaseStatusReqV1, SymbolLeaseStatusRespV1, TrustRank, rpc_kind,
};
use srx_store::{CAS_OWNER_CHECKER_LIB, checker_cas_owner_id};
use srxd::checkers::{
    evaluate_occ_gate, is_occ_disqualified_path_or_symbol, select_symbol_cone_checkers,
};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn open_temp_daemon() -> Result<(DaemonRuntime, PathBuf), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-checkers-e2e-{}-{}",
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

#[test]
fn checkers_rpc_enforces_cap_cedar_cas_pins_tombstones_and_audit() -> TestResult {
    let (rt, dir) = open_temp_daemon()?;
    let caps = vec![EXT_CAP_CHECKER_LIB_V1.to_owned()];
    assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_CHECKER_LIB_V1));

    // Missing EXT_CAP_CHECKER_LIB_V1 fails closed.
    let list_req = CheckerLibListReqV1::default();
    assert!(
        call_with_caps::<_, CheckerLibListRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_CHECKER_LIB_LIST,
            &list_req,
            &[],
        )
        .is_err()
    );

    // Promote denied on Worker plane (inv-checker-1).
    let promote = CheckerMutateReqV1 {
        op: CheckerMutateOp::Promote,
        checker_id: "chk-no-unwrap".to_owned(),
        wasm_blake3: Some([0x11; 32]),
        liveness_receipt_blake3: Some([0x22; 32]),
        retired_approval_blake3: None,
        source_trust_rank: Some(TrustRank::OperatorSigned),
        session_tainted: false,
        liveness_clean_passed: true,
        liveness_planted_caught: true,
        reason: Some("Initial verified promote".to_owned()),
    };
    assert!(matches!(
        call_with_caps::<_, CheckerMutateRespV1>(
            &rt,
            SocketPlane::Worker,
            rpc_kind::CMD_CHECKER_LIB_MUTATE,
            &promote,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Promote denied when tainted or low trust rank (inv-checker-3).
    let tainted = CheckerMutateReqV1 {
        session_tainted: true,
        ..promote.clone()
    };
    assert!(matches!(
        call_with_caps::<_, CheckerMutateRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_CHECKER_LIB_MUTATE,
            &tainted,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));
    let low_rank = CheckerMutateReqV1 {
        source_trust_rank: Some(TrustRank::ToolOutput),
        ..promote.clone()
    };
    assert!(matches!(
        call_with_caps::<_, CheckerMutateRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_CHECKER_LIB_MUTATE,
            &low_rank,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Human promote succeeds and pins both digests in cas_pins.
    let promoted: CheckerMutateRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_CHECKER_LIB_MUTATE,
        &promote,
        &caps,
    )?;
    assert_eq!(promoted.stat.state, CheckerLifecycleState::Active);
    assert!(!promoted.walkthrough_required);
    {
        let kconn = Connection::open_with_flags(
            dir.join("srx-kernel.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let owner_id = checker_cas_owner_id("chk-no-unwrap");
        let pins: i64 = kconn.query_row(
            "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            rusqlite::params![CAS_OWNER_CHECKER_LIB, owner_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        assert_eq!(pins, 2);
    }

    // Quarantine sets WalkthroughRequired without deleting the row.
    let quarantine = CheckerMutateReqV1 {
        op: CheckerMutateOp::Quarantine,
        reason: Some("False positives crossed bar".to_owned()),
        ..promote.clone()
    };
    let qresp: CheckerMutateRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_CHECKER_LIB_MUTATE,
        &quarantine,
        &caps,
    )?;
    assert_eq!(qresp.stat.state, CheckerLifecycleState::Quarantined);
    assert!(qresp.walkthrough_required);

    let list_after_q: CheckerLibListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_CHECKER_LIB_LIST,
        &list_req,
        &caps,
    )?;
    assert_eq!(list_after_q.items.len(), 1);
    assert_eq!(list_after_q.quarantined_count, 1);
    assert_eq!(list_after_q.pruned_total, 1);

    // Restore returns checker to Active.
    let restore = CheckerMutateReqV1 {
        op: CheckerMutateOp::Restore,
        reason: Some("False positive fixed".to_owned()),
        ..promote.clone()
    };
    let rresp: CheckerMutateRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_CHECKER_LIB_MUTATE,
        &restore,
        &caps,
    )?;
    assert_eq!(rresp.stat.state, CheckerLifecycleState::Active);

    // Retire without approval receipt denied by inv-checker-2.
    let retire_no_approval = CheckerMutateReqV1 {
        op: CheckerMutateOp::Retire,
        retired_approval_blake3: None,
        ..promote.clone()
    };
    assert!(matches!(
        call_with_caps::<_, CheckerMutateRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_CHECKER_LIB_MUTATE,
            &retire_no_approval,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Approved retire marks Retired and pins approval digest.
    let retire_ok = CheckerMutateReqV1 {
        op: CheckerMutateOp::Retire,
        retired_approval_blake3: Some([0x33; 32]),
        reason: Some("Superseded by Lane 0 AST check".to_owned()),
        ..promote
    };
    let retired: CheckerMutateRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_CHECKER_LIB_MUTATE,
        &retire_ok,
        &caps,
    )?;
    assert_eq!(retired.stat.state, CheckerLifecycleState::Retired);
    {
        let kconn = Connection::open_with_flags(
            dir.join("srx-kernel.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let owner_id = checker_cas_owner_id("chk-no-unwrap");
        let pins: i64 = kconn.query_row(
            "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            rusqlite::params![CAS_OWNER_CHECKER_LIB, owner_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        assert_eq!(pins, 3);
    }

    // Verify frozen v1 srx-audit.db recorded "srx_checker_lib_v1" rows.
    let audit_path = dir.join("srx-audit.db");
    let aconn = Connection::open_with_flags(&audit_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = aconn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 1);
    let audit_hits: i64 = aconn.query_row(
        "SELECT COUNT(*) FROM audit_events WHERE ext_jcs LIKE '%srx_checker_lib_v1%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(audit_hits, 4);
    drop(aconn);

    // Symbol lease status reflects live completeness & contention metrics.
    rt.occ_leaf_conflicts_in_window.store(3, Ordering::Relaxed);
    rt.occ_merges_in_window.store(100, Ordering::Relaxed);
    rt.occ_graph_exact.store(true, Ordering::Relaxed);
    let exact_status: SymbolLeaseStatusRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SYMBOL_LEASE_STATUS,
        &SymbolLeaseStatusReqV1::default(),
        &caps,
    )?;
    assert!(exact_status.occ_enabled);
    assert!(!exact_status.partial_index_badge);

    rt.occ_graph_exact.store(false, Ordering::Relaxed);
    let partial_status: SymbolLeaseStatusRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_SYMBOL_LEASE_STATUS,
        &SymbolLeaseStatusReqV1::default(),
        &caps,
    )?;
    assert!(!partial_status.occ_enabled);
    assert!(partial_status.partial_index_badge);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn occ_gate_and_symbol_cone_selection_fail_closed() {
    assert_eq!(
        evaluate_occ_gate(5, 100, GraphCompleteness::Partial, "src/lib.rs", "fn a"),
        Err("Partial code index")
    );
    assert!(is_occ_disqualified_path_or_symbol("Cargo.toml", "deps"));
    assert!(is_occ_disqualified_path_or_symbol(
        "src/lib.rs",
        "my_proc_macro"
    ));
    assert_eq!(
        evaluate_occ_gate(5, 100, GraphCompleteness::Exact, "Cargo.toml", "deps"),
        Err("Disqualified target for symbol OCC")
    );
    assert_eq!(
        evaluate_occ_gate(2, 100, GraphCompleteness::Exact, "src/lib.rs", "fn a"),
        Err("Contention threshold not met")
    );
    assert_eq!(
        evaluate_occ_gate(3, 100, GraphCompleteness::Exact, "src/lib.rs", "fn a"),
        Ok(())
    );

    let active = vec![srx_proto::CheckerLibraryStatV1 {
        checker_id: "chk-a".to_owned(),
        wasm_blake3: [1u8; 32],
        liveness_receipt_blake3: [2u8; 32],
        retired_approval_blake3: None,
        state: CheckerLifecycleState::Active,
        runs_total: 0,
        catches_total: 0,
        false_positives_total: 0,
        p95_ms: 0,
        updated_ns: 0,
    }];
    let mut cones = BTreeMap::new();
    cones.insert("chk-a".to_owned(), vec!["sym::hit".to_owned()]);
    assert!(select_symbol_cone_checkers(&active, &["sym::miss".to_owned()], &cones).is_empty());
    assert_eq!(
        select_symbol_cone_checkers(&active, &["sym::hit".to_owned()], &cones).len(),
        1
    );
}
