#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration and invariant tests for `KERNEL_V15_USER_VERSION = 15` (`ADR-0040`).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{BreakerConfig, ChangeId, Sha384Digest, SwarmVerifyReceiptInput};
use srx_proto::{
    ConflictSeverity, ConflictState, ConflictTier, DismissedFeedbackRecord, EvalStatus,
    GraphCompleteness, ReviewUnitSummary, SemanticConflict,
};
use srx_store::{
    AuditExportQuery, AuditStore, AuditTable, EVAL_RUN_CAS_OWNER_KIND, EvalRunRow,
    KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
    KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL,
    KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL,
    KERNEL_V14_USER_VERSION, KERNEL_V24_TABLE_COUNT, KERNEL_V24_USER_VERSION, KernelStore,
    MAX_VERIFY_RECEIPT_POINTER_EXT_BYTES, REVIEW_UNIT_CAS_OWNER_KIND, VerifyReceiptCasPointer,
    format_verify_receipt_pointer_ext_jcs, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn fresh_v15_init_and_v14_migration_create_backup_and_84_tables() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V24_USER_VERSION);
    let mem = KernelStore::open_in_memory()?;
    assert_eq!(mem.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(mem.table_count()?, KERNEL_V24_TABLE_COUNT);

    let dir = std::env::temp_dir().join(format!("srx-store-v15-mig-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\nPRAGMA user_version = {KERNEL_V14_USER_VERSION};"
        ))?;
    }

    let store = KernelStore::open_at(&db_path, 9_000_000_000)?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);

    let bak = migration_backup_path_for(&db_path, KERNEL_V24_USER_VERSION);
    assert!(bak.is_file(), "missing v15 backup: {}", bak.display());
    let bak_conn = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let bak_ver: u32 = bak_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(bak_ver, KERNEL_V14_USER_VERSION);
    drop(bak_conn);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn review_units_upsert_get_list_and_cas_pins() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v15-ru-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    let store = KernelStore::open(&db_path)?;

    let row = ReviewUnitSummary {
        review_id: [0x11; 16],
        task_id: [0x22; 16],
        change_id: "chg-alpha".to_owned(),
        base_commit: [0x33; 32],
        intent_groups_cas_blake3: [0x44; 32],
        latest_receipt_blake3: Some([0x55; 32]),
        conflict_state: ConflictState::Clean,
        graph_completeness: GraphCompleteness::Exact,
        updated_ns: 1_000,
    };
    store.upsert_review_unit(&row, Some(1_001))?;
    assert_eq!(store.get_review_unit(&row.review_id)?, Some(row.clone()));
    assert_eq!(
        store.list_review_units(Some(&row.task_id), 10)?,
        vec![row.clone()]
    );
    assert_eq!(store.list_review_units(None, 10)?, vec![row.clone()]);

    drop(store);
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let pin_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
        rusqlite::params![REVIEW_UNIT_CAS_OWNER_KIND, row.review_id.as_slice()],
        |r| r.get(0),
    )?;
    assert_eq!(pin_count, 2);
    drop(conn);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn dismissed_feedback_enforces_unique_triplet() -> TestResult {
    let store = KernelStore::open_in_memory()?;
    let rec = DismissedFeedbackRecord {
        dismissal_id: [0x01; 16],
        repo_id: "Tantrh/sharbh".to_owned(),
        rule_or_finding_id: "rule-a".to_owned(),
        symbol_fingerprint: [0xAA; 32],
        reason: "expected behavior".to_owned(),
        actor_id: "sarvex".to_owned(),
        created_ns: 500,
    };
    store.record_dismissed_feedback(&rec)?;
    let listed = store.list_dismissed_feedback("Tantrh/sharbh", 10)?;
    assert_eq!(listed, vec![rec.clone()]);

    let dup = DismissedFeedbackRecord {
        dismissal_id: [0x02; 16],
        ..rec
    };
    assert!(store.record_dismissed_feedback(&dup).is_err());
    Ok(())
}

#[test]
fn semantic_conflicts_crud_and_check_constraints() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v15-sc-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    let store = KernelStore::open(&db_path)?;

    let conflict = SemanticConflict {
        conflict_id: [0x71; 16],
        worktree_a: "wt-1".to_owned(),
        worktree_b: "wt-2".to_owned(),
        tier: ConflictTier::Tier1Scip,
        symbol_key: "crate::api::run".to_owned(),
        severity: ConflictSeverity::Warn,
        completeness: GraphCompleteness::Partial,
        resolved_ns: None,
    };
    store.upsert_semantic_conflict(&conflict)?;
    assert_eq!(store.list_unresolved_conflicts(10)?, vec![conflict.clone()]);
    assert!(store.resolve_semantic_conflict(&conflict.conflict_id, 900)?);
    assert!(store.list_unresolved_conflicts(10)?.is_empty());

    drop(store);
    let rw = Connection::open(&db_path)?;
    assert!(
        rw.execute(
            "INSERT INTO semantic_conflict_snapshots VALUES (?1, 'a', 'b', 'bad_tier', 'sym', 'Warn', 'Exact', NULL)",
            rusqlite::params![[0x72u8; 16].as_slice()],
        )
        .is_err()
    );
    assert!(
        rw.execute(
            "INSERT INTO semantic_conflict_snapshots VALUES (?1, 'a', 'b', 'tier0_merge', 'sym', 'Critical', 'Exact', NULL)",
            rusqlite::params![[0x73u8; 16].as_slice()],
        )
        .is_err()
    );
    assert!(
        rw.execute(
            "INSERT INTO semantic_conflict_snapshots VALUES (?1, 'a', 'b', 'tier0_merge', 'sym', 'Info', 'Unknown', NULL)",
            rusqlite::params![[0x74u8; 16].as_slice()],
        )
        .is_err()
    );
    drop(rw);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn eval_runs_crud_checks_and_report_cas_pin() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v15-ev-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    let store = KernelStore::open(&db_path)?;

    let run = EvalRunRow {
        eval_run_id: [0x91; 16],
        suite_name: "convergence-smoke".to_owned(),
        candidate_model: "local-7b".to_owned(),
        rules_sha256: [0x12; 32],
        cap_usd_micros: 10_000_000,
        spent_usd_micros: 0,
        tasks_total: 4,
        tasks_passed: 0,
        conflicts_count: 0,
        resume_cursor: 0,
        report_cas_blake3: None,
        status: EvalStatus::Queued,
        created_ns: 1_000,
    };
    store.insert_eval_run(&run)?;
    assert_eq!(store.get_eval_run(&run.eval_run_id)?, Some(run.clone()));

    let report_digest = [0xFE; 32];
    assert!(store.update_eval_run_progress(
        &run.eval_run_id,
        250_000,
        3,
        1,
        4,
        Some(report_digest),
        EvalStatus::Completed,
        2_000,
    )?);
    let loaded = store
        .get_eval_run(&run.eval_run_id)?
        .ok_or("missing updated eval run")?;
    assert_eq!(loaded.status, EvalStatus::Completed);
    assert_eq!(loaded.report_cas_blake3, Some(report_digest));

    // CHECK rejections: cap_usd_micros = 0, tasks_passed > tasks_total, resume_cursor > tasks_total.
    let mut bad_cap = run.clone();
    bad_cap.eval_run_id = [0x92; 16];
    bad_cap.cap_usd_micros = 0;
    assert!(store.insert_eval_run(&bad_cap).is_err());

    let mut bad_passed = run.clone();
    bad_passed.eval_run_id = [0x93; 16];
    bad_passed.tasks_passed = 5;
    assert!(store.insert_eval_run(&bad_passed).is_err());

    let mut bad_cursor = run.clone();
    bad_cursor.eval_run_id = [0x94; 16];
    bad_cursor.resume_cursor = 5;
    assert!(store.insert_eval_run(&bad_cursor).is_err());

    drop(store);
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let pin_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2 AND digest = ?3",
        rusqlite::params![
            EVAL_RUN_CAS_OWNER_KIND,
            run.eval_run_id.as_slice(),
            report_digest.as_slice()
        ],
        |r| r.get(0),
    )?;
    assert_eq!(pin_count, 1);
    drop(conn);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn audit_verify_receipt_cas_pointer_keeps_v1_frozen_and_bounds_4kib() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v15-audit-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let audit_path = dir.join("srx-audit.db");
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())?;
    assert_eq!(audit.table_count()?, 7);
    assert_eq!(audit.trigger_count()?, 14);

    let receipt_hex = "ab".repeat(32);
    let ptr = VerifyReceiptCasPointer {
        receipt_cas_blake3: receipt_hex.clone(),
        snapshot_id: "cd".repeat(32),
        diff_blake3: "ef".repeat(32),
        verdict: "Pass".to_owned(),
        trace_id: Some("01".repeat(16)),
    };
    let input = SwarmVerifyReceiptInput {
        envelope_id: Uuid::now_v7(),
        change_id: ChangeId([0x42; 16]),
        lane: "verify-lane-0".to_owned(),
        bucket: "local".to_owned(),
        evidence_tier: 1,
        assurance_rank: 1,
        disposition: 1,
        status_tag: "ok".to_owned(),
        verdict: "Pass".to_owned(),
        attribution: "local".to_owned(),
        read_only_ok: true,
        pre_tree_sha384: Sha384Digest([0x11; 48]),
        post_tree_sha384: Sha384Digest([0x22; 48]),
        ext_jcs: "{}".to_owned(),
        created_ns: 1_000,
    };
    let (seq, _hash) = audit.record_verify_receipt_with_cas_pointer(&input, &ptr)?;
    assert_eq!(seq, 1);

    // Oversized >4 KiB pointer must fail closed.
    let huge_ptr = VerifyReceiptCasPointer {
        verdict: "v".repeat(MAX_VERIFY_RECEIPT_POINTER_EXT_BYTES),
        ..ptr
    };
    assert!(format_verify_receipt_pointer_ext_jcs(&huge_ptr).is_err());

    let report = audit.export_verified(&AuditExportQuery {
        tables: vec![AuditTable::VerifyReceipts],
        since_seq: 1,
        until_seq: None,
        change_id_hex: None,
        max_rows: 10,
    })?;
    assert_eq!(report.rows.len(), 1);
    let digests = AuditStore::extract_verify_receipt_cas_digests(&report);
    assert_eq!(digests, vec![[0xAB; 32]]);

    // Frozen v1 table and trigger counts stay untouched.
    assert_eq!(audit.table_count()?, 7);
    assert_eq!(audit.trigger_count()?, 14);
    drop(audit);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
