//! `KERNEL_V24_DDL -> KERNEL_V25_DDL` migration, constraint, and `RFC-H1C` storage tests.

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, CHECKER_LIB_EXT_SCHEMA_VER,
    CheckerLibExtV1,
};
use srx_proto::{
    CheckerLibraryStatV1, CheckerLifecycleState, GraphCompleteness, SymbolEditLeaseV1,
};
use srx_store::{
    AuditStore, CAS_OWNER_CHECKER_LIB, KERNEL_SCHEMA_VERSION, KERNEL_V24_TABLE_COUNT,
    KERNEL_V24_USER_VERSION, KERNEL_V25_TABLE_COUNT, KERNEL_V27_TABLE_COUNT,
    KERNEL_V27_USER_VERSION, KernelStore, TableRewindClass, checker_cas_owner_id,
    table_rewind_class,
};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "srx-store-v25-{tag}-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn v24_migrates_to_v25_with_constraints_and_partitions() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V27_USER_VERSION);
    assert_eq!(KERNEL_V25_TABLE_COUNT, KERNEL_V24_TABLE_COUNT + 2);
    assert_eq!(
        table_rewind_class("checker_library_stats"),
        Some(TableRewindClass::NonRewindable)
    );
    assert_eq!(
        table_rewind_class("symbol_edit_leases"),
        Some(TableRewindClass::Rewindable)
    );

    let dir = temp_dir("migrate");
    let db = dir.join("srx-kernel.db");
    // Build a v24 database directly.
    {
        let conn = Connection::open(&db)?;
        conn.execute_batch(&format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\nPRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;\n{}\n{}\n{}\n{}\n{}\nPRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;\n{}\nPRAGMA user_version = {KERNEL_V24_USER_VERSION};",
            srx_store::KERNEL_V1_DDL,
            srx_store::KERNEL_V2_DDL,
            srx_store::KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
            srx_store::KERNEL_V3_DDL,
            srx_store::KERNEL_V4_DDL,
            srx_store::KERNEL_V5_DDL,
            srx_store::KERNEL_V6_DDL,
            srx_store::KERNEL_V7_DDL,
            srx_store::KERNEL_V8_DDL,
            srx_store::KERNEL_V9_DDL,
            srx_store::KERNEL_V10_DDL,
            srx_store::KERNEL_V11_DDL,
            srx_store::KERNEL_V12_DDL,
            srx_store::KERNEL_V13_DDL,
            srx_store::KERNEL_V14_DDL,
            srx_store::KERNEL_V15_DDL,
            srx_store::KERNEL_V16_DDL,
            srx_store::KERNEL_V17_DDL,
            srx_store::KERNEL_V18_DDL,
            srx_store::KERNEL_V19_DDL,
            srx_store::KERNEL_V20_DDL,
            srx_store::KERNEL_V21_DDL,
            srx_store::KERNEL_V22_DDL,
            srx_store::KERNEL_V23_DDL,
            srx_store::KERNEL_V24_DDL,
        ))?;
    }

    let store = KernelStore::open_at(&db, 1_000)?;
    let now = 1_766_318_400_000_000_000i64;

    // Verify upgraded user_version and table count.
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let user_ver: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(user_ver, KERNEL_V27_USER_VERSION);
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(usize::try_from(tables)?, KERNEL_V27_TABLE_COUNT);
    drop(conn);

    // Direct SQL CHECK constraints fail closed for Partial completeness and retry_count > 2.
    {
        let raw = Connection::open(&db)?;
        let bad_completeness = raw.execute(
            "INSERT INTO symbol_edit_leases (
                lease_id, workspace_id, symbol_id, file_path, owner_session_id,
                graph_completeness, retry_count, expires_ns
             ) VALUES (X'0102030405060708090a0b0c0d0e0f10', X'1112131415161718191a1b1c1d1e1f20',
                       'fn a', 'src/lib.rs', X'2122232425262728292a2b2c2d2e2f30',
                       'Partial', 0, 999999999999999999)",
            [],
        );
        assert!(bad_completeness.is_err());
        let bad_retry = raw.execute(
            "INSERT INTO symbol_edit_leases (
                lease_id, workspace_id, symbol_id, file_path, owner_session_id,
                graph_completeness, retry_count, expires_ns
             ) VALUES (X'0102030405060708090a0b0c0d0e0f10', X'1112131415161718191a1b1c1d1e1f20',
                       'fn a', 'src/lib.rs', X'2122232425262728292a2b2c2d2e2f30',
                       'Exact', 3, 999999999999999999)",
            [],
        );
        assert!(bad_retry.is_err());
    }

    // Checker CRUD + transactional cas_pins + auto-quarantine without deletion.
    let stat = CheckerLibraryStatV1 {
        checker_id: "chk-eval-1".to_owned(),
        wasm_blake3: [0x11; 32],
        liveness_receipt_blake3: [0x22; 32],
        retired_approval_blake3: None,
        state: CheckerLifecycleState::Active,
        runs_total: 19,
        catches_total: 5,
        false_positives_total: 2,
        p95_ms: 14,
        updated_ns: now,
    };
    store.upsert_checker_library_stat(&stat)?;
    let pinned =
        store.list_cas_pins_by_owner(CAS_OWNER_CHECKER_LIB, checker_cas_owner_id("chk-eval-1"))?;
    assert_eq!(pinned.len(), 2);

    let (updated, quarantined) =
        store.record_checker_run_outcome("chk-eval-1", false, true, 22, now + 10)?;
    assert!(quarantined);
    assert_eq!(updated.state, CheckerLifecycleState::Quarantined);
    assert_eq!(updated.runs_total, 20);
    assert_eq!(updated.false_positives_total, 3);
    assert!(store.get_checker_library_stat("chk-eval-1")?.is_some());

    // Symbol edit lease CRUD + retry cap = 2.
    let lease = SymbolEditLeaseV1 {
        lease_id: [0xA1; 16],
        workspace_id: [0xB1; 16],
        symbol_id: "srx_proto::checkers::validate".to_owned(),
        file_path: "crates/srx-proto/src/checkers.rs".to_owned(),
        owner_session_id: [0xC1; 16],
        graph_completeness: GraphCompleteness::Exact,
        retry_count: 0,
        expires_ns: now + 60_000_000_000,
    };
    store.acquire_symbol_edit_lease(&lease, now)?;
    assert_eq!(store.increment_symbol_lease_retry([0xA1; 16], now)?, 1);
    assert_eq!(store.increment_symbol_lease_retry([0xA1; 16], now)?, 2);
    assert!(store.increment_symbol_lease_retry([0xA1; 16], now).is_err());

    // Conflict from a different session fails closed.
    let conflict = SymbolEditLeaseV1 {
        lease_id: [0xA2; 16],
        owner_session_id: [0xC2; 16],
        ..lease.clone()
    };
    assert!(store.acquire_symbol_edit_lease(&conflict, now).is_err());
    assert_eq!(
        store
            .list_active_symbol_edit_leases(Some([0xB1; 16]), now, 16)?
            .len(),
        1
    );
    assert!(store.release_symbol_edit_lease([0xA1; 16])?);

    // Frozen v1 srx-audit.db accepts "srx_checker_lib_v1" ext_jcs namespace.
    let audit_db = dir.join("srx-audit.db");
    let audit = AuditStore::open(&audit_db, BreakerConfig::default())?;
    let ext = CheckerLibExtV1 {
        schema_ver: CHECKER_LIB_EXT_SCHEMA_VER,
        action: "quarantine_tombstone".to_owned(),
        checker_id: "chk-eval-1".to_owned(),
        wasm_blake3: "11".repeat(32),
        liveness_receipt_blake3: "22".repeat(32),
        retired_approval_blake3: None,
        state: "Quarantined".to_owned(),
        walkthrough_required: true,
        reason: Some("3 false positives in 20 runs".to_owned()),
    };
    let payload_jcs = ext.merge_into_ext_jcs("{}")?;
    let mut outbox_entry = AuditOutboxEntry {
        outbox_seq: srx_kernel::OutboxSeq(0),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "operator".to_owned(),
        payload_jcs,
        created_ns: now,
    };
    let ev = store.enqueue_audit_outbox(&outbox_entry)?;
    outbox_entry.outbox_seq = ev;
    audit.append_idempotent(&outbox_entry)?;

    let aconn = Connection::open_with_flags(&audit_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let audit_ver: u32 = aconn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let audit_tables: i64 = aconn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    let audit_triggers: i64 = aconn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(audit_ver, 1);
    assert_eq!(audit_tables, 7);
    assert_eq!(audit_triggers, 14);
    drop(aconn);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
