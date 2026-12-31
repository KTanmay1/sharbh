#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration and invariant tests for `KERNEL_V14_USER_VERSION = 14` (`ADR-0038`).

use rusqlite::{Connection, OpenFlags};
use srx_proto::{ReplayExecMode, ReplayTurnRecordV2, ShadowOutboxEntry, ShadowOutboxState};
use srx_store::{
    KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
    KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL,
    KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V12_DDL, KERNEL_V13_DDL,
    KERNEL_V13_USER_VERSION, KERNEL_V24_TABLE_COUNT, KERNEL_V24_USER_VERSION, KernelStore,
    migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_outbox(
    outbox_byte: u8,
    session_id: [u8; 16],
    branch_id: [u8; 16],
    idem_byte: u8,
) -> ShadowOutboxEntry {
    ShadowOutboxEntry {
        outbox_id: [outbox_byte; 16],
        session_id,
        branch_id,
        idempotency_key: [idem_byte; 32],
        tool_name: "github.create_issue".to_owned(),
        mcp_read_only_hint_ignored: true,
        payload_cas_digest: [0x21; 32],
        payload_blake3: [0x22; 32],
        state: ShadowOutboxState::Trapped,
        approval_receipt_id: None,
        created_ns: 1_000,
        updated_ns: 1_000,
    }
}

#[test]
fn fresh_v14_init_and_v13_migration_create_backup_and_80_tables() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V24_USER_VERSION);
    let mem = KernelStore::open_in_memory()?;
    assert_eq!(mem.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(mem.table_count()?, KERNEL_V24_TABLE_COUNT);

    let dir = std::env::temp_dir().join(format!("srx-store-v14-mig-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\nPRAGMA user_version = {KERNEL_V13_USER_VERSION};"
        ))?;
    }

    let store = KernelStore::open_at(&db_path, 9_000_000_000)?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);

    let bak = migration_backup_path_for(&db_path, KERNEL_V24_USER_VERSION);
    assert!(bak.is_file(), "missing v14 backup: {}", bak.display());
    let bak_conn = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let bak_ver: u32 = bak_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(bak_ver, KERNEL_V13_USER_VERSION);
    drop(bak_conn);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn replay_turns_v2_round_trip_and_unique_session_seq() -> TestResult {
    let store = KernelStore::open_in_memory()?;
    let sid = [0x11; 16];
    let turn0 = ReplayTurnRecordV2 {
        turn_id: [0x01; 16],
        session_id: sid,
        parent_turn_id: None,
        turn_seq: 0,
        exec_mode: ReplayExecMode::StubReplayed,
        worktree_oid: [0xA1; 32],
        tape_cas_digest: [0xB1; 32],
        env_canon_sha256: [0xC1; 32],
        created_ns: 100,
    };
    let turn1 = ReplayTurnRecordV2 {
        turn_id: [0x02; 16],
        session_id: sid,
        parent_turn_id: Some([0x01; 16]),
        turn_seq: 1,
        exec_mode: ReplayExecMode::ReExecutedLive,
        worktree_oid: [0xA2; 32],
        tape_cas_digest: [0xB2; 32],
        env_canon_sha256: [0xC2; 32],
        created_ns: 200,
    };
    store.append_replay_turn_v2(&turn0)?;
    store.append_replay_turn_v2(&turn1)?;

    let dup = ReplayTurnRecordV2 {
        turn_id: [0x03; 16],
        ..turn1.clone()
    };
    assert!(store.append_replay_turn_v2(&dup).is_err());

    let listed = store.list_replay_turns_v2(&sid, 10)?;
    assert_eq!(listed, vec![turn0, turn1]);
    Ok(())
}

#[test]
fn shadow_outbox_enforces_hint_ignore_idempotency_receipt_and_sibling_discard() -> TestResult {
    let store = KernelStore::open_in_memory()?;
    let sid = [0x44; 16];
    let branch_a = [0x51; 16];
    let branch_b = [0x52; 16];

    let mut bad_hint = sample_outbox(0x01, sid, branch_a, 0x71);
    bad_hint.mcp_read_only_hint_ignored = false;
    assert!(store.enqueue_shadow_outbox(&bad_hint).is_err());

    let entry_a = sample_outbox(0x02, sid, branch_a, 0x72);
    store.enqueue_shadow_outbox(&entry_a)?;

    let dup_idem = sample_outbox(0x03, sid, branch_b, 0x72);
    assert!(store.enqueue_shadow_outbox(&dup_idem).is_err());

    let entry_b = sample_outbox(0x04, sid, branch_b, 0x73);
    store.enqueue_shadow_outbox(&entry_b)?;

    // Promoting without an ApprovalReceipt must fail closed.
    assert!(
        store
            .transition_shadow_outbox_state(
                &entry_a.outbox_id,
                ShadowOutboxState::Trapped,
                ShadowOutboxState::Promoting,
                None,
                2_000,
            )
            .is_err()
    );

    // Discarding siblings keeps branch_a trapped and marks branch_b discarded.
    let discarded = store.discard_sibling_outboxes(&sid, &branch_a, 2_100)?;
    assert_eq!(discarded, 1);
    assert_eq!(
        store
            .list_shadow_outbox(&branch_b, Some(ShadowOutboxState::Discarded), 10)?
            .len(),
        1
    );
    assert_eq!(
        store
            .list_shadow_outbox(&branch_a, Some(ShadowOutboxState::Trapped), 10)?
            .len(),
        1
    );

    // Valid promotion with ApprovalReceipt transitions Trapped -> Promoting -> Promoted.
    let receipt = [0x99; 16];
    assert!(store.transition_shadow_outbox_state(
        &entry_a.outbox_id,
        ShadowOutboxState::Trapped,
        ShadowOutboxState::Promoting,
        Some(receipt),
        2_200,
    )?);
    assert!(store.transition_shadow_outbox_state(
        &entry_a.outbox_id,
        ShadowOutboxState::Promoting,
        ShadowOutboxState::Promoted,
        Some(receipt),
        2_300,
    )?);
    assert!(
        store
            .transition_shadow_outbox_state(
                &entry_a.outbox_id,
                ShadowOutboxState::Promoted,
                ShadowOutboxState::Discarded,
                None,
                2_400,
            )
            .is_err()
    );
    Ok(())
}
