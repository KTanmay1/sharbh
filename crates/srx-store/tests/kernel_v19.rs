#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration and invariant tests for `KERNEL_V19_USER_VERSION = 19` (`RFC-C1`).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{AuditLedger, BreakerConfig, OutboxRelay, TwinExtV1};
use srx_proto::{ReplayExecMode, ReplayTurnRecordV2, ReproOutcome, ScrubMode, TrustRank};
use srx_store::{
    AuditStore, IncidentReproducerInsert, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL,
    KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL,
    KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL,
    KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL, KERNEL_V15_DDL, KERNEL_V16_DDL, KERNEL_V17_DDL,
    KERNEL_V18_DDL, KERNEL_V18_USER_VERSION, KERNEL_V24_TABLE_COUNT, KERNEL_V24_USER_VERSION,
    KernelStore, SqliteOutboxRelay, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn seed_turn(store: &KernelStore) -> Result<[u8; 16], Box<dyn std::error::Error>> {
    let turn_id = *Uuid::now_v7().as_bytes();
    let rec = ReplayTurnRecordV2 {
        turn_id,
        session_id: [1u8; 16],
        parent_turn_id: None,
        turn_seq: 1,
        exec_mode: ReplayExecMode::ReExecutedLive,
        worktree_oid: [2u8; 32],
        tape_cas_digest: [3u8; 32],
        env_canon_sha256: [4u8; 32],
        created_ns: 1_700_000_000_000,
    };
    store.append_replay_turn_v2(&rec)?;
    Ok(turn_id)
}

#[test]
fn fresh_v19_schema_reproducer_crud_replay_block_and_audit_relay() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V24_USER_VERSION);
    let store = KernelStore::open_in_memory()?;
    let audit = AuditStore::open_in_memory(BreakerConfig::default())?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);

    let turn_id = seed_turn(&store)?;
    let repro_id = *Uuid::now_v7().as_bytes();
    let receipt_uuid = *Uuid::now_v7().as_bytes();
    let receipt_str = format!("repro-declass:{}", Uuid::from_bytes(receipt_uuid));
    let commit_hex = "a".repeat(96);

    // DeclassifiedPinned requires receipt metadata.
    assert!(
        store
            .insert_incident_reproducer_and_enqueue_audit(IncidentReproducerInsert {
                repro_id,
                repo_id: "sharbh",
                trace_id: "trace-1",
                linked_turn_id: turn_id,
                review_id: None,
                bundle_cas_blake3: [0x11; 32],
                tape_cas_blake3: [0x22; 32],
                env_canon_sha256: [0x33; 32],
                scrub_mode: ScrubMode::DeclassifiedPinned,
                declassification_receipt_id: None,
                consumed_receipt: None,
                actor: "user:sarvex",
                now_ns: 100,
            })
            .is_err()
    );

    let row = store.insert_incident_reproducer_and_enqueue_audit(IncidentReproducerInsert {
        repro_id,
        repo_id: "sharbh",
        trace_id: "trace-1",
        linked_turn_id: turn_id,
        review_id: None,
        bundle_cas_blake3: [0x11; 32],
        tape_cas_blake3: [0x22; 32],
        env_canon_sha256: [0x33; 32],
        scrub_mode: ScrubMode::DeclassifiedPinned,
        declassification_receipt_id: Some(receipt_uuid),
        consumed_receipt: Some((&receipt_str, &commit_hex, "ed25519-key-1")),
        actor: "user:sarvex",
        now_ns: 100,
    })?;
    assert_eq!(row.trust_rank, TrustRank::UntrustedExternal);
    assert_eq!(row.outcome, ReproOutcome::Pending);

    // Replaying the same consumed_receipt fails atomically.
    let repro_id_2 = *Uuid::now_v7().as_bytes();
    assert!(
        store
            .insert_incident_reproducer_and_enqueue_audit(IncidentReproducerInsert {
                repro_id: repro_id_2,
                repo_id: "sharbh",
                trace_id: "trace-2",
                linked_turn_id: turn_id,
                review_id: None,
                bundle_cas_blake3: [0x44; 32],
                tape_cas_blake3: [0x55; 32],
                env_canon_sha256: [0x66; 32],
                scrub_mode: ScrubMode::DeclassifiedPinned,
                declassification_receipt_id: Some(receipt_uuid),
                consumed_receipt: Some((&receipt_str, &commit_hex, "ed25519-key-1")),
                actor: "user:sarvex",
                now_ns: 101,
            })
            .is_err()
    );
    assert_eq!(store.get_incident_reproducer(&repro_id_2)?, None);

    let updated = store.update_incident_reproducer_outcome_and_enqueue_audit(
        &repro_id,
        ReproOutcome::ReproducedRed,
        Some("http.post.charge"),
        Some([0x77; 32]),
        "user:sarvex",
        102,
    )?;
    assert_eq!(updated.outcome, ReproOutcome::ReproducedRed);
    assert_eq!(
        updated.divergence_span_key.as_deref(),
        Some("http.post.charge")
    );
    assert_eq!(updated.counterfactual_diff_digest, Some([0x77; 32]));

    store.mark_repro_proof_decayed_and_enqueue_audit(&repro_id, "enum:currency", "srxd", 103)?;
    let reloaded = store
        .get_incident_reproducer(&repro_id)?
        .ok_or("missing reproducer")?;
    assert!(reloaded.proof_decayed);

    // Shadow replay rejects unpinned digest and succeeds for pinned tape digest.
    assert!(
        store
            .record_shadow_replay_and_enqueue_audit(&[[0x99; 32]], [0x88; 32], "srxd", 104)
            .is_err()
    );
    store.record_shadow_replay_and_enqueue_audit(&[[0x22; 32]], [0x88; 32], "srxd", 105)?;

    let relay = SqliteOutboxRelay::new(&store, &audit);
    assert_eq!(relay.drain_batch(64, 200)?, 4);
    assert_eq!(audit.verify_chain(1, None)?, 4);
    let recent = audit.recent_events(10, None)?;
    assert!(recent.iter().any(|ev| {
        TwinExtV1::extract_from_ext_jcs(&ev.payload_jcs)
            .ok()
            .flatten()
            .is_some_and(|e| e.action == "proof_decayed")
    }));
    Ok(())
}

#[test]
fn migrates_v18_db_to_v19_with_backup() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-v19-mig-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        for ddl in [
            KERNEL_V1_DDL,
            KERNEL_V2_DDL,
            KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
            KERNEL_V3_DDL,
            KERNEL_V4_DDL,
            KERNEL_V5_DDL,
            KERNEL_V6_DDL,
            KERNEL_V7_DDL,
            KERNEL_V8_DDL,
            KERNEL_V9_DDL,
            KERNEL_V10_DDL,
            KERNEL_V11_DDL,
            KERNEL_V12_DDL,
            KERNEL_V13_DDL,
            KERNEL_V14_DDL,
            KERNEL_V15_DDL,
            KERNEL_V16_DDL,
            KERNEL_V17_DDL,
            KERNEL_V18_DDL,
        ] {
            conn.execute_batch(ddl)?;
        }
        conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V18_USER_VERSION};"))?;
    }

    let store = KernelStore::open_at(&db_path, 500)?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);
    assert!(migration_backup_path_for(&db_path, KERNEL_V24_USER_VERSION).exists());

    drop(store);
    let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = ro.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, KERNEL_V24_USER_VERSION);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
