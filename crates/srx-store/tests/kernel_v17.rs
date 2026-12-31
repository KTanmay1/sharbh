#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration and invariant tests for `KERNEL_V17_USER_VERSION = 17` (`RFC-B`).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{
    AuditLedger, BreakerConfig, CONTRACT_EXT_JCS_KEY, ContractExtV1, OutboxRelay,
    REVIEW_PROOF_EXT_JCS_KEY, ReviewProofExtV1,
};
use srx_proto::{
    ConflictState, ContractBatchState, ContractRepoDraft, ContractRepoState, ContractStage,
    ContractTargetKind, GraphCompleteness, ObligationKind, ReviewDisposition, ReviewTier,
    ReviewUnitSummary,
};
use srx_store::{
    AuditStore, CONTRACT_BATCH_CAS_OWNER_KIND, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL,
    KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL,
    KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL,
    KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL, KERNEL_V15_DDL, KERNEL_V16_DDL,
    KERNEL_V16_USER_VERSION, KERNEL_V24_TABLE_COUNT, KERNEL_V24_USER_VERSION, KernelStore,
    ReviewUnitProofRow, SqliteOutboxRelay, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SAMPLE_TP: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

fn seed_project(db_path: &std::path::Path, project_id: [u8; 16]) -> TestResult {
    let conn = Connection::open(db_path)?;
    conn.execute(
        "INSERT INTO multi_repo_projects (project_id, group_id, root_path, repo_rel_paths_json, icon_digest, created_ns)
         VALUES (?1, NULL, '/tmp/trika', '[\"sharbh\",\"mandrh\"]', NULL, 100)",
        rusqlite::params![project_id.as_slice()],
    )?;
    Ok(())
}

fn sample_review_unit(review_id: [u8; 16], task_id: [u8; 16]) -> ReviewUnitSummary {
    ReviewUnitSummary {
        review_id,
        task_id,
        change_id: "chg-v17".to_owned(),
        base_commit: [0x11; 32],
        intent_groups_cas_blake3: [0x22; 32],
        latest_receipt_blake3: None,
        conflict_state: ConflictState::Clean,
        graph_completeness: GraphCompleteness::Exact,
        updated_ns: 1_000,
    }
}

fn sample_proof_row(review_id: [u8; 16], updated_ns: i64) -> ReviewUnitProofRow {
    ReviewUnitProofRow {
        review_id,
        repo_id: "sharbh".to_owned(),
        obligation_kind: ObligationKind::DeterministicCheck,
        tier: ReviewTier::StandardReview,
        trigger_sentence: "Cross-repo DTO change.".to_owned(),
        touches_protected_root: false,
        graph_completeness: GraphCompleteness::Exact,
        assertions_dropped: false,
        proof_bundle_cas_blake3: [0x33; 32],
        walkthrough_cas_blake3: None,
        policy_epoch: 1,
        disposition: None,
        disposition_reason: None,
        expires_ns: None,
        actor_id: None,
        audit_event_id: None,
        updated_ns,
    }
}

#[test]
fn v16_to_v17_migration_preserves_review_rows_and_swaps_check() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V24_USER_VERSION);
    let mem = KernelStore::open_in_memory()?;
    assert_eq!(mem.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(mem.table_count()?, KERNEL_V24_TABLE_COUNT);

    let dir = std::env::temp_dir().join(format!("srx-store-v17-mig-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    let pre_review_id = *Uuid::now_v7().as_bytes();
    let pre_task_id = *Uuid::now_v7().as_bytes();
    let project_id = *Uuid::now_v7().as_bytes();
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n{KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA user_version = {KERNEL_V16_USER_VERSION};"
        ))?;
        conn.execute(
            "INSERT INTO review_units (review_id, task_id, change_id, base_commit, intent_groups_cas_blake3, latest_receipt_blake3, conflict_state, graph_completeness, updated_ns)
             VALUES (?1, ?2, 'chg-pre', ?3, ?4, NULL, 'Clean', 'Exact', 100)",
            rusqlite::params![
                pre_review_id.as_slice(),
                pre_task_id.as_slice(),
                [0x11u8; 32].as_slice(),
                [0x22u8; 32].as_slice(),
            ],
        )?;
        conn.execute(
            "INSERT INTO review_unit_proofs (review_id, repo_id, obligation_kind, tier, trigger_sentence, touches_protected_root, graph_completeness, assertions_dropped, proof_bundle_cas_blake3, walkthrough_cas_blake3, policy_epoch, disposition, disposition_reason, expires_ns, actor_id, audit_event_id, updated_ns)
             VALUES (?1, 'sharbh', 'FormatOnly', 'AutoVerified', 'Pre-v17 row.', 0, 'Exact', 0, ?2, NULL, 1, 'FixCode', NULL, NULL, 'sarvex', NULL, 100)",
            rusqlite::params![pre_review_id.as_slice(), [0x33u8; 32].as_slice()],
        )?;
    }

    let store = KernelStore::open(&db_path)?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);
    assert!(migration_backup_path_for(&db_path, KERNEL_V24_USER_VERSION).exists());
    drop(store);

    // Confirm foreign_key_check is empty and indexes recreated.
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    assert!(fk_stmt.query([])?.next()?.is_none());
    let preserved: String = conn.query_row(
        "SELECT disposition FROM review_unit_proofs WHERE review_id = ?1",
        rusqlite::params![pre_review_id.as_slice()],
        |r| r.get(0),
    )?;
    assert_eq!(preserved, "FixCode");
    let idx_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('idx_review_unit_proofs_open','idx_review_unit_proofs_recent','idx_contract_batches_project_stage','idx_contract_batch_repos_branch')",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(idx_count, 4);
    drop(fk_stmt);
    drop(conn);

    // Confirm NarrowPrecondition requires non-empty reason in SQLite CHECK.
    seed_project(&db_path, project_id)?;
    let raw = Connection::open(&db_path)?;
    assert!(
        raw.execute(
            "UPDATE review_unit_proofs SET disposition = 'NarrowPrecondition', disposition_reason = '   ' WHERE review_id = ?1",
            rusqlite::params![pre_review_id.as_slice()],
        )
        .is_err()
    );
    // SHA-1 zero-pad CHECK on contract_batch_repos.
    let bad_batch_id = *Uuid::now_v7().as_bytes();
    let bad_tx_id = *Uuid::now_v7().as_bytes();
    let bad_idem = *Uuid::now_v7().as_bytes();
    raw.execute(
        "INSERT INTO contract_batches (batch_id, idempotency_key, project_id, contract_tx_id, target_kind, stage, state, summary, skew_ok, revert_verified, manifest_cas_blake3, traceparent, audit_event_id, created_ns, updated_ns)
         VALUES (?1, ?2, ?3, ?4, 'OpenApi', 'Expand', 'Draft', 'test', 0, 0, ?5, ?6, NULL, 100, 100)",
        rusqlite::params![
            bad_batch_id.as_slice(),
            bad_idem.as_slice(),
            project_id.as_slice(),
            bad_tx_id.as_slice(),
            [0x44u8; 32].as_slice(),
            SAMPLE_TP,
        ],
    )?;
    assert!(
        raw.execute(
            "INSERT INTO contract_batch_repos (batch_id, repo_id, repo_rel_path, target_branch, stage, state, staging_ref, oid_algo, expected_tip_oid, revert_commit_oid, verifier_digest, depends_on_json, updated_ns)
             VALUES (?1, 'sharbh', 'crates/srx-proto', 'main', 'Expand', 'Pending', 'refs/heads/main', 1, NULL, NULL, NULL, '[]', 100)",
            rusqlite::params![bad_batch_id.as_slice()],
        )
        .is_err()
    );
    assert!(
        raw.execute(
            "INSERT INTO contract_batch_repos (batch_id, repo_id, repo_rel_path, target_branch, stage, state, staging_ref, oid_algo, expected_tip_oid, revert_commit_oid, verifier_digest, depends_on_json, updated_ns)
             VALUES (?1, 'sharbh', 'crates/srx-proto', 'main', 'Expand', 'Pending', 'refs/heads/srx-contract/ok', 1, ?2, NULL, NULL, '[]', 100)",
            rusqlite::params![bad_batch_id.as_slice(), [0xFFu8; 32].as_slice()],
        )
        .is_err()
    );
    drop(raw);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn contract_crud_narrow_precondition_and_dual_ext_jcs_audit_drain() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v17-e2e-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let kpath = dir.join("srx-kernel.db");
    let apath = dir.join("srx-audit.db");
    let kernel = KernelStore::open(&kpath)?;
    let audit = AuditStore::open(&apath, BreakerConfig::default())?;

    let project_id = *Uuid::now_v7().as_bytes();
    seed_project(&kpath, project_id)?;

    let idem = *Uuid::now_v7().as_bytes();
    let repos = vec![
        ContractRepoDraft {
            repo_id: "sharbh".to_owned(),
            repo_rel_path: "crates/srx-proto".to_owned(),
            target_branch: "main".to_owned(),
            stage: ContractStage::Expand,
            oid_algo: 1,
            depends_on: vec![],
            command_argv: None,
        },
        ContractRepoDraft {
            repo_id: "mandrh".to_owned(),
            repo_rel_path: "mandrh-core".to_owned(),
            target_branch: "main".to_owned(),
            stage: ContractStage::Migrate,
            oid_algo: 1,
            depends_on: vec!["sharbh".to_owned()],
            command_argv: None,
        },
    ];
    let (batch, repo_rows, created) = kernel.create_contract_batch_idempotent(
        &idem,
        &project_id,
        ContractTargetKind::CargoPatchOverlay,
        "Align srx-proto DTOs",
        &repos,
        &[0x11; 32],
        SAMPLE_TP,
        "sarvex",
        1_000,
    )?;
    assert!(created);
    assert_eq!(repo_rows.len(), 2);
    assert_eq!(batch.state, ContractBatchState::Draft);

    let (dup, _, created_dup) = kernel.create_contract_batch_idempotent(
        &idem,
        &project_id,
        ContractTargetKind::CargoPatchOverlay,
        "Align srx-proto DTOs",
        &repos,
        &[0x11; 32],
        SAMPLE_TP,
        "sarvex",
        1_001,
    )?;
    assert!(!created_dup);
    assert_eq!(dup.batch_id, batch.batch_id);
    assert!(kernel.list_active_cas_pin_digests()?.contains(&[0x11; 32]));
    let _ = CONTRACT_BATCH_CAS_OWNER_KIND;

    let (verified, _) = kernel.record_contract_batch_verify_cas(
        &batch.batch_id,
        &[0x11; 32],
        &[0x22; 32],
        true,
        true,
        &[(
            "sharbh".to_owned(),
            ContractRepoState::StagingReady,
            None,
            None,
            Some([0x33; 32]),
        )],
        "sarvex",
        2_000,
    )?;
    assert_eq!(verified.state, ContractBatchState::Verified);

    // NarrowPrecondition persists both srx_review_proof_v1 and srx_contract_v1.
    let review_id = *Uuid::now_v7().as_bytes();
    let task_id = *Uuid::now_v7().as_bytes();
    kernel.upsert_review_unit(&sample_review_unit(review_id, task_id), Some(2_500))?;
    kernel.upsert_review_unit_proof(&sample_proof_row(review_id, 2_500), Some(2_500))?;
    let event_id = kernel.decide_review_unit_cas_and_enqueue_audit(
        &review_id,
        &ReviewDisposition::NarrowPrecondition {
            contract_batch_id: batch.batch_id,
            reason: "Narrow optional field after skew check".to_owned(),
            precondition_digest: [0x55; 32],
        },
        "sarvex",
        1,
        1,
        ReviewTier::StandardReview,
        &[0x33; 32],
        3_000,
    )?;

    let (advanced, _) = kernel.advance_contract_batch_cas(
        &batch.batch_id,
        ContractStage::Expand,
        ContractBatchState::Verified,
        &[0x22; 32],
        "sarvex",
        4_000,
    )?;
    assert_eq!(advanced.state, ContractBatchState::Expanding);

    let (reverted, reverted_repos, _) = kernel.revert_contract_batch_cas(
        &batch.batch_id,
        ContractBatchState::Expanding,
        false,
        "Consumer pin mismatch",
        "sarvex",
        5_000,
    )?;
    assert_eq!(reverted.state, ContractBatchState::Reverted);
    assert!(
        reverted_repos
            .iter()
            .all(|r| r.state == ContractRepoState::Reverted)
    );

    // Drain outbox into frozen srx-audit.db v1 and verify dual ext_jcs keys.
    let relay = SqliteOutboxRelay::new(&kernel, &audit);
    let _drained = relay.drain_batch(64, 6_000)?;
    let _ = audit.verify_chain(1, None)?;

    let aconn = Connection::open_with_flags(&apath, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let audit_ver: u32 = aconn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(audit_ver, 1);
    let ext_json: String = aconn.query_row(
        "SELECT ext_jcs FROM audit_events WHERE event_id = ?1",
        rusqlite::params![event_id.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    assert!(ext_json.contains(REVIEW_PROOF_EXT_JCS_KEY));
    assert!(ext_json.contains(CONTRACT_EXT_JCS_KEY));
    assert!(ReviewProofExtV1::extract_from_ext_jcs(&ext_json)?.is_some());
    let cext = ContractExtV1::extract_from_ext_jcs(&ext_json)?
        .ok_or("missing srx_contract_v1 in ext_jcs")?;
    assert_eq!(cext.action, "narrow_precondition");
    assert_eq!(
        cext.precondition_digest.as_deref(),
        Some(&"55".repeat(32)[..])
    );

    drop(aconn);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
