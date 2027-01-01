#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration, CHECK-constraint, monotonic trigger, and multi-key `ext_jcs` tests for
//! `KERNEL_V21_USER_VERSION = 21` (`RFC-H1`).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, CONTRACT_EXT_SCHEMA_VER,
    ContractExtV1, HAVO_EXT_SCHEMA_VER, HavoExtKind, HavoExtV1, REVIEW_PROOF_EXT_SCHEMA_VER,
    ReviewProofExtV1, TWIN_EXT_SCHEMA_VER, TwinExtV1,
};
use srx_store::{
    AuditStore, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL,
    KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL,
    KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL,
    KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL, KERNEL_V15_DDL, KERNEL_V16_DDL, KERNEL_V17_DDL,
    KERNEL_V18_DDL, KERNEL_V19_DDL, KERNEL_V20_DDL, KERNEL_V20_USER_VERSION,
    KERNEL_V25_TABLE_COUNT, KERNEL_V25_USER_VERSION, KernelStore, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn migrates_v20_db_to_v21_with_backup_and_enforces_checks_and_trigger() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V25_USER_VERSION);
    let dir = std::env::temp_dir().join(format!("srx-store-v21-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n\
             {KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n\
             {KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n\
             {KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n\
             {KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V17_DDL}\n\
             PRAGMA foreign_keys = ON;\n{KERNEL_V18_DDL}\n{KERNEL_V19_DDL}\n{KERNEL_V20_DDL}\n\
             PRAGMA user_version = {KERNEL_V20_USER_VERSION};"
        ))?;
    }

    let store = KernelStore::open_at(&db_path, 9_000_000_000)?;
    assert_eq!(store.user_version()?, KERNEL_V25_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V25_TABLE_COUNT);
    let bak = migration_backup_path_for(&db_path, KERNEL_V25_USER_VERSION);
    assert!(bak.is_file(), "missing v21 backup: {}", bak.display());
    let bak_conn = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let bak_ver: u32 = bak_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(bak_ver, KERNEL_V20_USER_VERSION);
    drop(bak_conn);
    drop(store);

    let conn = Connection::open(&db_path)?;
    // Monotonic taste reset_epoch trigger rejects downgrade.
    conn.execute(
        "INSERT INTO org_policy_state (
            org_scope, signer_set_epoch, policy_epoch, not_after_ns,
            max_wall_ns, elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
        ) VALUES ('taste:abc', 0, 2, 9999999999, 0, 0, 0, 0, 100)",
        [],
    )?;
    assert!(
        conn.execute(
            "UPDATE org_policy_state SET policy_epoch = 1 WHERE org_scope = 'taste:abc'",
            [],
        )
        .is_err()
    );

    // CHECK: p0_p1_escape = 1 requires escape_incident_id IS NOT NULL.
    assert!(
        conn.execute(
            "INSERT INTO havo_attention_rollups VALUES (
                X'01010101010101010101010101010101',
                X'02020202020202020202020202020202',
                X'03030303030303030303030303030303',
                X'04040404040404040404040404040404',
                NULL, 'sharbh', 'Cli', 1, 'FormatOnly', 'AutoVerified',
                100, 200, 0, 0, 0, 'None', 0, NULL, 1, NULL, 100
            )",
            [],
        )
        .is_err()
    );
    // CHECK: invalid override_kind rejected.
    assert!(
        conn.execute(
            "INSERT INTO havo_attention_rollups VALUES (
                X'01010101010101010101010101010102',
                X'02020202020202020202020202020202',
                X'03030303030303030303030303030303',
                X'04040404040404040404040404040404',
                NULL, 'sharbh', 'Cli', 1, 'FormatOnly', 'AutoVerified',
                100, 200, 0, 0, 0, 'Bogus', 0, NULL, 0, NULL, 100
            )",
            [],
        )
        .is_err()
    );
    // CHECK: invalid obligation_kind rejected.
    assert!(
        conn.execute(
            "INSERT INTO havo_attention_rollups VALUES (
                X'01010101010101010101010101010103',
                X'02020202020202020202020202020202',
                X'03030303030303030303030303030303',
                X'04040404040404040404040404040404',
                NULL, 'sharbh', 'Cli', 1, 'BadKind', 'AutoVerified',
                100, 200, 0, 0, 0, 'None', 0, NULL, 0, NULL, 100
            )",
            [],
        )
        .is_err()
    );
    // CHECK: forgotten_ns <= 0 rejected.
    assert!(
        conn.execute(
            "INSERT INTO taste_priors VALUES (
                X'0101010101010101010101010101010101010101010101010101010101010101',
                'fmt:comma', 'always', 'Reversible', 0, 0, NULL, 0, 0, 100
            )",
            [],
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn audit_store_ext_jcs_holds_four_keys_and_rejects_duplicate_keys() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-audit-v20-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let audit_path = dir.join("srx-audit.db");
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())?;
    let rid = Uuid::now_v7().to_string();
    let bid = Uuid::now_v7().to_string();
    let txid = Uuid::now_v7().to_string();

    let review = ReviewProofExtV1 {
        schema_ver: REVIEW_PROOF_EXT_SCHEMA_VER,
        review_id: Some(rid.clone()),
        scope_id: "autoclear:sharbh".to_owned(),
        action: "decide".to_owned(),
        tier: Some("StandardReview".to_owned()),
        disposition: Some("FixCode".to_owned()),
        reason: Some("ok".to_owned()),
        global_epoch: 1,
        repo_epoch: 1,
        frozen: false,
        proof_bundle_blake3: Some("a".repeat(64)),
        expires_ns: None,
    };
    let contract = ContractExtV1 {
        schema_ver: CONTRACT_EXT_SCHEMA_VER,
        batch_id: bid,
        contract_tx_id: txid,
        traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_owned(),
        target_kind: "OpenApi".to_owned(),
        stage: "Expand".to_owned(),
        state: "Verified".to_owned(),
        action: "narrow_precondition".to_owned(),
        repo_count: 2,
        skew_ok: true,
        revert_verified: true,
        manifest_cas_blake3: "b".repeat(64),
        precondition_digest: None,
        reason: None,
    };
    let twin = TwinExtV1 {
        schema_ver: TWIN_EXT_SCHEMA_VER,
        action: "repro_run".to_owned(),
        repro_id: Some(rid),
        trace_id: Some("trace-1".to_owned()),
        outcome: Some("ReproducedRed".to_owned()),
        scrub_mode: Some("PseudonymizedEphemeral".to_owned()),
        declassification_receipt_id: None,
        bundle_blake3: Some("c".repeat(64)),
        counterfactual_diff_digest: None,
        assumption_id: None,
    };
    let havo = HavoExtV1 {
        schema_ver: HAVO_EXT_SCHEMA_VER,
        kind: HavoExtKind::TasteEvent,
        decision_key: Some("fmt:comma".to_owned()),
        reset_epoch: Some(1),
        escape_incident_id: None,
    };

    let mut payload = review.merge_into_ext_jcs("{}")?;
    payload = contract.merge_into_ext_jcs(&payload)?;
    payload = twin.merge_into_ext_jcs(&payload)?;
    payload = havo.merge_into_ext_jcs(&payload)?;

    let entry = AuditOutboxEntry {
        outbox_seq: srx_kernel::OutboxSeq(1),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "operator".to_owned(),
        payload_jcs: payload,
        created_ns: 1_700_000_000_000_000_000,
    };
    let ev = audit.append_idempotent(&entry)?;
    let ro = Connection::open_with_flags(&audit_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let stored_ext_jcs: String = ro.query_row(
        "SELECT ext_jcs FROM audit_events WHERE seq = ?1",
        [ev.seq as i64],
        |r| r.get(0),
    )?;
    assert_eq!(
        ReviewProofExtV1::extract_from_ext_jcs(&stored_ext_jcs)?,
        Some(review)
    );
    assert_eq!(
        ContractExtV1::extract_from_ext_jcs(&stored_ext_jcs)?,
        Some(contract)
    );
    assert_eq!(
        TwinExtV1::extract_from_ext_jcs(&stored_ext_jcs)?,
        Some(twin)
    );
    assert_eq!(
        HavoExtV1::extract_from_ext_jcs(&stored_ext_jcs)?,
        Some(havo)
    );

    // Duplicate JSON key in payload_jcs must fail closed.
    let bad = AuditOutboxEntry {
        outbox_seq: srx_kernel::OutboxSeq(2),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "operator".to_owned(),
        payload_jcs: r#"{"a":1,"a":2}"#.to_owned(),
        created_ns: 1_700_000_000_000_000_001,
    };
    assert!(audit.append_idempotent(&bad).is_err());
    drop(ro);
    drop(audit);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
