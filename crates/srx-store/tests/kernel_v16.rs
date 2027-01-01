#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration and invariant tests for `KERNEL_V17_USER_VERSION = 16` (`RFC-A`).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, BreakerConfig, OutboxRelay, REVIEW_PROOF_EXT_JCS_KEY,
    ReviewProofExtV1,
};
use srx_proto::{
    AUTOCLEAR_GLOBAL_SCOPE_ID, ConflictState, GraphCompleteness, MAX_ACCEPT_RISK_TTL_NS,
    ObligationKind, ReviewDisposition, ReviewTier, ReviewUnitSummary,
};
use srx_store::{
    AuditStore, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL,
    KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL,
    KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL,
    KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL, KERNEL_V15_DDL, KERNEL_V15_USER_VERSION,
    KERNEL_V26_TABLE_COUNT, KERNEL_V26_USER_VERSION, KernelStore, REVIEW_UNIT_PROOF_CAS_OWNER_KIND,
    ReviewUnitProofRow, SqliteOutboxRelay, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_review_unit(review_id: [u8; 16], task_id: [u8; 16]) -> ReviewUnitSummary {
    ReviewUnitSummary {
        review_id,
        task_id,
        change_id: "chg-1".to_owned(),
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
        obligation_kind: ObligationKind::ScipExactRename,
        tier: ReviewTier::WalkthroughRequired,
        trigger_sentence: "Protected root reached via SCIP graph.".to_owned(),
        touches_protected_root: true,
        graph_completeness: GraphCompleteness::Exact,
        assertions_dropped: false,
        proof_bundle_cas_blake3: [0x33; 32],
        walkthrough_cas_blake3: Some([0x44; 32]),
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
fn fresh_v16_init_and_v15_migration_create_backup_and_85_tables() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V26_USER_VERSION);
    let mem = KernelStore::open_in_memory()?;
    assert_eq!(mem.user_version()?, KERNEL_V26_USER_VERSION);
    assert_eq!(mem.table_count()?, KERNEL_V26_TABLE_COUNT);

    let dir = std::env::temp_dir().join(format!("srx-store-v16-mig-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n{KERNEL_V15_DDL}\nPRAGMA user_version = {KERNEL_V15_USER_VERSION};"
        ))?;
    }

    let store = KernelStore::open_at(&db_path, 9_000_000_000)?;
    assert_eq!(store.user_version()?, KERNEL_V26_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V26_TABLE_COUNT);

    let bak = migration_backup_path_for(&db_path, KERNEL_V26_USER_VERSION);
    assert!(bak.is_file(), "missing v16 backup: {}", bak.display());
    let bak_conn = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let bak_ver: u32 = bak_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(bak_ver, KERNEL_V15_USER_VERSION);
    drop(bak_conn);

    // Future user_version > KERNEL_SCHEMA_VERSION must be rejected.
    drop(store);
    let bump_conn = Connection::open(&db_path)?;
    bump_conn.execute_batch(&format!(
        "PRAGMA user_version = {};",
        KERNEL_SCHEMA_VERSION + 1
    ))?;
    drop(bump_conn);
    assert!(KernelStore::open_at(&db_path, 9_000_000_001).is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn review_proof_check_constraints_and_monotonic_autoclear_trigger() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v16-chk-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");
    let store = KernelStore::open_at(&db_path, 1_000)?;

    let rid = [0x01; 16];
    let tid = [0x02; 16];
    store.upsert_review_unit(&sample_review_unit(rid, tid), None)?;

    // AcceptRisk without expires_ns violates CHECK.
    let mut bad_accept = sample_proof_row(rid, 2_000);
    bad_accept.disposition = Some("AcceptRisk".to_owned());
    bad_accept.disposition_reason = Some("Reason present".to_owned());
    bad_accept.expires_ns = None;
    assert!(store.upsert_review_unit_proof(&bad_accept, None).is_err());

    // AcceptRisk > 30 days violates CHECK.
    bad_accept.expires_ns = Some(2_000 + MAX_ACCEPT_RISK_TTL_NS + 1);
    assert!(store.upsert_review_unit_proof(&bad_accept, None).is_err());

    // Valid proof row + freeze creates monotonic org_policy_state row.
    let good = sample_proof_row(rid, 2_000);
    store.upsert_review_unit_proof(&good, Some(2_000))?;
    assert_eq!(store.get_review_unit(&rid)?.map(|r| r.review_id), Some(rid));
    assert_eq!(store.get_review_unit_proof(&rid)?, Some(good));

    let (snap1, _ev1) = store.freeze_autoclear_and_enqueue_audit(
        AUTOCLEAR_GLOBAL_SCOPE_ID,
        "sarvex",
        "INC-42",
        3_000,
    )?;
    assert!(snap1.effective_frozen);
    assert_eq!(snap1.global_epoch, 1);

    let (snap2, _ev2) = store.freeze_autoclear_and_enqueue_audit(
        AUTOCLEAR_GLOBAL_SCOPE_ID,
        "sarvex",
        "INC-43",
        3_100,
    )?;
    assert_eq!(snap2.global_epoch, 2);
    assert_eq!(snap2.freeze_epoch, 2);

    // Direct SQL rewind of autoclear policy_epoch must abort via trigger.
    drop(store);
    let raw = Connection::open(&db_path)?;
    assert!(
        raw.execute(
            "UPDATE org_policy_state SET policy_epoch = 1 WHERE org_scope = ?1",
            [AUTOCLEAR_GLOBAL_SCOPE_ID],
        )
        .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn decide_cas_outbox_relay_cohort_soak_and_pin_ttl() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v16-e2e-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let kernel_path = dir.join("srx-kernel.db");
    let audit_path = dir.join("srx-audit.db");
    let kernel = KernelStore::open_at(&kernel_path, 1_000)?;
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())?;

    let rid = [0xA1; 16];
    let tid = [0xB1; 16];
    let base_ns: i64 = 1_700_000_000_000_000_000;
    kernel.upsert_review_unit(&sample_review_unit(rid, tid), None)?;
    let row = sample_proof_row(rid, base_ns);
    kernel.upsert_review_unit_proof(&row, Some(base_ns))?;
    assert_eq!(
        kernel.count_pending_human_reviews("sharbh", true, base_ns)?,
        1
    );

    // CAS mismatch fails closed.
    let bad_cas = kernel.decide_review_unit_cas_and_enqueue_audit(
        &rid,
        &ReviewDisposition::AcceptRisk {
            reason: "Short window".to_owned(),
            expires_ns: base_ns + 60_000,
        },
        "sarvex",
        99, // wrong global_epoch
        1,
        ReviewTier::WalkthroughRequired,
        &row.proof_bundle_cas_blake3,
        base_ns + 1_000,
    );
    assert!(bad_cas.is_err());

    // Valid CAS decision enqueues audit_outbox with srx_review_proof_v1.
    let ev_id = kernel.decide_review_unit_cas_and_enqueue_audit(
        &rid,
        &ReviewDisposition::AcceptRisk {
            reason: "Short window".to_owned(),
            expires_ns: base_ns + 60_000,
        },
        "sarvex",
        1,
        1,
        ReviewTier::WalkthroughRequired,
        &row.proof_bundle_cas_blake3,
        base_ns + 1_000,
    )?;
    assert_eq!(
        kernel.count_pending_human_reviews("sharbh", true, base_ns + 2_000)?,
        0
    );
    // Read-time expiry re-includes expired AcceptRisk item.
    assert_eq!(
        kernel.count_pending_human_reviews("sharbh", true, base_ns + 60_000)?,
        1
    );

    // Relay drains outbox into audit_events.ext_jcs while keeping srx-audit.db v1 frozen.
    let relay = SqliteOutboxRelay::new(&kernel, &audit);
    assert_eq!(relay.drain_batch(10, base_ns + 2_000)?, 1);
    let raw_audit = Connection::open_with_flags(&audit_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (cat, ext_jcs): (String, String) = raw_audit.query_row(
        "SELECT category, ext_jcs FROM audit_events WHERE event_id = ?1",
        [ev_id.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(cat, format!("{:?}", AuditCategory::PolicyDecision));
    assert!(ext_jcs.contains(REVIEW_PROOF_EXT_JCS_KEY));
    let parsed_ext = ReviewProofExtV1::extract_from_ext_jcs(&ext_jcs)?
        .unwrap_or_else(|| panic!("expected srx_review_proof_v1 in ext_jcs"));
    assert_eq!(parsed_ext.disposition.as_deref(), Some("AcceptRisk"));
    drop(raw_audit);

    // Read-only cohort soak query returns 1 merged item across 1 distinct UTC day.
    let cohorts = kernel.query_cohort_shadow_soak("sharbh")?;
    assert_eq!(cohorts.len(), 1);
    assert_eq!(cohorts[0].obligation_kind, ObligationKind::ScipExactRename);
    assert_eq!(cohorts[0].merged_count, 1);
    assert_eq!(cohorts[0].distinct_utc_days, 1);

    // WalkthroughRequired pins survive 30d and release past 90d.
    let released_30d =
        kernel.release_expired_review_proof_cas_pins(base_ns + 31 * 86_400 * 1_000_000_000)?;
    assert_eq!(released_30d, 0);
    let released_91d =
        kernel.release_expired_review_proof_cas_pins(base_ns + 91 * 86_400 * 1_000_000_000)?;
    assert_eq!(released_91d, 2);

    // Direct owner_kind sanity check on helper constant.
    assert_eq!(REVIEW_UNIT_PROOF_CAS_OWNER_KIND, "review_unit_proof");
    let _ = AuditOutboxEntry {
        outbox_seq: srx_kernel::OutboxSeq(1),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "sarvex".to_owned(),
        payload_jcs: "{}".to_owned(),
        created_ns: base_ns,
    };

    drop(audit);
    drop(kernel);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn review_proof_and_autoclear_reject_bad_scope_reason_and_timestamps() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v16-invariants-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let kernel_path = dir.join("srx-kernel.db");
    let kernel = KernelStore::open_at(&kernel_path, 1_000)?;
    let rid = [0xC2; 16];
    let tid = [0xD2; 16];
    kernel.upsert_review_unit(&sample_review_unit(rid, tid), None)?;

    // Bare and whitespace autoclear scopes must fail closed.
    for bad_scope in ["autoclear:", "autoclear:repo name", "other:sharbh"] {
        assert!(
            kernel
                .freeze_autoclear_and_enqueue_audit(bad_scope, "sarvex", "INC-1", 5_000)
                .is_err(),
            "expected scope rejection for {bad_scope:?}"
        );
    }

    // Oversized freeze reason must fail closed.
    let overlong_freeze = "x".repeat(srx_proto::MAX_FREEZE_REASON_BYTES + 1);
    assert!(
        kernel
            .freeze_autoclear_and_enqueue_audit(
                AUTOCLEAR_GLOBAL_SCOPE_ID,
                "sarvex",
                &overlong_freeze,
                5_000
            )
            .is_err()
    );

    // Non-positive timestamps fail closed across review proof and autoclear APIs.
    assert!(
        kernel
            .freeze_autoclear_and_enqueue_audit(AUTOCLEAR_GLOBAL_SCOPE_ID, "sarvex", "INC-2", 0)
            .is_err()
    );
    assert!(
        kernel
            .count_pending_human_reviews("sharbh", true, 0)
            .is_err()
    );
    let mut bad_ts = sample_proof_row(rid, 0);
    assert!(kernel.upsert_review_unit_proof(&bad_ts, None).is_err());
    bad_ts.updated_ns = 5_000;
    assert!(kernel.upsert_review_unit_proof(&bad_ts, Some(0)).is_err());

    // Overlong or control-char disposition_reason rejected on upsert.
    let mut bad_reason = sample_proof_row(rid, 5_000);
    bad_reason.disposition = Some("BreakGlass".to_owned());
    bad_reason.disposition_reason = Some("y".repeat(srx_proto::MAX_DISPOSITION_REASON_BYTES + 1));
    assert!(kernel.upsert_review_unit_proof(&bad_reason, None).is_err());
    bad_reason.disposition_reason = Some("bad\x07reason".to_owned());
    assert!(kernel.upsert_review_unit_proof(&bad_reason, None).is_err());

    assert!(
        kernel
            .decide_review_unit_cas_and_enqueue_audit(
                &rid,
                &ReviewDisposition::FixCode,
                "sarvex",
                1,
                1,
                ReviewTier::WalkthroughRequired,
                &bad_ts.proof_bundle_cas_blake3,
                0,
            )
            .is_err()
    );

    drop(kernel);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
