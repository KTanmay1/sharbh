#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 external tests for `KERNEL_V22` `scheduled_grants`, `NonRewindable` classification,
//! and `"srx_scheduled_grant_v1"` audit `ext_jcs` validation (`ADR-0046`).

use ed25519_dalek::SigningKey;
use rusqlite::{Connection, OpenFlags};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, BreakerConfig, EgressTier, FINOPS_EXT_SCHEMA_VER,
    FinOpsBucket, FinOpsExtV1, OutboxSeq, SCHEDULED_GRANT_EXT_SCHEMA_VER, SandboxTier,
    ScheduledGrantEventKind, ScheduledGrantReceiptExtV1, ScheduledGrantV1, SignedScheduledGrantV1,
};
use srx_proto::ScheduledGrantDepClass;
use srx_store::{
    AuditStore, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL,
    KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL,
    KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL,
    KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL, KERNEL_V15_DDL, KERNEL_V16_DDL, KERNEL_V17_DDL,
    KERNEL_V18_DDL, KERNEL_V19_DDL, KERNEL_V20_DDL, KERNEL_V21_DDL, KERNEL_V21_USER_VERSION,
    KERNEL_V24_TABLE_COUNT, KERNEL_V24_USER_VERSION, KernelStore, migration_backup_path_for,
    partitions::{TableRewindClass, table_rewind_class},
};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!("srx-store-v22-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_signed_grant(
    grant_id: [u8; 16],
    not_before_ns: i64,
) -> Result<SignedScheduledGrantV1, srx_kernel::KernelError> {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let grant = ScheduledGrantV1 {
        grant_id,
        automation_id: [0x22; 16],
        workspace_id: [0x33; 16],
        grant_kind: srx_proto::ScheduledGrantKind::Timer,
        dep_class: ScheduledGrantDepClass::RepoScoped,
        issuer_key_id: "operator-key-01".to_owned(),
        revocation_epoch: 0,
        repo_root_blake3: [0x12; 32],
        repo_head_oid: vec![0xAB; 20],
        scoped_paths_blake3: [0x13; 32],
        allow_head_drift: false,
        prompt_blake3: [0x44; 32],
        allowed_tools_blake3: [0x55; 32],
        allowed_endpoint_ids: Vec::new(),
        model_allowlist: Vec::new(),
        max_action_risk: 0,
        max_runs: 2,
        max_usd_per_day_micro_usd: 1_000_000,
        max_usd_total_micro_usd: 1_500_000,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        not_before_ns,
        expires_ns: not_before_ns + 3_600_000_000_000,
    };
    SignedScheduledGrantV1::sign(grant, &sk)
}

#[test]
fn migrates_v21_to_v22_with_backup_and_non_rewindable_crud() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V24_USER_VERSION);
    assert_eq!(
        table_rewind_class("scheduled_grants"),
        Some(TableRewindClass::NonRewindable)
    );

    let dir = TempDir::new("migrate")?;
    let db_path = dir.0.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n\
             {KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n\
             {KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n\
             {KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n\
             {KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V17_DDL}\n\
             PRAGMA foreign_keys = ON;\n{KERNEL_V18_DDL}\n{KERNEL_V19_DDL}\n{KERNEL_V20_DDL}\n\
             {KERNEL_V21_DDL}\nPRAGMA user_version = {KERNEL_V21_USER_VERSION};"
        ))?;
    }

    let now_ns = 1_700_000_000_000_000_000i64;
    let store = KernelStore::open_at(&db_path, now_ns)?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);

    let bak = migration_backup_path_for(&db_path, KERNEL_V24_USER_VERSION);
    assert!(bak.is_file(), "missing v22 backup: {}", bak.display());
    let bak_conn = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let bak_ver: u32 = bak_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(bak_ver, KERNEL_V21_USER_VERSION);
    drop(bak_conn);

    // Insert, list, consume up to max_runs and budget, then revoke.
    let gid = [0x11; 16];
    let signed = sample_signed_grant(gid, now_ns)?;
    store.insert_scheduled_grant(&signed, now_ns)?;

    let listed = store.list_scheduled_grants(Some([0x22; 16]), false, 16)?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].grant_id, gid);

    let after_run_1 = store.consume_scheduled_grant_run(gid, 600_000, now_ns + 10)?;
    assert_eq!(after_run_1.runs_used, 1);
    assert_eq!(after_run_1.spent_micro_usd, 600_000);

    // Reject spend exceeding max_usd_total_micro_usd.
    assert!(
        store
            .consume_scheduled_grant_run(gid, 1_000_000, now_ns + 20)
            .is_err()
    );
    let after_run_2 = store.consume_scheduled_grant_run(gid, 400_000, now_ns + 30)?;
    assert_eq!(after_run_2.runs_used, 2);
    assert_eq!(after_run_2.spent_micro_usd, 1_000_000);

    // Reject run exceeding max_runs.
    assert!(
        store
            .consume_scheduled_grant_run(gid, 1, now_ns + 40)
            .is_err()
    );

    // Revoke increments revocation_epoch and blocks further consumption.
    assert!(store.revoke_scheduled_grant(gid, now_ns + 50)?);
    assert!(!store.revoke_scheduled_grant(gid, now_ns + 60)?);
    let revoked = store
        .get_scheduled_grant(gid)?
        .ok_or("missing grant after revoke")?;
    assert_eq!(revoked.revocation_epoch, 1);
    assert_eq!(revoked.revoked_ns, Some(now_ns + 50));
    assert!(store.list_scheduled_grants(None, false, 16)?.is_empty());
    assert_eq!(store.list_scheduled_grants(None, true, 16)?.len(), 1);
    assert!(
        store
            .consume_scheduled_grant_run(gid, 0, now_ns + 70)
            .is_err()
    );
    Ok(())
}

#[test]
fn audit_store_stays_v1_and_validates_scheduled_grant_ext_jcs() -> TestResult {
    let dir = TempDir::new("audit")?;
    let audit_path = dir.0.join("srx-audit.db");
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())?;
    let ro = Connection::open_with_flags(&audit_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = ro.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 1);
    let tables: i64 = ro.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(tables, 7);
    let triggers: i64 = ro.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(triggers, 14);
    drop(ro);

    let finops = FinOpsExtV1 {
        schema_ver: FINOPS_EXT_SCHEMA_VER,
        bucket: FinOpsBucket::Llm,
        estimated: false,
        cost_center: None,
        pricing_rev: None,
        route_attestation_sha256: None,
        spend_lease_id: None,
        traceparent: None,
        billing_tags: std::collections::BTreeMap::new(),
    };
    let grant_ext = ScheduledGrantReceiptExtV1 {
        schema_ver: SCHEDULED_GRANT_EXT_SCHEMA_VER,
        event_kind: ScheduledGrantEventKind::Revoke,
        grant_id_hex: "11".repeat(16),
        automation_id_hex: "22".repeat(16),
        revocation_epoch: 1,
        runs_used: 2,
        spent_micro_usd: 1_000_000,
        reason: Some("operator revoked".to_owned()),
    };
    let merged = grant_ext.merge_into_ext_jcs(&finops.merge_into_ext_jcs("{}")?)?;

    let entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(1),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "operator".to_owned(),
        payload_jcs: r#"{"action":"RevokeScheduledGrant"}"#.to_owned(),
        created_ns: 1_700_000_000_000_000_000,
    };
    audit.append_event_with_ext(&entry, &merged)?;

    // Secret-bearing reason is rejected fail-closed.
    let bad_secret = ScheduledGrantReceiptExtV1 {
        reason: Some("sk-proj-1234567890abcdefghijklmnop".to_owned()),
        ..grant_ext.clone()
    };
    let bad_json = format!(
        r#"{{"srx_scheduled_grant_v1":{}}}"#,
        serde_json::to_string(&bad_secret)?
    );
    let bad_entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(2),
        event_id: Uuid::now_v7(),
        ..entry.clone()
    };
    assert!(audit.append_event_with_ext(&bad_entry, &bad_json).is_err());

    // Oversized ext_jcs sub-object (> 2048 B) is rejected.
    let bad_size = ScheduledGrantReceiptExtV1 {
        reason: Some("x".repeat(257)),
        ..grant_ext
    };
    assert!(bad_size.validate().is_err());
    Ok(())
}
