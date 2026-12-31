//! Tier 1 external tests for `KERNEL_V23` (`scheduled_grant_daily_spend`, `spend_reservations`
//! table-swap, `trg_scheduled_grants_monotonic`, atomic reserve/settle, and audit `ext_jcs`).

use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, ScheduledGrantEventKind,
    ScheduledGrantReceiptExtV1, ScheduledGrantV1, SignedScheduledGrantV1,
};
use srx_proto::{EgressTier, SandboxTier, ScheduledGrantDepClass, ScheduledGrantKind};
use srx_store::{
    AuditStore, GRANT_REVOCATION_EPOCH_META_KEY, KERNEL_SCHEMA_VERSION, KERNEL_V24_TABLE_COUNT,
    KERNEL_V24_USER_VERSION, KernelStore, TableRewindClass, table_rewind_class,
};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!("srx-kernel-v23-{tag}-{}", Uuid::now_v7()));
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
    workspace_id: [u8; 16],
    not_before_ns: i64,
) -> Result<SignedScheduledGrantV1, srx_kernel::KernelError> {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let grant = ScheduledGrantV1 {
        grant_id,
        automation_id: [0x22; 16],
        workspace_id,
        grant_kind: ScheduledGrantKind::Webhook,
        dep_class: ScheduledGrantDepClass::RepoScoped,
        issuer_key_id: "operator-key-01".to_owned(),
        revocation_epoch: 0,
        repo_root_blake3: [0x12; 32],
        repo_head_oid: vec![0xAB; 20],
        scoped_paths_blake3: [0x13; 32],
        allow_head_drift: false,
        prompt_blake3: [0x44; 32],
        allowed_tools_blake3: [0x55; 32],
        allowed_endpoint_ids: vec![[0x01; 16]],
        model_allowlist: vec!["claude-sonnet".to_owned()],
        max_action_risk: 2,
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
fn v23_reserve_settle_idempotent_monotonic_and_revoke_all() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V24_USER_VERSION);
    assert_eq!(
        table_rewind_class("scheduled_grant_daily_spend"),
        Some(TableRewindClass::NonRewindable)
    );
    let dir = TempDir::new("ledger")?;
    let db_path = dir.0.join("srx-kernel.db");
    let now = 1_700_000_000_000_000_000i64;
    let store = KernelStore::open_at(&db_path, now)?;
    assert_eq!(store.user_version()?, KERNEL_V24_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V24_TABLE_COUNT);
    let gid = [0x91; 16];
    let ws = [0x33; 16];
    let signed = sample_signed_grant(gid, ws, now)?;
    store.insert_scheduled_grant(&signed, now)?;

    // Idempotent reserve by (grant_id, request_id).
    let r1 = store.reserve_scheduled_grant(gid, "req-1", 600_000, now + 1_000)?;
    let r1_dup = store.reserve_scheduled_grant(gid, "req-1", 600_000, now + 2_000)?;
    assert_eq!(r1.leg_id, r1_dup.leg_id);
    assert_eq!(r1.runs_used, 1);

    // Daily cap (1_000_000) blocks 500_000 when 600_000 is already reserved.
    assert!(
        store
            .reserve_scheduled_grant(gid, "req-over", 500_000, now + 3_000)
            .is_err()
    );

    // Settle req-1 at actual 300_000, then req-2 of 700_000 fits daily cap (300k + 700k == 1M).
    store.settle_scheduled_grant(&r1.leg_id, 300_000, false, now + 4_000)?;
    assert!(
        store
            .settle_scheduled_grant(&r1.leg_id, 100_000, false, now + 5_000)
            .is_err()
    );
    let r2 = store.reserve_scheduled_grant(gid, "req-2", 700_000, now + 6_000)?;
    assert_eq!(r2.runs_used, 2);
    store.settle_scheduled_grant(&r2.leg_id, 0, true, now + 7_000)?;

    // Revoke-all advances schema_meta epoch floor and blocks future reserves.
    let (revoked, new_epoch) = store.revoke_all_workspace_grants(ws, now + 8_000)?;
    assert_eq!(revoked, 1);
    assert_eq!(new_epoch, 1);
    assert_eq!(store.grant_revocation_epoch()?, 1);
    assert!(
        store
            .reserve_scheduled_grant(gid, "req-3", 1, now + 9_000)
            .is_err()
    );

    // Monotonic trigger blocks clearing revoked_ns or decrementing runs_used/epoch.
    let raw = Connection::open(&db_path)?;
    assert!(
        raw.execute("UPDATE scheduled_grants SET revoked_ns = NULL", [])
            .is_err()
    );
    assert!(
        raw.execute("UPDATE scheduled_grants SET runs_used = 0", [])
            .is_err()
    );
    let meta_val: String = raw.query_row(
        "SELECT value FROM schema_meta WHERE key = ?1",
        [GRANT_REVOCATION_EPOCH_META_KEY],
        |r| r.get(0),
    )?;
    assert_eq!(meta_val, "1");
    Ok(())
}

#[test]
fn audit_append_idempotent_preserves_srx_scheduled_grant_v1() -> TestResult {
    let dir = TempDir::new("audit")?;
    let audit = AuditStore::open(
        &dir.0.join("srx-audit.db"),
        srx_kernel::BreakerConfig::default(),
    )?;
    let ext = ScheduledGrantReceiptExtV1 {
        schema_ver: 1,
        event_kind: ScheduledGrantEventKind::Reserve,
        grant_id_hex: "11".repeat(16),
        automation_id_hex: "22".repeat(16),
        revocation_epoch: 0,
        runs_used: 1,
        spent_micro_usd: 300_000,
        reason: None,
    };
    let payload_jcs = ext.merge_into_ext_jcs("{}")?;
    let entry = AuditOutboxEntry {
        outbox_seq: srx_kernel::OutboxSeq(1),
        event_id: Uuid::now_v7(),
        category: AuditCategory::TaskLifecycle,
        actor: "srxd".to_owned(),
        payload_jcs,
        created_ns: 1_700_000_000_000_000_000,
    };
    let _ev = audit.append_idempotent(&entry)?;
    let raw_audit = Connection::open(dir.0.join("srx-audit.db"))?;
    let ext_jcs: String =
        raw_audit.query_row("SELECT ext_jcs FROM audit_events LIMIT 1", [], |r| r.get(0))?;
    assert!(ext_jcs.contains("srx_scheduled_grant_v1"));
    let audit_ver: i64 = raw_audit.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(audit_ver, 1);
    Ok(())
}
