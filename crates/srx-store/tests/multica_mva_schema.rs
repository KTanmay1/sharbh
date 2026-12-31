#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 external tests for `KERNEL_V20` (`ADR-0044`, `design/multica.md`).

use rusqlite::{Connection, params};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, BreakerConfig, CONTEXT_RECEIPT_EXT_JCS_KEY,
    CONTEXT_RECEIPT_EXT_SCHEMA_VER, ContextReceiptExtV1, FINOPS_EXT_JCS_KEY, FINOPS_EXT_SCHEMA_VER,
    FinOpsBucket, FinOpsExtV1, KernelError, OutboxSeq, PortLeaseRegistry as _,
    SilentCheckPredicate,
};
use srx_store::{
    AuditStore, KERNEL_V19_USER_VERSION, KERNEL_V20_TABLE_COUNT, KERNEL_V20_USER_VERSION,
    KernelStore, LocalAutomationRecord,
};
use std::net::TcpListener;
use uuid::Uuid;

fn seed_task_and_run(
    db_path: &std::path::Path,
    campaign_id: [u8; 16],
    task_id: [u8; 16],
    run_id: [u8; 16],
) {
    let conn = Connection::open(db_path).unwrap_or_else(|e| panic!("open sqlite: {e}"));
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap_or_else(|e| panic!("fk on: {e}"));
    let change_id = *Uuid::now_v7().as_bytes();
    let payload_sha256 = [0x01u8; 32];
    let session_id = *Uuid::now_v7().as_bytes();
    conn.execute(
        "INSERT OR IGNORE INTO dag_nodes (
            task_id, campaign_id, change_id, kind, state, generation, attempt,
            max_generations, max_attempts_per_generation, priority, payload_sha256,
            created_ns, updated_ns
         ) VALUES (?1, ?2, ?3, 'Worker', 'Pending', 1, 0, 3, 2, 1, ?4, 100, 100)",
        params![
            task_id.as_slice(),
            campaign_id.as_slice(),
            change_id.as_slice(),
            payload_sha256.as_slice(),
        ],
    )
    .unwrap_or_else(|e| panic!("seed dag_nodes: {e}"));
    conn.execute(
        "INSERT OR IGNORE INTO sessions (
            session_id, repo_id, autonomy_mode, sandbox_tier, egress_tier, created_ns, updated_ns
         ) VALUES (?1, 'repo-mva', 'PairXp', 'Standard', 'Airgap', 100, 100)",
        params![session_id.as_slice()],
    )
    .unwrap_or_else(|e| panic!("seed sessions: {e}"));
    conn.execute(
        "INSERT OR IGNORE INTO orchestration_runs (
            run_id, campaign_id, workspace_kind, card_status, coordinator_session_id, created_ns, updated_ns
         ) VALUES (?1, ?2, 'GitWorktree', 'todo', ?3, 100, 100)",
        params![
            run_id.as_slice(),
            campaign_id.as_slice(),
            session_id.as_slice(),
        ],
    )
    .unwrap_or_else(|e| panic!("seed orchestration_runs: {e}"));
}

fn file_digest_predicate(path_rel: &str, hex: &str) -> String {
    serde_json::to_string(&SilentCheckPredicate::FileDigestEquals {
        path_rel: path_rel.to_owned(),
        blake3_hex: hex.to_owned(),
    })
    .unwrap_or_else(|e| panic!("encode predicate: {e}"))
}

#[test]
fn wakeup_rules_fk_cascade_caps_and_hourly_window_survive_delete_upsert() {
    let dir = std::env::temp_dir().join(format!("srx-mva-schema-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let db_path = dir.join("srx-kernel.db");
    let store = KernelStore::open(&db_path).unwrap_or_else(|e| panic!("open store: {e}"));
    let ver = store.user_version().unwrap_or_else(|e| panic!("ver: {e}"));
    assert!(ver >= KERNEL_V20_USER_VERSION);
    let tbls = store
        .table_count()
        .unwrap_or_else(|e| panic!("tables: {e}"));
    assert!(tbls >= KERNEL_V20_TABLE_COUNT);
    assert_eq!(KERNEL_V19_USER_VERSION, 19);

    let campaign_id = *Uuid::now_v7().as_bytes();
    let task_id = *Uuid::now_v7().as_bytes();
    let ws_id = *Uuid::now_v7().as_bytes();
    let run_id = *Uuid::now_v7().as_bytes();
    seed_task_and_run(&db_path, campaign_id, task_id, run_id);

    let pred = file_digest_predicate("Cargo.toml", &"aa".repeat(32));
    // cooldown_secs < 15 rejected
    assert!(
        store
            .upsert_wakeup_rule(
                *Uuid::now_v7().as_bytes(),
                ws_id,
                task_id,
                "file_digest",
                &pred,
                5,
                14,
                None,
                true,
                false,
                1_000,
            )
            .is_err()
    );

    // max_fires = 0 is valid and evaluates as Disabled.
    let disabled_id = *Uuid::now_v7().as_bytes();
    store
        .upsert_wakeup_rule(
            disabled_id,
            ws_id,
            task_id,
            "file_digest",
            &pred,
            0,
            15,
            None,
            true,
            false,
            1_000,
        )
        .unwrap_or_else(|e| panic!("upsert disabled: {e}"));
    let dec = store
        .try_fire_wakeup_rule(disabled_id, 2_000)
        .unwrap_or_else(|e| panic!("fire disabled: {e}"));
    assert_eq!(dec, "Disabled");

    // Exhaust fixed UTC hour window (20 fires) across DELETE + re-UPSERT.
    let base_ns = 3_600_000_000_000_i64 * 1000;
    for i in 0..20_u32 {
        let wid = *Uuid::now_v7().as_bytes();
        store
            .upsert_wakeup_rule(
                wid,
                ws_id,
                task_id,
                "file_digest",
                &pred,
                5,
                15,
                None,
                true,
                false,
                base_ns,
            )
            .unwrap_or_else(|e| panic!("upsert {i}: {e}"));
        let d = store
            .try_fire_wakeup_rule(wid, base_ns + i64::from(i))
            .unwrap_or_else(|e| panic!("fire {i}: {e}"));
        assert_eq!(d, "Fired", "expected fire {i} to succeed");
        assert!(
            store
                .delete_wakeup_rule(wid)
                .unwrap_or_else(|e| panic!("delete {i}: {e}"))
        );
    }
    let extra_id = *Uuid::now_v7().as_bytes();
    store
        .upsert_wakeup_rule(
            extra_id,
            ws_id,
            task_id,
            "file_digest",
            &pred,
            5,
            15,
            None,
            true,
            false,
            base_ns,
        )
        .unwrap_or_else(|e| panic!("upsert extra: {e}"));
    let blocked = store
        .try_fire_wakeup_rule(extra_id, base_ns + 50)
        .unwrap_or_else(|e| panic!("fire extra: {e}"));
    assert_eq!(blocked, "CapExceeded");

    // ON DELETE CASCADE removes wakeup_rules when parent dag_nodes row is deleted.
    drop(store);
    let conn = Connection::open(&db_path).unwrap_or_else(|e| panic!("reopen sqlite: {e}"));
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap_or_else(|e| panic!("fk on: {e}"));
    conn.execute(
        "DELETE FROM dag_nodes WHERE task_id = ?1",
        params![task_id.as_slice()],
    )
    .unwrap_or_else(|e| panic!("delete task: {e}"));
    let remaining: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wakeup_rules WHERE task_id = ?1",
            params![task_id.as_slice()],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("count wakeups: {e}"));
    assert_eq!(remaining, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn step_fence_port_blocks_draft_cron_reload_gen_and_context_receipt_audit() {
    let dir = std::env::temp_dir().join(format!("srx-mva-misc-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let db_path = dir.join("srx-kernel.db");
    let store = KernelStore::open(&db_path).unwrap_or_else(|e| panic!("open store: {e}"));

    // Step fence + uq_plan_exec_active_task uniqueness.
    let campaign_id = *Uuid::now_v7().as_bytes();
    let task_id = *Uuid::now_v7().as_bytes();
    let run_id = *Uuid::now_v7().as_bytes();
    let ws_id = *Uuid::now_v7().as_bytes();
    let plan1 = *Uuid::now_v7().as_bytes();
    let plan2 = *Uuid::now_v7().as_bytes();
    seed_task_and_run(&db_path, campaign_id, task_id, run_id);

    let conn = Connection::open(&db_path).unwrap_or_else(|e| panic!("open raw: {e}"));
    let digest = [0x11u8; 32];
    conn.execute(
        "INSERT INTO plan_exec_links (plan_item_id, workspace_id, campaign_id, task_id, run_id, frontmatter_sha256, content_blake3, link_state, linked_ns)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 'Active', 100)",
        params![
            plan1.as_slice(),
            ws_id.as_slice(),
            campaign_id.as_slice(),
            task_id.as_slice(),
            run_id.as_slice(),
            digest.as_slice(),
        ],
    )
    .unwrap_or_else(|e| panic!("insert plan_exec 1: {e}"));
    assert!(
        conn.execute(
            "INSERT INTO plan_exec_links (plan_item_id, workspace_id, campaign_id, task_id, run_id, frontmatter_sha256, content_blake3, link_state, linked_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 'Active', 101)",
            params![
                plan2.as_slice(),
                ws_id.as_slice(),
                campaign_id.as_slice(),
                task_id.as_slice(),
                run_id.as_slice(),
                digest.as_slice(),
            ],
        )
        .is_err()
    );
    drop(conn);

    let f1 = store
        .advance_step_fence(task_id, Some("implement"), "Running")
        .unwrap_or_else(|e| panic!("advance fence: {e}"));
    assert_eq!(f1.step_seq, 1);
    let err = store.verify_step_fence(task_id, Some(0), None, None);
    assert!(matches!(err, Err(KernelError::WorkflowStepMoved { .. })));
    assert!(
        store
            .verify_step_fence(task_id, Some(1), Some("implement"), None)
            .is_ok()
    );

    // Port block lease skips already-bound loopback port and reaps expired leases.
    let held =
        TcpListener::bind(("127.0.0.1", 20_000)).unwrap_or_else(|e| panic!("bind 20000: {e}"));
    let leases = store
        .allocate_block("wt-a", "api", 2, std::process::id(), 10, 1_000_000_000)
        .unwrap_or_else(|e| panic!("allocate_block: {e}"));
    assert_eq!(leases.len(), 2);
    assert!(leases.iter().all(|l| (20_000..=29_999).contains(&l.port)));
    assert!(leases.iter().all(|l| l.port != 20_000));
    assert_eq!(leases[0].env_var, "SRX_API_PORT_0");
    assert_eq!(leases[1].env_var, "SRX_API_PORT_1");
    drop(held);
    let reaped = store
        .reap_expired_ports(20_000_000_000)
        .unwrap_or_else(|e| panic!("reap: {e}"));
    assert_eq!(reaped, 2);

    // Draft cron tick + named IANA pause explanation.
    let aid = *Uuid::now_v7().as_bytes();
    store
        .upsert_local_automation(&LocalAutomationRecord {
            automation_id: aid,
            repo_root: "/repo".to_owned(),
            cron_expr: "0 * * * *".to_owned(),
            prompt_text: "draft summary".to_owned(),
            autonomy_mode: 1,
            egress_tier: 0,
            enabled: true,
            last_run_ns: None,
            created_ns: 1_000,
            timezone: Some("America/New_York".to_owned()),
            last_scheduled_utc_ns: None,
            max_usd_per_day_micro_usd: Some(500_000),
        })
        .unwrap_or_else(|e| panic!("upsert auto: {e}"));
    let exp = store
        .explain_local_automation(aid)
        .unwrap_or_else(|e| panic!("explain: {e}"))
        .unwrap_or_else(|| panic!("expected explanation"));
    assert!(exp.paused_reason.is_some());
    assert_eq!(exp.max_usd_per_day_micro_usd, Some(500_000));

    let idem = *Uuid::now_v7().as_bytes();
    assert!(
        store
            .enqueue_draft_cron_tick(aid, idem, 10_000, 100_000)
            .unwrap_or_else(|e| panic!("enqueue 1: {e}"))
    );
    assert!(
        !store
            .enqueue_draft_cron_tick(aid, idem, 10_000, 100_000)
            .unwrap_or_else(|e| panic!("enqueue dup: {e}"))
    );

    // Reload generation counter.
    assert_eq!(store.read_reload_gen().unwrap_or(99), 0);
    assert_eq!(store.increment_reload_gen().unwrap_or(0), 1);
    assert_eq!(store.read_reload_gen().unwrap_or(0), 1);

    // AuditStore stays frozen at user_version = 1 and accepts ContextReceipt + FinOps coexistence.
    let audit_path = dir.join("srx-audit.db");
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let audit_conn =
        Connection::open(&audit_path).unwrap_or_else(|e| panic!("open raw audit: {e}"));
    let audit_ver: u32 = audit_conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap_or_else(|e| panic!("read audit user_version: {e}"));
    assert_eq!(audit_ver, 1);
    drop(audit_conn);

    let finops = FinOpsExtV1 {
        schema_ver: FINOPS_EXT_SCHEMA_VER,
        bucket: FinOpsBucket::Llm,
        estimated: false,
        cost_center: Some("eng-101".to_owned()),
        pricing_rev: Some("a".repeat(64)),
        route_attestation_sha256: Some("b".repeat(64)),
        spend_lease_id: Some("01950000-0000-7000-8000-000000000001".to_owned()),
        traceparent: Some("00-01010101010101010101010101010101-0a0b0c0d0e0f1011-01".to_owned()),
        billing_tags: std::collections::BTreeMap::new(),
    };
    let finops_jcs = finops
        .merge_into_ext_jcs("{}")
        .unwrap_or_else(|e| panic!("merge finops: {e}"));
    let ctx = ContextReceiptExtV1 {
        schema_ver: CONTEXT_RECEIPT_EXT_SCHEMA_VER,
        system_prompt_blake3: "11".repeat(32),
        context_bundle_blake3: "22".repeat(32),
        tool_schema_blake3: "33".repeat(32),
        input_bytes: 512,
        redacted_fields: 1,
    };
    let merged = ctx
        .merge_into_ext_jcs(&finops_jcs)
        .unwrap_or_else(|e| panic!("merge ctx: {e}"));
    assert!(merged.contains(FINOPS_EXT_JCS_KEY));
    assert!(merged.contains(CONTEXT_RECEIPT_EXT_JCS_KEY));
    let entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(1),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "srx-agent".to_owned(),
        payload_jcs: "{}".to_owned(),
        created_ns: 10_000,
    };
    audit
        .append_event_with_ext(&entry, &merged)
        .unwrap_or_else(|e| panic!("append audit: {e}"));

    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
