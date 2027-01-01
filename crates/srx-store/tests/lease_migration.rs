#![forbid(unsafe_code)]

use rusqlite::{Connection, params};
use srx_kernel::{
    AuditLedger, BreakerConfig, LeaseState, PressureLevel, ResourceLeaseBroker, ResourcePriority,
    ResourceRequest, WorkerId,
};
use srx_store::{
    AuditStore, ComputeReceiptRow, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V1_USER_VERSION,
    KernelStore, RouteDecisionEvent,
};
use uuid::Uuid;

#[test]
fn v1_to_v2_single_heavy_gpu_index() {
    let db_path = std::env::temp_dir().join(format!("srx-lease-mig-{}.db", Uuid::now_v7()));
    let w_old = Uuid::now_v7();
    let w_new = Uuid::now_v7();
    let w_rev = Uuid::now_v7();
    let g_old = Uuid::now_v7();
    let g_new = Uuid::now_v7();
    let g_rev = Uuid::now_v7();
    let g_exp = Uuid::now_v7();

    {
        let conn = Connection::open(&db_path).unwrap_or_else(|e| panic!("open v1: {e}"));
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\nPRAGMA user_version = {KERNEL_V1_USER_VERSION};"
        ))
        .unwrap_or_else(|e| panic!("seed v1: {e}"));
        for (gid, hid, gpu, exp, soft) in [
            (g_old, w_old, 2_000_000_000i64, 500i64, None),
            (g_new, w_new, 3_000_000_000i64, 900i64, None),
            (g_rev, w_rev, 2_500_000_000i64, 800i64, Some(150i64)),
            (g_exp, Uuid::now_v7(), 4_000_000_000i64, 50i64, None),
        ] {
            conn.execute(
                "INSERT INTO resource_grants (
                    grant_id, holder_id, effective_priority, cpu_rss_bytes, gpu_vram_bytes,
                    codec_slots, parent_grant_id, expires_ns, soft_unload_sent_ns
                 ) VALUES (?1, ?2, 2, 0, ?3, 0, NULL, ?4, ?5)",
                params![
                    gid.as_bytes().as_slice(),
                    hid.as_bytes().as_slice(),
                    gpu,
                    exp,
                    soft
                ],
            )
            .unwrap_or_else(|e| panic!("insert v1 grant: {e}"));
        }
    }

    let store = KernelStore::open_at(&db_path, 200).unwrap_or_else(|e| panic!("open_at v2: {e}"));
    assert_eq!(store.user_version(), Ok(KERNEL_SCHEMA_VERSION));

    // Fail-closed budget = 0 rejects even small requests.
    let small_req = ResourceRequest {
        holder_id: WorkerId(Uuid::now_v7()),
        task_id: None,
        priority: ResourcePriority::Foreground,
        cpu_rss_bytes: 0,
        gpu_vram_bytes: 0,
        codec_slots: 0,
        ttl_ns: 500,
        parent_grant_id: None,
        enqueued_ns: 200,
        pid: Some(1234),
        single_gpu_cap: true,
    };
    assert_eq!(store.request_slot(&small_req, 200), Ok(None));

    store.set_host_budget_bytes(16 * 1024 * 1024 * 1024);

    // Only newest heavy GPU grant (g_new) survives as Active; others are Released.
    let active = store
        .list_active_grants(200)
        .unwrap_or_else(|e| panic!("list active: {e}"));
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].grant_id, g_new);
    assert_eq!(active[0].state, LeaseState::Active);

    // Second heavy GPU grant conflicts on UNIQUE index and returns Ok(None).
    let heavy_req = ResourceRequest {
        holder_id: WorkerId(Uuid::now_v7()),
        task_id: None,
        priority: ResourcePriority::Batch,
        cpu_rss_bytes: 0,
        gpu_vram_bytes: 1_000_000_000,
        codec_slots: 0,
        ttl_ns: 500,
        parent_grant_id: None,
        enqueued_ns: 210,
        pid: None,
        single_gpu_cap: true,
    };
    assert_eq!(store.request_slot(&heavy_req, 210), Ok(None));

    // CPU-only srx-onnx (<= 120 MiB) co-resides cleanly.
    let cpu_req = ResourceRequest {
        holder_id: WorkerId(Uuid::now_v7()),
        task_id: None,
        priority: ResourcePriority::Batch,
        cpu_rss_bytes: 120 * 1024 * 1024,
        gpu_vram_bytes: 0,
        codec_slots: 0,
        ttl_ns: 500,
        parent_grant_id: None,
        enqueued_ns: 220,
        pid: None,
        single_gpu_cap: false,
    };
    let cpu_grant = store
        .request_slot(&cpu_req, 220)
        .unwrap_or_else(|e| panic!("cpu grant: {e}"))
        .unwrap_or_else(|| panic!("expected Some cpu grant"));

    // Elevated marks Batch (cpu_grant) as Revoking; heavy GPU remains blocked by UNIQUE.
    let revoked = store
        .update_pressure(PressureLevel::Elevated, 230)
        .unwrap_or_else(|e| panic!("elevated: {e}"));
    assert_eq!(revoked, vec![cpu_grant.holder_id]);

    // Release g_new, insert a Revoking heavy GPU row, verify Active heavy GPU still blocked.
    store
        .release_slot(g_new, 240)
        .unwrap_or_else(|e| panic!("release g_new: {e}"));
    let revoking_gpu = store
        .request_slot(&heavy_req, 240)
        .unwrap_or_else(|e| panic!("heavy after release: {e}"))
        .unwrap_or_else(|| panic!("expected heavy grant"));
    let _ = store.update_pressure(PressureLevel::Elevated, 245);
    assert_eq!(store.request_slot(&heavy_req, 250), Ok(None));
    assert_eq!(store.release_holder_grants(revoking_gpu.holder_id), Ok(1));

    // Verify account sync/reset + switch clears draining, cooldown, and fault metadata.
    let acct = [0x11u8; 16];
    store
        .sync_llm_account(
            acct,
            "openai",
            "acct-1",
            "static_key",
            "quarantined",
            Some("402"),
            3,
            5000,
            Some(999),
            2,
            300,
        )
        .unwrap_or_else(|e| panic!("sync account: {e}"));
    assert_eq!(store.set_llm_account_draining(acct, true, 305), Ok(true));
    assert_eq!(store.reset_llm_account(acct, 310), Ok(true));
    let rows = store
        .list_llm_pool_hydration()
        .unwrap_or_else(|e| panic!("hydrate after reset: {e}"));
    let r = rows
        .iter()
        .find(|row| row.account_id == acct)
        .unwrap_or_else(|| panic!("expected acct row after reset"));
    assert_eq!(r.status, "healthy");
    assert!(!r.draining);
    assert_eq!(r.cooldown_until_ns, None);
    assert_eq!(r.consecutive_faults, 0);
    assert_eq!(r.reason_code, None);

    assert_eq!(store.set_llm_account_draining(acct, true, 312), Ok(true));
    store
        .sync_llm_account(
            acct,
            "openai",
            "acct-1",
            "static_key",
            "cooldown",
            Some("429_rate_limit"),
            2,
            5000,
            Some(999_999),
            2,
            313,
        )
        .unwrap_or_else(|e| panic!("sync cooldown account: {e}"));
    assert_eq!(
        store.set_active_llm_account("openai", "acct-1", 315),
        Ok(true)
    );
    let rows2 = store
        .list_llm_pool_hydration()
        .unwrap_or_else(|e| panic!("hydrate after switch: {e}"));
    let r2 = rows2
        .iter()
        .find(|row| row.account_id == acct)
        .unwrap_or_else(|| panic!("expected acct row after switch"));
    assert_eq!(r2.status, "healthy");
    assert!(!r2.draining);
    assert_eq!(r2.cooldown_until_ns, None);
    assert_eq!(r2.consecutive_faults, 0);
    assert_eq!(r2.reason_code, None);

    // Live transport fault persistence updates status, reason_code, faults, and cooldown.
    assert!(
        store
            .record_llm_account_fault(acct, "bogus", "bad", None, 315)
            .is_err()
    );
    assert_eq!(
        store.record_llm_account_fault([0x99u8; 16], "cooldown", "429_rate_limit", Some(900), 315),
        Ok(false)
    );
    assert_eq!(
        store.record_llm_account_fault(acct, "cooldown", "429_rate_limit", Some(900), 315),
        Ok(true)
    );
    let rows_fault = store
        .list_llm_pool_hydration()
        .unwrap_or_else(|e| panic!("hydrate after fault: {e}"));
    let rf = rows_fault
        .iter()
        .find(|row| row.account_id == acct)
        .unwrap_or_else(|| panic!("expected acct row after fault"));
    assert_eq!(rf.status, "cooldown");
    assert_eq!(rf.reason_code.as_deref(), Some("429_rate_limit"));
    assert_eq!(rf.consecutive_faults, 1);
    assert_eq!(rf.cooldown_until_ns, Some(900));

    // Clean turn recovery clears dirty fault fields once and skips already-clean rows.
    assert_eq!(store.clear_llm_account_faults_if_dirty(acct, 316), Ok(true));
    let rows_cleared = store
        .list_llm_pool_hydration()
        .unwrap_or_else(|e| panic!("hydrate after clear: {e}"));
    let rc = rows_cleared
        .iter()
        .find(|row| row.account_id == acct)
        .unwrap_or_else(|| panic!("expected acct row after clear"));
    assert_eq!(rc.status, "healthy");
    assert_eq!(rc.reason_code, None);
    assert_eq!(rc.consecutive_faults, 0);
    assert_eq!(rc.cooldown_until_ns, None);
    assert_eq!(
        store.clear_llm_account_faults_if_dirty(acct, 317),
        Ok(false)
    );

    // Stamping pool_epoch prevents stale quota upserts from clobbering draining or trust_ring.
    assert_eq!(
        store.set_llm_account_trust_ring(acct, "org_zdr", 316),
        Ok(true)
    );
    assert_eq!(store.set_llm_account_draining(acct, true, 316), Ok(true));
    assert_eq!(store.stamp_llm_account_pool_epoch(acct, 7, 316), Ok(true));
    assert_eq!(store.max_llm_quota_pool_epoch(), Ok(7));
    assert_eq!(store.max_llm_account_pool_epoch(acct), Ok(7));
    assert_eq!(
        store.upsert_llm_account_quota_state(&srx_store::LlmAccountQuotaRow {
            account_id: acct,
            window_kind: "burst".to_owned(),
            billing_class: "quota_pack".to_owned(),
            trust_ring: "personal".to_owned(),
            source: "official_header".to_owned(),
            draining: false,
            limit_requests: Some(100),
            remaining_requests: Some(80),
            limit_tokens: None,
            remaining_tokens: None,
            reset_at_ns: None,
            reason_code: None,
            consecutive_faults: 0,
            weight: 100,
            pool_epoch: 6,
            header_parse_fallbacks: 0,
            updated_ns: 317,
        }),
        Ok(false)
    );
    let rows3 = store
        .list_llm_pool_hydration()
        .unwrap_or_else(|e| panic!("hydrate after stale upsert: {e}"));
    let r3 = rows3
        .iter()
        .find(|row| row.account_id == acct)
        .unwrap_or_else(|| panic!("expected acct row after stale upsert"));
    assert!(r3.draining);
    assert_eq!(r3.trust_ring, "org_zdr");

    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("audit open: {e}"));
    let _ = audit
        .append_route_decision(
            "srx-llm",
            &RouteDecisionEvent {
                trace_id: [1u8; 16],
                span_id: [2u8; 8],
                intent: "quick".into(),
                egress_tier: "airgap_local".into(),
                engine_kind: "llama_server".into(),
                model_sha256: None,
                reason: "ok".into(),
            },
            320,
        )
        .unwrap_or_else(|e| panic!("route audit: {e}"));
    let _ = audit
        .append_worker_crash(
            "srxd",
            WorkerId(Uuid::now_v7()),
            "exit 1",
            "{\"trace_id\":\"01\"}",
            330,
        )
        .unwrap_or_else(|e| panic!("crash audit: {e}"));
    let row = ComputeReceiptRow {
        receipt_id: [3u8; 16],
        idempotency_key: [4u8; 16],
        request_digest: [5u8; 32],
        change_id: [6u8; 16],
        target_id: "llama-server".into(),
        input_digest: [7u8; 32],
        duration_ms: 120,
        llm_ms: 115,
        cost_micro_usd: 0,
        ext_jcs: "{\"ttft_ms\":40,\"slot_id\":0}".into(),
        created_ns: 340,
    };
    let s1 = audit
        .append_compute_receipt(&row)
        .unwrap_or_else(|e| panic!("receipt 1: {e}"));
    let s2 = audit
        .append_compute_receipt(&row)
        .unwrap_or_else(|e| panic!("receipt dup: {e}"));
    assert_eq!(s1, s2);
    assert_eq!(audit.verify_chain(1, None), Ok(2));

    let _ = std::fs::remove_file(&db_path);
}
