//! `KERNEL_V26_DDL -> KERNEL_V27_DDL` migration, constraint, and `RFC-H3` storage tests.

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, EVOLUTION_EXT_SCHEMA_VER,
    EvolutionExtV1,
};
use srx_proto::{
    EVOLUTION_ORG_SCOPE, EvolutionCandidateState, EvolutionCandidateV1, LoraAdapterRecordV1,
    LoraAdapterState, SearchValueBudgetV1,
};
use srx_store::{
    AuditStore, CAS_OWNER_EVOLUTION_CANDIDATE, CAS_OWNER_LORA_ADAPTER, KERNEL_SCHEMA_VERSION,
    KERNEL_V26_TABLE_COUNT, KERNEL_V26_USER_VERSION, KERNEL_V27_TABLE_COUNT,
    KERNEL_V27_USER_VERSION, KernelStore, TableRewindClass, table_rewind_class,
};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "srx-store-v27-{tag}-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn v26_migrates_to_v27_with_checks_triggers_and_cas_pins() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V27_USER_VERSION);
    assert_eq!(KERNEL_V27_TABLE_COUNT, KERNEL_V26_TABLE_COUNT + 3);
    assert_eq!(
        table_rewind_class("lora_adapters"),
        Some(TableRewindClass::NonRewindable)
    );
    assert_eq!(
        table_rewind_class("evolution_candidates"),
        Some(TableRewindClass::NonRewindable)
    );
    assert_eq!(
        table_rewind_class("search_value_budgets"),
        Some(TableRewindClass::Rewindable)
    );

    let dir = temp_dir("migrate");
    let db = dir.join("srx-kernel.db");
    {
        let conn = Connection::open(&db)?;
        conn.execute_batch(&format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\nPRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;\n{}\n{}\n{}\n{}\n{}\nPRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;\n{}\n{}\n{}\nPRAGMA user_version = {KERNEL_V26_USER_VERSION};",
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
            srx_store::KERNEL_V25_DDL,
            srx_store::KERNEL_V26_DDL,
        ))?;
    }

    let store = KernelStore::open_at(&db, 1_000)?;
    assert_eq!(store.user_version()?, KERNEL_V27_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V27_TABLE_COUNT);
    let now = 1_766_318_400_000_000_000i64;

    // SQL CHECK constraints enforce VRAM >= 64 GiB and search_cap <= single_shot * 2.
    {
        let raw = Connection::open(&db)?;
        let bad_vram = raw.execute(
            "INSERT INTO lora_adapters (
                adapter_id, workspace_id, base_model_sha256, weights_blake3,
                training_manifest_blake3, declassification_receipt_blake3,
                min_host_vram_gib, canary_pass, eval_pass3_delta_bp, state, created_ns
             ) VALUES (X'01010101010101010101010101010101', X'02020202020202020202020202020202',
                       zeroblob(32), zeroblob(32), zeroblob(32), NULL, 16, 0, 0, 'Queued', 1000)",
            [],
        );
        assert!(bad_vram.is_err());
        let bad_budget = raw.execute(
            "INSERT INTO search_value_budgets (
                budget_id, run_id, single_shot_cap_micro_usd, search_cap_micro_usd,
                spent_micro_usd, created_ns
             ) VALUES (X'03030303030303030303030303030303', X'04040404040404040404040404040404',
                       100, 201, 0, 1000)",
            [],
        );
        assert!(bad_budget.is_err());
    }

    // LoRA adapter CRUD + promote + cas_pins.
    let adapter = LoraAdapterRecordV1 {
        adapter_id: [0xA1; 16],
        workspace_id: [0xB1; 16],
        base_model_sha256: [0x11; 32],
        weights_blake3: [0x22; 32],
        training_manifest_blake3: [0x33; 32],
        declassification_receipt_blake3: None,
        min_host_vram_gib: 64,
        canary_pass: false,
        eval_pass3_delta_bp: 0,
        state: LoraAdapterState::EvalPassed,
        created_ns: now,
    };
    store.insert_lora_adapter(&adapter)?;
    assert_eq!(
        store
            .list_cas_pins_by_owner(CAS_OWNER_LORA_ADAPTER, Uuid::from_bytes([0xA1; 16]))?
            .len(),
        2
    );
    let promoted = store.promote_lora_adapter([0xA1; 16], [0x44; 32], 550, now + 10)?;
    assert_eq!(promoted.state, LoraAdapterState::Promoted);
    assert_eq!(
        store
            .list_cas_pins_by_owner(CAS_OWNER_LORA_ADAPTER, Uuid::from_bytes([0xA1; 16]))?
            .len(),
        3
    );

    // Evolution candidate CRUD + cas_pins.
    let cand = EvolutionCandidateV1 {
        candidate_id: [0xC1; 16],
        workspace_id: [0xB1; 16],
        cedar_non_widening_proof_blake3: [0x55; 32],
        source_min_trust_rank: 4,
        zone01_hash_sha256: [0x66; 32],
        eval_pass3_bp: 8200,
        usd_per_outcome_micro: 10_000,
        state: EvolutionCandidateState::Verified,
        created_ns: now,
    };
    store.upsert_evolution_candidate(&cand)?;
    assert_eq!(
        store
            .list_cas_pins_by_owner(CAS_OWNER_EVOLUTION_CANDIDATE, Uuid::from_bytes([0xC1; 16]))?
            .len(),
        1
    );
    assert_eq!(
        store.promote_evolution_candidate([0xC1; 16])?.state,
        EvolutionCandidateState::Promoted
    );

    // Search value budget spend guard.
    let budget = SearchValueBudgetV1 {
        budget_id: [0xD1; 16],
        run_id: [0xE1; 16],
        single_shot_cap_micro_usd: 100,
        search_cap_micro_usd: 200,
        spent_micro_usd: 0,
        created_ns: now,
    };
    store.insert_search_value_budget(&budget)?;
    assert_eq!(store.record_search_value_spend([0xD1; 16], 150)?, 150);
    assert!(store.record_search_value_spend([0xD1; 16], 60).is_err());

    // Monotonic freeze trigger on 'evolution:global'.
    let epoch = store.set_evolution_scope_frozen(true, now + 20)?;
    assert!(epoch >= 1);
    assert!(store.is_evolution_scope_frozen()?);
    assert_eq!(
        store.get_lora_adapter([0xA1; 16])?.map(|r| r.state),
        Some(LoraAdapterState::Frozen)
    );
    assert_eq!(
        store.get_evolution_candidate([0xC1; 16])?.map(|r| r.state),
        Some(EvolutionCandidateState::Frozen)
    );
    {
        let raw = Connection::open(&db)?;
        let regress = raw.execute(
            "UPDATE org_policy_state SET freeze_epoch = 0 WHERE org_scope = ?1",
            rusqlite::params![EVOLUTION_ORG_SCOPE],
        );
        assert!(regress.is_err());
    }

    // Frozen v1 srx-audit.db accepts "srx_evolution_v1".
    let audit_db = dir.join("srx-audit.db");
    let audit = AuditStore::open(&audit_db, BreakerConfig::default())?;
    let ext = EvolutionExtV1 {
        schema_ver: EVOLUTION_EXT_SCHEMA_VER,
        action: "freeze_scope".to_owned(),
        adapter_id_hex: Some("a1".repeat(16)),
        candidate_id_hex: None,
        digest_blake3: Some("44".repeat(32)),
        state: Some("Frozen".to_owned()),
        freeze_epoch: Some(epoch),
        reason: Some("Stop-loss tripped".to_owned()),
    };
    let payload_jcs = ext.merge_into_ext_jcs("{}")?;
    let mut entry = AuditOutboxEntry {
        outbox_seq: srx_kernel::OutboxSeq(0),
        event_id: Uuid::now_v7(),
        category: AuditCategory::PolicyDecision,
        actor: "operator".to_owned(),
        payload_jcs,
        created_ns: now,
    };
    entry.outbox_seq = store.enqueue_audit_outbox(&entry)?;
    audit.append_idempotent(&entry)?;

    let aconn = Connection::open_with_flags(&audit_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = aconn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 1);
    drop(aconn);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
