//! Typed rewind-partition registry for all `srx-kernel.db` tables (`KERNEL_V26_TABLE_COUNT = 102`).
//!
//! `srx-audit.db` stays frozen at `user_version = 1` (`7` tables, `14` triggers) and is outside
//! this registry. Classifications follow `specs/kernel.md` §3.6, §6.1, §6.6, `ADR-0015`,
//! `ADR-0017`, `ADR-0030`, `SEAM-03`, and `KRN-FF-08`.

/// Partition behavior for one `srx-kernel.db` table during `HolisticCheckpoint` restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableRewindClass {
    /// Restored to snapshot state when a `HolisticCheckpoint` reverts.
    Rewindable,
    /// Preserved intact across `HolisticCheckpoint` reverts (audit/control-plane/trust/ledgers).
    NonRewindable,
    /// Reconciled against restored `HEAD` or merged by high-watermark after snapshot swap.
    WatermarkMerge,
}

/// Complete sorted registry of all `102` live `srx-kernel.db` tables at `KERNEL_V26`.
pub const KERNEL_TABLE_PARTITIONS: &[(&str, TableRewindClass)] = &[
    ("a2a_contract_negotiations", TableRewindClass::Rewindable),
    ("activity_events", TableRewindClass::NonRewindable),
    ("ai_blame_spans", TableRewindClass::Rewindable),
    ("approval_nonces", TableRewindClass::NonRewindable),
    ("audit_outbox", TableRewindClass::NonRewindable),
    (
        "best_effort_acknowledgments",
        TableRewindClass::NonRewindable,
    ),
    ("bot_memory_index", TableRewindClass::Rewindable),
    ("bot_triggers", TableRewindClass::Rewindable),
    ("cache_ledger", TableRewindClass::Rewindable),
    ("cas_pins", TableRewindClass::WatermarkMerge),
    ("checker_library_stats", TableRewindClass::NonRewindable),
    ("cloud_leases", TableRewindClass::Rewindable),
    ("consumed_receipts", TableRewindClass::NonRewindable),
    ("contract_batch_repos", TableRewindClass::Rewindable),
    ("contract_batches", TableRewindClass::Rewindable),
    ("dag_edges", TableRewindClass::Rewindable),
    ("dag_nodes", TableRewindClass::Rewindable),
    ("debug_hypotheses", TableRewindClass::Rewindable),
    ("debug_probes", TableRewindClass::Rewindable),
    ("decision_gates", TableRewindClass::Rewindable),
    ("delegated_envelopes", TableRewindClass::NonRewindable),
    ("diff_annotations", TableRewindClass::Rewindable),
    ("eval_runs", TableRewindClass::Rewindable),
    ("evolution_candidates", TableRewindClass::NonRewindable),
    ("file_edit_intents", TableRewindClass::Rewindable),
    ("file_turn_checkpoints", TableRewindClass::Rewindable),
    ("ghost_commits", TableRewindClass::NonRewindable),
    ("havo_attention_rollups", TableRewindClass::NonRewindable),
    ("holistic_checkpoints", TableRewindClass::NonRewindable),
    ("idempotency_keys", TableRewindClass::Rewindable),
    (
        "imported_transcript_manifests",
        TableRewindClass::Rewindable,
    ),
    ("inbox_events", TableRewindClass::Rewindable),
    ("incident_reproducers", TableRewindClass::Rewindable),
    ("instruction_blob", TableRewindClass::Rewindable),
    ("instruction_state", TableRewindClass::Rewindable),
    ("llm_account_quota_state", TableRewindClass::NonRewindable),
    ("llm_accounts", TableRewindClass::NonRewindable),
    ("llm_prefix_pins", TableRewindClass::Rewindable),
    ("local_automations", TableRewindClass::WatermarkMerge),
    ("local_usage_events", TableRewindClass::NonRewindable),
    ("lora_adapters", TableRewindClass::NonRewindable),
    ("memory_facts", TableRewindClass::Rewindable),
    ("mesh_peer_trust", TableRewindClass::NonRewindable),
    ("multi_repo_projects", TableRewindClass::NonRewindable),
    ("orchestration_runs", TableRewindClass::Rewindable),
    ("org_policy_state", TableRewindClass::NonRewindable),
    ("paired_devices", TableRewindClass::NonRewindable),
    ("pairing_nonces", TableRewindClass::NonRewindable),
    ("plan_exec_links", TableRewindClass::NonRewindable),
    ("plugin_health", TableRewindClass::WatermarkMerge),
    ("plugin_repo_approvals", TableRewindClass::WatermarkMerge),
    ("plugin_revocations", TableRewindClass::NonRewindable),
    ("plugin_taps", TableRewindClass::NonRewindable),
    ("plugins_installed", TableRewindClass::WatermarkMerge),
    ("pre_compress_snapshots", TableRewindClass::Rewindable),
    ("project_groups", TableRewindClass::NonRewindable),
    ("ptc_checkpoints", TableRewindClass::Rewindable),
    ("quarantine_imports", TableRewindClass::NonRewindable),
    ("ratification_proposals", TableRewindClass::Rewindable),
    ("refinery_queue", TableRewindClass::Rewindable),
    ("replay_turns_v2", TableRewindClass::Rewindable),
    ("resource_grants", TableRewindClass::Rewindable),
    ("review_dismissed_feedback", TableRewindClass::Rewindable),
    ("review_unit_proofs", TableRewindClass::Rewindable),
    ("review_units", TableRewindClass::Rewindable),
    ("roam_canvas_ops", TableRewindClass::Rewindable),
    ("roam_inbox_requests", TableRewindClass::Rewindable),
    ("roam_invites", TableRewindClass::Rewindable),
    ("roam_message_search", TableRewindClass::Rewindable),
    ("roam_onboarding_state", TableRewindClass::Rewindable),
    ("roam_place_roles", TableRewindClass::Rewindable),
    ("roam_places", TableRewindClass::Rewindable),
    ("roam_read_marks", TableRewindClass::Rewindable),
    ("roam_things", TableRewindClass::Rewindable),
    ("rolling_clean_window", TableRewindClass::Rewindable),
    ("rule_rejection_counts", TableRewindClass::Rewindable),
    ("run_mailbox", TableRewindClass::Rewindable),
    (
        "scheduled_grant_daily_spend",
        TableRewindClass::NonRewindable,
    ),
    ("scheduled_grants", TableRewindClass::NonRewindable),
    ("schema_meta", TableRewindClass::NonRewindable),
    ("search_value_budgets", TableRewindClass::Rewindable),
    ("semantic_conflict_snapshots", TableRewindClass::Rewindable),
    ("session_inbox", TableRewindClass::Rewindable),
    ("session_nodes", TableRewindClass::Rewindable),
    ("sessions", TableRewindClass::Rewindable),
    ("shadow_outbox", TableRewindClass::Rewindable),
    ("speculative_prebuilds", TableRewindClass::Rewindable),
    ("spend_reservations", TableRewindClass::NonRewindable),
    ("symbol_edit_leases", TableRewindClass::Rewindable),
    ("sync_queue", TableRewindClass::NonRewindable),
    ("task_leases", TableRewindClass::Rewindable),
    ("taste_diff_events", TableRewindClass::Rewindable),
    ("taste_event_dedup", TableRewindClass::NonRewindable),
    ("taste_priors", TableRewindClass::NonRewindable),
    ("thread_pins", TableRewindClass::NonRewindable),
    ("tool_exec_journal", TableRewindClass::Rewindable),
    ("unified_loop_runs", TableRewindClass::Rewindable),
    ("wakeup_rules", TableRewindClass::WatermarkMerge),
    ("wakeup_windows", TableRewindClass::NonRewindable),
    ("worker_health", TableRewindClass::Rewindable),
    ("workspace_env_refs", TableRewindClass::NonRewindable),
    ("workspace_threads", TableRewindClass::NonRewindable),
    ("worktree_leases", TableRewindClass::Rewindable),
    ("worktree_ops", TableRewindClass::Rewindable),
    ("worktree_ports", TableRewindClass::Rewindable),
];

/// Returns the [`TableRewindClass`] for `table_name`, or `None` if unknown.
pub fn table_rewind_class(table_name: &str) -> Option<TableRewindClass> {
    KERNEL_TABLE_PARTITIONS
        .binary_search_by_key(&table_name, |(name, _)| *name)
        .ok()
        .map(|idx| KERNEL_TABLE_PARTITIONS[idx].1)
}

/// Iterates over all table names assigned to `class` in ascending order.
pub fn tables_in_class(class: TableRewindClass) -> impl Iterator<Item = &'static str> {
    KERNEL_TABLE_PARTITIONS
        .iter()
        .filter_map(move |(name, c)| (*c == class).then_some(*name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ddl::{
        KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL,
        KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL,
        KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL,
        KERNEL_V15_DDL, KERNEL_V16_DDL, KERNEL_V17_DDL, KERNEL_V18_DDL, KERNEL_V19_DDL,
        KERNEL_V20_DDL, KERNEL_V21_DDL, KERNEL_V22_DDL, KERNEL_V23_DDL, KERNEL_V24_DDL,
        KERNEL_V25_DDL, KERNEL_V26_DDL, KERNEL_V27_DDL, KERNEL_V27_TABLE_COUNT,
    };
    use rusqlite::Connection;
    use std::collections::BTreeSet;

    #[test]
    fn registry_is_sorted_unique_and_matches_live_sqlite_master() {
        let mut seen = BTreeSet::new();
        let mut prev: Option<&str> = None;
        for (name, _) in KERNEL_TABLE_PARTITIONS {
            if let Some(p) = prev {
                assert!(p < *name, "registry not strictly sorted: {p} >= {name}");
            }
            assert!(seen.insert(*name), "duplicate table in registry: {name}");
            prev = Some(*name);
        }

        let conn = Connection::open_in_memory().unwrap_or_else(|e| panic!("open mem: {e}"));
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n\
             {KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n\
             {KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n\
             {KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n\
             {KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V17_DDL}\n\
             PRAGMA foreign_keys = ON;\n{KERNEL_V18_DDL}\n{KERNEL_V19_DDL}\n{KERNEL_V20_DDL}\n{KERNEL_V21_DDL}\n{KERNEL_V22_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V23_DDL}\nPRAGMA foreign_keys = ON;\n{KERNEL_V24_DDL}\n{KERNEL_V25_DDL}\n{KERNEL_V26_DDL}\n{KERNEL_V27_DDL}"
        ))
        .unwrap_or_else(|e| panic!("apply ddl: {e}"));

        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap_or_else(|e| panic!("prepare: {e}"));
        let live: BTreeSet<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap_or_else(|e| panic!("query: {e}"))
            .map(|r| r.unwrap_or_else(|e| panic!("row: {e}")))
            .collect();

        assert_eq!(live.len(), KERNEL_V27_TABLE_COUNT);
        let expected: BTreeSet<String> = seen.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(expected, live);
    }

    #[test]
    fn canonical_non_rewindable_and_watermark_tables_are_pinned() {
        for name in [
            "audit_outbox",
            "best_effort_acknowledgments",
            "checker_library_stats",
            "delegated_envelopes",
            "scheduled_grant_daily_spend",
            "scheduled_grants",
            "workspace_threads",
            "thread_pins",
            "sync_queue",
            "paired_devices",
            "pairing_nonces",
            "approval_nonces",
            "project_groups",
            "multi_repo_projects",
            "workspace_env_refs",
            "activity_events",
            "plan_exec_links",
            "plugin_revocations",
            "plugin_taps",
            "consumed_receipts",
            "quarantine_imports",
            "org_policy_state",
            "spend_reservations",
            "llm_account_quota_state",
            "llm_accounts",
            "schema_meta",
        ] {
            assert_eq!(
                table_rewind_class(name),
                Some(TableRewindClass::NonRewindable),
                "{name} must be NonRewindable"
            );
        }
        for name in [
            "plugins_installed",
            "plugin_repo_approvals",
            "plugin_health",
            "local_automations",
            "cas_pins",
        ] {
            assert_eq!(
                table_rewind_class(name),
                Some(TableRewindClass::WatermarkMerge),
                "{name} must be WatermarkMerge"
            );
        }
        assert_eq!(
            table_rewind_class("incident_reproducers"),
            Some(TableRewindClass::Rewindable)
        );
        assert_eq!(
            table_rewind_class("speculative_prebuilds"),
            Some(TableRewindClass::Rewindable)
        );
        assert_eq!(
            table_rewind_class("symbol_edit_leases"),
            Some(TableRewindClass::Rewindable)
        );
        assert_eq!(
            table_rewind_class("ratification_proposals"),
            Some(TableRewindClass::Rewindable)
        );
        assert_eq!(
            table_rewind_class("a2a_contract_negotiations"),
            Some(TableRewindClass::Rewindable)
        );
        assert_eq!(table_rewind_class("does_not_exist"), None);
        assert_eq!(
            tables_in_class(TableRewindClass::NonRewindable).count()
                + tables_in_class(TableRewindClass::WatermarkMerge).count()
                + tables_in_class(TableRewindClass::Rewindable).count(),
            KERNEL_TABLE_PARTITIONS.len()
        );
    }
}
