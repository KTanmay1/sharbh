#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Single-writer SQLite WAL storage adapters for `srx-kernel.db` and `srx-audit.db`.

mod audit_db;
mod checkers;
pub mod collab;
mod ddl;
mod envelopes;
mod evolution;
mod identity_db;
mod kernel_db;
mod outbox;
pub mod partitions;
mod roam;
mod seal;
mod spaces_db;
mod speculate;
mod turn_checkpoints;

pub use audit_db::{
    AUDIT_EXPORT_SCHEMA_VERSION, AuditExportQuery, AuditExportReport, AuditExportRow, AuditStore,
    AuditTable, AuditTableSummary, MAX_AUDIT_EXPORT_ROWS, MAX_AUDIT_EXT_JCS_BYTES,
    MAX_AUDIT_PAYLOAD_BYTES, MAX_RECENT_AUDIT_EVENTS, MAX_VERIFY_RECEIPT_POINTER_EXT_BYTES,
    VerifyReceiptCasPointer, format_verify_receipt_pointer_ext_jcs,
};
pub use checkers::{CAS_OWNER_CHECKER_LIB, checker_cas_owner_id};
pub use collab::{
    BlobManifestFileRow, CollabDb, KernelOfflineSyncReplay, MAX_COLLAB_SNAPSHOT_BYTES,
};
pub use ddl::{
    AUDIT_V1_DDL, DbCustodyLock, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V1_USER_VERSION,
    KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V2_TABLE_COUNT,
    KERNEL_V2_USER_VERSION, KERNEL_V3_DDL, KERNEL_V3_TABLE_COUNT, KERNEL_V3_USER_VERSION,
    KERNEL_V4_DDL, KERNEL_V4_TABLE_COUNT, KERNEL_V4_USER_VERSION, KERNEL_V5_DDL,
    KERNEL_V5_TABLE_COUNT, KERNEL_V5_USER_VERSION, KERNEL_V6_DDL, KERNEL_V6_TABLE_COUNT,
    KERNEL_V6_USER_VERSION, KERNEL_V7_DDL, KERNEL_V7_TABLE_COUNT, KERNEL_V7_USER_VERSION,
    KERNEL_V8_DDL, KERNEL_V8_TABLE_COUNT, KERNEL_V8_USER_VERSION, KERNEL_V9_DDL,
    KERNEL_V9_TABLE_COUNT, KERNEL_V9_USER_VERSION, KERNEL_V10_DDL, KERNEL_V10_TABLE_COUNT,
    KERNEL_V10_USER_VERSION, KERNEL_V11_DDL, KERNEL_V11_TABLE_COUNT, KERNEL_V11_USER_VERSION,
    KERNEL_V12_DDL, KERNEL_V12_TABLE_COUNT, KERNEL_V12_USER_VERSION, KERNEL_V13_DDL,
    KERNEL_V13_TABLE_COUNT, KERNEL_V13_USER_VERSION, KERNEL_V14_DDL, KERNEL_V14_TABLE_COUNT,
    KERNEL_V14_USER_VERSION, KERNEL_V15_DDL, KERNEL_V15_TABLE_COUNT, KERNEL_V15_USER_VERSION,
    KERNEL_V16_DDL, KERNEL_V16_TABLE_COUNT, KERNEL_V16_USER_VERSION, KERNEL_V17_DDL,
    KERNEL_V17_TABLE_COUNT, KERNEL_V17_USER_VERSION, KERNEL_V18_DDL, KERNEL_V18_TABLE_COUNT,
    KERNEL_V18_USER_VERSION, KERNEL_V19_DDL, KERNEL_V19_TABLE_COUNT, KERNEL_V19_USER_VERSION,
    KERNEL_V20_DDL, KERNEL_V20_TABLE_COUNT, KERNEL_V20_USER_VERSION, KERNEL_V21_DDL,
    KERNEL_V21_TABLE_COUNT, KERNEL_V21_USER_VERSION, KERNEL_V22_DDL, KERNEL_V22_TABLE_COUNT,
    KERNEL_V22_USER_VERSION, KERNEL_V23_DDL, KERNEL_V23_TABLE_COUNT, KERNEL_V23_USER_VERSION,
    KERNEL_V24_DDL, KERNEL_V24_TABLE_COUNT, KERNEL_V24_USER_VERSION, KERNEL_V25_DDL,
    KERNEL_V25_TABLE_COUNT, KERNEL_V25_USER_VERSION, KERNEL_V26_DDL, KERNEL_V26_TABLE_COUNT,
    KERNEL_V26_USER_VERSION, KERNEL_V27_DDL, KERNEL_V27_TABLE_COUNT, KERNEL_V27_USER_VERSION,
    open_db_nofollow, prepare_db_and_sidecars_0600, store_custody_fence_contention_total,
    verify_sidecars_0600_lstat,
};
pub use envelopes::{CAS_OWNER_DELEGATED_ENVELOPE, envelope_cas_owner_id};
pub use evolution::{CAS_OWNER_EVOLUTION_CANDIDATE, CAS_OWNER_LORA_ADAPTER};
pub use identity_db::{
    FederatedBindingRow, IDENTITY_V1_DDL, IDENTITY_V1_USER_VERSION, IDENTITY_V2_DDL,
    IDENTITY_V2_USER_VERSION, IDENTITY_V3_DDL, IDENTITY_V3_USER_VERSION, IdentityRootRow,
    IdentityStore, VaultDekWrapRow, VaultEpochRow, VaultPurgeTombstoneRow,
    resolve_profile_state_dir, validate_profile_slug,
};
pub use kernel_db::{
    ASSURANCE_EVIDENCE_CAS_OWNER_KIND, AutoclearStateSnapshot, BestEffortAcknowledgment,
    BotMemoryIndexRecord, BotTriggerRecord, CAS_OWNER_RUNTIME_TWIN, CONTRACT_BATCH_CAS_OWNER_KIND,
    CacheLedgerRecord, CloudLeaseRecord, CohortSoakRow, ConsumedReceiptRecord,
    ContractBatchRepoRow, ContractBatchRow, DebugHypothesisRecord, DebugProbeRecord,
    DiffAnnotationRow, EVAL_RUN_CAS_OWNER_KIND, EvalRunRow, FileEditIntentRecord,
    GRANT_REVOCATION_EPOCH_META_KEY, GrantReserveOutcome, HYPERPLAN_CAS_PIN_TTL_NS,
    HavoSummaryRows, HubTapSyncReport, ImportedTranscriptManifestRecord, IncidentReproducerInsert,
    IncidentReproducerRow, KernelSchemaState, KernelStore, LlmAccountQuotaRow, LlmAccountRefRow,
    LlmPoolHydrationRow, LocalAutomationExplain, LocalAutomationRecord, LocalUsageEventRecord,
    LocalUsageTotals, MAX_MEMORY_FACT_BYTES, MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES,
    MAX_TASTE_ENTRY_BYTES, MIGRATION_BACKUP_HOLD_NS, MemoryFactRecord, OrgPolicyStateRow,
    PTC_CHECKPOINT_CAS_OWNER_KIND, PTC_PREIMAGE_CAS_OWNER_KIND, PairedDeviceRow,
    PlanExecLinkRecord, PluginHealthRecord, PluginInstalledRecord, PluginReconcileReport,
    PluginRepoApprovalRecord, PluginRevocationRecord, PluginTapRecord, PtcCheckpointRow,
    QuarantineImportRecord, REPRO_BUNDLE_CAS_OWNER_KIND, REVIEW_UNIT_CAS_OWNER_KIND,
    REVIEW_UNIT_PROOF_CAS_OWNER_KIND, ResourceGrantRow, ReviewUnitProofRow,
    SECURITY_ROLLBACK_JOURNAL_FILENAME, SECURITY_ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
    SHADOW_CORPUS_CAS_OWNER_KIND, STAGING_ORPHAN_TTL_NS, ScheduledGrantRow, SecurityRowsSnapshot,
    SessionInboxRow, SessionNodeRow, SessionRow, ThreadPinRow, UnifiedLoopRunRecord,
    WakeupExplainSnapshot, WakeupRuleRecord, WakeupSkipUpdate, WorktreeLeaseRow,
    WorktreeReapReport, clear_security_rollback_journal, format_taste_markdown_entry,
    is_fixed_utc_offset_tz, kernel_schema_state, migration_backup_path, migration_backup_path_for,
    read_security_rollback_journal, replay_pending_security_rollback_journal,
    rollback_kernel_db_with_security_replay, security_rollback_journal_path,
    write_security_rollback_journal,
};
pub use outbox::{MAX_OUTBOX_DRAIN_BATCH, SqliteOutboxRelay};
pub use partitions::{
    KERNEL_TABLE_PARTITIONS, TableRewindClass, table_rewind_class, tables_in_class,
};
pub use seal::{CheckpointKey, CheckpointKeyStore, open_checkpoint_bytes, seal_checkpoint_bytes};
pub use spaces_db::{SPACES_V1_DDL, SPACES_V1_USER_VERSION, SpacesStore};
pub use speculate::{CAS_OWNER_SPECULATE_DRAFT, SpeculativePrebuildRow};
pub use srx_kernel::{
    AuditCategory, BOOTSTRAP_EXT_KEY, BOOTSTRAP_EXT_SCHEMA_VER, BOOTSTRAP_ORG_SCOPE,
    BootstrapExtV1, BreakerConfig, CHECKER_LIB_EXT_JCS_KEY, CHECKER_LIB_EXT_SCHEMA_VER,
    CheckerLibExtV1, ENVELOPE_EXT_JCS_KEY, ENVELOPE_EXT_SCHEMA_VER, EVOLUTION_EXT_JCS_KEY,
    EVOLUTION_EXT_SCHEMA_VER, EnvelopeExtV1, EvolutionExtV1, MAX_CHECKER_LIB_EXT_JCS_BYTES,
    MAX_ENVELOPE_EXT_JCS_BYTES, MAX_EVOLUTION_EXT_JCS_BYTES, OutboxRelay, SPECULATE_EXT_KEY,
    SPECULATE_EXT_SCHEMA_VER, SPECULATE_ORG_SCOPE, SpeculateExtV1, SyncQueueEnqueueOutcome,
    SyncQueueEntry, SyncQueueState, SyncQueueStore,
};
pub use srx_proto::{
    ComputeReceiptDto as ComputeReceiptRow, RouteDecisionDto as RouteDecisionEvent,
};
pub use turn_checkpoints::{
    LoadedTurn, MAX_TURN_CHECKPOINT_BYTES, MAX_TURN_CHECKPOINT_ROWS, TURN_CHECKPOINT_DDL,
    TurnCheckpointStore, TurnFileChange, TurnSummary,
};
