//! Single-writer `speculative_prebuilds` ledger and `cas_pins` management (`RFC-H1B`).

use crate::audit_db::require_clean_text;
use crate::kernel_db::{KernelStore, audit_category_name};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use srx_kernel::{AuditCategory, KernelError, SPECULATE_ORG_SCOPE, SpeculateExtV1};
use srx_proto::{MAX_SPECULATE_DRAFT_LIST, SpeculateDraftRecordV1, SpeculateDraftState};
use uuid::Uuid;

/// `cas_pins.owner_kind` tag for speculative draft evidence bundles (`RFC-H1B`).
pub const CAS_OWNER_SPECULATE_DRAFT: &str = "speculate_draft";

/// Persisted `speculative_prebuilds` row (`KERNEL_V24_DDL`, `RFC-H1B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeculativePrebuildRow {
    pub draft_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub plan_item_id: String,
    pub plan_digest_blake3: [u8; 32],
    pub base_head_oid: Vec<u8>,
    pub worktree_lease_id: Option<[u8; 16]>,
    pub ghost_commit_oid: Option<Vec<u8>>,
    pub state: SpeculateDraftState,
    pub evidence_cas_blake3: Option<[u8; 32]>,
    pub cloud_spend_micro_usd: u64,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub evicted_reason: Option<String>,
}

impl SpeculativePrebuildRow {
    /// Converts this storage row to its wire DTO representation.
    pub fn to_wire(&self) -> SpeculateDraftRecordV1 {
        SpeculateDraftRecordV1 {
            draft_id: self.draft_id,
            workspace_id: self.workspace_id,
            plan_item_id: self.plan_item_id.clone(),
            plan_digest_blake3: self.plan_digest_blake3,
            base_head_oid: self.base_head_oid.clone(),
            worktree_lease_id: self.worktree_lease_id,
            ghost_commit_oid: self.ghost_commit_oid.clone(),
            state: self.state,
            evidence_cas_blake3: self.evidence_cas_blake3,
            cloud_spend_micro_usd: self.cloud_spend_micro_usd,
            created_ns: self.created_ns,
            expires_ns: self.expires_ns,
            evicted_reason: self.evicted_reason.clone(),
        }
    }
}

fn opt_blob_16(raw: Option<Vec<u8>>, col: &str) -> Result<Option<[u8; 16]>, rusqlite::Error> {
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let arr: [u8; 16] = bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!("{col} must be 16 bytes").into(),
        )
    })?;
    Ok(Some(arr))
}

fn opt_blob_32(raw: Option<Vec<u8>>, col: &str) -> Result<Option<[u8; 32]>, rusqlite::Error> {
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!("{col} must be 32 bytes").into(),
        )
    })?;
    Ok(Some(arr))
}

fn row_from_sql(row: &rusqlite::Row<'_>) -> Result<SpeculativePrebuildRow, rusqlite::Error> {
    let draft_id: [u8; 16] = row.get::<_, Vec<u8>>(0)?.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            "draft_id must be 16 bytes".into(),
        )
    })?;
    let workspace_id: [u8; 16] = row.get::<_, Vec<u8>>(1)?.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            "workspace_id must be 16 bytes".into(),
        )
    })?;
    let plan_item_id: String = row.get(2)?;
    let plan_digest_blake3: [u8; 32] = row.get::<_, Vec<u8>>(3)?.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Blob,
            "plan_digest_blake3 must be 32 bytes".into(),
        )
    })?;
    let base_head_oid: Vec<u8> = row.get(4)?;
    let worktree_lease_id = opt_blob_16(row.get(5)?, "worktree_lease_id")?;
    let ghost_commit_oid: Option<Vec<u8>> = row.get(6)?;
    let state_str: String = row.get(7)?;
    let state = SpeculateDraftState::parse(&state_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Text,
            e.to_string().into(),
        )
    })?;
    let evidence_cas_blake3 = opt_blob_32(row.get(8)?, "evidence_cas_blake3")?;
    let cloud_spend_i64: i64 = row.get(9)?;
    let cloud_spend_micro_usd = u64::try_from(cloud_spend_i64).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Integer,
            "cloud_spend_micro_usd must be non-negative".into(),
        )
    })?;
    Ok(SpeculativePrebuildRow {
        draft_id,
        workspace_id,
        plan_item_id,
        plan_digest_blake3,
        base_head_oid,
        worktree_lease_id,
        ghost_commit_oid,
        state,
        evidence_cas_blake3,
        cloud_spend_micro_usd,
        created_ns: row.get(10)?,
        expires_ns: row.get(11)?,
        evicted_reason: row.get(12)?,
    })
}

fn validate_oid(raw: &[u8], label: &str) -> Result<(), KernelError> {
    if raw.len() != 20 && raw.len() != 32 {
        return Err(KernelError::Storage(format!(
            "{label} must be 20 or 32 bytes"
        )));
    }
    Ok(())
}

impl KernelStore {
    /// Inserts one `speculative_prebuilds` row and pins `evidence_cas_blake3` in `cas_pins`.
    pub fn insert_speculative_prebuild(
        &self,
        row: &SpeculativePrebuildRow,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        require_clean_text("plan_item_id", &row.plan_item_id)?;
        if row.plan_item_id.is_empty() || row.plan_item_id.len() > 128 {
            return Err(KernelError::Storage(
                "plan_item_id must be 1..=128 bytes".to_owned(),
            ));
        }
        validate_oid(&row.base_head_oid, "base_head_oid")?;
        if let Some(oid) = row.ghost_commit_oid.as_deref() {
            validate_oid(oid, "ghost_commit_oid")?;
        }
        if let Some(reason) = row.evicted_reason.as_deref() {
            require_clean_text("evicted_reason", reason)?;
            if reason.len() > 256 {
                return Err(KernelError::Storage(
                    "evicted_reason exceeds 256 bytes".to_owned(),
                ));
            }
        }
        if row.expires_ns <= row.created_ns {
            return Err(KernelError::Storage(
                "expires_ns must exceed created_ns".to_owned(),
            ));
        }
        let spend_i64 = i64::try_from(row.cloud_spend_micro_usd)
            .map_err(|_| KernelError::Storage("cloud_spend_micro_usd overflows i64".to_owned()))?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin speculate insert tx: {e}")))?;
        tx.execute(
            "INSERT INTO speculative_prebuilds (
                draft_id, workspace_id, plan_item_id, plan_digest_blake3, base_head_oid,
                worktree_lease_id, ghost_commit_oid, state, evidence_cas_blake3,
                cloud_spend_micro_usd, created_ns, expires_ns, evicted_reason
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                row.draft_id.as_slice(),
                row.workspace_id.as_slice(),
                row.plan_item_id,
                row.plan_digest_blake3.as_slice(),
                row.base_head_oid.as_slice(),
                row.worktree_lease_id.as_ref().map(|b| b.as_slice()),
                row.ghost_commit_oid.as_deref(),
                row.state.as_str(),
                row.evidence_cas_blake3.as_ref().map(|b| b.as_slice()),
                spend_i64,
                row.created_ns,
                row.expires_ns,
                row.evicted_reason.as_deref(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert speculative_prebuilds: {e}")))?;
        if let Some(digest) = row.evidence_cas_blake3 {
            tx.execute(
                "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    digest.as_slice(),
                    CAS_OWNER_SPECULATE_DRAFT,
                    row.draft_id.as_slice(),
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin speculate cas digest: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit speculate insert tx: {e}")))?;
        Ok(())
    }

    /// Reads one `speculative_prebuilds` row by `draft_id`.
    pub fn get_speculative_prebuild(
        &self,
        draft_id: [u8; 16],
    ) -> Result<Option<SpeculativePrebuildRow>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT draft_id, workspace_id, plan_item_id, plan_digest_blake3, base_head_oid,
                    worktree_lease_id, ghost_commit_oid, state, evidence_cas_blake3,
                    cloud_spend_micro_usd, created_ns, expires_ns, evicted_reason
             FROM speculative_prebuilds WHERE draft_id = ?1",
            params![draft_id.as_slice()],
            row_from_sql,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get speculative_prebuilds: {e}")))
    }

    /// Lists bounded speculative drafts for a workspace ordered newest-first.
    pub fn list_speculative_prebuilds(
        &self,
        workspace_id: [u8; 16],
        state_filter: Option<SpeculateDraftState>,
        limit: usize,
    ) -> Result<Vec<SpeculativePrebuildRow>, KernelError> {
        let bounded = i64::try_from(limit.min(MAX_SPECULATE_DRAFT_LIST))
            .map_err(|_| KernelError::Storage("limit overflows i64".to_owned()))?;
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(st) = state_filter {
            let mut stmt = conn
                .prepare(
                    "SELECT draft_id, workspace_id, plan_item_id, plan_digest_blake3, base_head_oid,
                            worktree_lease_id, ghost_commit_oid, state, evidence_cas_blake3,
                            cloud_spend_micro_usd, created_ns, expires_ns, evicted_reason
                     FROM speculative_prebuilds
                     WHERE workspace_id = ?1 AND state = ?2
                     ORDER BY created_ns DESC, draft_id DESC
                     LIMIT ?3",
                )
                .map_err(|e| KernelError::Storage(format!("prepare list speculate: {e}")))?;
            let rows = stmt
                .query_map(
                    params![workspace_id.as_slice(), st.as_str(), bounded],
                    row_from_sql,
                )
                .map_err(|e| KernelError::Storage(format!("query list speculate: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| KernelError::Storage(format!("read speculate row: {e}")))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT draft_id, workspace_id, plan_item_id, plan_digest_blake3, base_head_oid,
                            worktree_lease_id, ghost_commit_oid, state, evidence_cas_blake3,
                            cloud_spend_micro_usd, created_ns, expires_ns, evicted_reason
                     FROM speculative_prebuilds
                     WHERE workspace_id = ?1
                     ORDER BY created_ns DESC, draft_id DESC
                     LIMIT ?2",
                )
                .map_err(|e| KernelError::Storage(format!("prepare list speculate: {e}")))?;
            let rows = stmt
                .query_map(params![workspace_id.as_slice(), bounded], row_from_sql)
                .map_err(|e| KernelError::Storage(format!("query list speculate: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| KernelError::Storage(format!("read speculate row: {e}")))?);
            }
        }
        Ok(out)
    }

    /// Transitions a draft state and updates `cas_pins` atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn transition_speculative_prebuild(
        &self,
        draft_id: [u8; 16],
        next_state: SpeculateDraftState,
        worktree_lease_id: Option<[u8; 16]>,
        ghost_commit_oid: Option<&[u8]>,
        evidence_cas_blake3: Option<[u8; 32]>,
        evicted_reason: Option<&str>,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if let Some(oid) = ghost_commit_oid {
            validate_oid(oid, "ghost_commit_oid")?;
        }
        if let Some(reason) = evicted_reason {
            require_clean_text("evicted_reason", reason)?;
            if reason.len() > 256 {
                return Err(KernelError::Storage(
                    "evicted_reason exceeds 256 bytes".to_owned(),
                ));
            }
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin speculate transition tx: {e}")))?;
        let changed = tx
            .execute(
                "UPDATE speculative_prebuilds
                 SET state = ?2,
                     worktree_lease_id = COALESCE(?3, worktree_lease_id),
                     ghost_commit_oid = COALESCE(?4, ghost_commit_oid),
                     evidence_cas_blake3 = COALESCE(?5, evidence_cas_blake3),
                     evicted_reason = COALESCE(?6, evicted_reason)
                 WHERE draft_id = ?1",
                params![
                    draft_id.as_slice(),
                    next_state.as_str(),
                    worktree_lease_id.as_ref().map(|b| b.as_slice()),
                    ghost_commit_oid,
                    evidence_cas_blake3.as_ref().map(|b| b.as_slice()),
                    evicted_reason,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update speculative_prebuilds: {e}")))?;
        if changed == 0 {
            tx.rollback()
                .map_err(|e| KernelError::Storage(format!("rollback speculate transition: {e}")))?;
            return Ok(false);
        }
        if matches!(
            next_state,
            SpeculateDraftState::Evicted
                | SpeculateDraftState::Opened
                | SpeculateDraftState::Failed
        ) {
            tx.execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![CAS_OWNER_SPECULATE_DRAFT, draft_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin speculate cas digest: {e}")))?;
        } else if let Some(digest) = evidence_cas_blake3 {
            tx.execute(
                "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    digest.as_slice(),
                    CAS_OWNER_SPECULATE_DRAFT,
                    draft_id.as_slice(),
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin speculate cas digest: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit speculate transition tx: {e}")))?;
        Ok(true)
    }

    /// Evicts active drafts whose `base_head_oid` no longer matches `current_head_oid`.
    pub fn evict_drifted_speculative_prebuilds(
        &self,
        workspace_id: [u8; 16],
        current_head_oid: &[u8],
        reason: &str,
    ) -> Result<Vec<[u8; 16]>, KernelError> {
        validate_oid(current_head_oid, "current_head_oid")?;
        require_clean_text("evicted_reason", reason)?;
        if reason.len() > 256 {
            return Err(KernelError::Storage(
                "evicted_reason exceeds 256 bytes".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin speculate evict tx: {e}")))?;
        let mut drifted: Vec<[u8; 16]> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT draft_id FROM speculative_prebuilds
                     WHERE workspace_id = ?1
                       AND state IN ('Queued','Building','Ready')
                       AND base_head_oid <> ?2",
                )
                .map_err(|e| KernelError::Storage(format!("prepare evict query: {e}")))?;
            let rows = stmt
                .query_map(params![workspace_id.as_slice(), current_head_oid], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .map_err(|e| KernelError::Storage(format!("query drifted drafts: {e}")))?;
            for r in rows {
                let raw = r.map_err(|e| KernelError::Storage(format!("read draft_id: {e}")))?;
                let id: [u8; 16] = raw
                    .try_into()
                    .map_err(|_| KernelError::Storage("draft_id must be 16 bytes".to_owned()))?;
                drifted.push(id);
            }
        }
        for id in &drifted {
            tx.execute(
                "UPDATE speculative_prebuilds
                 SET state = 'Evicted', evicted_reason = ?2
                 WHERE draft_id = ?1",
                params![id.as_slice(), reason],
            )
            .map_err(|e| KernelError::Storage(format!("evict speculative draft: {e}")))?;
            tx.execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![CAS_OWNER_SPECULATE_DRAFT, id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin evicted draft cas: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit speculate evict tx: {e}")))?;
        Ok(drifted)
    }

    /// Enqueues a `"srx_speculate_v1"` lifecycle audit entry into `audit_outbox`.
    pub fn enqueue_speculate_audit(
        &self,
        ext: &SpeculateExtV1,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        require_clean_text("actor", actor)?;
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin speculate audit tx: {e}")))?;
        let event_id = Uuid::now_v7();
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::PolicyDecision),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue srx_speculate_v1 audit_outbox: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit speculate audit tx: {e}")))?;
        Ok(())
    }

    /// Returns `true` when `org_policy_state` marks `'speculate:drafts'` frozen.
    pub fn is_speculate_drafts_frozen(&self) -> Result<bool, KernelError> {
        Ok(self
            .get_org_policy_state(SPECULATE_ORG_SCOPE)?
            .is_some_and(|row| row.freeze_active))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ddl::{
        KERNEL_SCHEMA_VERSION, KERNEL_V23_TABLE_COUNT, KERNEL_V23_USER_VERSION,
        KERNEL_V27_TABLE_COUNT, KERNEL_V27_USER_VERSION,
    };
    use crate::kernel_db::KernelStore;
    use srx_kernel::{AuditCategory, OutboxRelay, SPECULATE_EXT_SCHEMA_VER};
    use std::fs;
    use std::path::PathBuf;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Result<Self, std::io::Error> {
            let dir = std::env::temp_dir().join(format!("srx-speculate-{tag}-{}", Uuid::now_v7()));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn crud_cas_pins_head_drift_eviction_and_outbox_isolation() -> TestResult {
        assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V27_USER_VERSION);
        let dir = TempDir::new("crud")?;
        let store = KernelStore::open_at(&dir.0.join("srx-kernel.db"), 1_000)?;
        assert_eq!(store.user_version()?, KERNEL_V27_USER_VERSION);
        assert_eq!(store.table_count()?, KERNEL_V27_TABLE_COUNT);
        assert!(!store.is_speculate_drafts_frozen()?);

        let ws = [0x10; 16];
        let d1 = [0x01; 16];
        let d2 = [0x02; 16];
        let ev1 = [0xAA; 32];
        let row1 = SpeculativePrebuildRow {
            draft_id: d1,
            workspace_id: ws,
            plan_item_id: "plan-1".to_owned(),
            plan_digest_blake3: [0x22; 32],
            base_head_oid: vec![0x0A; 20],
            worktree_lease_id: None,
            ghost_commit_oid: None,
            state: SpeculateDraftState::Queued,
            evidence_cas_blake3: Some(ev1),
            cloud_spend_micro_usd: 0,
            created_ns: 1_000,
            expires_ns: 9_000,
            evicted_reason: None,
        };
        store.insert_speculative_prebuild(&row1, 1_000)?;
        let pin_count: i64 = store.lock()?.query_row(
            "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            params![CAS_OWNER_SPECULATE_DRAFT, d1.as_slice()],
            |r| r.get(0),
        )?;
        assert_eq!(pin_count, 1);

        let row2 = SpeculativePrebuildRow {
            draft_id: d2,
            base_head_oid: vec![0x0B; 20],
            evidence_cas_blake3: None,
            created_ns: 2_000,
            ..row1.clone()
        };
        store.insert_speculative_prebuild(&row2, 2_000)?;
        assert!(store.transition_speculative_prebuild(
            d1,
            SpeculateDraftState::Ready,
            Some([0x33; 16]),
            Some(&[0x44; 20]),
            None,
            None,
            2_500,
        )?);
        let listed = store.list_speculative_prebuilds(ws, None, 10)?;
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].draft_id, d2);
        assert_eq!(listed[1].state, SpeculateDraftState::Ready);

        // Evict drafts whose base_head_oid drifted from 0x0B.
        let evicted = store.evict_drifted_speculative_prebuilds(ws, &[0x0B; 20], "HEAD drift")?;
        assert_eq!(evicted, vec![d1]);
        assert_eq!(
            store.get_speculative_prebuild(d1)?.map(|r| r.state),
            Some(SpeculateDraftState::Evicted)
        );
        let pin_after: i64 = store.lock()?.query_row(
            "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            params![CAS_OWNER_SPECULATE_DRAFT, d1.as_slice()],
            |r| r.get(0),
        )?;
        assert_eq!(pin_after, 0);

        // shadow_outbox must remain untouched.
        let shadow_count: i64 =
            store
                .lock()?
                .query_row("SELECT COUNT(*) FROM shadow_outbox", [], |r| r.get(0))?;
        assert_eq!(shadow_count, 0);

        // Audit enqueue drains cleanly via SqliteOutboxRelay.
        let ext = SpeculateExtV1 {
            schema_ver: SPECULATE_EXT_SCHEMA_VER,
            action: "draft_evicted".to_owned(),
            draft_id_hex: Some("01".repeat(16)),
            workspace_id_hex: Some("10".repeat(16)),
            plan_digest_blake3: Some("22".repeat(32)),
            state: Some("Evicted".to_owned()),
            cloud_spend_micro_usd: Some(0),
            freeze_scope: None,
            reason: Some("HEAD drift".to_owned()),
        };
        store.enqueue_speculate_audit(&ext, "srxd", 3_000)?;
        let audit = crate::AuditStore::open(
            &dir.0.join("srx-audit.db"),
            srx_kernel::BreakerConfig::default(),
        )?;
        let relay = crate::SqliteOutboxRelay::new(&store, &audit);
        assert_eq!(relay.drain_batch(10, 3_000)?, 1);
        let recent = audit.recent_events(10, Some(AuditCategory::PolicyDecision))?;
        assert_eq!(recent.len(), 1);
        assert!(recent[0].payload_jcs.contains("srx_speculate_v1"));
        let raw_audit = rusqlite::Connection::open(dir.0.join("srx-audit.db"))?;
        let ext_jcs: String =
            raw_audit.query_row("SELECT ext_jcs FROM audit_events LIMIT 1", [], |r| r.get(0))?;
        assert!(ext_jcs.contains("srx_speculate_v1"));
        let audit_ver: i64 = raw_audit.pragma_query_value(None, "user_version", |r| r.get(0))?;
        assert_eq!(audit_ver, 1);
        Ok(())
    }

    #[test]
    fn v23_to_v24_upgrade_and_corrupt_table_rollback() -> TestResult {
        use crate::ddl::{
            KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL,
            KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL,
            KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V12_DDL, KERNEL_V13_DDL,
            KERNEL_V14_DDL, KERNEL_V15_DDL, KERNEL_V16_DDL, KERNEL_V17_DDL, KERNEL_V18_DDL,
            KERNEL_V19_DDL, KERNEL_V20_DDL, KERNEL_V21_DDL, KERNEL_V22_DDL, KERNEL_V23_DDL,
        };
        let dir = TempDir::new("upgrade")?;
        let db_path = dir.0.join("srx-kernel.db");
        {
            let conn = rusqlite::Connection::open(&db_path)?;
            conn.execute_batch(&format!(
                "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n\
                 {KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n\
                 {KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n\
                 {KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n\
                 {KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V17_DDL}\n\
                 PRAGMA foreign_keys = ON;\n{KERNEL_V18_DDL}\n{KERNEL_V19_DDL}\n{KERNEL_V20_DDL}\n\
                 {KERNEL_V21_DDL}\n{KERNEL_V22_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V23_DDL}\n\
                 PRAGMA foreign_keys = ON;\nPRAGMA user_version = {KERNEL_V23_USER_VERSION};"
            ))?;
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(usize::try_from(count)?, KERNEL_V23_TABLE_COUNT);
        }

        // Clean upgrade succeeds to v24 (97 tables).
        let upgraded = KernelStore::open_at(&db_path, 5_000)?;
        assert_eq!(upgraded.user_version()?, KERNEL_V27_USER_VERSION);
        assert_eq!(upgraded.table_count()?, KERNEL_V27_TABLE_COUNT);
        drop(upgraded);

        // Pre-existing corrupt table at v23 fails migration (no IF NOT EXISTS) and rolls back.
        let bad_dir = TempDir::new("rollback")?;
        let bad_db = bad_dir.0.join("srx-kernel.db");
        {
            let conn = rusqlite::Connection::open(&bad_db)?;
            conn.execute_batch(&format!(
                "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n\
                 {KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n\
                 {KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n\
                 {KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n\
                 {KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V17_DDL}\n\
                 PRAGMA foreign_keys = ON;\n{KERNEL_V18_DDL}\n{KERNEL_V19_DDL}\n{KERNEL_V20_DDL}\n\
                 {KERNEL_V21_DDL}\n{KERNEL_V22_DDL}\nPRAGMA foreign_keys = OFF;\n{KERNEL_V23_DDL}\n\
                 PRAGMA foreign_keys = ON;\n\
                 CREATE TABLE speculative_prebuilds (bad_col INTEGER) STRICT;\n\
                 PRAGMA user_version = {KERNEL_V23_USER_VERSION};"
            ))?;
        }
        assert!(KernelStore::open_at(&bad_db, 6_000).is_err());
        let after = rusqlite::Connection::open(&bad_db)?;
        let ver: u32 = after.pragma_query_value(None, "user_version", |r| r.get(0))?;
        assert_eq!(ver, KERNEL_V23_USER_VERSION);
        Ok(())
    }
}
