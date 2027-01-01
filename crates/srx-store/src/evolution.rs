//! Single-writer `lora_adapters`, `evolution_candidates`, `search_value_budgets`,
//! and monotonic `org_policy_state` `'evolution:*'` storage (`RFC-H3`, `KERNEL_V27_DDL`).

use crate::kernel_db::KernelStore;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use srx_kernel::KernelError;
use srx_proto::{
    EVOLUTION_ORG_SCOPE, EvolutionCandidateState, EvolutionCandidateV1, LoraAdapterRecordV1,
    LoraAdapterState, MAX_EVOLUTION_LIST, MAX_SEARCH_BUDGET_MULTIPLIER,
    MIN_LORA_EVAL_PASS3_DELTA_BP, MIN_LORA_HOST_VRAM_GIB, SearchValueBudgetV1,
};

/// `cas_pins.owner_kind` tag for off-box GPU LoRA adapter digests (`RFC-H3`).
pub const CAS_OWNER_LORA_ADAPTER: &str = "lora_adapter";
/// `cas_pins.owner_kind` tag for evolved candidate non-widening proof digests (`RFC-H3`).
pub const CAS_OWNER_EVOLUTION_CANDIDATE: &str = "evolution_candidate";

fn arr16(raw: &[u8], label: &str) -> Result<[u8; 16], KernelError> {
    <[u8; 16]>::try_from(raw).map_err(|_| KernelError::Storage(format!("{label} must be 16 bytes")))
}

fn arr32(raw: &[u8], label: &str) -> Result<[u8; 32], KernelError> {
    <[u8; 32]>::try_from(raw).map_err(|_| KernelError::Storage(format!("{label} must be 32 bytes")))
}

fn decode_lora_row(row: &rusqlite::Row<'_>) -> Result<LoraAdapterRecordV1, KernelError> {
    let adapter_id = arr16(
        &row.get::<_, Vec<u8>>(0)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "adapter_id",
    )?;
    let workspace_id = arr16(
        &row.get::<_, Vec<u8>>(1)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "workspace_id",
    )?;
    let base_model_sha256 = arr32(
        &row.get::<_, Vec<u8>>(2)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "base_model_sha256",
    )?;
    let weights_blake3 = arr32(
        &row.get::<_, Vec<u8>>(3)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "weights_blake3",
    )?;
    let training_manifest_blake3 = arr32(
        &row.get::<_, Vec<u8>>(4)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "training_manifest_blake3",
    )?;
    let declass_opt: Option<Vec<u8>> = row
        .get(5)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let declassification_receipt_blake3 = declass_opt
        .map(|v| arr32(&v, "declassification_receipt_blake3"))
        .transpose()?;
    let min_host_vram_gib: i64 = row
        .get(6)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let canary_i64: i64 = row
        .get(7)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let eval_pass3_delta_bp: i64 = row
        .get(8)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let state_raw: String = row
        .get(9)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let created_ns: i64 = row
        .get(10)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    Ok(LoraAdapterRecordV1 {
        adapter_id,
        workspace_id,
        base_model_sha256,
        weights_blake3,
        training_manifest_blake3,
        declassification_receipt_blake3,
        min_host_vram_gib: u32::try_from(min_host_vram_gib).unwrap_or(0),
        canary_pass: canary_i64 != 0,
        eval_pass3_delta_bp: i32::try_from(eval_pass3_delta_bp).unwrap_or(0),
        state: LoraAdapterState::parse(&state_raw)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        created_ns,
    })
}

fn decode_candidate_row(row: &rusqlite::Row<'_>) -> Result<EvolutionCandidateV1, KernelError> {
    let candidate_id = arr16(
        &row.get::<_, Vec<u8>>(0)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "candidate_id",
    )?;
    let workspace_id = arr16(
        &row.get::<_, Vec<u8>>(1)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "workspace_id",
    )?;
    let cedar_non_widening_proof_blake3 = arr32(
        &row.get::<_, Vec<u8>>(2)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "cedar_non_widening_proof_blake3",
    )?;
    let source_min_trust_rank: i64 = row
        .get(3)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let zone01_hash_sha256 = arr32(
        &row.get::<_, Vec<u8>>(4)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        "zone01_hash_sha256",
    )?;
    let eval_pass3_bp: i64 = row
        .get(5)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let usd_per_outcome_micro: i64 = row
        .get(6)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let state_raw: String = row
        .get(7)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    let created_ns: i64 = row
        .get(8)
        .map_err(|e| KernelError::Storage(e.to_string()))?;
    Ok(EvolutionCandidateV1 {
        candidate_id,
        workspace_id,
        cedar_non_widening_proof_blake3,
        source_min_trust_rank: u8::try_from(source_min_trust_rank).unwrap_or(0),
        zone01_hash_sha256,
        eval_pass3_bp: u16::try_from(eval_pass3_bp).unwrap_or(0),
        usd_per_outcome_micro: u64::try_from(usd_per_outcome_micro).unwrap_or(0),
        state: EvolutionCandidateState::parse(&state_raw)
            .map_err(|e| KernelError::Storage(e.to_string()))?,
        created_ns,
    })
}

impl KernelStore {
    /// Inserts one `lora_adapters` record and pins its digests in `cas_pins` atomically.
    pub fn insert_lora_adapter(&self, row: &LoraAdapterRecordV1) -> Result<(), KernelError> {
        if row.min_host_vram_gib < MIN_LORA_HOST_VRAM_GIB {
            return Err(KernelError::Storage(format!(
                "min_host_vram_gib {} < {MIN_LORA_HOST_VRAM_GIB}",
                row.min_host_vram_gib
            )));
        }
        if row.adapter_id == [0u8; 16]
            || row.weights_blake3 == [0u8; 32]
            || row.training_manifest_blake3 == [0u8; 32]
            || row.base_model_sha256 == [0u8; 32]
        {
            return Err(KernelError::Storage(
                "lora_adapters IDs and digests must be non-zero".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("lora insert tx: {e}")))?;
        tx.execute(
            "INSERT INTO lora_adapters (
                adapter_id, workspace_id, base_model_sha256, weights_blake3,
                training_manifest_blake3, declassification_receipt_blake3, min_host_vram_gib,
                canary_pass, eval_pass3_delta_bp, state, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                row.adapter_id.as_slice(),
                row.workspace_id.as_slice(),
                row.base_model_sha256.as_slice(),
                row.weights_blake3.as_slice(),
                row.training_manifest_blake3.as_slice(),
                row.declassification_receipt_blake3
                    .as_ref()
                    .map(|d| d.as_slice()),
                i64::from(row.min_host_vram_gib),
                i64::from(row.canary_pass),
                i64::from(row.eval_pass3_delta_bp),
                row.state.as_str(),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("lora insert failed: {e}")))?;
        for digest in [
            Some(row.weights_blake3),
            Some(row.training_manifest_blake3),
            row.declassification_receipt_blake3,
        ]
        .into_iter()
        .flatten()
        {
            tx.execute(
                "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    digest.as_slice(),
                    CAS_OWNER_LORA_ADAPTER,
                    row.adapter_id.as_slice(),
                    row.created_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("lora cas_pins insert: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("lora insert commit: {e}")))
    }

    /// Reads one `lora_adapters` row by `adapter_id`.
    pub fn get_lora_adapter(
        &self,
        adapter_id: [u8; 16],
    ) -> Result<Option<LoraAdapterRecordV1>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT adapter_id, workspace_id, base_model_sha256, weights_blake3,
                    training_manifest_blake3, declassification_receipt_blake3, min_host_vram_gib,
                    canary_pass, eval_pass3_delta_bp, state, created_ns
             FROM lora_adapters WHERE adapter_id = ?1",
            params![adapter_id.as_slice()],
            |r| Ok(decode_lora_row(r)),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get_lora_adapter: {e}")))?
        .transpose()
    }

    /// Lists `lora_adapters` rows ordered by `created_ns DESC`.
    pub fn list_lora_adapters(
        &self,
        workspace_id: Option<[u8; 16]>,
        state_filter: Option<LoraAdapterState>,
        limit: usize,
    ) -> Result<Vec<LoraAdapterRecordV1>, KernelError> {
        let cap = i64::try_from(limit.clamp(1, MAX_EVOLUTION_LIST)).unwrap_or(64);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT adapter_id, workspace_id, base_model_sha256, weights_blake3,
                        training_manifest_blake3, declassification_receipt_blake3, min_host_vram_gib,
                        canary_pass, eval_pass3_delta_bp, state, created_ns
                 FROM lora_adapters
                 WHERE (?1 IS NULL OR workspace_id = ?1)
                   AND (?2 IS NULL OR state = ?2)
                 ORDER BY created_ns DESC
                 LIMIT ?3",
            )
            .map_err(|e| KernelError::Storage(format!("list_lora prepare: {e}")))?;
        let ws_param = workspace_id.as_ref().map(|w| w.as_slice());
        let st_param = state_filter.map(LoraAdapterState::as_str);
        let rows = stmt
            .query_map(params![ws_param, st_param, cap], |r| Ok(decode_lora_row(r)))
            .map_err(|e| KernelError::Storage(format!("list_lora query: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| KernelError::Storage(e.to_string()))??);
        }
        Ok(out)
    }

    /// Promotes a LoRA adapter atomically and pins `declassification_receipt_blake3`.
    pub fn promote_lora_adapter(
        &self,
        adapter_id: [u8; 16],
        declassification_receipt_blake3: [u8; 32],
        eval_pass3_delta_bp: i32,
        now_ns: i64,
    ) -> Result<LoraAdapterRecordV1, KernelError> {
        if declassification_receipt_blake3 == [0u8; 32] {
            return Err(KernelError::Storage(
                "declassification_receipt_blake3 must be non-zero".to_owned(),
            ));
        }
        if eval_pass3_delta_bp < MIN_LORA_EVAL_PASS3_DELTA_BP {
            return Err(KernelError::Storage(format!(
                "eval_pass3_delta_bp {eval_pass3_delta_bp} < {MIN_LORA_EVAL_PASS3_DELTA_BP}"
            )));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("lora promote tx: {e}")))?;
        let updated = tx
            .execute(
                "UPDATE lora_adapters
                 SET declassification_receipt_blake3 = ?1, canary_pass = 1,
                     eval_pass3_delta_bp = ?2, state = 'Promoted'
                 WHERE adapter_id = ?3",
                params![
                    declassification_receipt_blake3.as_slice(),
                    i64::from(eval_pass3_delta_bp),
                    adapter_id.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("lora promote update: {e}")))?;
        if updated == 0 {
            return Err(KernelError::Storage("lora_adapter not found".to_owned()));
        }
        tx.execute(
            "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                declassification_receipt_blake3.as_slice(),
                CAS_OWNER_LORA_ADAPTER,
                adapter_id.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("lora promote cas_pins: {e}")))?;
        let rec = tx
            .query_row(
                "SELECT adapter_id, workspace_id, base_model_sha256, weights_blake3,
                        training_manifest_blake3, declassification_receipt_blake3, min_host_vram_gib,
                        canary_pass, eval_pass3_delta_bp, state, created_ns
                 FROM lora_adapters WHERE adapter_id = ?1",
                params![adapter_id.as_slice()],
                |r| Ok(decode_lora_row(r)),
            )
            .map_err(|e| KernelError::Storage(format!("lora promote reload: {e}")))??;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("lora promote commit: {e}")))?;
        Ok(rec)
    }

    /// Upserts one `evolution_candidates` row and pins `cedar_non_widening_proof_blake3`.
    pub fn upsert_evolution_candidate(
        &self,
        row: &EvolutionCandidateV1,
    ) -> Result<(), KernelError> {
        if row.candidate_id == [0u8; 16]
            || row.cedar_non_widening_proof_blake3 == [0u8; 32]
            || row.zone01_hash_sha256 == [0u8; 32]
        {
            return Err(KernelError::Storage(
                "evolution_candidates IDs and digests must be non-zero".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("candidate upsert tx: {e}")))?;
        tx.execute(
            "INSERT INTO evolution_candidates (
                candidate_id, workspace_id, cedar_non_widening_proof_blake3,
                source_min_trust_rank, zone01_hash_sha256, eval_pass3_bp,
                usd_per_outcome_micro, state, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(candidate_id) DO UPDATE SET
                cedar_non_widening_proof_blake3 = excluded.cedar_non_widening_proof_blake3,
                source_min_trust_rank = excluded.source_min_trust_rank,
                zone01_hash_sha256 = excluded.zone01_hash_sha256,
                eval_pass3_bp = excluded.eval_pass3_bp,
                usd_per_outcome_micro = excluded.usd_per_outcome_micro,
                state = excluded.state",
            params![
                row.candidate_id.as_slice(),
                row.workspace_id.as_slice(),
                row.cedar_non_widening_proof_blake3.as_slice(),
                i64::from(row.source_min_trust_rank),
                row.zone01_hash_sha256.as_slice(),
                i64::from(row.eval_pass3_bp),
                i64::try_from(row.usd_per_outcome_micro).unwrap_or(i64::MAX),
                row.state.as_str(),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("candidate upsert failed: {e}")))?;
        tx.execute(
            "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                row.cedar_non_widening_proof_blake3.as_slice(),
                CAS_OWNER_EVOLUTION_CANDIDATE,
                row.candidate_id.as_slice(),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("candidate cas_pins insert: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("candidate upsert commit: {e}")))
    }

    /// Reads one `evolution_candidates` row by `candidate_id`.
    pub fn get_evolution_candidate(
        &self,
        candidate_id: [u8; 16],
    ) -> Result<Option<EvolutionCandidateV1>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT candidate_id, workspace_id, cedar_non_widening_proof_blake3,
                    source_min_trust_rank, zone01_hash_sha256, eval_pass3_bp,
                    usd_per_outcome_micro, state, created_ns
             FROM evolution_candidates WHERE candidate_id = ?1",
            params![candidate_id.as_slice()],
            |r| Ok(decode_candidate_row(r)),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get_evolution_candidate: {e}")))?
        .transpose()
    }

    /// Lists `evolution_candidates` rows ordered by `created_ns DESC`.
    pub fn list_evolution_candidates(
        &self,
        workspace_id: Option<[u8; 16]>,
        state_filter: Option<EvolutionCandidateState>,
        limit: usize,
    ) -> Result<Vec<EvolutionCandidateV1>, KernelError> {
        let cap = i64::try_from(limit.clamp(1, MAX_EVOLUTION_LIST)).unwrap_or(64);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT candidate_id, workspace_id, cedar_non_widening_proof_blake3,
                        source_min_trust_rank, zone01_hash_sha256, eval_pass3_bp,
                        usd_per_outcome_micro, state, created_ns
                 FROM evolution_candidates
                 WHERE (?1 IS NULL OR workspace_id = ?1)
                   AND (?2 IS NULL OR state = ?2)
                 ORDER BY created_ns DESC
                 LIMIT ?3",
            )
            .map_err(|e| KernelError::Storage(format!("list_candidates prepare: {e}")))?;
        let ws_param = workspace_id.as_ref().map(|w| w.as_slice());
        let st_param = state_filter.map(EvolutionCandidateState::as_str);
        let rows = stmt
            .query_map(params![ws_param, st_param, cap], |r| {
                Ok(decode_candidate_row(r))
            })
            .map_err(|e| KernelError::Storage(format!("list_candidates query: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| KernelError::Storage(e.to_string()))??);
        }
        Ok(out)
    }

    /// Promotes a verified evolution candidate to `Promoted`.
    pub fn promote_evolution_candidate(
        &self,
        candidate_id: [u8; 16],
    ) -> Result<EvolutionCandidateV1, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("candidate promote tx: {e}")))?;
        let updated = tx
            .execute(
                "UPDATE evolution_candidates SET state = 'Promoted' WHERE candidate_id = ?1",
                params![candidate_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("candidate promote update: {e}")))?;
        if updated == 0 {
            return Err(KernelError::Storage(
                "evolution_candidate not found".to_owned(),
            ));
        }
        let rec = tx
            .query_row(
                "SELECT candidate_id, workspace_id, cedar_non_widening_proof_blake3,
                        source_min_trust_rank, zone01_hash_sha256, eval_pass3_bp,
                        usd_per_outcome_micro, state, created_ns
                 FROM evolution_candidates WHERE candidate_id = ?1",
                params![candidate_id.as_slice()],
                |r| Ok(decode_candidate_row(r)),
            )
            .map_err(|e| KernelError::Storage(format!("candidate promote reload: {e}")))??;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("candidate promote commit: {e}")))?;
        Ok(rec)
    }

    /// Inserts one `search_value_budgets` row enforcing `search_cap <= single_shot_cap * 2`.
    pub fn insert_search_value_budget(
        &self,
        budget: &SearchValueBudgetV1,
    ) -> Result<(), KernelError> {
        let max_cap = budget
            .single_shot_cap_micro_usd
            .saturating_mul(MAX_SEARCH_BUDGET_MULTIPLIER);
        if budget.search_cap_micro_usd > max_cap {
            return Err(KernelError::Storage(format!(
                "search_cap_micro_usd {} exceeds 2x single_shot_cap ({max_cap})",
                budget.search_cap_micro_usd
            )));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO search_value_budgets (
                budget_id, run_id, single_shot_cap_micro_usd, search_cap_micro_usd,
                spent_micro_usd, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                budget.budget_id.as_slice(),
                budget.run_id.as_slice(),
                i64::try_from(budget.single_shot_cap_micro_usd).unwrap_or(i64::MAX),
                i64::try_from(budget.search_cap_micro_usd).unwrap_or(i64::MAX),
                i64::try_from(budget.spent_micro_usd).unwrap_or(i64::MAX),
                budget.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("search budget insert: {e}")))?;
        Ok(())
    }

    /// Records spend against a `search_value_budgets` row, failing closed above `search_cap`.
    pub fn record_search_value_spend(
        &self,
        budget_id: [u8; 16],
        delta_micro_usd: u64,
    ) -> Result<u64, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("search spend tx: {e}")))?;
        let current: Option<(i64, i64)> = tx
            .query_row(
                "SELECT spent_micro_usd, search_cap_micro_usd FROM search_value_budgets WHERE budget_id = ?1",
                params![budget_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("search spend query: {e}")))?;
        let Some((spent, cap)) = current else {
            return Err(KernelError::Storage(
                "search_value_budget not found".to_owned(),
            ));
        };
        let next = u64::try_from(spent)
            .unwrap_or(0)
            .saturating_add(delta_micro_usd);
        if next > u64::try_from(cap).unwrap_or(0) {
            return Err(KernelError::Storage(
                "search_value_budget cap exceeded".to_owned(),
            ));
        }
        tx.execute(
            "UPDATE search_value_budgets SET spent_micro_usd = ?1 WHERE budget_id = ?2",
            params![
                i64::try_from(next).unwrap_or(i64::MAX),
                budget_id.as_slice()
            ],
        )
        .map_err(|e| KernelError::Storage(format!("search spend update: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("search spend commit: {e}")))?;
        Ok(next)
    }

    /// Monotonically advances `org_policy_state` `'evolution:global'` freeze state.
    pub fn set_evolution_scope_frozen(
        &self,
        freeze: bool,
        now_ns: i64,
    ) -> Result<u64, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("evolution freeze tx: {e}")))?;
        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT policy_epoch, freeze_epoch FROM org_policy_state WHERE org_scope = ?1",
                params![EVOLUTION_ORG_SCOPE],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("evolution freeze query: {e}")))?;
        let (next_policy, next_freeze) = match existing {
            Some((p, f)) => (p.saturating_add(1), f.saturating_add(1)),
            None => (1, 1),
        };
        if existing.is_some() {
            tx.execute(
                "UPDATE org_policy_state
                 SET policy_epoch = ?1, freeze_epoch = ?2, freeze_active = ?3, updated_ns = ?4
                 WHERE org_scope = ?5",
                params![
                    next_policy,
                    next_freeze,
                    i64::from(freeze),
                    now_ns,
                    EVOLUTION_ORG_SCOPE,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("evolution freeze update: {e}")))?;
        } else {
            tx.execute(
                "INSERT INTO org_policy_state (
                     org_scope, signer_set_epoch, policy_epoch, not_after_ns,
                     max_wall_ns, elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
                 ) VALUES (?1, 0, ?2, ?3, 0, 0, ?4, ?5, ?6)",
                params![
                    EVOLUTION_ORG_SCOPE,
                    next_policy,
                    i64::MAX,
                    i64::from(freeze),
                    next_freeze,
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("evolution freeze insert: {e}")))?;
        }
        if freeze {
            tx.execute(
                "UPDATE lora_adapters SET state = 'Frozen' WHERE state IN ('Queued','Trained','EvalPassed','Promoted')",
                [],
            )
            .map_err(|e| KernelError::Storage(format!("freeze lora_adapters: {e}")))?;
            tx.execute(
                "UPDATE evolution_candidates SET state = 'Frozen' WHERE state IN ('Draft','Verified','Promoted')",
                [],
            )
            .map_err(|e| KernelError::Storage(format!("freeze evolution_candidates: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("evolution freeze commit: {e}")))?;
        Ok(u64::try_from(next_freeze).unwrap_or(1))
    }

    /// Reads whether `org_policy_state` `'evolution:global'` is currently frozen.
    pub fn is_evolution_scope_frozen(&self) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let active: Option<i64> = conn
            .query_row(
                "SELECT freeze_active FROM org_policy_state WHERE org_scope = ?1",
                params![EVOLUTION_ORG_SCOPE],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("evolution frozen query: {e}")))?;
        Ok(active.unwrap_or(0) != 0)
    }
}
