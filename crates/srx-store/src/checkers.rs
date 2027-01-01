//! Single-writer `checker_library_stats` and `symbol_edit_leases` storage (`RFC-H1C`).

use crate::kernel_db::KernelStore;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use srx_kernel::KernelError;
use srx_proto::{
    CheckerLibraryStatV1, CheckerLifecycleState, GraphCompleteness, MAX_OCC_RETRY_COUNT,
    SymbolEditLeaseV1, should_quarantine_checker, validate_checker_text,
};
use uuid::Uuid;

/// `cas_pins.owner_kind` tag for `Lane 1` `.wasm` checker artifacts and receipts (`RFC-H1C`).
pub const CAS_OWNER_CHECKER_LIB: &str = "checker_lib";

/// Derives the deterministic 16-byte `cas_pins.owner_id` for a `checker_id` string.
pub fn checker_cas_owner_id(checker_id: &str) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.checker_lib.owner\0");
    hasher.update(checker_id.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(id)
}

fn bytes_to_arr16(raw: &[u8], label: &str) -> Result<[u8; 16], KernelError> {
    <[u8; 16]>::try_from(raw)
        .map_err(|_| KernelError::Storage(format!("{label} must be exactly 16 bytes")))
}

fn bytes_to_arr32(raw: &[u8], label: &str) -> Result<[u8; 32], KernelError> {
    <[u8; 32]>::try_from(raw)
        .map_err(|_| KernelError::Storage(format!("{label} must be exactly 32 bytes")))
}

fn decode_checker_row(row: &rusqlite::Row<'_>) -> Result<CheckerLibraryStatV1, KernelError> {
    let checker_id: String = row
        .get(0)
        .map_err(|e| KernelError::Storage(format!("checker_id: {e}")))?;
    let wasm_vec: Vec<u8> = row
        .get(1)
        .map_err(|e| KernelError::Storage(format!("wasm_blake3: {e}")))?;
    let live_vec: Vec<u8> = row
        .get(2)
        .map_err(|e| KernelError::Storage(format!("liveness_receipt_blake3: {e}")))?;
    let retired_vec: Option<Vec<u8>> = row
        .get(3)
        .map_err(|e| KernelError::Storage(format!("retired_approval_blake3: {e}")))?;
    let state_raw: String = row
        .get(4)
        .map_err(|e| KernelError::Storage(format!("state: {e}")))?;
    let runs_total: i64 = row
        .get(5)
        .map_err(|e| KernelError::Storage(format!("runs_total: {e}")))?;
    let catches_total: i64 = row
        .get(6)
        .map_err(|e| KernelError::Storage(format!("catches_total: {e}")))?;
    let false_positives_total: i64 = row
        .get(7)
        .map_err(|e| KernelError::Storage(format!("false_positives_total: {e}")))?;
    let p95_ms: i64 = row
        .get(8)
        .map_err(|e| KernelError::Storage(format!("p95_ms: {e}")))?;
    let updated_ns: i64 = row
        .get(9)
        .map_err(|e| KernelError::Storage(format!("updated_ns: {e}")))?;
    let state = CheckerLifecycleState::parse(&state_raw)
        .map_err(|e| KernelError::Storage(format!("invalid checker state: {e}")))?;
    let retired_approval_blake3 = retired_vec
        .map(|v| bytes_to_arr32(&v, "retired_approval_blake3"))
        .transpose()?;
    Ok(CheckerLibraryStatV1 {
        checker_id,
        wasm_blake3: bytes_to_arr32(&wasm_vec, "wasm_blake3")?,
        liveness_receipt_blake3: bytes_to_arr32(&live_vec, "liveness_receipt_blake3")?,
        retired_approval_blake3,
        state,
        runs_total: u64::try_from(runs_total).unwrap_or(0),
        catches_total: u64::try_from(catches_total).unwrap_or(0),
        false_positives_total: u64::try_from(false_positives_total).unwrap_or(0),
        p95_ms: u64::try_from(p95_ms).unwrap_or(0),
        updated_ns,
    })
}

fn decode_lease_row(row: &rusqlite::Row<'_>) -> Result<SymbolEditLeaseV1, KernelError> {
    let lease_vec: Vec<u8> = row
        .get(0)
        .map_err(|e| KernelError::Storage(format!("lease_id: {e}")))?;
    let ws_vec: Vec<u8> = row
        .get(1)
        .map_err(|e| KernelError::Storage(format!("workspace_id: {e}")))?;
    let symbol_id: String = row
        .get(2)
        .map_err(|e| KernelError::Storage(format!("symbol_id: {e}")))?;
    let file_path: String = row
        .get(3)
        .map_err(|e| KernelError::Storage(format!("file_path: {e}")))?;
    let owner_vec: Vec<u8> = row
        .get(4)
        .map_err(|e| KernelError::Storage(format!("owner_session_id: {e}")))?;
    let completeness_raw: String = row
        .get(5)
        .map_err(|e| KernelError::Storage(format!("graph_completeness: {e}")))?;
    let retry_i64: i64 = row
        .get(6)
        .map_err(|e| KernelError::Storage(format!("retry_count: {e}")))?;
    let expires_ns: i64 = row
        .get(7)
        .map_err(|e| KernelError::Storage(format!("expires_ns: {e}")))?;
    if completeness_raw != "Exact" {
        return Err(KernelError::Storage(format!(
            "symbol_edit_leases completeness must be 'Exact', got '{completeness_raw}'"
        )));
    }
    let retry_count = u8::try_from(retry_i64)
        .map_err(|_| KernelError::Storage(format!("invalid retry_count {retry_i64}")))?;
    Ok(SymbolEditLeaseV1 {
        lease_id: bytes_to_arr16(&lease_vec, "lease_id")?,
        workspace_id: bytes_to_arr16(&ws_vec, "workspace_id")?,
        symbol_id,
        file_path,
        owner_session_id: bytes_to_arr16(&owner_vec, "owner_session_id")?,
        graph_completeness: GraphCompleteness::Exact,
        retry_count,
        expires_ns,
    })
}

impl KernelStore {
    /// Upserts one `checker_library_stats` row and pins its digests in `cas_pins` atomically.
    pub fn upsert_checker_library_stat(
        &self,
        row: &CheckerLibraryStatV1,
    ) -> Result<(), KernelError> {
        validate_checker_text(&row.checker_id, 128, "checker_id")
            .map_err(|e| KernelError::Storage(e.to_string()))?;
        if row.wasm_blake3 == [0u8; 32] || row.liveness_receipt_blake3 == [0u8; 32] {
            return Err(KernelError::Storage(
                "checker wasm_blake3 and liveness_receipt_blake3 must be non-zero".to_owned(),
            ));
        }
        if row.state == CheckerLifecycleState::Retired && row.retired_approval_blake3.is_none() {
            return Err(KernelError::Storage(
                "Retired checker requires retired_approval_blake3".to_owned(),
            ));
        }
        if row.retired_approval_blake3 == Some([0u8; 32]) {
            return Err(KernelError::Storage(
                "retired_approval_blake3 must be non-zero when present".to_owned(),
            ));
        }

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("checker upsert tx: {e}")))?;

        let existing_state: Option<String> = tx
            .query_row(
                "SELECT state FROM checker_library_stats WHERE checker_id = ?1",
                params![row.checker_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("checker existing query: {e}")))?;
        if existing_state.as_deref() == Some("Retired")
            && row.state != CheckerLifecycleState::Retired
        {
            return Err(KernelError::Storage(
                "Retired checker cannot transition back to active state".to_owned(),
            ));
        }

        let retired_blob = row.retired_approval_blake3.as_ref().map(|b| b.as_slice());
        let runs_i64 = i64::try_from(row.runs_total).unwrap_or(i64::MAX);
        let catches_i64 = i64::try_from(row.catches_total).unwrap_or(i64::MAX);
        let fps_i64 = i64::try_from(row.false_positives_total).unwrap_or(i64::MAX);
        let p95_i64 = i64::try_from(row.p95_ms).unwrap_or(i64::MAX);

        tx.execute(
            "INSERT INTO checker_library_stats (
                checker_id, wasm_blake3, liveness_receipt_blake3, retired_approval_blake3,
                state, runs_total, catches_total, false_positives_total, p95_ms, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(checker_id) DO UPDATE SET
                wasm_blake3 = excluded.wasm_blake3,
                liveness_receipt_blake3 = excluded.liveness_receipt_blake3,
                retired_approval_blake3 = excluded.retired_approval_blake3,
                state = excluded.state,
                runs_total = excluded.runs_total,
                catches_total = excluded.catches_total,
                false_positives_total = excluded.false_positives_total,
                p95_ms = excluded.p95_ms,
                updated_ns = excluded.updated_ns",
            params![
                row.checker_id,
                row.wasm_blake3.as_slice(),
                row.liveness_receipt_blake3.as_slice(),
                retired_blob,
                row.state.as_str(),
                runs_i64,
                catches_i64,
                fps_i64,
                p95_i64,
                row.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("checker upsert failed: {e}")))?;

        let owner_id = checker_cas_owner_id(&row.checker_id);
        for digest in [
            Some(row.wasm_blake3),
            Some(row.liveness_receipt_blake3),
            row.retired_approval_blake3,
        ]
        .into_iter()
        .flatten()
        {
            tx.execute(
                "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    digest.as_slice(),
                    CAS_OWNER_CHECKER_LIB,
                    owner_id.as_bytes().as_slice(),
                    row.updated_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("checker cas_pins insert: {e}")))?;
        }

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("checker upsert commit: {e}")))
    }

    /// Reads one `checker_library_stats` row by `checker_id`.
    pub fn get_checker_library_stat(
        &self,
        checker_id: &str,
    ) -> Result<Option<CheckerLibraryStatV1>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT checker_id, wasm_blake3, liveness_receipt_blake3, retired_approval_blake3,
                    state, runs_total, catches_total, false_positives_total, p95_ms, updated_ns
             FROM checker_library_stats
             WHERE checker_id = ?1",
            params![checker_id],
            |row| Ok(decode_checker_row(row)),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get_checker_library_stat: {e}")))?
        .transpose()
    }

    /// Lists `checker_library_stats` rows ordered by `updated_ns DESC, checker_id ASC`.
    pub fn list_checker_library_stats(
        &self,
        state_filter: Option<CheckerLifecycleState>,
        limit: usize,
    ) -> Result<Vec<CheckerLibraryStatV1>, KernelError> {
        let cap = i64::try_from(limit.clamp(1, 512)).unwrap_or(128);
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(state) = state_filter {
            let mut stmt = conn
                .prepare(
                    "SELECT checker_id, wasm_blake3, liveness_receipt_blake3, retired_approval_blake3,
                            state, runs_total, catches_total, false_positives_total, p95_ms, updated_ns
                     FROM checker_library_stats
                     WHERE state = ?1
                     ORDER BY updated_ns DESC, checker_id ASC
                     LIMIT ?2",
                )
                .map_err(|e| KernelError::Storage(format!("list_checker prepare: {e}")))?;
            let rows = stmt
                .query_map(params![state.as_str(), cap], |row| {
                    Ok(decode_checker_row(row))
                })
                .map_err(|e| KernelError::Storage(format!("list_checker query: {e}")))?;
            for item in rows {
                let res =
                    item.map_err(|e| KernelError::Storage(format!("list_checker row: {e}")))?;
                out.push(res?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT checker_id, wasm_blake3, liveness_receipt_blake3, retired_approval_blake3,
                            state, runs_total, catches_total, false_positives_total, p95_ms, updated_ns
                     FROM checker_library_stats
                     ORDER BY updated_ns DESC, checker_id ASC
                     LIMIT ?1",
                )
                .map_err(|e| KernelError::Storage(format!("list_checker prepare: {e}")))?;
            let rows = stmt
                .query_map(params![cap], |row| Ok(decode_checker_row(row)))
                .map_err(|e| KernelError::Storage(format!("list_checker query: {e}")))?;
            for item in rows {
                let res =
                    item.map_err(|e| KernelError::Storage(format!("list_checker row: {e}")))?;
                out.push(res?);
            }
        }
        Ok(out)
    }

    /// Records one checker run outcome and auto-quarantines noisy `Active` checkers without deletion.
    pub fn record_checker_run_outcome(
        &self,
        checker_id: &str,
        caught: bool,
        false_positive: bool,
        latency_ms: u64,
        now_ns: i64,
    ) -> Result<(CheckerLibraryStatV1, bool), KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("checker run tx: {e}")))?;
        let mut stat = tx
            .query_row(
                "SELECT checker_id, wasm_blake3, liveness_receipt_blake3, retired_approval_blake3,
                        state, runs_total, catches_total, false_positives_total, p95_ms, updated_ns
                 FROM checker_library_stats
                 WHERE checker_id = ?1",
                params![checker_id],
                |row| Ok(decode_checker_row(row)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("checker run query: {e}")))?
            .transpose()?
            .ok_or_else(|| KernelError::Storage(format!("checker '{checker_id}' not found")))?;

        stat.runs_total = stat.runs_total.saturating_add(1);
        if caught {
            stat.catches_total = stat.catches_total.saturating_add(1);
        }
        if false_positive {
            stat.false_positives_total = stat.false_positives_total.saturating_add(1);
        }
        stat.p95_ms = stat.p95_ms.max(latency_ms);
        stat.updated_ns = now_ns;

        let auto_quarantined = stat.state == CheckerLifecycleState::Active
            && should_quarantine_checker(stat.runs_total, stat.false_positives_total);
        if auto_quarantined {
            stat.state = CheckerLifecycleState::Quarantined;
        }

        tx.execute(
            "UPDATE checker_library_stats
             SET state = ?1, runs_total = ?2, catches_total = ?3, false_positives_total = ?4,
                 p95_ms = ?5, updated_ns = ?6
             WHERE checker_id = ?7",
            params![
                stat.state.as_str(),
                i64::try_from(stat.runs_total).unwrap_or(i64::MAX),
                i64::try_from(stat.catches_total).unwrap_or(i64::MAX),
                i64::try_from(stat.false_positives_total).unwrap_or(i64::MAX),
                i64::try_from(stat.p95_ms).unwrap_or(i64::MAX),
                stat.updated_ns,
                stat.checker_id,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("checker run update: {e}")))?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("checker run commit: {e}")))?;
        Ok((stat, auto_quarantined))
    }

    /// Acquires one `Exact`-only symbol edit lease with `retry_count <= 2`.
    pub fn acquire_symbol_edit_lease(
        &self,
        lease: &SymbolEditLeaseV1,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        if lease.graph_completeness != GraphCompleteness::Exact {
            return Err(KernelError::Storage(
                "symbol_edit_leases requires GraphCompleteness::Exact".to_owned(),
            ));
        }
        if lease.retry_count > MAX_OCC_RETRY_COUNT {
            return Err(KernelError::Storage(format!(
                "symbol_edit_leases retry_count {} exceeds max {MAX_OCC_RETRY_COUNT}",
                lease.retry_count
            )));
        }
        if lease.expires_ns <= now_ns {
            return Err(KernelError::Storage(
                "symbol_edit_leases expires_ns must exceed now_ns".to_owned(),
            ));
        }
        validate_checker_text(&lease.symbol_id, 256, "symbol_id")
            .map_err(|e| KernelError::Storage(e.to_string()))?;
        validate_checker_text(&lease.file_path, 512, "file_path")
            .map_err(|e| KernelError::Storage(e.to_string()))?;

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("lease acquire tx: {e}")))?;

        let conflict: Option<Vec<u8>> = tx
            .query_row(
                "SELECT owner_session_id FROM symbol_edit_leases
                 WHERE workspace_id = ?1 AND symbol_id = ?2 AND expires_ns > ?3
                 LIMIT 1",
                params![lease.workspace_id.as_slice(), lease.symbol_id, now_ns],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lease conflict check: {e}")))?;
        if let Some(holder) = conflict
            && holder.as_slice() != lease.owner_session_id.as_slice()
        {
            return Err(KernelError::Storage(format!(
                "symbol '{}' is already leased by another session",
                lease.symbol_id
            )));
        }

        tx.execute(
            "INSERT INTO symbol_edit_leases (
                lease_id, workspace_id, symbol_id, file_path, owner_session_id,
                graph_completeness, retry_count, expires_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'Exact', ?6, ?7)",
            params![
                lease.lease_id.as_slice(),
                lease.workspace_id.as_slice(),
                lease.symbol_id,
                lease.file_path,
                lease.owner_session_id.as_slice(),
                i64::from(lease.retry_count),
                lease.expires_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("lease insert failed: {e}")))?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("lease acquire commit: {e}")))
    }

    /// Increments `retry_count` on an active lease up to `MAX_OCC_RETRY_COUNT` (`2`).
    pub fn increment_symbol_lease_retry(
        &self,
        lease_id: [u8; 16],
        now_ns: i64,
    ) -> Result<u8, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("lease retry tx: {e}")))?;
        let current: Option<(i64, i64)> = tx
            .query_row(
                "SELECT retry_count, expires_ns FROM symbol_edit_leases WHERE lease_id = ?1",
                params![lease_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lease retry query: {e}")))?;
        let Some((count, expires_ns)) = current else {
            return Err(KernelError::Storage(
                "symbol_edit_lease not found".to_owned(),
            ));
        };
        if expires_ns <= now_ns {
            return Err(KernelError::Storage("symbol_edit_lease expired".to_owned()));
        }
        let next = u8::try_from(count.saturating_add(1)).unwrap_or(u8::MAX);
        if next > MAX_OCC_RETRY_COUNT {
            return Err(KernelError::Storage(format!(
                "symbol_edit_lease exceeded MAX_OCC_RETRY_COUNT ({MAX_OCC_RETRY_COUNT})"
            )));
        }
        tx.execute(
            "UPDATE symbol_edit_leases SET retry_count = ?1 WHERE lease_id = ?2",
            params![i64::from(next), lease_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("lease retry update: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("lease retry commit: {e}")))?;
        Ok(next)
    }

    /// Lists non-expired `symbol_edit_leases` optionally filtered by `workspace_id`.
    pub fn list_active_symbol_edit_leases(
        &self,
        workspace_id: Option<[u8; 16]>,
        now_ns: i64,
        limit: usize,
    ) -> Result<Vec<SymbolEditLeaseV1>, KernelError> {
        let cap = i64::try_from(limit.clamp(1, 512)).unwrap_or(128);
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(ws) = workspace_id {
            let mut stmt = conn
                .prepare(
                    "SELECT lease_id, workspace_id, symbol_id, file_path, owner_session_id,
                            graph_completeness, retry_count, expires_ns
                     FROM symbol_edit_leases
                     WHERE workspace_id = ?1 AND expires_ns > ?2
                     ORDER BY expires_ns ASC, symbol_id ASC
                     LIMIT ?3",
                )
                .map_err(|e| KernelError::Storage(format!("list_leases prepare: {e}")))?;
            let rows = stmt
                .query_map(params![ws.as_slice(), now_ns, cap], |row| {
                    Ok(decode_lease_row(row))
                })
                .map_err(|e| KernelError::Storage(format!("list_leases query: {e}")))?;
            for item in rows {
                let res =
                    item.map_err(|e| KernelError::Storage(format!("list_leases row: {e}")))?;
                out.push(res?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT lease_id, workspace_id, symbol_id, file_path, owner_session_id,
                            graph_completeness, retry_count, expires_ns
                     FROM symbol_edit_leases
                     WHERE expires_ns > ?1
                     ORDER BY expires_ns ASC, symbol_id ASC
                     LIMIT ?2",
                )
                .map_err(|e| KernelError::Storage(format!("list_leases prepare: {e}")))?;
            let rows = stmt
                .query_map(params![now_ns, cap], |row| Ok(decode_lease_row(row)))
                .map_err(|e| KernelError::Storage(format!("list_leases query: {e}")))?;
            for item in rows {
                let res =
                    item.map_err(|e| KernelError::Storage(format!("list_leases row: {e}")))?;
                out.push(res?);
            }
        }
        Ok(out)
    }

    /// Releases one `symbol_edit_leases` row by `lease_id`.
    pub fn release_symbol_edit_lease(&self, lease_id: [u8; 16]) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let affected = conn
            .execute(
                "DELETE FROM symbol_edit_leases WHERE lease_id = ?1",
                params![lease_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("release_symbol_edit_lease: {e}")))?;
        Ok(affected > 0)
    }
}
