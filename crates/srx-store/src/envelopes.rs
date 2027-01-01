//! Single-writer `delegated_envelopes`, `ratification_proposals`, and
//! `a2a_contract_negotiations` ledger (`KERNEL_V26_DDL`, `RFC-H2`).

use crate::audit_db::require_clean_text;
use crate::kernel_db::{KernelStore, audit_category_name};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use srx_kernel::{AuditCategory, EnvelopeExtV1, KernelError};
use srx_proto::{
    A2aNegotiationState, A2aNegotiationStateV1, DELEGATED_ORG_SCOPE_ALL, DelegatedPolicyEnvelopeV1,
    EnvelopeLoopKind, EnvelopeTemplateId, MAX_ENVELOPE_LIST, MAX_RATIFY_PROPOSAL_LIST,
    RatificationProposalV1, RatificationStatus,
};
use uuid::Uuid;

/// `cas_pins.owner_kind` tag for delegated policy envelope artifacts (`RFC-H2`).
pub const CAS_OWNER_DELEGATED_ENVELOPE: &str = "delegated_envelope";

/// Derives the deterministic 16-byte `cas_pins.owner_id` for an envelope, proposal, or negotiation.
pub fn envelope_cas_owner_id(tag: &str, id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.delegated_envelope.owner/v1\0");
    hasher.update(tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(id);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn req_blob_16(raw: Vec<u8>, col: &str) -> Result<[u8; 16], rusqlite::Error> {
    raw.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!("{col} must be 16 bytes").into(),
        )
    })
}

fn req_blob_32(raw: Vec<u8>, col: &str) -> Result<[u8; 32], rusqlite::Error> {
    raw.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!("{col} must be 32 bytes").into(),
        )
    })
}

fn opt_blob_16(raw: Option<Vec<u8>>, col: &str) -> Result<Option<[u8; 16]>, rusqlite::Error> {
    raw.map(|b| req_blob_16(b, col)).transpose()
}

fn opt_blob_32(raw: Option<Vec<u8>>, col: &str) -> Result<Option<[u8; 32]>, rusqlite::Error> {
    raw.map(|b| req_blob_32(b, col)).transpose()
}

fn pin_digest(
    tx: &rusqlite::Transaction<'_>,
    digest: [u8; 32],
    owner_id: [u8; 16],
    now_ns: i64,
) -> Result<(), KernelError> {
    tx.execute(
        "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            digest.as_slice(),
            CAS_OWNER_DELEGATED_ENVELOPE,
            owner_id.as_slice(),
            now_ns,
        ],
    )
    .map_err(|e| KernelError::Storage(format!("pin envelope cas digest: {e}")))?;
    Ok(())
}

fn envelope_from_sql(
    row: &rusqlite::Row<'_>,
) -> Result<DelegatedPolicyEnvelopeV1, rusqlite::Error> {
    let template_str: String = row.get(2)?;
    let template_id = EnvelopeTemplateId::parse(&template_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            e.to_string().into(),
        )
    })?;
    let revocation_epoch = u64::try_from(row.get::<_, i64>(6)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Integer,
            "revocation_epoch negative".into(),
        )
    })?;
    let max_usd_total_micro = u64::try_from(row.get::<_, i64>(8)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Integer,
            "max_usd_total_micro negative".into(),
        )
    })?;
    let spent_micro_usd = u64::try_from(row.get::<_, i64>(9)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Integer,
            "spent_micro_usd negative".into(),
        )
    })?;
    Ok(DelegatedPolicyEnvelopeV1 {
        envelope_id: req_blob_16(row.get(0)?, "envelope_id")?,
        workspace_id: req_blob_16(row.get(1)?, "workspace_id")?,
        template_id,
        tighten_cedar_blake3: req_blob_32(row.get(3)?, "tighten_cedar_blake3")?,
        issuer_pubkey: req_blob_32(row.get(4)?, "issuer_pubkey")?,
        signature: row.get(5)?,
        revocation_epoch,
        revoked_ns: row.get(7)?,
        max_usd_total_micro,
        spent_micro_usd,
        not_before_ns: row.get(10)?,
        expires_ns: row.get(11)?,
        created_ns: row.get(12)?,
    })
}

fn proposal_from_sql(row: &rusqlite::Row<'_>) -> Result<RatificationProposalV1, rusqlite::Error> {
    let loop_str: String = row.get(2)?;
    let loop_kind = EnvelopeLoopKind::parse(&loop_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            e.to_string().into(),
        )
    })?;
    let status_str: String = row.get(4)?;
    let status = RatificationStatus::parse(&status_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            e.to_string().into(),
        )
    })?;
    Ok(RatificationProposalV1 {
        proposal_id: req_blob_16(row.get(0)?, "proposal_id")?,
        envelope_id: req_blob_16(row.get(1)?, "envelope_id")?,
        loop_kind,
        proof_bundle_blake3: req_blob_32(row.get(3)?, "proof_bundle_blake3")?,
        status,
        decision_receipt_blake3: opt_blob_32(row.get(5)?, "decision_receipt_blake3")?,
        created_ns: row.get(6)?,
        decided_ns: row.get(7)?,
    })
}

fn negotiation_from_sql(row: &rusqlite::Row<'_>) -> Result<A2aNegotiationStateV1, rusqlite::Error> {
    let rank_i64: i64 = row.get(2)?;
    let peer_trust_rank = u8::try_from(rank_i64).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Integer,
            "peer_trust_rank out of range".into(),
        )
    })?;
    let state_str: String = row.get(3)?;
    let state = A2aNegotiationState::parse(&state_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            e.to_string().into(),
        )
    })?;
    Ok(A2aNegotiationStateV1 {
        negotiation_id: req_blob_16(row.get(0)?, "negotiation_id")?,
        peer_card_blake3: req_blob_32(row.get(1)?, "peer_card_blake3")?,
        peer_trust_rank,
        state,
        contract_batch_id: opt_blob_16(row.get(4)?, "contract_batch_id")?,
        payload_cas_blake3: req_blob_32(row.get(5)?, "payload_cas_blake3")?,
        updated_ns: row.get(6)?,
    })
}

impl KernelStore {
    /// Inserts one signed `delegated_envelopes` row and pins `tighten_cedar_blake3` in `cas_pins`.
    pub fn insert_delegated_envelope(
        &self,
        env: &DelegatedPolicyEnvelopeV1,
    ) -> Result<(), KernelError> {
        if env.signature.len() != 64 {
            return Err(KernelError::Storage(
                "delegated_envelopes signature must be 64 bytes".to_owned(),
            ));
        }
        if env.expires_ns <= env.not_before_ns {
            return Err(KernelError::Storage(
                "delegated_envelopes expires_ns must exceed not_before_ns".to_owned(),
            ));
        }
        let owner_id = envelope_cas_owner_id("env", &env.envelope_id);
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin insert envelope tx: {e}")))?;
        tx.execute(
            "INSERT INTO delegated_envelopes (
                 envelope_id, workspace_id, template_id, tighten_cedar_blake3,
                 issuer_pubkey, signature, revocation_epoch, revoked_ns,
                 max_usd_total_micro, spent_micro_usd, not_before_ns, expires_ns, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                env.envelope_id.as_slice(),
                env.workspace_id.as_slice(),
                env.template_id.as_str(),
                env.tighten_cedar_blake3.as_slice(),
                env.issuer_pubkey.as_slice(),
                env.signature.as_slice(),
                i64::try_from(env.revocation_epoch)
                    .map_err(|_| KernelError::Storage("revocation_epoch overflow".to_owned()))?,
                env.revoked_ns,
                i64::try_from(env.max_usd_total_micro)
                    .map_err(|_| KernelError::Storage("max_usd_total_micro overflow".to_owned()))?,
                i64::try_from(env.spent_micro_usd)
                    .map_err(|_| KernelError::Storage("spent_micro_usd overflow".to_owned()))?,
                env.not_before_ns,
                env.expires_ns,
                env.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert delegated_envelopes: {e}")))?;
        pin_digest(&tx, env.tighten_cedar_blake3, owner_id, env.created_ns)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit insert envelope tx: {e}")))?;
        Ok(())
    }

    /// Reads one `delegated_envelopes` row by `envelope_id`.
    pub fn get_delegated_envelope(
        &self,
        envelope_id: [u8; 16],
    ) -> Result<Option<DelegatedPolicyEnvelopeV1>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT envelope_id, workspace_id, template_id, tighten_cedar_blake3,
                    issuer_pubkey, signature, revocation_epoch, revoked_ns,
                    max_usd_total_micro, spent_micro_usd, not_before_ns, expires_ns, created_ns
             FROM delegated_envelopes
             WHERE envelope_id = ?1",
            params![envelope_id.as_slice()],
            envelope_from_sql,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get delegated_envelopes: {e}")))
    }

    /// Lists `delegated_envelopes` rows optionally filtered by workspace and revocation state.
    pub fn list_delegated_envelopes(
        &self,
        workspace_id: Option<[u8; 16]>,
        include_revoked: bool,
        limit: usize,
    ) -> Result<Vec<DelegatedPolicyEnvelopeV1>, KernelError> {
        let cap = limit.clamp(1, MAX_ENVELOPE_LIST) as i64;
        let conn = self.lock()?;
        let mut out = Vec::new();
        let sql = match (workspace_id.is_some(), include_revoked) {
            (true, true) => {
                "SELECT envelope_id, workspace_id, template_id, tighten_cedar_blake3,
                        issuer_pubkey, signature, revocation_epoch, revoked_ns,
                        max_usd_total_micro, spent_micro_usd, not_before_ns, expires_ns, created_ns
                 FROM delegated_envelopes WHERE workspace_id = ?1
                 ORDER BY created_ns DESC LIMIT ?2"
            }
            (true, false) => {
                "SELECT envelope_id, workspace_id, template_id, tighten_cedar_blake3,
                        issuer_pubkey, signature, revocation_epoch, revoked_ns,
                        max_usd_total_micro, spent_micro_usd, not_before_ns, expires_ns, created_ns
                 FROM delegated_envelopes WHERE workspace_id = ?1 AND revoked_ns IS NULL
                 ORDER BY created_ns DESC LIMIT ?2"
            }
            (false, true) => {
                "SELECT envelope_id, workspace_id, template_id, tighten_cedar_blake3,
                        issuer_pubkey, signature, revocation_epoch, revoked_ns,
                        max_usd_total_micro, spent_micro_usd, not_before_ns, expires_ns, created_ns
                 FROM delegated_envelopes ORDER BY created_ns DESC LIMIT ?1"
            }
            (false, false) => {
                "SELECT envelope_id, workspace_id, template_id, tighten_cedar_blake3,
                        issuer_pubkey, signature, revocation_epoch, revoked_ns,
                        max_usd_total_micro, spent_micro_usd, not_before_ns, expires_ns, created_ns
                 FROM delegated_envelopes WHERE revoked_ns IS NULL
                 ORDER BY created_ns DESC LIMIT ?1"
            }
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list envelopes: {e}")))?;
        let rows = if let Some(ws) = workspace_id {
            stmt.query_map(params![ws.as_slice(), cap], envelope_from_sql)
        } else {
            stmt.query_map(params![cap], envelope_from_sql)
        }
        .map_err(|e| KernelError::Storage(format!("query list envelopes: {e}")))?;
        for r in rows {
            out.push(r.map_err(|e| KernelError::Storage(format!("read envelope row: {e}")))?);
        }
        Ok(out)
    }

    /// Revokes one envelope or all active envelopes and monotonically bumps `'delegated:*'`.
    pub fn revoke_delegated_envelopes(
        &self,
        envelope_id: Option<[u8; 16]>,
        revoke_all: bool,
        now_ns: i64,
    ) -> Result<(u64, u64, u64), KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin revoke envelopes tx: {e}")))?;
        let prev_epochs: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT signer_set_epoch, policy_epoch, freeze_epoch
                 FROM org_policy_state WHERE org_scope = ?1",
                params![DELEGATED_ORG_SCOPE_ALL],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read delegated org_policy_state: {e}")))?;
        let (signer_epoch, next_policy, next_freeze) = match prev_epochs {
            Some((s, p, f)) => (s, p.saturating_add(1), f.saturating_add(1)),
            None => (0, 1, 1),
        };
        let revoked_count = if revoke_all {
            tx.execute(
                "UPDATE delegated_envelopes
                 SET revoked_ns = ?1, revocation_epoch = ?2
                 WHERE revoked_ns IS NULL",
                params![now_ns, next_policy],
            )
            .map_err(|e| KernelError::Storage(format!("revoke all envelopes: {e}")))?
        } else if let Some(id) = envelope_id {
            tx.execute(
                "UPDATE delegated_envelopes
                 SET revoked_ns = ?1, revocation_epoch = ?2
                 WHERE envelope_id = ?3 AND revoked_ns IS NULL",
                params![now_ns, next_policy, id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("revoke envelope: {e}")))?
        } else {
            return Err(KernelError::Storage(
                "revoke requires envelope_id or revoke_all = true".to_owned(),
            ));
        };
        if revoke_all {
            tx.execute(
                "INSERT INTO org_policy_state (
                     org_scope, signer_set_epoch, policy_epoch, not_after_ns,
                     max_wall_ns, elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
                 ) VALUES (?1, ?2, ?3, ?4, 0, 0, 1, ?5, ?6)
                 ON CONFLICT(org_scope) DO UPDATE SET
                     policy_epoch = excluded.policy_epoch,
                     freeze_active = 1,
                     freeze_epoch = excluded.freeze_epoch,
                     updated_ns = excluded.updated_ns",
                params![
                    DELEGATED_ORG_SCOPE_ALL,
                    signer_epoch,
                    next_policy,
                    i64::MAX,
                    next_freeze,
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("upsert delegated freeze state: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit revoke envelopes tx: {e}")))?;
        Ok((revoked_count as u64, next_policy as u64, next_freeze as u64))
    }

    /// Inserts one `ratification_proposals` row and pins `proof_bundle_blake3` in `cas_pins`.
    pub fn insert_ratification_proposal(
        &self,
        prop: &RatificationProposalV1,
    ) -> Result<(), KernelError> {
        let owner_id = envelope_cas_owner_id("prop", &prop.proposal_id);
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin insert proposal tx: {e}")))?;
        tx.execute(
            "INSERT INTO ratification_proposals (
                 proposal_id, envelope_id, loop_kind, proof_bundle_blake3,
                 status, decision_receipt_blake3, created_ns, decided_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                prop.proposal_id.as_slice(),
                prop.envelope_id.as_slice(),
                prop.loop_kind.as_str(),
                prop.proof_bundle_blake3.as_slice(),
                prop.status.as_str(),
                prop.decision_receipt_blake3
                    .as_ref()
                    .map(<[u8; 32]>::as_slice),
                prop.created_ns,
                prop.decided_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert ratification_proposals: {e}")))?;
        pin_digest(&tx, prop.proof_bundle_blake3, owner_id, prop.created_ns)?;
        if let Some(receipt) = prop.decision_receipt_blake3 {
            pin_digest(&tx, receipt, owner_id, prop.created_ns)?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit insert proposal tx: {e}")))?;
        Ok(())
    }

    /// Lists `ratification_proposals` rows optionally filtered by status.
    pub fn list_ratification_proposals(
        &self,
        status_filter: Option<RatificationStatus>,
        limit: usize,
    ) -> Result<Vec<RatificationProposalV1>, KernelError> {
        let cap = limit.clamp(1, MAX_RATIFY_PROPOSAL_LIST) as i64;
        let conn = self.lock()?;
        let mut out = Vec::new();
        let sql = if status_filter.is_some() {
            "SELECT proposal_id, envelope_id, loop_kind, proof_bundle_blake3,
                    status, decision_receipt_blake3, created_ns, decided_ns
             FROM ratification_proposals WHERE status = ?1
             ORDER BY created_ns DESC LIMIT ?2"
        } else {
            "SELECT proposal_id, envelope_id, loop_kind, proof_bundle_blake3,
                    status, decision_receipt_blake3, created_ns, decided_ns
             FROM ratification_proposals ORDER BY created_ns DESC LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list proposals: {e}")))?;
        let rows = if let Some(st) = status_filter {
            stmt.query_map(params![st.as_str(), cap], proposal_from_sql)
        } else {
            stmt.query_map(params![cap], proposal_from_sql)
        }
        .map_err(|e| KernelError::Storage(format!("query list proposals: {e}")))?;
        for r in rows {
            out.push(r.map_err(|e| KernelError::Storage(format!("read proposal row: {e}")))?);
        }
        Ok(out)
    }

    /// Records a human ratification or rejection decision and pins `decision_receipt_blake3`.
    pub fn decide_ratification_proposal(
        &self,
        proposal_id: [u8; 16],
        ratify: bool,
        decision_receipt_blake3: [u8; 32],
        now_ns: i64,
    ) -> Result<Option<RatificationProposalV1>, KernelError> {
        let status = if ratify {
            RatificationStatus::Ratified
        } else {
            RatificationStatus::Rejected
        };
        let owner_id = envelope_cas_owner_id("prop", &proposal_id);
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin decide proposal tx: {e}")))?;
        let updated = tx
            .execute(
                "UPDATE ratification_proposals
                 SET status = ?2, decision_receipt_blake3 = ?3, decided_ns = ?4
                 WHERE proposal_id = ?1 AND status = 'Pending'",
                params![
                    proposal_id.as_slice(),
                    status.as_str(),
                    decision_receipt_blake3.as_slice(),
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update ratification_proposals: {e}")))?;
        if updated == 0 {
            tx.rollback()
                .map_err(|e| KernelError::Storage(format!("rollback decide proposal: {e}")))?;
            return Ok(None);
        }
        pin_digest(&tx, decision_receipt_blake3, owner_id, now_ns)?;
        let row = tx
            .query_row(
                "SELECT proposal_id, envelope_id, loop_kind, proof_bundle_blake3,
                        status, decision_receipt_blake3, created_ns, decided_ns
                 FROM ratification_proposals WHERE proposal_id = ?1",
                params![proposal_id.as_slice()],
                proposal_from_sql,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("reload proposal: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit decide proposal tx: {e}")))?;
        Ok(row)
    }

    /// Upserts one `a2a_contract_negotiations` row (strictly `peer_trust_rank = 0`) and pins digests.
    pub fn upsert_a2a_contract_negotiation(
        &self,
        neg: &A2aNegotiationStateV1,
    ) -> Result<(), KernelError> {
        if neg.peer_trust_rank != 0 {
            return Err(KernelError::Storage(
                "a2a_contract_negotiations requires peer_trust_rank = 0".to_owned(),
            ));
        }
        let owner_id = envelope_cas_owner_id("a2a", &neg.negotiation_id);
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin upsert a2a tx: {e}")))?;
        tx.execute(
            "INSERT INTO a2a_contract_negotiations (
                 negotiation_id, peer_card_blake3, peer_trust_rank, state,
                 contract_batch_id, payload_cas_blake3, updated_ns
             ) VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6)
             ON CONFLICT(negotiation_id) DO UPDATE SET
                 peer_card_blake3 = excluded.peer_card_blake3,
                 peer_trust_rank = 0,
                 state = excluded.state,
                 contract_batch_id = COALESCE(excluded.contract_batch_id, contract_batch_id),
                 payload_cas_blake3 = excluded.payload_cas_blake3,
                 updated_ns = excluded.updated_ns",
            params![
                neg.negotiation_id.as_slice(),
                neg.peer_card_blake3.as_slice(),
                neg.state.as_str(),
                neg.contract_batch_id.as_ref().map(<[u8; 16]>::as_slice),
                neg.payload_cas_blake3.as_slice(),
                neg.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert a2a_contract_negotiations: {e}")))?;
        pin_digest(&tx, neg.peer_card_blake3, owner_id, neg.updated_ns)?;
        pin_digest(&tx, neg.payload_cas_blake3, owner_id, neg.updated_ns)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit upsert a2a tx: {e}")))?;
        Ok(())
    }

    /// Reads one `a2a_contract_negotiations` row by `negotiation_id`.
    pub fn get_a2a_contract_negotiation(
        &self,
        negotiation_id: [u8; 16],
    ) -> Result<Option<A2aNegotiationStateV1>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT negotiation_id, peer_card_blake3, peer_trust_rank, state,
                    contract_batch_id, payload_cas_blake3, updated_ns
             FROM a2a_contract_negotiations WHERE negotiation_id = ?1",
            params![negotiation_id.as_slice()],
            negotiation_from_sql,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get a2a_contract_negotiations: {e}")))
    }

    /// Enqueues a `"srx_envelope_v1"` lifecycle audit entry into `audit_outbox`.
    pub fn enqueue_envelope_audit(
        &self,
        ext: &EnvelopeExtV1,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        require_clean_text("actor", actor)?;
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin envelope audit tx: {e}")))?;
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
        .map_err(|e| KernelError::Storage(format!("enqueue srx_envelope_v1 audit_outbox: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit envelope audit tx: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ddl::{
        KERNEL_SCHEMA_VERSION, KERNEL_V25_TABLE_COUNT, KERNEL_V25_USER_VERSION,
        KERNEL_V26_TABLE_COUNT, KERNEL_V26_USER_VERSION,
    };
    use crate::{AuditStore, OutboxRelay, SqliteOutboxRelay};
    use srx_kernel::{BreakerConfig, ENVELOPE_EXT_SCHEMA_VER};
    use std::fs;
    use std::path::PathBuf;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Result<Self, std::io::Error> {
            let dir = std::env::temp_dir().join(format!("srx-envelopes-{tag}-{}", Uuid::now_v7()));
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
    fn envelopes_proposals_a2a_pins_trigger_and_audit_promotion() -> TestResult {
        let dir = TempDir::new("crud")?;
        let kernel = KernelStore::open_at(&dir.0.join("srx-kernel.db"), 1_000)?;
        let audit = AuditStore::open(&dir.0.join("srx-audit.db"), BreakerConfig::default())?;
        assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V26_USER_VERSION);
        assert_eq!(kernel.user_version()?, KERNEL_V26_USER_VERSION);
        assert_eq!(kernel.table_count()?, KERNEL_V26_TABLE_COUNT);

        let env = DelegatedPolicyEnvelopeV1 {
            envelope_id: [0x01; 16],
            workspace_id: [0x02; 16],
            template_id: EnvelopeTemplateId::TwinReproPatch,
            tighten_cedar_blake3: [0x03; 32],
            issuer_pubkey: [0x04; 32],
            signature: vec![0x05; 64],
            revocation_epoch: 0,
            revoked_ns: None,
            max_usd_total_micro: 100_000,
            spent_micro_usd: 0,
            not_before_ns: 1_000,
            expires_ns: 5_000,
            created_ns: 1_000,
        };
        kernel.insert_delegated_envelope(&env)?;
        assert_eq!(kernel.list_delegated_envelopes(None, false, 10)?.len(), 1);

        let prop = RatificationProposalV1 {
            proposal_id: [0x11; 16],
            envelope_id: [0x01; 16],
            loop_kind: EnvelopeLoopKind::DevProd,
            proof_bundle_blake3: [0x12; 32],
            status: RatificationStatus::Pending,
            decision_receipt_blake3: None,
            created_ns: 1_200,
            decided_ns: None,
        };
        kernel.insert_ratification_proposal(&prop)?;
        let decided = kernel
            .decide_ratification_proposal([0x11; 16], true, [0x13; 32], 1_500)?
            .ok_or("missing proposal")?;
        assert_eq!(decided.status, RatificationStatus::Ratified);

        let neg = A2aNegotiationStateV1 {
            negotiation_id: [0x21; 16],
            peer_card_blake3: [0x22; 32],
            peer_trust_rank: 0,
            state: A2aNegotiationState::Counteroffered,
            contract_batch_id: None,
            payload_cas_blake3: [0x23; 32],
            updated_ns: 1_600,
        };
        kernel.upsert_a2a_contract_negotiation(&neg)?;
        assert_eq!(
            kernel.get_a2a_contract_negotiation([0x21; 16])?,
            Some(neg.clone())
        );
        let mut bad_rank = neg;
        bad_rank.peer_trust_rank = 1;
        assert!(kernel.upsert_a2a_contract_negotiation(&bad_rank).is_err());

        // Revoke all bumps delegated:* monotonically and rejects epoch rollback via trigger.
        let (rev_count, p_ep, f_ep) = kernel.revoke_delegated_envelopes(None, true, 2_000)?;
        assert_eq!(rev_count, 1);
        assert_eq!(p_ep, 1);
        assert_eq!(f_ep, 1);
        assert!(kernel.list_delegated_envelopes(None, false, 10)?.is_empty());
        {
            let conn = kernel.lock()?;
            assert!(
                conn.execute(
                    "UPDATE org_policy_state SET policy_epoch = 0 WHERE org_scope = ?1",
                    params![DELEGATED_ORG_SCOPE_ALL],
                )
                .is_err()
            );
            assert!(
                conn.execute(
                    "INSERT INTO a2a_contract_negotiations (
                         negotiation_id, peer_card_blake3, peer_trust_rank, state,
                         contract_batch_id, payload_cas_blake3, updated_ns
                     ) VALUES (?1, ?2, 1, 'Proposed', NULL, ?3, 1)",
                    params![
                        [0x99u8; 16].as_slice(),
                        [0x22u8; 32].as_slice(),
                        [0x23u8; 32].as_slice()
                    ],
                )
                .is_err()
            );
        }

        // Verify audit promotion into frozen v1 srx-audit.db.
        let ext = EnvelopeExtV1 {
            schema_ver: ENVELOPE_EXT_SCHEMA_VER,
            action: "revoke_all".to_owned(),
            envelope_id_hex: None,
            proposal_id_hex: None,
            negotiation_id_hex: None,
            template_id: None,
            state: Some("Revoked".to_owned()),
            digest_blake3: None,
            reason: Some("Emergency stop".to_owned()),
        };
        kernel.enqueue_envelope_audit(&ext, "alice", 2_100)?;
        let relay = SqliteOutboxRelay::new(&kernel, &audit);
        assert_eq!(relay.drain_batch(10, 2_200)?, 1);
        let aconn = rusqlite::Connection::open(dir.0.join("srx-audit.db"))?;
        let ext_jcs: String = aconn.query_row(
            "SELECT ext_jcs FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        assert!(ext_jcs.contains("srx_envelope_v1"));
        Ok(())
    }

    #[test]
    fn v25_to_v26_migration_upgrades_and_rolls_back_corrupt_table() -> TestResult {
        let dir = TempDir::new("mig")?;
        let db_path = dir.0.join("srx-kernel.db");
        let build_v25 = |extra: &str| {
            format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\nPRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;\n{}\n{}\n{}\n{}\n{}\nPRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;\n{}\n{}\n{extra}\nPRAGMA user_version = {KERNEL_V25_USER_VERSION};",
                crate::ddl::KERNEL_V1_DDL,
                crate::ddl::KERNEL_V2_DDL,
                crate::ddl::KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
                crate::ddl::KERNEL_V3_DDL,
                crate::ddl::KERNEL_V4_DDL,
                crate::ddl::KERNEL_V5_DDL,
                crate::ddl::KERNEL_V6_DDL,
                crate::ddl::KERNEL_V7_DDL,
                crate::ddl::KERNEL_V8_DDL,
                crate::ddl::KERNEL_V9_DDL,
                crate::ddl::KERNEL_V10_DDL,
                crate::ddl::KERNEL_V11_DDL,
                crate::ddl::KERNEL_V12_DDL,
                crate::ddl::KERNEL_V13_DDL,
                crate::ddl::KERNEL_V14_DDL,
                crate::ddl::KERNEL_V15_DDL,
                crate::ddl::KERNEL_V16_DDL,
                crate::ddl::KERNEL_V17_DDL,
                crate::ddl::KERNEL_V18_DDL,
                crate::ddl::KERNEL_V19_DDL,
                crate::ddl::KERNEL_V20_DDL,
                crate::ddl::KERNEL_V21_DDL,
                crate::ddl::KERNEL_V22_DDL,
                crate::ddl::KERNEL_V23_DDL,
                crate::ddl::KERNEL_V24_DDL,
                crate::ddl::KERNEL_V25_DDL,
            )
        };
        {
            let conn = rusqlite::Connection::open(&db_path)?;
            conn.execute_batch(&build_v25(""))?;
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(count as usize, KERNEL_V25_TABLE_COUNT);
        }
        let upgraded = KernelStore::open_at(&db_path, 9_000)?;
        assert_eq!(upgraded.user_version()?, KERNEL_V26_USER_VERSION);
        assert_eq!(upgraded.table_count()?, KERNEL_V26_TABLE_COUNT);
        drop(upgraded);

        let corrupt_path = dir.0.join("corrupt.db");
        {
            let conn = rusqlite::Connection::open(&corrupt_path)?;
            conn.execute_batch(&build_v25(
                "CREATE TABLE delegated_envelopes (bad_col INTEGER) STRICT;",
            ))?;
        }
        assert!(KernelStore::open_at(&corrupt_path, 9_500).is_err());
        let check = rusqlite::Connection::open(&corrupt_path)?;
        let ver: u32 = check.pragma_query_value(None, "user_version", |r| r.get(0))?;
        assert_eq!(ver, KERNEL_V25_USER_VERSION);
        Ok(())
    }
}
