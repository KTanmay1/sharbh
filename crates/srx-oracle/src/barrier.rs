//! Isolated local `OracleBarrier` coordinator enforcing custody, budgets, and RO checks.

use crate::probe_budget::{MonotonicProbeBudget, OracleProbeExtJcs, OracleProbeKey};
use crate::{
    AuditorView, AuthorView, HoldoutProbe, OracleBarrier, OracleError, OracleReceipt, OracleStore,
    types::is_valid_identifier, walk_tree_custody,
};
use srx_proto::{Bucket, EvidenceTier, UnknownReason, Verdict, VerificationStatus};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

fn ct_eq_48(a: &[u8; 48], b: &[u8; 48]) -> bool {
    let mut diff = 0u8;
    for i in 0..48 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Local single-process holdout oracle barrier enforcing `specs/pty.md` §1.2 and §3.5–3.6.
pub struct LocalOracleBarrier<P: HoldoutProbe> {
    target_root: PathBuf,
    store: Arc<OracleStore>,
    probe: P,
    probe_budget: Mutex<MonotonicProbeBudget>,
    emitted_ext_jcs: Mutex<BTreeMap<OracleProbeKey, OracleProbeExtJcs>>,
}

impl<P: HoldoutProbe> LocalOracleBarrier<P> {
    /// Creates a barrier bound to `target_root`, an owned [`OracleStore`], and a [`HoldoutProbe`].
    pub fn new(target_root: PathBuf, store: Arc<OracleStore>, probe: P) -> Self {
        Self {
            target_root,
            store,
            probe,
            probe_budget: Mutex::new(MonotonicProbeBudget::new()),
            emitted_ext_jcs: Mutex::new(BTreeMap::new()),
        }
    }

    /// Rehydrates monotonic counts from `OracleStore` and reserves the next non-rewindable
    /// probe sequence (`1..=3`) for `(campaign_id, task_id, suite_id)`.
    fn reserve_monotonic_probe(&self, view: &AuthorView) -> Result<OracleProbeExtJcs, OracleError> {
        let mut budget =
            self.probe_budget
                .lock()
                .map_err(|_| OracleError::IsolationCheckFailed {
                    reason: "probe budget mutex poisoned".to_owned(),
                })?;
        let key = self.store.rehydrate_monotonic_budget(
            &mut budget,
            &view.task_id,
            &view.requested_suite_id,
        )?;
        let (_seq, ext) = budget.reserve_next(key.clone())?;
        drop(budget);
        let mut emitted =
            self.emitted_ext_jcs
                .lock()
                .map_err(|_| OracleError::IsolationCheckFailed {
                    reason: "emitted ext_jcs mutex poisoned".to_owned(),
                })?;
        emitted.insert(key, ext.clone());
        Ok(ext)
    }

    /// Returns the most recent [`OracleProbeExtJcs`] emitted for `key`, if any.
    pub fn last_probe_ext_jcs(&self, key: &OracleProbeKey) -> Option<OracleProbeExtJcs> {
        self.emitted_ext_jcs
            .lock()
            .ok()
            .and_then(|map| map.get(key).cloned())
    }

    /// Evaluates `view` and returns `(AuditorView, OracleProbeExtJcs JSON)` for mirroring into
    /// `srx-audit.db::oracle_receipts.ext_jcs`.
    pub fn evaluate_with_ext_jcs(
        &self,
        view: AuthorView,
    ) -> Result<(AuditorView, String), OracleError> {
        let (auditor_view, ext) = self.evaluate_inner(view)?;
        Ok((auditor_view, ext.to_ext_jcs_json()?))
    }

    fn evaluate_inner(
        &self,
        view: AuthorView,
    ) -> Result<(AuditorView, OracleProbeExtJcs), OracleError> {
        let now_ns = view.eval_utc.parse_rfc3339_utc_ns().ok_or_else(|| {
            OracleError::IsolationCheckFailed {
                reason: "eval_utc must be a valid RFC 3339 UTC timestamp ending in Z".to_owned(),
            }
        })?;
        if view.run_id == [0u8; 16]
            || !is_valid_identifier(&view.task_id)
            || !is_valid_identifier(&view.requested_suite_id)
        {
            return Err(OracleError::BarrierSchemaViolation);
        }
        if ct_eq_48(&view.candidate_tree_sha384.0, &[0u8; 48]) {
            return Err(OracleError::IsolationCheckFailed {
                reason: "candidate_tree_sha384 must not be all zeros".to_owned(),
            });
        }

        // 1. Two-halves liveness self-test before grading any candidate.
        let liveness = self.probe.run_liveness()?;
        if !is_valid_identifier(&liveness.detector_id)
            || !is_valid_identifier(&liveness.detector_version)
        {
            return Err(OracleError::BarrierSchemaViolation);
        }
        self.store.record_liveness(&liveness, now_ns)?;
        if !liveness.clean_control_ok || !liveness.planted_positive_ok {
            return Err(OracleError::DetectorInert {
                detector_id: liveness.detector_id,
            });
        }

        // 2. O_RDONLY | O_NOFOLLOW pre-run SHA-384 custody walk.
        let (pre_sha, _) = walk_tree_custody(&self.target_root)?;
        if !ct_eq_48(&pre_sha.0, &view.candidate_tree_sha384.0) {
            return Err(OracleError::IsolationCheckFailed {
                reason: "candidate_tree_sha384 does not match pre-run tree custody".to_owned(),
            });
        }

        // 3. Rehydrate monotonic cap (<= 3), emit ext_jcs, and commit pre-execution decrement.
        let ext_jcs = self.reserve_monotonic_probe(&view)?;
        let receipt_id = *Uuid::now_v7().as_bytes();
        let (_, remaining) =
            self.store
                .reserve_probe(receipt_id, &view, pre_sha, Bucket::Deterministic, now_ns)?;

        // 4. Execute holdout probe against target tree.
        let mut outcome = match self.probe.run_probe(&self.target_root, &view) {
            Ok(outcome) => outcome,
            Err(err) => {
                let safe_detail = crate::sanitize_oracle_text(&err.to_string(), 256);
                let _ = self.store.fail_probe(
                    receipt_id,
                    &view.eval_utc.0,
                    "OracleProbeError",
                    &safe_detail,
                    now_ns,
                );
                return Err(err);
            }
        };

        // 5. Post-run custody check verifying read-only integrity.
        let (post_sha, _) = match walk_tree_custody(&self.target_root) {
            Ok(res) => res,
            Err(err) => {
                let safe_detail = crate::sanitize_oracle_text(&err.to_string(), 256);
                let _ = self.store.fail_probe(
                    receipt_id,
                    &view.eval_utc.0,
                    "OraclePostCustodyError",
                    &safe_detail,
                    now_ns,
                );
                return Err(err);
            }
        };
        outcome.envelope.summary = crate::sanitize_oracle_text(&outcome.envelope.summary, 256);
        outcome.envelope.verifier_id =
            crate::sanitize_oracle_text(&outcome.envelope.verifier_id, 128);
        outcome.envelope.tool_version =
            crate::sanitize_oracle_text(&outcome.envelope.tool_version, 128);
        outcome.envelope.bucket = outcome.bucket;
        if outcome.bucket == Bucket::NonDeterministic {
            outcome.envelope.tier = outcome.envelope.tier.min(EvidenceTier::Heuristic);
        }
        outcome.envelope.verdict = outcome.envelope.status.to_verdict();
        outcome.envelope.pre_tree_sha384 = pre_sha;
        outcome.envelope.post_tree_sha384 = post_sha;
        outcome.envelope.eval_utc = view.eval_utc.0;

        if !ct_eq_48(&post_sha.0, &pre_sha.0) {
            outcome.envelope.read_only_verified = false;
            outcome.envelope.status = VerificationStatus::Unknown {
                reason: UnknownReason::TreeMutated,
            };
            outcome.envelope.verdict = Verdict::Unknown {
                reason: UnknownReason::TreeMutated,
            };
            self.store
                .complete_probe(receipt_id, post_sha, false, &outcome.envelope, now_ns)?;
            return Err(OracleError::ReadOnlyViolation);
        }

        outcome.envelope.read_only_verified = true;
        self.store
            .complete_probe(receipt_id, post_sha, true, &outcome.envelope, now_ns)?;

        Ok((
            AuditorView {
                run_id: view.run_id,
                receipt_id,
                suite_id: view.requested_suite_id,
                bucket: outcome.bucket,
                envelope: outcome.envelope,
                read_only_verified: true,
                probes_remaining: remaining,
                pre_tree_sha384: pre_sha,
                post_tree_sha384: post_sha,
            },
            ext_jcs,
        ))
    }
}

impl<P: HoldoutProbe> OracleBarrier for LocalOracleBarrier<P> {
    fn evaluate(&self, view: AuthorView) -> Result<AuditorView, OracleError> {
        let (auditor_view, _ext) = self.evaluate_inner(view)?;
        Ok(auditor_view)
    }

    fn pending_receipts(&self, limit: usize) -> Result<Vec<OracleReceipt>, OracleError> {
        self.store.pending_receipts(limit)
    }

    fn ack_receipts(&self, receipt_ids: &[[u8; 16]]) -> Result<(), OracleError> {
        self.store.ack_receipts(receipt_ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EvalUtc, ProbeLiveness, ProbeRunOutcome};
    use srx_proto::{Sha256Digest, Sha384Digest};
    use std::path::Path;

    struct DummyProbe;

    impl HoldoutProbe for DummyProbe {
        fn run_liveness(&self) -> Result<ProbeLiveness, OracleError> {
            Err(OracleError::BarrierSchemaViolation)
        }

        fn run_probe(
            &self,
            _target_root: &Path,
            _view: &AuthorView,
        ) -> Result<ProbeRunOutcome, OracleError> {
            Err(OracleError::BarrierSchemaViolation)
        }
    }

    #[test]
    fn evaluate_rejects_nil_run_id_and_all_zero_candidate_digest() -> Result<(), OracleError> {
        let store = Arc::new(OracleStore::open_in_memory(1_000)?);
        let barrier = LocalOracleBarrier::new(PathBuf::from("."), store, DummyProbe);

        let nil_run = AuthorView {
            run_id: [0u8; 16],
            task_id: "task-1".to_owned(),
            candidate_tree_sha384: Sha384Digest([0x11; 48]),
            requested_suite_id: "suite-1".to_owned(),
            eval_utc: EvalUtc("2026-01-01T00:00:00Z".to_owned()),
            candidate_bundle_sha256: Sha256Digest([0x33; 32]),
        };
        assert!(matches!(
            barrier.evaluate(nil_run),
            Err(OracleError::BarrierSchemaViolation)
        ));

        let zero_digest = AuthorView {
            run_id: [0x22; 16],
            task_id: "task-1".to_owned(),
            candidate_tree_sha384: Sha384Digest([0u8; 48]),
            requested_suite_id: "suite-1".to_owned(),
            eval_utc: EvalUtc("2026-01-01T00:00:00Z".to_owned()),
            candidate_bundle_sha256: Sha256Digest([0x33; 32]),
        };
        assert!(matches!(
            barrier.evaluate(zero_digest),
            Err(OracleError::IsolationCheckFailed { .. })
        ));
        Ok(())
    }
}

/// Extraction-audit report for a nightly off-box LoRA canary run (`RFC-H3`, `OQ-H3-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryExtractionReport {
    pub canaries_tested: u32,
    pub leaks_found: u32,
    pub eval_pass3_delta_bp: i32,
}

/// Enforces the blind canary extraction gate: `>= 64` synthetic canaries tested,
/// `0` leaks found, and `eval_pass3_delta_bp >= +500` (`+5 pp`).
pub fn evaluate_lora_canary_gate(report: &CanaryExtractionReport) -> Result<(), OracleError> {
    if report.canaries_tested < srx_proto::MIN_LORA_CANARY_CORPUS_SIZE {
        return Err(OracleError::IsolationCheckFailed {
            reason: format!(
                "canary corpus {} < required {}",
                report.canaries_tested,
                srx_proto::MIN_LORA_CANARY_CORPUS_SIZE
            ),
        });
    }
    if report.leaks_found > 0 {
        return Err(OracleError::IsolationCheckFailed {
            reason: format!(
                "canary extraction leaked {} synthetic secret(s)",
                report.leaks_found
            ),
        });
    }
    if report.eval_pass3_delta_bp < srx_proto::MIN_LORA_EVAL_PASS3_DELTA_BP {
        return Err(OracleError::IsolationCheckFailed {
            reason: format!(
                "LoRA pass^3 delta {} bp < required {} bp",
                report.eval_pass3_delta_bp,
                srx_proto::MIN_LORA_EVAL_PASS3_DELTA_BP
            ),
        });
    }
    Ok(())
}

/// Unconditionally blocks heuristic `ChangeValueRanker` callers from reading holdout suites.
pub fn deny_ranker_holdout_access() -> Result<(), OracleError> {
    Err(OracleError::IsolationCheckFailed {
        reason: "ChangeValueRanker is barred from holdout oracle access".to_owned(),
    })
}

#[cfg(test)]
mod evolution_oracle_tests {
    use super::*;

    #[test]
    fn canary_gate_enforces_corpus_zero_leaks_delta_and_denies_ranker() {
        let ok = CanaryExtractionReport {
            canaries_tested: 64,
            leaks_found: 0,
            eval_pass3_delta_bp: 500,
        };
        assert!(evaluate_lora_canary_gate(&ok).is_ok());
        assert!(
            evaluate_lora_canary_gate(&CanaryExtractionReport {
                canaries_tested: 63,
                ..ok
            })
            .is_err()
        );
        assert!(
            evaluate_lora_canary_gate(&CanaryExtractionReport {
                leaks_found: 1,
                ..ok
            })
            .is_err()
        );
        assert!(
            evaluate_lora_canary_gate(&CanaryExtractionReport {
                eval_pass3_delta_bp: 499,
                ..ok
            })
            .is_err()
        );
        assert!(deny_ranker_holdout_access().is_err());
    }
}
