#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Offline self-refine worker backed by `Bucket D` verification and `srx-oracle` (`FF-040`).

pub mod budget;
pub mod ledger;
pub mod redact;
pub mod rules;
pub mod worker;

pub(crate) use srx_proto::is_invisible_format;

pub use budget::{
    DreamBudget, DreamBudgetTracker, DreamError, MAX_DREAM_ORACLE_PROBES_CAP, MAX_DREAM_ROUNDS_CAP,
    MAX_DREAM_STALL_CAP, MAX_DREAM_TOKENS_CAP, MAX_DREAM_WALL_MS_CAP, MAX_SCORE_MILLI, StopReason,
};
pub use ledger::{DreamJournalRecord, DreamLedger, DreamRecoveryState, MAX_DREAM_LEDGER_BYTES};
pub use redact::{
    CandidateProposal, FORBIDDEN_PROMPT_KEYS, MAX_CANDIDATE_ID_BYTES, MAX_DIFF_SUMMARY_BYTES,
    MAX_METADATA_ENTRIES, MAX_METADATA_KEY_BYTES, MAX_METADATA_VALUE_BYTES, compute_prompt_digest,
    sanitize_proposal_for_admission,
};
pub use rules::{
    DEFAULT_MIN_RULE_TRUST_RANK, DEFAULT_SPECULATE_MIN_INPUT_IDLE_MS, IdleResourceGate,
    MAX_AST_PATTERN_BYTES, MAX_LOCAL_RULE_BYTES, MAX_RULE_ID_BYTES, SpeculateAdmissionInput,
    SpeculateAdmissionVerdict, SpeculateIdleConfig, SpeculateServeTick, check_speculate_admission,
    default_rules_dir, load_local_ast_rules, persist_local_ast_rule,
    persist_local_ast_rule_isolated, promote_and_persist_local_ast_rule, run_speculate_serve_tick,
    validate_local_ast_rule,
};
pub use worker::{
    CandidateProposer, DeterministicVerifier, DreamRunConfig, DreamRunSummary, DreamWorker,
    EvolutionCandidateProposal, RoundContext, validate_evolution_candidate_proposal,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_format_blocks_line_separators_and_hangul_filler() {
        for ch in ['\u{2028}', '\u{2029}', '\u{3164}', '\u{E0001}'] {
            assert!(
                is_invisible_format(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_format('a'));
    }
}
