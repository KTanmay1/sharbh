#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated blind holdout oracle barrier (`srx-oracle`, `specs/pty.md`).

pub mod barrier;
pub mod custody;
pub mod experiment;
pub mod probe;
pub mod probe_budget;
pub mod store;
pub mod types;

pub(crate) use srx_proto::is_invisible_format;

pub(crate) fn sanitize_oracle_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() || is_invisible_format(c) => continue,
            c => c,
        };
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

pub use barrier::{
    CanaryExtractionReport, LocalOracleBarrier, deny_ranker_holdout_access,
    evaluate_lora_canary_gate,
};
pub use custody::{
    MAX_CUSTODY_DEPTH, MAX_CUSTODY_FILE_BYTES, MAX_CUSTODY_FILES, MAX_CUSTODY_TOTAL_BYTES,
    walk_tree_custody,
};
pub use experiment::{
    ArmEvaluation, ExperimentCandidate, MAX_PARALLEL_ORACLE_ARMS, ParallelExperimentReport,
    evaluate_experiment_arms,
};
pub use probe::{
    BoundedCommandProbe, DEFAULT_PROBE_OUTPUT_BYTES, DEFAULT_PROBE_TIMEOUT_MS,
    MAX_HOLDOUT_PROGRAM_BYTES, MAX_PROBE_ARG_BYTES, MAX_PROBE_ARGS, MAX_PROBE_OUTPUT_BYTES,
    MAX_PROBE_PROGRAM_BYTES, MAX_PROBE_TIMEOUT_MS, MIN_PROBE_OUTPUT_BYTES, SAFE_PROBE_PATH,
    classify_exit_code, compute_suite_binding_sha256, constant_time_eq_32,
    legacy_unbound_rule_pack_sha256, resolve_and_hash_holdout_program, validate_probe_args,
};
pub use store::{MAX_RECEIPT_QUERY_LIMIT, ORACLE_V1_DDL, OracleStore};
pub use types::{
    AuditorView, AuthorView, CustodyEntry, EvalUtc, HoldoutProbe, MAX_AUTHOR_VIEW_BYTES,
    OracleBarrier, OracleError, OracleReceipt, ProbeLiveness, ProbeRunOutcome, ProofDecayedHoldout,
    ReproOracleRunner, decode_author_view_json,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oracle_sanitizer_strips_line_separators_and_hangul_filler() {
        for ch in ['\u{2028}', '\u{2029}', '\u{3164}', '\u{E0001}'] {
            assert!(
                is_invisible_format(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        let cleaned = sanitize_oracle_text("ok\u{2028}\u{2029}\u{3164}done", 64);
        assert_eq!(cleaned, "okdone");
    }
}
