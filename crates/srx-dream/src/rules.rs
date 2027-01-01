//! `TrustRank`-gated local AST rule storage and idle resource gating for `srx-dream` (`ADR-0040`).

use crate::budget::DreamError;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{LocalAstRuleRecord, LocalRuleState, TrustRank};
use srx_sys::{NativeFs, OsFs};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Maximum serialized byte size for one local AST rule file (`16 KiB`).
pub const MAX_LOCAL_RULE_BYTES: usize = 16 * 1024;
/// Maximum byte length for a rule's `ast_pattern`.
pub const MAX_AST_PATTERN_BYTES: usize = 2_048;
/// Maximum byte length for a rule identifier.
pub const MAX_RULE_ID_BYTES: usize = 96;
/// Minimum default `TrustRank` required to persist candidate local rules.
pub const DEFAULT_MIN_RULE_TRUST_RANK: TrustRank = TrustRank::VerifiedArtifact;
const MAX_SOURCE_ENVELOPE_IDS: usize = 64;
const MAX_RULE_DIR_ENTRIES: usize = 4_096;

/// Resource lease snapshot checked before running idle background rule extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdleResourceGate {
    pub available_ram_mib: u64,
    pub required_headroom_mib: u64,
    pub active_foreground_sessions: u32,
    pub idle_secs: u64,
    pub min_idle_secs: u64,
}

impl Default for IdleResourceGate {
    fn default() -> Self {
        Self {
            available_ram_mib: 2_048,
            required_headroom_mib: 512,
            active_foreground_sessions: 0,
            idle_secs: 300,
            min_idle_secs: 60,
        }
    }
}

impl IdleResourceGate {
    /// Fails closed when foreground sessions are active, idle time is too low, or RAM headroom is insufficient.
    pub fn check_admitted(&self) -> Result<(), DreamError> {
        if self.active_foreground_sessions > 0 {
            return Err(DreamError::InvalidBudget(format!(
                "idle dispatch blocked: {} active foreground session(s)",
                self.active_foreground_sessions
            )));
        }
        if self.idle_secs < self.min_idle_secs {
            return Err(DreamError::InvalidBudget(format!(
                "idle dispatch blocked: idle_secs {} below min_idle_secs {}",
                self.idle_secs, self.min_idle_secs
            )));
        }
        if self.available_ram_mib < self.required_headroom_mib {
            return Err(DreamError::InvalidBudget(format!(
                "idle dispatch blocked: available_ram_mib {} below required_headroom_mib {}",
                self.available_ram_mib, self.required_headroom_mib
            )));
        }
        Ok(())
    }
}

fn validate_dir_path(path: &Path) -> Result<(), DreamError> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw != raw.trim()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(DreamError::Ledger(
            "rules directory path is empty, traverses '..', or contains unsafe chars".to_owned(),
        ));
    }
    Ok(())
}

/// Resolves `$XDG_STATE_HOME/srx/rules` or `$HOME/.local/state/srx/rules`.
pub fn default_rules_dir() -> Result<PathBuf, DreamError> {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        let base = PathBuf::from(xdg);
        validate_dir_path(&base)?;
        if !base.is_absolute() {
            return Err(DreamError::Ledger(
                "XDG_STATE_HOME must be an absolute path".to_owned(),
            ));
        }
        return Ok(base.join("srx").join("rules"));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        let base = PathBuf::from(home);
        validate_dir_path(&base)?;
        if !base.is_absolute() {
            return Err(DreamError::Ledger(
                "HOME must be an absolute path".to_owned(),
            ));
        }
        return Ok(base.join(".local").join("state").join("srx").join("rules"));
    }
    Err(DreamError::Ledger(
        "neither XDG_STATE_HOME nor HOME is set to a valid absolute path".to_owned(),
    ))
}

fn is_valid_rule_id(rule_id: &str) -> bool {
    let bytes = rule_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_RULE_ID_BYTES {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validates a [`LocalAstRuleRecord`] against `TrustRank`, bounds, identifier, and secret rules.
pub fn validate_local_ast_rule(
    rule: &LocalAstRuleRecord,
    min_trust_rank: TrustRank,
) -> Result<(), DreamError> {
    if rule.trust_rank == TrustRank::UntrustedExternal {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "untrusted external proposal cannot persist a local rule".to_owned(),
        ));
    }
    if rule.trust_rank < min_trust_rank {
        return Err(DreamError::PromptOrSecretLeakDetected(format!(
            "rule trust_rank {:?} below required {:?}",
            rule.trust_rank, min_trust_rank
        )));
    }
    if rule.state == LocalRuleState::Active && rule.trust_rank < TrustRank::VerifiedArtifact {
        return Err(DreamError::PromptOrSecretLeakDetected(format!(
            "active local rule requires at least VerifiedArtifact trust_rank; got {:?}",
            rule.trust_rank
        )));
    }
    if !is_valid_rule_id(&rule.rule_id) {
        return Err(DreamError::InvalidBudget(
            "rule_id must be 1..=96 ASCII alphanumeric/'-'/'_' chars starting with alphanumeric"
                .to_owned(),
        ));
    }
    if rule.ast_pattern.trim().is_empty()
        || rule.ast_pattern.trim() != rule.ast_pattern
        || rule.ast_pattern.len() > MAX_AST_PATTERN_BYTES
        || rule
            .ast_pattern
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "ast_pattern failed bounds or control-char check".to_owned(),
        ));
    }
    let matcher = LinearSecretMatcher::new();
    let stripped: String = rule
        .ast_pattern
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    if matches!(
        matcher.scan(rule.ast_pattern.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) || matches!(
        matcher.scan(stripped.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "secret detected in ast_pattern".to_owned(),
        ));
    }
    if rule.source_envelope_ids.is_empty()
        || rule.source_envelope_ids.len() > MAX_SOURCE_ENVELOPE_IDS
        || rule.source_envelope_ids.contains(&[0u8; 16])
    {
        return Err(DreamError::InvalidBudget(
            "source_envelope_ids must contain 1..=64 non-zero envelope IDs".to_owned(),
        ));
    }
    if rule.created_ns <= 0 || rule.updated_ns < rule.created_ns {
        return Err(DreamError::InvalidBudget(
            "rule timestamps must satisfy 0 < created_ns <= updated_ns".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_real_rules_dir(rules_dir: &Path, create_missing: bool) -> Result<(), DreamError> {
    validate_dir_path(rules_dir)?;
    match fs::symlink_metadata(rules_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DreamError::Ledger(format!(
                    "rules dir must be a real non-symlink directory: {}",
                    rules_dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && create_missing => {
            srx_sys::ensure_private_dir(rules_dir, "dream-rules")
                .map_err(|e| DreamError::Ledger(format!("create rules dir failed: {e}")))?;
            Ok(())
        }
        Err(err) => Err(DreamError::Ledger(format!(
            "stat rules dir failed for {}: {err}",
            rules_dir.display()
        ))),
    }
}

/// Validates and atomically persists a [`LocalAstRuleRecord`] to `<rules_dir>/<rule_id>.json` (`0o600`).
pub fn persist_local_ast_rule(
    rules_dir: &Path,
    rule: &LocalAstRuleRecord,
    min_trust_rank: TrustRank,
) -> Result<PathBuf, DreamError> {
    validate_local_ast_rule(rule, min_trust_rank)?;
    ensure_real_rules_dir(rules_dir, true)?;

    let encoded = serde_json::to_vec_pretty(rule)
        .map_err(|e| DreamError::Ledger(format!("serialize local rule failed: {e}")))?;
    if encoded.len() > MAX_LOCAL_RULE_BYTES {
        return Err(DreamError::Ledger(format!(
            "serialized local rule size {} exceeds {MAX_LOCAL_RULE_BYTES} bytes",
            encoded.len()
        )));
    }

    let filename = format!("{}.json", rule.rule_id);
    let dest = rules_dir.join(&filename);
    if let Ok(existing_meta) = fs::symlink_metadata(&dest)
        && (existing_meta.file_type().is_symlink() || !existing_meta.file_type().is_file())
    {
        return Err(DreamError::Ledger(format!(
            "rule target must not be a symlink or special file: {}",
            dest.display()
        )));
    }

    let root = srx_sys::ensure_private_dir(rules_dir, "dream-rules")
        .map_err(|e| DreamError::Ledger(format!("prepare rules dir failed: {e}")))?;
    NativeFs
        .write_atomic_under(&root, &filename, &encoded)
        .map_err(|e| DreamError::Ledger(format!("write rule file failed: {e}")))?;
    Ok(dest)
}

fn map_local_rule_error(err: srx_policy::LocalRuleError) -> DreamError {
    match err {
        srx_policy::LocalRuleError::UntrustedWorkspace
        | srx_policy::LocalRuleError::UntrustedSourceRank(_)
        | srx_policy::LocalRuleError::TrustRankExceedsCeiling { .. }
        | srx_policy::LocalRuleError::LivenessCheckFailed { .. }
        | srx_policy::LocalRuleError::InvalidLivenessReceipt(_) => {
            DreamError::PromptOrSecretLeakDetected(err.to_string())
        }
        srx_policy::LocalRuleError::EmptySources
        | srx_policy::LocalRuleError::InvalidField(_)
        | srx_policy::LocalRuleError::InvalidStateTransition { .. } => {
            DreamError::InvalidBudget(err.to_string())
        }
    }
}

/// Persists a validated [`LocalAstRuleRecord`] only when `rules_dir` is strictly outside `workspace_root`.
pub fn persist_local_ast_rule_isolated(
    rules_dir: &Path,
    workspace_root: &Path,
    rule: &LocalAstRuleRecord,
    min_trust_rank: TrustRank,
) -> Result<PathBuf, DreamError> {
    if !srx_policy::is_local_rule_storage_isolated(rules_dir, workspace_root) {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "rules_dir must be isolated outside workspace_root".to_owned(),
        ));
    }
    persist_local_ast_rule(rules_dir, rule, min_trust_rank)
}

/// Validates a draft rule, promotes it via `srx_policy` two-halves receipt, and persists it isolated.
pub fn promote_and_persist_local_ast_rule(
    rules_dir: &Path,
    workspace_root: &Path,
    workspace_trusted: bool,
    source_trust_ranks: &[TrustRank],
    draft: &LocalAstRuleRecord,
    receipt: &srx_policy::TwoHalvesLivenessReceipt,
    now_ns: i64,
) -> Result<(LocalAstRuleRecord, PathBuf), DreamError> {
    srx_policy::validate_local_rule_draft(workspace_trusted, source_trust_ranks, draft)
        .map_err(map_local_rule_error)?;
    let active = srx_policy::promote_local_rule_with_receipt(draft, receipt, now_ns)
        .map_err(map_local_rule_error)?;
    let dest = persist_local_ast_rule_isolated(
        rules_dir,
        workspace_root,
        &active,
        DEFAULT_MIN_RULE_TRUST_RANK,
    )?;
    Ok((active, dest))
}

/// Loads all valid `.json` [`LocalAstRuleRecord`] files from `rules_dir` sorted by `rule_id`.
pub fn load_local_ast_rules(rules_dir: &Path) -> Result<Vec<LocalAstRuleRecord>, DreamError> {
    ensure_real_rules_dir(rules_dir, false)?;
    let mut out = Vec::new();
    for (idx, entry_res) in fs::read_dir(rules_dir)
        .map_err(|e| DreamError::Ledger(format!("read rules dir failed: {e}")))?
        .enumerate()
    {
        if idx >= MAX_RULE_DIR_ENTRIES {
            return Err(DreamError::Ledger(format!(
                "rules dir entry count exceeds {MAX_RULE_DIR_ENTRIES}"
            )));
        }
        let entry =
            entry_res.map_err(|e| DreamError::Ledger(format!("iterate rules dir failed: {e}")))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.ends_with(".json") {
            continue;
        }
        let path = entry.path();
        let link_meta = fs::symlink_metadata(&path)
            .map_err(|e| DreamError::Ledger(format!("stat rule file failed: {e}")))?;
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(DreamError::Ledger(format!(
                "rule entry must be a regular non-symlink file: {}",
                path.display()
            )));
        }
        let buf =
            srx_sys::read_regular_file_capped(&path, MAX_LOCAL_RULE_BYTES as u64, "dream-rule")
                .map_err(|e| DreamError::Ledger(format!("read rule file failed: {e}")))?;
        if buf.len() > MAX_LOCAL_RULE_BYTES {
            return Err(DreamError::Ledger(format!(
                "rule file exceeds {MAX_LOCAL_RULE_BYTES} bytes: {}",
                path.display()
            )));
        }
        let record: LocalAstRuleRecord = serde_json::from_slice(&buf)
            .map_err(|e| DreamError::Ledger(format!("parse rule file failed: {e}")))?;
        out.push(record);
    }
    out.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    Ok(out)
}

/// Minimum foreground input idle duration (ms) before speculative drafts may run (`RFC-H1B`).
pub const DEFAULT_SPECULATE_MIN_INPUT_IDLE_MS: u64 = 50;

/// Configuration for the fail-closed speculative pre-build idle gate (`RFC-H1B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateIdleConfig {
    pub opt_in: bool,
    pub allow_headless_mains: bool,
    pub max_compile_leases: usize,
    pub max_ram_mib: u64,
    pub min_input_idle_ms: u64,
    pub cloud_spend_cap_micro_usd: u64,
}

impl Default for SpeculateIdleConfig {
    fn default() -> Self {
        Self {
            opt_in: false,
            allow_headless_mains: false,
            max_compile_leases: srx_proto::MAX_SPECULATE_COMPILE_LEASES,
            max_ram_mib: srx_proto::MAX_SPECULATE_RAM_MIB,
            min_input_idle_ms: DEFAULT_SPECULATE_MIN_INPUT_IDLE_MS,
            cloud_spend_cap_micro_usd: srx_proto::DEFAULT_SPECULATE_CLOUD_CAP_MICRO_USD,
        }
    }
}

/// Runtime sample evaluated by [`check_speculate_admission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpeculateAdmissionInput {
    pub power_state: srx_sys::RawPowerState,
    pub probe_status: srx_sys::RawProbeStatus,
    pub active_compile_leases: usize,
    pub aggregate_ram_mib: u64,
    pub input_idle_ms: u64,
    pub priority_u8: u8,
    pub scope_frozen: bool,
    pub safe_mode: bool,
    pub projected_cloud_spend_micro_usd: u64,
}

/// Outcome of evaluating the `RFC-H1B` fail-closed speculative admission gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeculateAdmissionVerdict {
    Admitted,
    PowerSkip(String),
    Yielded(String),
    Blocked(String),
}

fn is_bidi_or_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E01EF}'
    )
}

fn sanitize_speculate_reason(raw: &str) -> String {
    const MAX_LEN: usize = 256;
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible_format(*c))
        .enumerate()
    {
        if count >= MAX_LEN {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Checks whether a speculative build tick may start or continue under `RFC-H1B` bounds.
pub fn check_speculate_admission(
    cfg: &SpeculateIdleConfig,
    input: &SpeculateAdmissionInput,
) -> SpeculateAdmissionVerdict {
    if input.safe_mode {
        return SpeculateAdmissionVerdict::Blocked("safe mode disables speculation".to_owned());
    }
    if !cfg.opt_in {
        return SpeculateAdmissionVerdict::Blocked(
            "speculation disabled (opt_in=false)".to_owned(),
        );
    }
    if input.scope_frozen {
        return SpeculateAdmissionVerdict::Blocked(
            "speculation scope 'speculate:drafts' is frozen".to_owned(),
        );
    }
    if !srx_sys::is_speculation_power_admitted(
        input.power_state,
        input.probe_status,
        cfg.allow_headless_mains,
    ) {
        return SpeculateAdmissionVerdict::PowerSkip(format!(
            "power gate closed (state={:?}, status={:?})",
            input.power_state, input.probe_status
        ));
    }
    if input.priority_u8 != 0 {
        return SpeculateAdmissionVerdict::Blocked(format!(
            "speculation requires BackgroundIo priority 0, got {}",
            input.priority_u8
        ));
    }
    let lease_cap = cfg
        .max_compile_leases
        .min(srx_proto::MAX_SPECULATE_COMPILE_LEASES);
    if lease_cap == 0 || input.active_compile_leases >= lease_cap {
        return SpeculateAdmissionVerdict::Blocked(format!(
            "compile lease cap reached ({}/{lease_cap})",
            input.active_compile_leases
        ));
    }
    let ram_cap = cfg.max_ram_mib.min(srx_proto::MAX_SPECULATE_RAM_MIB);
    if ram_cap == 0 || input.aggregate_ram_mib > ram_cap {
        return SpeculateAdmissionVerdict::Blocked(format!(
            "aggregate RAM {} MiB exceeds cap {ram_cap} MiB",
            input.aggregate_ram_mib
        ));
    }
    let min_idle_ms = cfg
        .min_input_idle_ms
        .max(DEFAULT_SPECULATE_MIN_INPUT_IDLE_MS);
    if input.input_idle_ms < min_idle_ms {
        return SpeculateAdmissionVerdict::Yielded(format!(
            "foreground input idle {} ms below {min_idle_ms} ms",
            input.input_idle_ms
        ));
    }
    if input.projected_cloud_spend_micro_usd > cfg.cloud_spend_cap_micro_usd {
        return SpeculateAdmissionVerdict::Blocked(format!(
            "projected cloud spend {} exceeds cap {}",
            input.projected_cloud_spend_micro_usd, cfg.cloud_spend_cap_micro_usd
        ));
    }
    SpeculateAdmissionVerdict::Admitted
}

/// Result summary for one bounded `srx-dream --serve` speculative worker tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeculateServeTick {
    pub verdict: SpeculateAdmissionVerdict,
    pub work_executed: bool,
    pub aborted_mid_tick: bool,
    pub power_state: String,
    pub probe_status: String,
    pub ac_power_skips_delta: u64,
    pub speculative_evictions_delta: u64,
}

/// Runs one bounded speculative worker tick, re-checking power and freeze before and after work.
#[allow(clippy::too_many_arguments)]
pub fn run_speculate_serve_tick<P, F, W>(
    cfg: &SpeculateIdleConfig,
    probe: &P,
    is_frozen: F,
    active_compile_leases: usize,
    aggregate_ram_mib: u64,
    input_idle_ms: u64,
    safe_mode: bool,
    projected_cloud_spend_micro_usd: u64,
    work: W,
) -> SpeculateServeTick
where
    P: srx_sys::PowerSourceProbe,
    F: Fn() -> bool,
    W: FnOnce() -> Result<(), DreamError>,
{
    let (power_state, probe_status) = probe.probe_power();
    let input = SpeculateAdmissionInput {
        power_state,
        probe_status,
        active_compile_leases,
        aggregate_ram_mib,
        input_idle_ms,
        priority_u8: 0,
        scope_frozen: is_frozen(),
        safe_mode,
        projected_cloud_spend_micro_usd,
    };
    let initial = check_speculate_admission(cfg, &input);
    if initial != SpeculateAdmissionVerdict::Admitted {
        let power_skip = u64::from(matches!(initial, SpeculateAdmissionVerdict::PowerSkip(_)));
        return SpeculateServeTick {
            verdict: initial,
            work_executed: false,
            aborted_mid_tick: false,
            power_state: format!("{power_state:?}"),
            probe_status: format!("{probe_status:?}"),
            ac_power_skips_delta: power_skip,
            speculative_evictions_delta: 0,
        };
    }

    if let Err(err) = work() {
        return SpeculateServeTick {
            verdict: SpeculateAdmissionVerdict::Blocked(sanitize_speculate_reason(
                &err.to_string(),
            )),
            work_executed: true,
            aborted_mid_tick: true,
            power_state: format!("{power_state:?}"),
            probe_status: format!("{probe_status:?}"),
            ac_power_skips_delta: 0,
            speculative_evictions_delta: 1,
        };
    }

    let (post_power, post_status) = probe.probe_power();
    let post_input = SpeculateAdmissionInput {
        power_state: post_power,
        probe_status: post_status,
        active_compile_leases,
        aggregate_ram_mib,
        input_idle_ms,
        priority_u8: 0,
        scope_frozen: is_frozen(),
        safe_mode,
        projected_cloud_spend_micro_usd,
    };
    let post = check_speculate_admission(cfg, &post_input);
    if post != SpeculateAdmissionVerdict::Admitted {
        let power_skip = u64::from(matches!(post, SpeculateAdmissionVerdict::PowerSkip(_)));
        return SpeculateServeTick {
            verdict: post,
            work_executed: true,
            aborted_mid_tick: true,
            power_state: format!("{post_power:?}"),
            probe_status: format!("{post_status:?}"),
            ac_power_skips_delta: power_skip,
            speculative_evictions_delta: 1,
        };
    }

    SpeculateServeTick {
        verdict: SpeculateAdmissionVerdict::Admitted,
        work_executed: true,
        aborted_mid_tick: false,
        power_state: format!("{post_power:?}"),
        probe_status: format!("{post_status:?}"),
        ac_power_skips_delta: 0,
        speculative_evictions_delta: 0,
    }
}

#[cfg(test)]
mod speculate_tests {
    use super::*;
    use srx_sys::{PowerSourceProbe, RawPowerState, RawProbeStatus};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct SeqProbe {
        states: Vec<(RawPowerState, RawProbeStatus)>,
        idx: AtomicUsize,
    }

    impl PowerSourceProbe for SeqProbe {
        fn probe_power(&self) -> (RawPowerState, RawProbeStatus) {
            let i = self.idx.fetch_add(1, Ordering::Relaxed);
            self.states
                .get(i)
                .or_else(|| self.states.last())
                .copied()
                .unwrap_or((RawPowerState::Unknown, RawProbeStatus::Unsupported))
        }
    }

    fn base_cfg() -> SpeculateIdleConfig {
        SpeculateIdleConfig {
            opt_in: true,
            ..SpeculateIdleConfig::default()
        }
    }

    fn base_input() -> SpeculateAdmissionInput {
        SpeculateAdmissionInput {
            power_state: RawPowerState::Ac,
            probe_status: RawProbeStatus::Live,
            active_compile_leases: 0,
            aggregate_ram_mib: 1_024,
            input_idle_ms: 100,
            priority_u8: 0,
            scope_frozen: false,
            safe_mode: false,
            projected_cloud_spend_micro_usd: 0,
        }
    }

    #[test]
    fn admission_gate_fails_closed_for_power_safe_mode_caps_and_yield() {
        let cfg = base_cfg();
        assert_eq!(
            check_speculate_admission(&cfg, &base_input()),
            SpeculateAdmissionVerdict::Admitted
        );

        for (state, status) in [
            (RawPowerState::Battery, RawProbeStatus::Live),
            (RawPowerState::LowPower, RawProbeStatus::Live),
            (RawPowerState::Unknown, RawProbeStatus::Live),
            (RawPowerState::Unknown, RawProbeStatus::Unsupported),
        ] {
            let mut input = base_input();
            input.power_state = state;
            input.probe_status = status;
            assert!(matches!(
                check_speculate_admission(&cfg, &input),
                SpeculateAdmissionVerdict::PowerSkip(_)
            ));
        }

        // Safe mode, lease cap 2, RAM cap 12_288 MiB, priority > 0, cloud spend > 0.
        let mut safe = base_input();
        safe.safe_mode = true;
        assert!(matches!(
            check_speculate_admission(&cfg, &safe),
            SpeculateAdmissionVerdict::Blocked(_)
        ));

        let mut lease_full = base_input();
        lease_full.active_compile_leases = 2;
        assert!(matches!(
            check_speculate_admission(&cfg, &lease_full),
            SpeculateAdmissionVerdict::Blocked(_)
        ));

        let mut ram_high = base_input();
        ram_high.aggregate_ram_mib = 12_289;
        assert!(matches!(
            check_speculate_admission(&cfg, &ram_high),
            SpeculateAdmissionVerdict::Blocked(_)
        ));

        let mut prio = base_input();
        prio.priority_u8 = 1;
        assert!(matches!(
            check_speculate_admission(&cfg, &prio),
            SpeculateAdmissionVerdict::Blocked(_)
        ));

        let mut spend = base_input();
        spend.projected_cloud_spend_micro_usd = 1;
        assert!(matches!(
            check_speculate_admission(&cfg, &spend),
            SpeculateAdmissionVerdict::Blocked(_)
        ));

        // Input idle < 50 ms yields immediately.
        let mut busy = base_input();
        busy.input_idle_ms = 49;
        assert!(matches!(
            check_speculate_admission(&cfg, &busy),
            SpeculateAdmissionVerdict::Yielded(_)
        ));
    }

    #[test]
    fn serve_tick_aborts_on_mid_tick_freeze_or_battery_drop() {
        let cfg = base_cfg();
        let probe = SeqProbe {
            states: vec![
                (RawPowerState::Ac, RawProbeStatus::Live),
                (RawPowerState::Battery, RawProbeStatus::Live),
            ],
            idx: AtomicUsize::new(0),
        };
        let tick =
            run_speculate_serve_tick(&cfg, &probe, || false, 0, 512, 100, false, 0, || Ok(()));
        assert!(tick.work_executed);
        assert!(tick.aborted_mid_tick);
        assert_eq!(tick.ac_power_skips_delta, 1);
        assert_eq!(tick.speculative_evictions_delta, 1);

        let frozen = AtomicBool::new(false);
        let ac_probe = SeqProbe {
            states: vec![(RawPowerState::Ac, RawProbeStatus::Live)],
            idx: AtomicUsize::new(0),
        };
        let tick_freeze = run_speculate_serve_tick(
            &cfg,
            &ac_probe,
            || frozen.load(Ordering::Relaxed),
            0,
            512,
            100,
            false,
            0,
            || {
                frozen.store(true, Ordering::Relaxed);
                Ok(())
            },
        );
        assert!(tick_freeze.aborted_mid_tick);
        assert_eq!(tick_freeze.speculative_evictions_delta, 1);
        assert!(matches!(
            tick_freeze.verdict,
            SpeculateAdmissionVerdict::Blocked(_)
        ));
    }

    #[test]
    fn admission_gate_enforces_ram_zero_idle_floor_and_sanitizes_work_errors() {
        let mut zero_ram_cfg = base_cfg();
        zero_ram_cfg.max_ram_mib = 0;
        let mut zero_ram_input = base_input();
        zero_ram_input.aggregate_ram_mib = 0;
        assert!(matches!(
            check_speculate_admission(&zero_ram_cfg, &zero_ram_input),
            SpeculateAdmissionVerdict::Blocked(_)
        ));

        let mut zero_idle_cfg = base_cfg();
        zero_idle_cfg.min_input_idle_ms = 0;
        let mut busy = base_input();
        busy.input_idle_ms = 49;
        assert!(matches!(
            check_speculate_admission(&zero_idle_cfg, &busy),
            SpeculateAdmissionVerdict::Yielded(_)
        ));

        let cfg = base_cfg();
        let ac_probe = SeqProbe {
            states: vec![(RawPowerState::Ac, RawProbeStatus::Live)],
            idx: AtomicUsize::new(0),
        };
        let huge_dirty = format!("boom\x1b[31m\n\u{202E}{}", "x".repeat(400));
        let tick = run_speculate_serve_tick(
            &cfg,
            &ac_probe,
            || false,
            0,
            512,
            100,
            false,
            0,
            || Err(DreamError::Verifier(huge_dirty.clone())),
        );
        assert!(tick.aborted_mid_tick);
        match tick.verdict {
            SpeculateAdmissionVerdict::Blocked(msg) => {
                assert!(!msg.contains('\x1b'));
                assert!(!msg.contains('\n'));
                assert!(!msg.contains('\u{202E}'));
                assert!(msg.ends_with("..."));
                assert!(msg.len() <= 259);
            }
            other => panic!("expected Blocked verdict, got {other:?}"),
        }
    }
}
