//! CLI handlers for `srx checker` (`RFC-H1C`, `0x0DF6..=0x0DF8`).

use clap::Subcommand;
#[cfg(unix)]
use srx_proto::{
    CheckerLibListReqV1, CheckerLibListRespV1, CheckerLifecycleState, CheckerMutateOp,
    CheckerMutateReqV1, CheckerMutateRespV1, EXT_CAP_CHECKER_LIB_V1, SocketPlane,
    SymbolLeaseStatusReqV1, SymbolLeaseStatusRespV1, TrustRank, rpc_kind,
};
use std::path::PathBuf;

/// Subcommands for `srx checker`.
#[derive(Debug, Clone, Subcommand)]
pub enum CheckerAction {
    /// List `Lane 1` `.wasm` checkers, metrics, and quarantine counts.
    List {
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Promote a verified `srx_eval_v1` checker with a `TwoHalvesLivenessReceipt`.
    Promote {
        checker_id: String,
        #[arg(long)]
        wasm_blake3: String,
        #[arg(long)]
        liveness_receipt_blake3: String,
        #[arg(long, default_value = "operator_signed")]
        trust_rank: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restore a quarantined checker back to `Active`.
    Restore {
        checker_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Retire a checker permanently using an `ApprovalReceipt` digest.
    Retire {
        checker_id: String,
        #[arg(long)]
        approval_blake3: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect contention-gated symbol edit leases and index completeness.
    Leases {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|e| format!("invalid {label} hex: {e}"))?;
    }
    Ok(out)
}

#[cfg(unix)]
fn parse_trust_rank(raw: &str) -> Result<TrustRank, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "operator_signed" | "4" => Ok(TrustRank::OperatorSigned),
        "verified_artifact" | "3" => Ok(TrustRank::VerifiedArtifact),
        "tool_output" | "2" => Ok(TrustRank::ToolOutput),
        "repo_unverified" | "1" => Ok(TrustRank::RepoUnverified),
        "untrusted_external" | "0" => Ok(TrustRank::UntrustedExternal),
        other => Err(format!("invalid trust rank '{other}'")),
    }
}

#[cfg(unix)]
fn parse_hex_16_opt(raw: Option<String>, label: &str) -> Result<Option<[u8; 16]>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let clean = val.trim().replace('-', "");
    if clean.len() != 32 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 32 hex characters or a UUID"));
    }
    let mut out = [0u8; 16];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &clean[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|e| format!("invalid {label}: {e}"))?;
    }
    Ok(Some(out))
}

fn format_leases_human(
    occ_enabled: bool,
    partial_index_badge: bool,
    tier2_fallback_count: u64,
    leases_len: usize,
) -> String {
    let badge = if partial_index_badge {
        " (Partial code index)"
    } else {
        ""
    };
    format!(
        "occ_enabled={occ_enabled}{badge} tier2_fallback_count={tier2_fallback_count} active_leases={leases_len}"
    )
}

/// Executes a `srx checker` subcommand.
pub fn cmd_checker(action: CheckerAction, global_json: bool) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (action, global_json, parse_hex_32);
        Err("srx checker requires Unix domain sockets".to_owned())
    }
    #[cfg(unix)]
    {
        match action {
            CheckerAction::List {
                state,
                limit,
                state_dir,
                json,
            } => {
                let state_filter = state
                    .as_deref()
                    .map(CheckerLifecycleState::parse)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let req = CheckerLibListReqV1 {
                    state_filter,
                    limit: Some(limit),
                };
                let resp: CheckerLibListRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_CHECKER_LIB_LIST,
                    &req,
                    &[EXT_CAP_CHECKER_LIB_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "checkers={} quarantined={} pruned_total={}",
                    resp.items.len(),
                    resp.quarantined_count,
                    resp.pruned_total
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            CheckerAction::Promote {
                checker_id,
                wasm_blake3,
                liveness_receipt_blake3,
                trust_rank,
                reason,
                state_dir,
                json,
            } => {
                let req = CheckerMutateReqV1 {
                    op: CheckerMutateOp::Promote,
                    checker_id,
                    wasm_blake3: Some(parse_hex_32(&wasm_blake3, "wasm_blake3")?),
                    liveness_receipt_blake3: Some(parse_hex_32(
                        &liveness_receipt_blake3,
                        "liveness_receipt_blake3",
                    )?),
                    retired_approval_blake3: None,
                    source_trust_rank: Some(parse_trust_rank(&trust_rank)?),
                    session_tainted: false,
                    liveness_clean_passed: true,
                    liveness_planted_caught: true,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: CheckerMutateRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_CHECKER_LIB_MUTATE,
                    &req,
                    &[EXT_CAP_CHECKER_LIB_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "checker={} state={} audit_seq={}",
                    resp.stat.checker_id,
                    resp.stat.state.as_str(),
                    resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            CheckerAction::Restore {
                checker_id,
                reason,
                state_dir,
                json,
            } => {
                let req = CheckerMutateReqV1 {
                    op: CheckerMutateOp::Restore,
                    checker_id,
                    wasm_blake3: None,
                    liveness_receipt_blake3: None,
                    retired_approval_blake3: None,
                    source_trust_rank: Some(TrustRank::OperatorSigned),
                    session_tainted: false,
                    liveness_clean_passed: false,
                    liveness_planted_caught: false,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: CheckerMutateRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_CHECKER_LIB_MUTATE,
                    &req,
                    &[EXT_CAP_CHECKER_LIB_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "checker={} restored state={} audit_seq={}",
                    resp.stat.checker_id,
                    resp.stat.state.as_str(),
                    resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            CheckerAction::Retire {
                checker_id,
                approval_blake3,
                reason,
                state_dir,
                json,
            } => {
                let req = CheckerMutateReqV1 {
                    op: CheckerMutateOp::Retire,
                    checker_id,
                    wasm_blake3: None,
                    liveness_receipt_blake3: None,
                    retired_approval_blake3: Some(parse_hex_32(
                        &approval_blake3,
                        "approval_blake3",
                    )?),
                    source_trust_rank: Some(TrustRank::OperatorSigned),
                    session_tainted: false,
                    liveness_clean_passed: false,
                    liveness_planted_caught: false,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: CheckerMutateRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_CHECKER_LIB_MUTATE,
                    &req,
                    &[EXT_CAP_CHECKER_LIB_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "checker={} retired audit_seq={}",
                    resp.stat.checker_id, resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            CheckerAction::Leases {
                workspace,
                limit,
                state_dir,
                json,
            } => {
                let req = SymbolLeaseStatusReqV1 {
                    workspace_id: parse_hex_16_opt(workspace, "workspace")?,
                    limit: Some(limit),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: SymbolLeaseStatusRespV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_SYMBOL_LEASE_STATUS,
                        &req,
                        &[EXT_CAP_CHECKER_LIB_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format_leases_human(
                    resp.occ_enabled,
                    resp.partial_index_badge,
                    resp.tier2_fallback_count,
                    resp.leases.len(),
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkers_cli_parses_hex32_and_formats_partial_index_badge() {
        assert!(parse_hex_32(&"ab".repeat(32), "wasm_blake3").is_ok());
        assert!(parse_hex_32("short", "wasm_blake3").is_err());
        assert!(parse_hex_32(&"zz".repeat(32), "wasm_blake3").is_err());

        let exact = format_leases_human(true, false, 0, 2);
        assert!(!exact.contains("Partial code index"));
        let partial = format_leases_human(false, true, 3, 0);
        assert!(partial.contains("Partial code index"));
    }
}
