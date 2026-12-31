//! Plain-English `srx taste` CLI commands, `--delivery-mode`, and `FutureCostBadgesV1` helpers (`RFC-H1`).

#[cfg(unix)]
use crate::client::rpc_call_structured_with_ext_caps;
#[cfg(unix)]
use crate::default_state_dir;
#[cfg(unix)]
use crate::print_or_json;
use clap::{Subcommand, ValueEnum};
use srx_proto::{DeliveryMode, FutureCostBadgesV1, GraphCompleteness};
#[cfg(unix)]
use srx_proto::{
    EXT_CAP_HAVO_V1, MAX_TASTE_LIST, SocketPlane, TasteMutateAction, TastePriorListReq,
    TastePriorListResp, TastePriorMutateReq, TastePriorMutateResp, rpc_kind,
};
use std::path::{Path, PathBuf};

/// CLI value enum for global `--delivery-mode` (`RFC-H1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum DeliveryModeArg {
    Scratch,
    #[default]
    Verified,
}

impl DeliveryModeArg {
    /// Converts this CLI argument into [`DeliveryMode`].
    #[allow(dead_code)]
    pub const fn to_proto(self) -> DeliveryMode {
        match self {
            Self::Scratch => DeliveryMode::Scratch,
            Self::Verified => DeliveryMode::Verified,
        }
    }
}

/// Subcommands under `srx taste` (`0x0DF2`, `0x0DF4`).
#[derive(Debug, Subcommand)]
pub enum TasteAction {
    /// Show repository taste priors and current reset epoch.
    Show {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        include_forgotten: bool,
        #[arg(long)]
        json: bool,
    },
    /// Clear taste prior counts and increment reset epoch.
    Reset {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Computes the canonical repository root `BLAKE3` hash matching `srxd`.
pub fn compute_repo_root_hash(repo: Option<&Path>) -> Result<[u8; 32], String> {
    let base = match repo {
        Some(path) => path.to_path_buf(),
        None => std::env::current_dir().map_err(|e| format!("read current directory: {e}"))?,
    };
    let canonical = std::fs::canonicalize(&base)
        .map_err(|e| format!("canonicalize repo root '{}': {e}", base.display()))?;
    Ok(*blake3::hash(canonical.to_string_lossy().as_bytes()).as_bytes())
}

/// Computes unweighted [`FutureCostBadgesV1`] from reverse fan-out and bounded 30-day VCS churn.
#[allow(dead_code)]
pub fn compute_future_cost_badges(
    repo_root: &Path,
    changed_paths: &[&str],
    reverse_fan_out: u32,
    graph_completeness: GraphCompleteness,
) -> FutureCostBadgesV1 {
    let churn_30d = srx_vcs::GixVcsReader::open(repo_root)
        .ok()
        .and_then(|reader| reader.files_churn_30d(changed_paths, 2_000, 500).ok());
    FutureCostBadgesV1 {
        reverse_fan_out,
        reverse_truncated: false,
        graph_completeness,
        churn_30d,
    }
}

#[cfg(unix)]
fn format_taste_list_human(resp: &TastePriorListResp, safe_mode: bool) -> String {
    let mut lines = Vec::new();
    if safe_mode {
        lines.push("Safe mode disables silent taste defaults.".to_owned());
    }
    lines.push(format!("reset epoch: {}", resp.reset_epoch));
    if resp.items.is_empty() {
        lines.push("No taste priors found.".to_owned());
        return lines.join("\n");
    }
    for item in &resp.items {
        let pinned = item.pinned_rule_id.as_deref().unwrap_or("none");
        let status = if item.forgotten_ns.is_some() {
            "forgotten"
        } else {
            "active"
        };
        lines.push(format!(
            "  {} = {} ({}, {}, accept={}, reject={}, pinned={})",
            item.decision_key,
            item.default_value,
            item.reversibility.as_str(),
            status,
            item.accept_count,
            item.reject_count,
            pinned
        ));
    }
    lines.join("\n")
}

/// Executes `srx taste` subcommands against `srxd` with `EXT_CAP_HAVO_V1`.
pub fn cmd_taste(action: TasteAction, global_json: bool, safe_mode: bool) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (action, global_json, safe_mode);
        Err("srx taste daemon RPC requires Unix domain sockets".to_owned())
    }
    #[cfg(unix)]
    match action {
        TasteAction::Show {
            repo,
            state_dir,
            include_forgotten,
            json,
        } => {
            let use_json = json || global_json;
            let repo_root_hash = compute_repo_root_hash(repo.as_deref())?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let limit = u16::try_from(MAX_TASTE_LIST).unwrap_or(u16::MAX);
            let req = TastePriorListReq {
                repo_root_hash,
                include_forgotten,
                limit,
            };
            let resp: TastePriorListResp = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_TASTE_PRIOR_LIST,
                &req,
                &[EXT_CAP_HAVO_V1],
            )
            .map_err(|e| e.to_string())?;
            let human = format_taste_list_human(&resp, safe_mode);
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(&val, use_json, &human)
        }
        TasteAction::Reset {
            repo,
            state_dir,
            json,
        } => {
            let use_json = json || global_json;
            let repo_root_hash = compute_repo_root_hash(repo.as_deref())?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let list_req = TastePriorListReq {
                repo_root_hash,
                include_forgotten: false,
                limit: 1,
            };
            let current: TastePriorListResp = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_TASTE_PRIOR_LIST,
                &list_req,
                &[EXT_CAP_HAVO_V1],
            )
            .map_err(|e| e.to_string())?;
            let req = TastePriorMutateReq {
                repo_root_hash,
                decision_key: None,
                pinned_rule_id: None,
                action: TasteMutateAction::ResetAll,
                expected_reset_epoch: current.reset_epoch,
            };
            let resp: TastePriorMutateResp = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_TASTE_PRIOR_MUTATE,
                &req,
                &[EXT_CAP_HAVO_V1],
            )
            .map_err(|e| e.to_string())?;
            let human = format!("Reset taste priors. New reset epoch: {}.", resp.reset_epoch);
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(&val, use_json, &human)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_mode_arg_maps_to_proto() {
        assert_eq!(DeliveryModeArg::default(), DeliveryModeArg::Verified);
        assert_eq!(DeliveryModeArg::Verified.to_proto(), DeliveryMode::Verified);
        assert_eq!(DeliveryModeArg::Scratch.to_proto(), DeliveryMode::Scratch);
    }

    #[test]
    fn repo_root_hash_matches_canonical_path_blake3() {
        let dir = std::env::temp_dir();
        let canonical = std::fs::canonicalize(&dir)
            .unwrap_or_else(|e| panic!("canonicalize temp_dir failed: {e}"));
        let expected = *blake3::hash(canonical.to_string_lossy().as_bytes()).as_bytes();
        let got = compute_repo_root_hash(Some(&dir))
            .unwrap_or_else(|e| panic!("compute_repo_root_hash failed: {e}"));
        assert_eq!(got, expected);
    }

    #[test]
    fn future_cost_badges_return_none_churn_for_non_repo() {
        let dir = std::env::temp_dir().join(format!(
            "srx_havo_nonrepo_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let badges =
            compute_future_cost_badges(&dir, &["src/lib.rs"], 4, GraphCompleteness::Partial);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(badges.reverse_fan_out, 4);
        assert_eq!(badges.graph_completeness, GraphCompleteness::Partial);
        assert_eq!(badges.churn_30d, None);
    }
}
