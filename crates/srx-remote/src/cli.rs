//! Binary-private CLI handlers for `FF-162`/`FF-164` DevContainer validation and
//! `FF-112` ephemeral cloud VM lease lifecycle (`srx-kernel.db`).

use crate::{next_flag, now_unix_ns, parse_clean_path_flag, set_once};
use srx_proto::ConfigLayer;
use srx_remote::{
    CloudLeaseManager, CloudVmApproval, DevContainerTrustGrant, MAX_DEVCONTAINER_BYTES,
    MAX_RECIPES_TOML_BYTES, parse_devcontainer_jsonc, parse_environment_recipes,
    plan_devcontainer_session,
};
use srx_store::KernelStore;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use uuid::Uuid;

const KERNEL_DB_FILE: &str = "srx-kernel.db";

fn parse_config_layer(raw: &str) -> Result<ConfigLayer, String> {
    match raw {
        "trusted-repo-head" => Ok(ConfigLayer::TrustedRepoHead),
        "built-in" => Ok(ConfigLayer::BuiltIn),
        "user-global" => Ok(ConfigLayer::UserGlobal),
        "cli" => Ok(ConfigLayer::Cli),
        "org-mdm" => Ok(ConfigLayer::OrgMdm),
        other => Err(format!(
            "invalid --layer '{other}': expected trusted-repo-head, built-in, user-global, cli, or org-mdm"
        )),
    }
}

fn inspect_existing_kernel_db(state_dir: &Path) -> Result<Option<PathBuf>, String> {
    srx_sys::validate_clean_dir_path(state_dir, "cloud state dir").map_err(|e| e.to_string())?;
    let dir_meta = match std::fs::symlink_metadata(state_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("inspect cloud state dir failed: {e}")),
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err("cloud state dir must be a real directory, not a symlink".to_owned());
    }
    let db_path = state_dir.join(KERNEL_DB_FILE);
    let db_meta = match std::fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("inspect {KERNEL_DB_FILE} failed: {e}")),
    };
    if db_meta.file_type().is_symlink() || !db_meta.file_type().is_file() {
        return Err(format!(
            "{KERNEL_DB_FILE} must be a regular file, not a symlink"
        ));
    }
    Ok(Some(db_path))
}

fn parse_u64_flag(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid {flag} value '{raw}': expected non-negative integer"))
}

fn parse_i64_flag(raw: &str, flag: &str) -> Result<i64, String> {
    raw.parse::<i64>()
        .map_err(|_| format!("invalid {flag} value '{raw}': expected signed 64-bit integer"))
}

pub(crate) fn cmd_devcontainer_check(args: &[String]) -> Result<ExitCode, String> {
    let mut file_path: Option<PathBuf> = None;
    let mut trust_grant = false;
    let mut approved_by: Option<String> = None;
    let mut workspace_digest: Option<String> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                let raw = next_flag(args, &mut i, "--file")?;
                set_once(
                    &mut file_path,
                    parse_clean_path_flag(raw, "--file")?,
                    "--file",
                )?;
            }
            "--trust-grant" => trust_grant = true,
            "--approved-by" => set_once(
                &mut approved_by,
                next_flag(args, &mut i, "--approved-by")?.to_owned(),
                "--approved-by",
            )?,
            "--workspace-digest" => set_once(
                &mut workspace_digest,
                next_flag(args, &mut i, "--workspace-digest")?.to_owned(),
                "--workspace-digest",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown devcontainer-check option: {other}")),
        }
        i += 1;
    }

    if !trust_grant && (approved_by.is_some() || workspace_digest.is_some()) {
        return Err("--approved-by and --workspace-digest require --trust-grant".to_owned());
    }
    let grant = if trust_grant {
        let approver = approved_by
            .ok_or_else(|| "missing required --approved-by <id> for --trust-grant".to_owned())?;
        let digest = workspace_digest.ok_or_else(|| {
            "missing required --workspace-digest <digest> for --trust-grant".to_owned()
        })?;
        Some(DevContainerTrustGrant {
            workspace_digest: digest,
            approved_by: approver,
            allow_lifecycle_hooks: true,
        })
    } else {
        None
    };

    let path = file_path.ok_or_else(|| "missing required --file <path>".to_owned())?;
    let bytes = srx_sys::read_regular_file_capped(
        &path,
        MAX_DEVCONTAINER_BYTES as u64,
        "devcontainer.json",
    )
    .map_err(|e| e.to_string())?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| "devcontainer.json must be valid UTF-8".to_owned())?;
    let spec = parse_devcontainer_jsonc(&raw).map_err(|e| e.to_string())?;
    let plan = plan_devcontainer_session(&spec, grant.as_ref()).map_err(|e| e.to_string())?;
    let hooks_allowed = grant.is_some();

    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "valid": true,
                "name": spec.name,
                "image": plan.image,
                "dockerfile": plan.dockerfile,
                "remote_user": plan.remote_user,
                "workspace_folder": plan.workspace_folder,
                "forward_ports": plan.forward_ports,
                "run_args_count": plan.run_args.len(),
                "mounts_count": plan.mounts.len(),
                "approved_hook_count": plan.approved_hooks.len(),
                "hooks_allowed": hooks_allowed,
            })
        );
    } else {
        println!(
            "srx-remote devcontainer-check OK: workspace={} ports={} hooks={} hooks_allowed={hooks_allowed}",
            plan.workspace_folder,
            plan.forward_ports.len(),
            plan.approved_hooks.len(),
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn cmd_cloud_provision(args: &[String]) -> Result<ExitCode, String> {
    let mut recipes_path: Option<PathBuf> = None;
    let mut recipe_name: Option<String> = None;
    let mut layer_raw: Option<String> = None;
    let mut user_global_opt_in = false;
    let mut approved_cost: Option<u64> = None;
    let mut approved_ttl: Option<u64> = None;
    let mut client_token: Option<String> = None;
    let mut activate_instance: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut now_ns_opt: Option<i64> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--recipes" => {
                let raw = next_flag(args, &mut i, "--recipes")?;
                set_once(
                    &mut recipes_path,
                    parse_clean_path_flag(raw, "--recipes")?,
                    "--recipes",
                )?;
            }
            "--recipe" => set_once(
                &mut recipe_name,
                next_flag(args, &mut i, "--recipe")?.to_owned(),
                "--recipe",
            )?,
            "--layer" => set_once(
                &mut layer_raw,
                next_flag(args, &mut i, "--layer")?.to_owned(),
                "--layer",
            )?,
            "--user-global-opt-in" => user_global_opt_in = true,
            "--approved-cost-micro-usd" => {
                let raw = next_flag(args, &mut i, "--approved-cost-micro-usd")?;
                set_once(
                    &mut approved_cost,
                    parse_u64_flag(raw, "--approved-cost-micro-usd")?,
                    "--approved-cost-micro-usd",
                )?;
            }
            "--approved-ttl-secs" => {
                let raw = next_flag(args, &mut i, "--approved-ttl-secs")?;
                set_once(
                    &mut approved_ttl,
                    parse_u64_flag(raw, "--approved-ttl-secs")?,
                    "--approved-ttl-secs",
                )?;
            }
            "--client-token" => set_once(
                &mut client_token,
                next_flag(args, &mut i, "--client-token")?.to_owned(),
                "--client-token",
            )?,
            "--activate-instance" => set_once(
                &mut activate_instance,
                next_flag(args, &mut i, "--activate-instance")?.to_owned(),
                "--activate-instance",
            )?,
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(
                    &mut state_dir,
                    parse_clean_path_flag(raw, "--state-dir")?,
                    "--state-dir",
                )?;
            }
            "--now-ns" => {
                let raw = next_flag(args, &mut i, "--now-ns")?;
                set_once(
                    &mut now_ns_opt,
                    parse_i64_flag(raw, "--now-ns")?,
                    "--now-ns",
                )?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown cloud-provision option: {other}")),
        }
        i += 1;
    }

    let path = recipes_path.ok_or_else(|| "missing required --recipes <path>".to_owned())?;
    let target_name = recipe_name.ok_or_else(|| "missing required --recipe <name>".to_owned())?;
    let approved_cost_micro_usd = approved_cost
        .ok_or_else(|| "missing required --approved-cost-micro-usd <u64>".to_owned())?;
    let approved_ttl_secs =
        approved_ttl.ok_or_else(|| "missing required --approved-ttl-secs <u64>".to_owned())?;
    let layer = match layer_raw.as_deref() {
        Some(raw) => parse_config_layer(raw)?,
        None => ConfigLayer::TrustedRepoHead,
    };
    let now_ns = now_ns_opt.unwrap_or_else(now_unix_ns);
    let token = client_token.unwrap_or_else(|| format!("cli-{}", Uuid::now_v7().simple()));

    let bytes = srx_sys::read_regular_file_capped(
        &path,
        MAX_RECIPES_TOML_BYTES as u64,
        "environment_recipes TOML",
    )
    .map_err(|e| e.to_string())?;
    let toml_src = String::from_utf8(bytes)
        .map_err(|_| "environment_recipes TOML must be valid UTF-8".to_owned())?;
    let recipes = parse_environment_recipes(&toml_src, layer).map_err(|e| e.to_string())?;
    let recipe = recipes
        .into_iter()
        .find(|r| r.name == target_name)
        .ok_or_else(|| format!("recipe '{target_name}' not found in recipes file"))?;

    let persisted = state_dir.is_some();
    let store = if let Some(ref dir) = state_dir {
        let _confined =
            srx_sys::ensure_private_dir(dir, "cloud state dir").map_err(|e| e.to_string())?;
        KernelStore::open(&dir.join(KERNEL_DB_FILE)).map_err(|e| e.to_string())?
    } else {
        KernelStore::open_in_memory().map_err(|e| e.to_string())?
    };

    let mgr = CloudLeaseManager::new(&store);
    let approval = CloudVmApproval {
        user_global_opt_in,
        operator_approved_cost_micro_usd: approved_cost_micro_usd,
        operator_approved_ttl_secs: approved_ttl_secs,
    };
    let mut record = mgr
        .provision_lease(&recipe, approval, &token, now_ns)
        .map_err(|e| e.to_string())?;
    if let Some(inst_id) = activate_instance {
        mgr.activate_lease(record.lease_id, &inst_id)
            .map_err(|e| e.to_string())?;
        record.state = "active".to_owned();
        record.instance_id = Some(inst_id);
    }

    // Never emit client_token in stdout JSON or text output.
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "lease_id": record.lease_id.to_string(),
                "recipe": recipe.name,
                "provider": record.provider,
                "region": record.region,
                "instance_id": record.instance_id,
                "spend_cap_micro_usd": record.spend_cap_micro_usd,
                "state": record.state,
                "started_ns": record.started_ns,
                "expires_ns": record.expires_ns,
                "persisted": persisted,
            })
        );
    } else {
        println!(
            "srx-remote cloud-provision OK: lease={} recipe={} state={} instance={} persisted={persisted}",
            record.lease_id,
            recipe.name,
            record.state,
            record.instance_id.as_deref().unwrap_or("none"),
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn cmd_cloud_list(args: &[String]) -> Result<ExitCode, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(
                    &mut state_dir,
                    parse_clean_path_flag(raw, "--state-dir")?,
                    "--state-dir",
                )?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown cloud-list option: {other}")),
        }
        i += 1;
    }

    let dir = state_dir.ok_or_else(|| "missing required --state-dir <path>".to_owned())?;
    let leases = if let Some(db_path) = inspect_existing_kernel_db(&dir)? {
        let store = KernelStore::open_read_only(&db_path).map_err(|e| e.to_string())?;
        store
            .list_active_cloud_leases()
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    if as_json {
        // Redact client_token from every listed lease record.
        let redacted: Vec<serde_json::Value> = leases
            .iter()
            .map(|r| {
                serde_json::json!({
                    "lease_id": r.lease_id.to_string(),
                    "provider": r.provider,
                    "region": r.region,
                    "instance_id": r.instance_id,
                    "spend_cap_micro_usd": r.spend_cap_micro_usd,
                    "state": r.state,
                    "reap_attempts": r.reap_attempts,
                    "started_ns": r.started_ns,
                    "expires_ns": r.expires_ns,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "leases": redacted,
                "count": redacted.len(),
            })
        );
    } else if leases.is_empty() {
        println!("srx-remote cloud-list: 0 active lease(s)");
    } else {
        for r in &leases {
            println!(
                "lease={} provider={} region={} state={} instance={} expires_ns={}",
                r.lease_id,
                r.provider,
                r.region,
                r.state,
                r.instance_id.as_deref().unwrap_or("none"),
                r.expires_ns,
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn cmd_cloud_reap(args: &[String]) -> Result<ExitCode, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut now_ns_opt: Option<i64> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(
                    &mut state_dir,
                    parse_clean_path_flag(raw, "--state-dir")?,
                    "--state-dir",
                )?;
            }
            "--now-ns" => {
                let raw = next_flag(args, &mut i, "--now-ns")?;
                set_once(
                    &mut now_ns_opt,
                    parse_i64_flag(raw, "--now-ns")?,
                    "--now-ns",
                )?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown cloud-reap option: {other}")),
        }
        i += 1;
    }

    let dir = state_dir.ok_or_else(|| "missing required --state-dir <path>".to_owned())?;
    let now_ns = now_ns_opt.unwrap_or_else(now_unix_ns);
    if now_ns < 0 {
        return Err("now_ns must be non-negative".to_owned());
    }
    let reaped = if let Some(db_path) = inspect_existing_kernel_db(&dir)? {
        let store = KernelStore::open(&db_path).map_err(|e| e.to_string())?;
        CloudLeaseManager::new(&store)
            .reap_expired_leases(now_ns)
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    if as_json {
        let ids: Vec<String> = reaped.iter().map(Uuid::to_string).collect();
        println!(
            "{}",
            serde_json::json!({
                "reaped": ids,
                "count": ids.len(),
                "now_ns": now_ns,
            })
        );
    } else {
        println!(
            "srx-remote cloud-reap OK: reaped={} now_ns={now_ns}",
            reaped.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}
