#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Lazy pure-Rust `srx-remote` worker binary (`0 MB` idle RSS) exposing
//! `env-sync`, `FF-003` `forward-check`, `FF-110` `wsl-check`, `FF-111` `ssh-check`,
//! `FF-112` cloud leases, `FF-113` `layout-check`, `FF-118` `oauth-check`,
//! `FF-122` `dispatch-check`, `FF-162`/`FF-164` `devcontainer-check`, and
//! deterministic `archive-pack`/`archive-verify`.

mod cli;

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use srx_policy::LinearSecretMatcher;
use srx_proto::{EgressTier, ProtoVersion, Sha256Digest};
use srx_remote::{
    ForwardLeaseStore, HostOAuthBroker, HostOAuthBrokerConfig, MAX_LAYOUT_JSON_BYTES,
    MAX_STAGED_BINARY_BYTES, MAX_SYNC_ENV_VARS, MAX_WILDCARD_FORWARDS, MAX_WSL_RELAY_BINARY_BYTES,
    ManagedRemoteServer, PaneLayoutNode, RemoteError, RemoteForwardPolicy, RemoteForwardRegistry,
    RemoteForwardRequest, RemoteServerPlan, SshEnvSnapshot, SshEnvSyncPlan, SshEnvSyncPolicy,
    TransactionalSshActivator, TransactionalSshEnvSyncer, WildcardHttpsZone, WslAuthChallenge,
    WslDistroSpec, WslTransportBinding, compute_pkce_s256_challenge, sanitize_and_validate_layout,
    sign_wsl_challenge, verify_wsl_challenge, verify_wsl_launch,
};
use std::collections::BTreeMap;
use std::env;
use std::net::SocketAddr;
use std::path::{Component, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

fn print_help() {
    println!(
        "srx-remote - SSH env sync, FF-003 forward, FF-110 WSL vsock, FF-111 SSH upgrade, FF-113 layout, and FF-118 OAuth worker"
    );
    println!();
    println!("USAGE:");
    println!(
        "  srx-remote env-sync --target <id> --allow <KEY>... [--set KEY=VAL]... [--allow-remove] [--apply] [--state-dir <path>] [--json]"
    );
    println!("  srx-remote env-list --state-dir <path> [--target <id>] [--json]");
    println!("  srx-remote env-clear --state-dir <path> --target <id> [--json]");
    println!(
        "  srx-remote forward-check --host-id <id> --zone <base_domain> --cert-san <*.base_domain> --cert-sha256 <hex64> --cert-not-after-ns <i64> --port <u16> [--ttl-secs <u64>] [--egress airgap|lan|internet] [--state-dir <path>] [--json]"
    );
    println!("  srx-remote forward-list --state-dir <path> [--json]");
    println!("  srx-remote forward-revoke --state-dir <path> --id <uuid_hex|fqdn> [--json]");
    println!(
        "  srx-remote wsl-check --distro <name> --binary <abs_path> --sha256 <hex64> [--cid <u32> --port <u32> | --tcp-loopback <u16> | --tcp-any <addr>] [--login-shell] [--json]"
    );
    println!("  srx-remote layout-check --file <path> [--json]");
    println!(
        "  srx-remote ssh-check --binary <abs_path> --plan <json_path> --verifying-key <hex64> [--host-proto <major.minor>] [--active-epoch-ns <i64>] [--simulate-probe-fail] [--json]"
    );
    println!(
        "  srx-remote oauth-check --bind <SocketAddr> --provider-host <host> [--ttl-secs <i64>] [--json]"
    );
    println!(
        "  srx-remote devcontainer-check --file <path> [--trust-grant --approved-by <id> --workspace-digest <digest>] [--json]"
    );
    println!(
        "  srx-remote cloud-provision --recipes <path> --recipe <name> --approved-cost-micro-usd <u64> --approved-ttl-secs <u64> [--layer <layer>] [--user-global-opt-in] [--client-token <id>] [--activate-instance <id>] [--state-dir <path>] [--now-ns <i64>] [--json]"
    );
    println!("  srx-remote cloud-list --state-dir <path> [--json]");
    println!("  srx-remote cloud-reap --state-dir <path> [--now-ns <i64>] [--json]");
    println!(
        "  srx-remote dispatch-check --host-id <id> --transport <ssh|vsock|iroh|quic> [--host-egress airgap|lan|internet] [--required-egress airgap|lan|internet] [--unhealthy] [--cargo-arg <arg>]... [--isolated-target-dir <path>] [--json]"
    );
    println!(
        "  srx-remote archive-pack --dir <path> --out <path> [--max-archive-bytes <u64>] [--max-file-count <u32>] [--json]"
    );
    println!(
        "  srx-remote archive-verify --file <path> [--expected-sha256 <hex64>] [--max-archive-bytes <u64>] [--max-file-count <u32>] [--json]"
    );
    println!("  srx-remote --help");
    println!("  srx-remote --version");
}

pub(crate) fn next_flag<'a>(
    args: &'a [String],
    i: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub(crate) fn set_once<T>(slot: &mut Option<T>, val: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    *slot = Some(val);
    Ok(())
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(format!("invalid {label}: expected 64 ASCII hex characters"));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| format!("invalid {label}: expected 64 ASCII hex characters"))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| format!("invalid {label}: expected 64 ASCII hex characters"))?;
    }
    Ok(out)
}

pub(crate) fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(1)
        .max(1)
}

fn cmd_env_sync(args: &[String]) -> Result<ExitCode, String> {
    let mut target: Option<String> = None;
    let mut allowed: Vec<String> = Vec::new();
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    let mut allow_remove = false;
    let mut apply = false;
    let mut as_json = false;
    let mut state_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => set_once(
                &mut target,
                next_flag(args, &mut i, "--target")?.to_owned(),
                "--target",
            )?,
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                if raw.trim().is_empty()
                    || raw != raw.trim()
                    || raw.starts_with('-')
                    || raw.chars().any(srx_proto::is_invisible_or_control)
                {
                    return Err(format!("invalid --state-dir '{raw}'"));
                }
                set_once(&mut state_dir, PathBuf::from(raw), "--state-dir")?;
            }
            "--allow" => {
                if allowed.len() >= MAX_SYNC_ENV_VARS {
                    return Err(format!(
                        "too many --allow entries (max {MAX_SYNC_ENV_VARS})"
                    ));
                }
                allowed.push(next_flag(args, &mut i, "--allow")?.to_owned());
            }
            "--set" => {
                let raw = next_flag(args, &mut i, "--set")?;
                let Some((k, v)) = raw.split_once('=') else {
                    return Err(format!("invalid --set '{raw}': expected KEY=VALUE"));
                };
                if k.is_empty() {
                    return Err(format!("invalid --set '{raw}': key must be non-empty"));
                }
                if entries.contains_key(k) {
                    return Err(format!("duplicate --set key '{k}'"));
                }
                entries.insert(k.to_owned(), v.to_owned());
            }
            "--allow-remove" => allow_remove = true,
            "--apply" => apply = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown env-sync option: {other}")),
        }
        i += 1;
    }

    let target_id = target.ok_or_else(|| "missing required --target <id>".to_owned())?;
    let policy =
        SshEnvSyncPolicy::with_allowed_keys(allowed, allow_remove).map_err(|e| e.to_string())?;
    let (syncer, current, active_epoch) = if let Some(ref dir) = state_dir {
        let loaded = TransactionalSshEnvSyncer::load_state_dir(dir).map_err(|e| e.to_string())?;
        let (snap, epoch) = loaded
            .active_snapshot(&target_id)
            .map_err(|e| e.to_string())?;
        (loaded, snap, epoch)
    } else {
        (TransactionalSshEnvSyncer::new(), SshEnvSnapshot::empty(), 0)
    };
    let desired = SshEnvSnapshot::from_entries(entries, &policy).map_err(|e| e.to_string())?;
    if active_epoch == i64::MAX {
        return Err("env sync epoch exhausted".to_owned());
    }
    let epoch_ns = now_unix_ns().max(active_epoch + 1);
    let plan = SshEnvSyncPlan::build(&target_id, &current, &desired, &policy, epoch_ns)
        .map_err(|e| e.to_string())?;
    let posix_exports = plan.render_posix_exports().map_err(|e| e.to_string())?;
    let persisted = apply && state_dir.is_some();
    if apply {
        let _ = syncer
            .apply_with_rollback(&plan, &policy)
            .map_err(|e| e.to_string())?;
        if let Some(ref dir) = state_dir {
            syncer.save_state_dir(dir).map_err(|e| e.to_string())?;
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "target_id": plan.target_id,
                "applied": apply,
                "persisted": persisted,
                "epoch_ns": plan.epoch_ns,
                "base_digest_hex": hex_encode(&plan.base_digest),
                "target_digest_hex": hex_encode(&plan.target_digest),
                "added": plan.diff.added.len(),
                "updated": plan.diff.updated.len(),
                "removed": plan.diff.removed.len(),
                "unchanged": plan.diff.unchanged,
                "posix_exports": posix_exports,
            })
        );
    } else {
        println!(
            "srx-remote env-sync: target={} applied={} persisted={} added={} updated={} removed={} unchanged={}",
            plan.target_id,
            apply,
            persisted,
            plan.diff.added.len(),
            plan.diff.updated.len(),
            plan.diff.removed.len(),
            plan.diff.unchanged
        );
        if !posix_exports.is_empty() {
            println!("{posix_exports}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn parse_state_dir_flag(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(format!("invalid --state-dir '{raw}'"));
    }
    Ok(PathBuf::from(raw))
}

fn cmd_forward_check(args: &[String]) -> Result<ExitCode, String> {
    let mut host_id: Option<String> = None;
    let mut zone_domain: Option<String> = None;
    let mut cert_san: Option<String> = None;
    let mut cert_sha256_raw: Option<String> = None;
    let mut cert_not_after_ns: Option<i64> = None;
    let mut port: Option<u16> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut egress: Option<EgressTier> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--host-id" => set_once(
                &mut host_id,
                next_flag(args, &mut i, "--host-id")?.to_owned(),
                "--host-id",
            )?,
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, parse_state_dir_flag(raw)?, "--state-dir")?;
            }
            "--zone" => set_once(
                &mut zone_domain,
                next_flag(args, &mut i, "--zone")?.to_owned(),
                "--zone",
            )?,
            "--cert-san" => set_once(
                &mut cert_san,
                next_flag(args, &mut i, "--cert-san")?.to_owned(),
                "--cert-san",
            )?,
            "--cert-sha256" => set_once(
                &mut cert_sha256_raw,
                next_flag(args, &mut i, "--cert-sha256")?.to_owned(),
                "--cert-sha256",
            )?,
            "--cert-not-after-ns" => {
                let raw = next_flag(args, &mut i, "--cert-not-after-ns")?;
                let parsed = raw
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --cert-not-after-ns value: {raw}"))?;
                set_once(&mut cert_not_after_ns, parsed, "--cert-not-after-ns")?;
            }
            "--port" => {
                let raw = next_flag(args, &mut i, "--port")?;
                let parsed = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --port value: {raw}"))?;
                set_once(&mut port, parsed, "--port")?;
            }
            "--ttl-secs" => {
                let raw = next_flag(args, &mut i, "--ttl-secs")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --ttl-secs value: {raw}"))?;
                set_once(&mut ttl_secs, parsed, "--ttl-secs")?;
            }
            "--egress" => {
                let raw = next_flag(args, &mut i, "--egress")?;
                let tier = match raw {
                    "airgap" => EgressTier::AirgapLocal,
                    "lan" => EgressTier::LanVpnMesh,
                    "internet" => EgressTier::InternetRelay,
                    other => {
                        return Err(format!(
                            "invalid --egress '{other}'; expected airgap, lan, or internet"
                        ));
                    }
                };
                set_once(&mut egress, tier, "--egress")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown forward-check option: {other}")),
        }
        i += 1;
    }

    let host_id = host_id.ok_or_else(|| "missing required --host-id <id>".to_owned())?;
    let base_domain =
        zone_domain.ok_or_else(|| "missing required --zone <base_domain>".to_owned())?;
    let wildcard_cert_san =
        cert_san.ok_or_else(|| "missing required --cert-san <*.base_domain>".to_owned())?;
    let cert_sha256_str =
        cert_sha256_raw.ok_or_else(|| "missing required --cert-sha256 <hex64>".to_owned())?;
    let cert_sha256 = parse_hex_32(&cert_sha256_str, "--cert-sha256")?;
    let cert_not_after_ns =
        cert_not_after_ns.ok_or_else(|| "missing required --cert-not-after-ns <i64>".to_owned())?;
    let local_port = port.ok_or_else(|| "missing required --port <u16>".to_owned())?;
    let egress_tier = egress.unwrap_or(EgressTier::AirgapLocal);
    let now_ns = now_unix_ns();

    let mut hasher = Sha256::new();
    hasher.update(Uuid::now_v7().as_bytes());
    hasher.update(now_ns.to_le_bytes());
    let mut secret_key: [u8; 32] = hasher.finalize().into();
    if secret_key == [0u8; 32] {
        secret_key[0] = 1;
    }

    let policy = RemoteForwardPolicy {
        egress_tier,
        wildcard_zone: Some(WildcardHttpsZone {
            base_domain,
            wildcard_cert_san,
            cert_sha256,
            cert_not_after_ns,
        }),
        max_forwards: MAX_WILDCARD_FORWARDS,
        default_ttl_secs: ttl_secs.unwrap_or(900),
    };
    let mut registry =
        RemoteForwardRegistry::try_new(policy, secret_key).map_err(|e| e.to_string())?;
    let lease = registry
        .issue_lease(
            &RemoteForwardRequest {
                host_id: host_id.clone(),
                local_port,
                ttl_secs,
                forward_uuid: *Uuid::now_v7().as_bytes(),
            },
            now_ns,
        )
        .map_err(|e| e.to_string())?;
    RemoteForwardRegistry::validate_no_metadata_leak(&lease.fqdn, &[host_id.as_str()])
        .map_err(|e| e.to_string())?;

    let forward_uuid_hex = hex_encode(&lease.forward_uuid);
    let persisted = state_dir.is_some();
    let active_count = if let Some(ref dir) = state_dir {
        let mut store = ForwardLeaseStore::load_state_dir(dir).map_err(|e| e.to_string())?;
        let _ = store
            .record_lease(&lease, now_ns)
            .map_err(|e| e.to_string())?;
        store.save_state_dir(dir).map_err(|e| e.to_string())?;
        store.active_count(now_ns)
    } else {
        1
    };

    if as_json {
        // Never print `cookie_token_hex` on stdout.
        println!(
            "{}",
            serde_json::json!({
                "forward_uuid_hex": forward_uuid_hex,
                "host_id": lease.host_id,
                "local_port": lease.local_port,
                "opaque_label": lease.opaque_label,
                "fqdn": lease.fqdn,
                "https_origin": lease.https_origin,
                "expires_ns": lease.expires_ns,
                "persisted": persisted,
                "active_count": active_count,
            })
        );
    } else {
        println!(
            "srx-remote forward-check: id={} host={} port={} origin={} expires_ns={} persisted={} active={}",
            forward_uuid_hex,
            lease.host_id,
            lease.local_port,
            lease.https_origin,
            lease.expires_ns,
            persisted,
            active_count
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_forward_list(args: &[String]) -> Result<ExitCode, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, parse_state_dir_flag(raw)?, "--state-dir")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown forward-list option: {other}")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir <path>".to_owned())?;
    let store = ForwardLeaseStore::load_state_dir(&dir).map_err(|e| e.to_string())?;
    let (active, expired_count) = store.active_leases(now_unix_ns());
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "active_count": active.len(),
                "expired_count": expired_count,
                "leases": active,
            })
        );
    } else {
        println!(
            "srx-remote forward-list: active={} expired={}",
            active.len(),
            expired_count
        );
        for lease in &active {
            println!(
                "  {} {} -> {}:{} (expires_ns={})",
                lease.forward_uuid_hex,
                lease.https_origin,
                lease.host_id,
                lease.local_port,
                lease.expires_ns
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_forward_revoke(args: &[String]) -> Result<ExitCode, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut lease_id: Option<String> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, parse_state_dir_flag(raw)?, "--state-dir")?;
            }
            "--id" => set_once(
                &mut lease_id,
                next_flag(args, &mut i, "--id")?.to_owned(),
                "--id",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown forward-revoke option: {other}")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir <path>".to_owned())?;
    let id = lease_id.ok_or_else(|| "missing required --id <uuid_hex|fqdn>".to_owned())?;
    let mut store = ForwardLeaseStore::load_state_dir(&dir).map_err(|e| e.to_string())?;
    let Some(removed) = store.revoke(&id).map_err(|e| e.to_string())? else {
        return Err(format!("forward lease not found: '{id}'"));
    };
    store.save_state_dir(&dir).map_err(|e| e.to_string())?;
    let remaining_count = store.active_count(now_unix_ns());
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "revoked": true,
                "forward_uuid_hex": removed.forward_uuid_hex,
                "fqdn": removed.fqdn,
                "remaining_count": remaining_count,
            })
        );
    } else {
        println!(
            "srx-remote forward-revoke: revoked={} fqdn={} remaining={}",
            removed.forward_uuid_hex, removed.fqdn, remaining_count
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_env_list(args: &[String]) -> Result<ExitCode, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut target_filter: Option<String> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, parse_state_dir_flag(raw)?, "--state-dir")?;
            }
            "--target" => {
                let raw = next_flag(args, &mut i, "--target")?;
                if raw.trim().is_empty()
                    || raw != raw.trim()
                    || raw.starts_with('-')
                    || raw.chars().any(srx_proto::is_invisible_or_control)
                {
                    return Err(format!("invalid --target '{raw}'"));
                }
                set_once(&mut target_filter, raw.to_owned(), "--target")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown env-list option: {other}")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir <path>".to_owned())?;
    let syncer = TransactionalSshEnvSyncer::load_state_dir(&dir).map_err(|e| e.to_string())?;
    let all = syncer.list_targets().map_err(|e| e.to_string())?;
    let filtered: Vec<_> = all
        .into_iter()
        .filter(|(id, _, _)| target_filter.as_deref().is_none_or(|want| id == want))
        .collect();
    if as_json {
        let targets: Vec<serde_json::Value> = filtered
            .iter()
            .map(|(id, snap, epoch_ns)| {
                let keys: Vec<&str> = snap.entries.keys().map(String::as_str).collect();
                serde_json::json!({
                    "target_id": id,
                    "epoch_ns": epoch_ns,
                    "digest_sha256_hex": hex_encode(&snap.digest_sha256),
                    "var_count": snap.entries.len(),
                    "keys": keys,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "target_count": targets.len(),
                "targets": targets,
            })
        );
    } else {
        println!("srx-remote env-list: targets={}", filtered.len());
        for (id, snap, epoch_ns) in &filtered {
            let keys: Vec<&str> = snap.entries.keys().map(String::as_str).collect();
            println!(
                "  {} vars={} epoch_ns={} digest={} keys={}",
                id,
                snap.entries.len(),
                epoch_ns,
                hex_encode(&snap.digest_sha256),
                keys.join(",")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_env_clear(args: &[String]) -> Result<ExitCode, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                let raw = next_flag(args, &mut i, "--state-dir")?;
                set_once(&mut state_dir, parse_state_dir_flag(raw)?, "--state-dir")?;
            }
            "--target" => set_once(
                &mut target,
                next_flag(args, &mut i, "--target")?.to_owned(),
                "--target",
            )?,
            "--json" => as_json = true,
            other => return Err(format!("unknown env-clear option: {other}")),
        }
        i += 1;
    }
    let dir = state_dir.ok_or_else(|| "missing required --state-dir <path>".to_owned())?;
    let target_id = target.ok_or_else(|| "missing required --target <id>".to_owned())?;
    let syncer = TransactionalSshEnvSyncer::load_state_dir(&dir).map_err(|e| e.to_string())?;
    if !syncer.clear_target(&target_id).map_err(|e| e.to_string())? {
        return Err(format!("env-sync target not found: '{target_id}'"));
    }
    syncer.save_state_dir(&dir).map_err(|e| e.to_string())?;
    let remaining_targets = syncer.list_targets().map_err(|e| e.to_string())?.len();
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "cleared": true,
                "target_id": target_id,
                "remaining_targets": remaining_targets,
            })
        );
    } else {
        println!("srx-remote env-clear: cleared={target_id} remaining_targets={remaining_targets}");
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn parse_clean_path_flag(raw: &str, flag: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.starts_with('-')
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(format!("invalid {flag} path"));
    }
    let path = PathBuf::from(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("invalid {flag}: parent traversal rejected"));
    }
    Ok(path)
}

fn count_panes(nodes: &[PaneLayoutNode]) -> usize {
    nodes.iter().map(|n| 1 + count_panes(&n.children)).sum()
}

fn cmd_wsl_check(args: &[String]) -> Result<ExitCode, String> {
    let mut distro: Option<String> = None;
    let mut binary: Option<PathBuf> = None;
    let mut sha256: Option<[u8; 32]> = None;
    let mut cid: Option<u32> = None;
    let mut port: Option<u32> = None;
    let mut tcp_loopback: Option<u16> = None;
    let mut tcp_any: Option<String> = None;
    let mut login_shell = false;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--distro" => set_once(
                &mut distro,
                next_flag(args, &mut i, "--distro")?.to_owned(),
                "--distro",
            )?,
            "--binary" => {
                let raw = next_flag(args, &mut i, "--binary")?;
                set_once(
                    &mut binary,
                    parse_clean_path_flag(raw, "--binary")?,
                    "--binary",
                )?;
            }
            "--sha256" => {
                let raw = next_flag(args, &mut i, "--sha256")?;
                set_once(&mut sha256, parse_hex_32(raw, "--sha256")?, "--sha256")?;
            }
            "--cid" => {
                let raw = next_flag(args, &mut i, "--cid")?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --cid value '{raw}'"))?;
                set_once(&mut cid, parsed, "--cid")?;
            }
            "--port" => {
                let raw = next_flag(args, &mut i, "--port")?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --port value '{raw}'"))?;
                set_once(&mut port, parsed, "--port")?;
            }
            "--tcp-loopback" => {
                let raw = next_flag(args, &mut i, "--tcp-loopback")?;
                let parsed = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --tcp-loopback value '{raw}'"))?;
                set_once(&mut tcp_loopback, parsed, "--tcp-loopback")?;
            }
            "--tcp-any" => set_once(
                &mut tcp_any,
                next_flag(args, &mut i, "--tcp-any")?.to_owned(),
                "--tcp-any",
            )?,
            "--login-shell" => login_shell = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown wsl-check option: {other}")),
        }
        i += 1;
    }

    let distro = distro.ok_or_else(|| "missing required --distro <name>".to_owned())?;
    let binary_path = binary.ok_or_else(|| "missing required --binary <abs_path>".to_owned())?;
    let expected_sha = sha256.ok_or_else(|| "missing required --sha256 <hex64>".to_owned())?;

    let has_vsock = cid.is_some() || port.is_some();
    let mode_count = usize::from(has_vsock)
        + usize::from(tcp_loopback.is_some())
        + usize::from(tcp_any.is_some());
    if mode_count > 1 {
        return Err(
            "conflicting transport flags: choose one of --cid/--port, --tcp-loopback, or --tcp-any"
                .to_owned(),
        );
    }
    let binding = if let Some(p) = tcp_loopback {
        WslTransportBinding::TcpLoopback(p)
    } else if let Some(addr) = tcp_any {
        WslTransportBinding::TcpAny(addr)
    } else {
        let c = cid.ok_or_else(|| "missing required --cid <u32>".to_owned())?;
        let p = port.ok_or_else(|| "missing required --port <u32>".to_owned())?;
        WslTransportBinding::Vsock { cid: c, port: p }
    };

    let bytes = srx_sys::read_regular_file_capped(
        &binary_path,
        MAX_WSL_RELAY_BINARY_BYTES as u64,
        "WSL relay binary",
    )
    .map_err(|e| e.to_string())?;

    let spec = WslDistroSpec {
        name: distro.clone(),
        relay_binary_path: binary_path.clone(),
        expected_sha256: Sha256Digest(expected_sha),
        binding,
        run_login_shell_profile: login_shell,
    };
    let (verified_cid, verified_port) =
        verify_wsl_launch(&spec, &bytes).map_err(|e| e.to_string())?;

    // Run an ephemeral mutual Ed25519 + HMAC-SHA256 vsock handshake self-check (never print secrets).
    let seed_a = Uuid::now_v7();
    let seed_b = Uuid::now_v7();
    let sk_bytes: [u8; 32] = Sha256::new()
        .chain_update(b"srx-wsl-sk-v1\0")
        .chain_update(seed_a.as_bytes())
        .chain_update(seed_b.as_bytes())
        .finalize()
        .into();
    let shared_secret: [u8; 32] = Sha256::new()
        .chain_update(b"srx-wsl-hmac-v1\0")
        .chain_update(seed_a.as_bytes())
        .chain_update(seed_b.as_bytes())
        .finalize()
        .into();
    let nonce: [u8; 32] = Sha256::new()
        .chain_update(b"srx-wsl-nonce-v1\0")
        .chain_update(seed_b.as_bytes())
        .chain_update(seed_a.as_bytes())
        .finalize()
        .into();
    let sk = SigningKey::from_bytes(&sk_bytes);
    let challenge = WslAuthChallenge {
        nonce,
        cid: verified_cid,
        port: verified_port,
    };
    let resp = sign_wsl_challenge(&sk, &shared_secret, &challenge).map_err(|e| e.to_string())?;
    verify_wsl_challenge(&sk.verifying_key(), &shared_secret, &challenge, &resp)
        .map_err(|e| e.to_string())?;

    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "verified": true,
                "distro": distro,
                "binary_path": binary_path.to_string_lossy(),
                "binary_bytes": bytes.len(),
                "sha256_hex": hex_encode(&expected_sha),
                "transport": "vsock",
                "cid": verified_cid,
                "port": verified_port,
                "vsock_handshake": "verified",
            })
        );
    } else {
        println!(
            "srx-remote wsl-check OK: distro={distro} cid={verified_cid} port={verified_port} bytes={} vsock_handshake=verified",
            bytes.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_layout_check(args: &[String]) -> Result<ExitCode, String> {
    let mut file_path: Option<PathBuf> = None;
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
            "--json" => as_json = true,
            other => return Err(format!("unknown layout-check option: {other}")),
        }
        i += 1;
    }
    let path = file_path.ok_or_else(|| "missing required --file <path>".to_owned())?;
    let bytes = srx_sys::read_regular_file_capped(
        &path,
        MAX_LAYOUT_JSON_BYTES as u64,
        "remote layout snapshot",
    )
    .map_err(|e| e.to_string())?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| "remote layout snapshot must be valid UTF-8".to_owned())?;
    let snap = sanitize_and_validate_layout(&raw, &LinearSecretMatcher::default())
        .map_err(|e| e.to_string())?;
    let pane_count = count_panes(&snap.panes);
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "valid": true,
                "schema_version": snap.schema_version,
                "host_id": snap.host_id,
                "workspace_name": snap.workspace_name,
                "active_pane_id": snap.active_pane_id,
                "pane_count": pane_count,
            })
        );
    } else {
        println!(
            "srx-remote layout-check OK: host={} workspace={} panes={pane_count}",
            snap.host_id, snap.workspace_name
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn poll_ready<F: std::future::Future>(fut: F) -> Result<F::Output, String> {
    use std::task::{Context, Poll, Waker};
    let mut pinned = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => Ok(val),
        Poll::Pending => Err("async operation unexpectedly yielded pending".to_owned()),
    }
}

fn parse_proto_version(raw: &str) -> Result<ProtoVersion, String> {
    let Some((maj_s, min_s)) = raw.split_once('.') else {
        return Err(format!(
            "invalid --host-proto '{raw}': expected <major.minor>"
        ));
    };
    let major = maj_s
        .parse::<u16>()
        .map_err(|_| format!("invalid --host-proto major '{maj_s}'"))?;
    let minor = min_s
        .parse::<u16>()
        .map_err(|_| format!("invalid --host-proto minor '{min_s}'"))?;
    Ok(ProtoVersion { major, minor })
}

fn cmd_ssh_check(args: &[String]) -> Result<ExitCode, String> {
    let mut binary: Option<PathBuf> = None;
    let mut plan_path: Option<PathBuf> = None;
    let mut verifying_key: Option<[u8; 32]> = None;
    let mut host_proto: Option<ProtoVersion> = None;
    let mut active_epoch_ns: Option<i64> = None;
    let mut simulate_probe_fail = false;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                let raw = next_flag(args, &mut i, "--binary")?;
                set_once(
                    &mut binary,
                    parse_clean_path_flag(raw, "--binary")?,
                    "--binary",
                )?;
            }
            "--plan" => {
                let raw = next_flag(args, &mut i, "--plan")?;
                set_once(
                    &mut plan_path,
                    parse_clean_path_flag(raw, "--plan")?,
                    "--plan",
                )?;
            }
            "--verifying-key" => {
                let raw = next_flag(args, &mut i, "--verifying-key")?;
                set_once(
                    &mut verifying_key,
                    parse_hex_32(raw, "--verifying-key")?,
                    "--verifying-key",
                )?;
            }
            "--host-proto" => {
                let raw = next_flag(args, &mut i, "--host-proto")?;
                set_once(&mut host_proto, parse_proto_version(raw)?, "--host-proto")?;
            }
            "--active-epoch-ns" => {
                let raw = next_flag(args, &mut i, "--active-epoch-ns")?;
                let val = raw
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --active-epoch-ns value '{raw}'"))?;
                set_once(&mut active_epoch_ns, val, "--active-epoch-ns")?;
            }
            "--simulate-probe-fail" => simulate_probe_fail = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown ssh-check option: {other}")),
        }
        i += 1;
    }

    let binary_path = binary.ok_or_else(|| "missing required --binary <abs_path>".to_owned())?;
    let plan_file = plan_path.ok_or_else(|| "missing required --plan <json_path>".to_owned())?;
    let vk = verifying_key.ok_or_else(|| "missing required --verifying-key <hex64>".to_owned())?;
    let host_ver = host_proto.unwrap_or(ProtoVersion { major: 1, minor: 2 });
    let initial_epoch = active_epoch_ns.unwrap_or(0);

    let bin_bytes = srx_sys::read_regular_file_capped(
        &binary_path,
        MAX_STAGED_BINARY_BYTES as u64,
        "staged remote binary",
    )
    .map_err(|e| e.to_string())?;
    let plan_bytes = srx_sys::read_regular_file_capped(&plan_file, 64 * 1024, "remote server plan")
        .map_err(|e| e.to_string())?;
    let plan: RemoteServerPlan =
        serde_json::from_slice(&plan_bytes).map_err(|e| format!("invalid plan JSON: {e}"))?;

    let act = TransactionalSshActivator::new(vk, host_ver, "releases/current", initial_epoch);
    act.upload_candidate_bytes(&plan.target_id, bin_bytes)
        .map_err(|e| e.to_string())?;
    if simulate_probe_fail {
        act.set_health_probe_outcome(false)
            .map_err(|e| e.to_string())?;
    }
    let staged_ref = poll_ready(act.stage_and_verify(&plan))?.map_err(|e| e.to_string())?;
    poll_ready(act.activate_with_rollback(&plan, &staged_ref))?.map_err(|e| e.to_string())?;

    let active_ref = act.active_ref().map_err(|e| e.to_string())?;
    let new_epoch = act.active_epoch_ns().map_err(|e| e.to_string())?;
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "activated": true,
                "target_id": plan.target_id,
                "staged_ref": staged_ref,
                "active_ref": active_ref,
                "active_epoch_ns": new_epoch,
                "binary_sha256_hex": hex_encode(&plan.binary_sha256.0),
            })
        );
    } else {
        println!(
            "srx-remote ssh-check OK: target={} active_ref={active_ref} active_epoch_ns={new_epoch}",
            plan.target_id
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_oauth_check(args: &[String]) -> Result<ExitCode, String> {
    let mut bind: Option<SocketAddr> = None;
    let mut provider_host: Option<String> = None;
    let mut ttl_secs: Option<i64> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                let raw = next_flag(args, &mut i, "--bind")?;
                let addr = raw
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid --bind socket address '{raw}'"))?;
                set_once(&mut bind, addr, "--bind")?;
            }
            "--provider-host" => {
                let raw = next_flag(args, &mut i, "--provider-host")?;
                if raw.trim().is_empty()
                    || raw != raw.trim()
                    || raw.starts_with('-')
                    || raw.chars().any(srx_proto::is_invisible_or_control)
                {
                    return Err("invalid --provider-host value".to_owned());
                }
                set_once(&mut provider_host, raw.to_owned(), "--provider-host")?;
            }
            "--ttl-secs" => {
                let raw = next_flag(args, &mut i, "--ttl-secs")?;
                let val = raw
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --ttl-secs value '{raw}'"))?;
                set_once(&mut ttl_secs, val, "--ttl-secs")?;
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown oauth-check option: {other}")),
        }
        i += 1;
    }

    let bind_addr = bind.ok_or_else(|| "missing required --bind <SocketAddr>".to_owned())?;
    let host = provider_host.ok_or_else(|| "missing required --provider-host <host>".to_owned())?;
    let ttl = ttl_secs.unwrap_or(120);

    let mut broker = HostOAuthBroker::new(HostOAuthBrokerConfig {
        bind_addr,
        state_ttl_secs: ttl,
        max_pending_states: 16,
    })
    .map_err(|e| e.to_string())?;

    // Ephemeral RFC 7636 PKCE verifier (never logged or emitted).
    let verifier = format!("{}{}", Uuid::now_v7().simple(), Uuid::now_v7().simple());
    let challenge = compute_pkce_s256_challenge(&verifier).map_err(|e| e.to_string())?;
    let now_secs = (now_unix_ns() / 1_000_000_000).max(1);
    let state = format!("st-{}", Uuid::now_v7().simple());
    broker
        .begin_session(&state, &challenge, &host, now_secs)
        .map_err(|e| e.to_string())?;
    let verified_host = broker
        .complete_exchange(&state, &verifier, now_secs)
        .map_err(|e| e.to_string())?;
    match broker.complete_exchange(&state, &verifier, now_secs) {
        Err(RemoteError::NonceReplayed) => {}
        other => {
            return Err(format!(
                "expected NonceReplayed on second PKCE exchange, got {other:?}"
            ));
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "verified": true,
                "bind_addr": bind_addr.to_string(),
                "provider_host": verified_host,
                "ttl_secs": ttl,
                "pkce_method": "S256",
                "replay_blocked": true,
            })
        );
    } else {
        println!(
            "srx-remote oauth-check OK: bind={bind_addr} provider={verified_host} pkce=S256 replay_blocked=true"
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        None | Some("--help" | "-h") => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        Some("--version" | "-V") => {
            println!("srx-remote {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some("env-sync") => cmd_env_sync(&args[1..]),
        Some("env-list") => cmd_env_list(&args[1..]),
        Some("env-clear") => cmd_env_clear(&args[1..]),
        Some("forward-check") => cmd_forward_check(&args[1..]),
        Some("forward-list") => cmd_forward_list(&args[1..]),
        Some("forward-revoke") => cmd_forward_revoke(&args[1..]),
        Some("wsl-check") => cmd_wsl_check(&args[1..]),
        Some("layout-check") => cmd_layout_check(&args[1..]),
        Some("ssh-check") => cmd_ssh_check(&args[1..]),
        Some("oauth-check") => cmd_oauth_check(&args[1..]),
        Some("devcontainer-check") => cli::cmd_devcontainer_check(&args[1..]),
        Some("cloud-provision") => cli::cmd_cloud_provision(&args[1..]),
        Some("cloud-list") => cli::cmd_cloud_list(&args[1..]),
        Some("cloud-reap") => cli::cmd_cloud_reap(&args[1..]),
        Some("dispatch-check") => cli::cmd_dispatch_check(&args[1..]),
        Some("archive-pack") => cli::cmd_archive_pack(&args[1..]),
        Some("archive-verify") => cli::cmd_archive_verify(&args[1..]),
        Some(other) => Err(format!(
            "unknown subcommand '{other}'; expected env-sync, env-list, env-clear, forward-check, forward-list, forward-revoke, wsl-check, layout-check, ssh-check, oauth-check, devcontainer-check, cloud-provision, cloud-list, cloud-reap, dispatch-check, archive-pack, or archive-verify"
        )),
    };
    match res {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
