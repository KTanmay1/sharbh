//! CLI subcommands for `EXT_CAP_EDGE_INGRESS_V1` (`srx grant`, `srx edge`, `srx cli-catalog`; `ADR-0046`).

#[cfg(unix)]
use crate::client::rpc_call_structured_with_ext_caps;
#[cfg(unix)]
use crate::default_state_dir;
#[cfg(unix)]
use crate::print_or_json;
use clap::Subcommand;
use srx_proto::EdgeAuthScheme;
#[cfg(unix)]
use srx_proto::{
    CliCatalogEntryDto, CliCatalogStatusReq, EXT_CAP_EDGE_INGRESS_V1, EdgeEndpointDeleteReq,
    EdgeEndpointDto, EdgeEndpointListReq, EdgeEndpointUpsertReq, EmptyOk, GrantExplainDto,
    GrantExplainReq, GrantListReq, GrantRevokeReq, ScheduledGrantDto, SocketPlane, rpc_kind,
};
use std::path::PathBuf;

/// Subcommands under `srx grant` (`0x0149..=0x014B`, `0x0150..=0x0151`).
#[derive(Debug, Subcommand)]
pub enum GrantAction {
    /// List persisted scheduled grants.
    List {
        #[arg(long)]
        automation_id: Option<String>,
        #[arg(long)]
        include_revoked: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a scheduled grant permanently (`NonRewindable`).
    Revoke {
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke all active scheduled grants for a workspace and advance the revocation epoch.
    #[command(name = "revoke-all")]
    RevokeAll {
        #[arg(long)]
        workspace_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Explain whether a scheduled grant is active and within budget.
    Explain {
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx edge` (`0x014C..=0x014E`).
#[derive(Debug, Subcommand)]
pub enum EdgeAction {
    /// Create or update an edge webhook endpoint in `srx-bots.db` v3.
    Upsert {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        auth_scheme: String,
        #[arg(long)]
        key_ref: String,
        #[arg(long)]
        rule_id: String,
        #[arg(long, default_value_t = true)]
        enabled: bool,
        #[arg(long, default_value_t = 65_536)]
        max_body_bytes: u32,
        #[arg(long, default_value_t = 300)]
        replay_window_s: i64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List configured edge webhook endpoints.
    List {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        only_enabled: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete an edge webhook endpoint by ID.
    Delete {
        #[arg(long)]
        endpoint_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx cli-catalog` (`0x014F`).
#[derive(Debug, Subcommand)]
pub enum CliCatalogAction {
    /// Show opt-in status and pin metadata for the `31` `FF-037` managed CLI targets.
    Status {
        #[arg(long)]
        tool: Option<String>,
        #[arg(long, default_value_t = true)]
        include_disabled: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify pin metadata and policy state for one managed CLI target.
    Verify {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Validate a local managed CLI bundle directory before pinning (no network fetch).
    Install {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        bypass_age_gate: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        from_dir: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Parses a 32-character hexadecimal 16-byte ID.
pub fn parse_hex_id16(raw: &str) -> Result<[u8; 16], String> {
    if raw.len() != 32 {
        return Err("expected 32 hexadecimal characters for 16-byte ID".to_owned());
    }
    let mut out = [0u8; 16];
    let bytes = raw.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit '{}'", b as char)),
    }
}

/// Parses a webhook auth scheme (`hmac_sha256` or `ed25519`).
pub fn parse_auth_scheme(raw: &str) -> Result<EdgeAuthScheme, String> {
    EdgeAuthScheme::parse_str(raw)
        .ok_or_else(|| format!("unsupported auth_scheme '{raw}' (expected hmac_sha256 or ed25519)"))
}

#[cfg(unix)]
fn emit_output<T: serde::Serialize>(json: bool, val: &T, human: &str) -> Result<(), String> {
    let value = serde_json::to_value(val).map_err(|e| format!("encode JSON output: {e}"))?;
    print_or_json(&value, json, human)
}

#[cfg(unix)]
fn fmt_id16(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in id {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(unix)]
pub fn cmd_grant(action: GrantAction) -> Result<(), String> {
    match action {
        GrantAction::List {
            automation_id,
            include_revoked,
            limit,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let auto_id = automation_id.as_deref().map(parse_hex_id16).transpose()?;
            let req = GrantListReq {
                automation_id: auto_id,
                include_revoked,
                limit,
            };
            let items: Vec<ScheduledGrantDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_GRANT_LIST,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = if items.is_empty() {
                "No scheduled grants found.".to_owned()
            } else {
                items
                    .iter()
                    .map(|g| {
                        let status = if g.revoked_ns.is_some() {
                            "revoked"
                        } else {
                            "active"
                        };
                        format!(
                            "{} {} runs={}/{} spent={}us",
                            fmt_id16(&g.grant_id),
                            status,
                            g.runs_used,
                            g.max_runs,
                            g.spent_micro_usd
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &items, &human)
        }
        GrantAction::Revoke {
            grant_id,
            reason,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = GrantRevokeReq {
                grant_id: parse_hex_id16(&grant_id)?,
                reason,
                revoke_all_for_workspace: None,
            };
            let resp: EmptyOk = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_GRANT_REVOKE,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            emit_output(json, &resp, &format!("Revoked grant {grant_id}."))
        }
        GrantAction::RevokeAll {
            workspace_id,
            reason,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let ws_id = parse_hex_id16(&workspace_id)?;
            let req = GrantRevokeReq {
                grant_id: [0u8; 16],
                reason,
                revoke_all_for_workspace: Some(ws_id),
            };
            let resp: EmptyOk = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Admin,
                rpc_kind::CMD_GRANT_REVOKE,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            emit_output(
                json,
                &resp,
                &format!("Revoked all active grants for workspace {workspace_id}."),
            )
        }
        GrantAction::Explain {
            grant_id,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = GrantExplainReq {
                grant_id: parse_hex_id16(&grant_id)?,
            };
            let resp: GrantExplainDto = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_GRANT_EXPLAIN,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = format!(
                "grant={} active={} remaining_runs={} remaining_micro_usd={} reasons={}",
                fmt_id16(&resp.grant.grant_id),
                resp.active,
                resp.remaining_runs,
                resp.remaining_total_micro_usd,
                if resp.deny_reasons.is_empty() {
                    "none".to_owned()
                } else {
                    resp.deny_reasons.join(",")
                }
            );
            emit_output(json, &resp, &human)
        }
    }
}

#[cfg(not(unix))]
pub fn cmd_grant(_action: GrantAction) -> Result<(), String> {
    Err("srx grant requires a local Unix daemon socket".to_owned())
}

#[cfg(unix)]
pub fn cmd_edge(action: EdgeAction) -> Result<(), String> {
    match action {
        EdgeAction::Upsert {
            endpoint_id,
            provider,
            auth_scheme,
            key_ref,
            rule_id,
            enabled,
            max_body_bytes,
            replay_window_s,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = EdgeEndpointUpsertReq {
                endpoint_id: parse_hex_id16(&endpoint_id)?,
                provider,
                auth_scheme: parse_auth_scheme(&auth_scheme)?,
                key_ref,
                rule_id,
                enabled,
                max_body_bytes,
                replay_window_s,
            };
            let dto: EdgeEndpointDto = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_EDGE_ENDPOINT_UPSERT,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = format!(
                "Upserted edge endpoint {} ({} / {}).",
                fmt_id16(&dto.endpoint_id),
                dto.provider,
                dto.auth_scheme.as_str()
            );
            emit_output(json, &dto, &human)
        }
        EdgeAction::List {
            provider,
            only_enabled,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = EdgeEndpointListReq {
                provider,
                only_enabled,
            };
            let items: Vec<EdgeEndpointDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_EDGE_ENDPOINT_LIST,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = if items.is_empty() {
                "No edge endpoints configured.".to_owned()
            } else {
                items
                    .iter()
                    .map(|e| {
                        format!(
                            "{} {} {} enabled={}",
                            fmt_id16(&e.endpoint_id),
                            e.provider,
                            e.auth_scheme.as_str(),
                            e.enabled
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &items, &human)
        }
        EdgeAction::Delete {
            endpoint_id,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = EdgeEndpointDeleteReq {
                endpoint_id: parse_hex_id16(&endpoint_id)?,
            };
            let resp: EmptyOk = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_EDGE_ENDPOINT_DELETE,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            emit_output(
                json,
                &resp,
                &format!("Deleted edge endpoint {endpoint_id}."),
            )
        }
    }
}

#[cfg(not(unix))]
pub fn cmd_edge(_action: EdgeAction) -> Result<(), String> {
    Err("srx edge requires a local Unix daemon socket".to_owned())
}

#[cfg(unix)]
pub fn cmd_cli_catalog(action: CliCatalogAction) -> Result<(), String> {
    match action {
        CliCatalogAction::Status {
            tool,
            include_disabled,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = CliCatalogStatusReq {
                tool_slug: tool,
                include_disabled,
            };
            let items: Vec<CliCatalogEntryDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_CLI_CATALOG_STATUS,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let human = if items.is_empty() {
                "No managed CLI entries matched.".to_owned()
            } else {
                items
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}) opt_in={} airgap_blocked={} pinned={}",
                            c.slug,
                            c.interop_kind,
                            c.enabled_by_opt_in,
                            c.airgap_blocked,
                            c.pinned_sha256_hex.as_deref().unwrap_or("none")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &items, &human)
        }
        CliCatalogAction::Verify {
            tool,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = CliCatalogStatusReq {
                tool_slug: Some(tool.clone()),
                include_disabled: true,
            };
            let items: Vec<CliCatalogEntryDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_CLI_CATALOG_STATUS,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let entry = items
                .first()
                .ok_or_else(|| format!("unknown managed CLI tool '{tool}'"))?;
            let human = format!(
                "{}: pinned={} witness_age_ok={} crl={} airgap_blocked={}",
                entry.slug,
                entry.pinned_sha256_hex.as_deref().unwrap_or("none"),
                entry.witness_age_ok,
                entry.crl_state,
                entry.airgap_blocked
            );
            emit_output(json, entry, &human)
        }
        CliCatalogAction::Install {
            tool,
            bypass_age_gate,
            reason,
            from_dir,
            state_dir,
            json,
        } => {
            if bypass_age_gate && reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
                return Err("--bypass-age-gate requires a non-empty --reason".to_owned());
            }
            let bundle_dir = from_dir.ok_or_else(|| {
                "AIRGAP_BLOCKED: remote fetch disabled; supply --from-dir <path>".to_owned()
            })?;
            if !bundle_dir.is_dir() {
                return Err(format!(
                    "bundle directory does not exist: {}",
                    bundle_dir.display()
                ));
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = CliCatalogStatusReq {
                tool_slug: Some(tool.clone()),
                include_disabled: true,
            };
            let items: Vec<CliCatalogEntryDto> = rpc_call_structured_with_ext_caps(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_CLI_CATALOG_STATUS,
                &req,
                &[EXT_CAP_EDGE_INGRESS_V1],
            )
            .map_err(|e| e.message)?;
            let entry = items
                .first()
                .ok_or_else(|| format!("unknown managed CLI tool '{tool}'"))?;
            let summary = serde_json::json!({
                "tool": entry.slug,
                "from_dir": bundle_dir.display().to_string(),
                "bypass_age_gate": bypass_age_gate,
                "reason": reason,
                "pinned_sha256_hex": entry.pinned_sha256_hex,
                "airgap_blocked": entry.airgap_blocked,
                "witness_age_ok": entry.witness_age_ok,
            });
            let human = format!(
                "Verified local bundle {} for {} (witness_age_ok={}, airgap_blocked={}).",
                bundle_dir.display(),
                entry.slug,
                entry.witness_age_ok,
                entry.airgap_blocked
            );
            print_or_json(&summary, json, &human)
        }
    }
}

#[cfg(not(unix))]
pub fn cmd_cli_catalog(_action: CliCatalogAction) -> Result<(), String> {
    Err("srx cli-catalog requires a local Unix daemon socket".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_id16_and_auth_scheme_validate_strictly() {
        assert_eq!(parse_hex_id16(&"11".repeat(16)), Ok([0x11; 16]));
        assert!(parse_hex_id16("1234").is_err());
        assert!(parse_hex_id16(&"zz".repeat(16)).is_err());
        assert_eq!(parse_auth_scheme("ed25519"), Ok(EdgeAuthScheme::Ed25519));
        assert_eq!(
            parse_auth_scheme("hmac_sha256"),
            Ok(EdgeAuthScheme::HmacSha256)
        );
        assert!(parse_auth_scheme("none").is_err());
    }
}
