//! CLI handlers for `srx envelope` and `srx ratify` (`RFC-H2`, `0x0DF9..=0x0DFE`).

use clap::Subcommand;
use srx_proto::EnvelopeTemplateId;
#[cfg(unix)]
use srx_proto::{
    DelegatedPolicyEnvelopeV1, EXT_CAP_DELEGATED_POLICY_V1, EnvelopeDryRunReqV1,
    EnvelopeDryRunRespV1, EnvelopeListReqV1, EnvelopeListRespV1, EnvelopeMintReqV1,
    EnvelopeRevokeReqV1, EnvelopeRevokeRespV1, RatificationStatus, RatifyProposalDecideReqV1,
    RatifyProposalDecideRespV1, RatifyProposalListReqV1, RatifyProposalListRespV1, SocketPlane,
    rpc_kind,
};
use std::path::PathBuf;

/// Subcommands for `srx envelope`.
#[derive(Debug, Clone, Subcommand)]
pub enum EnvelopeAction {
    /// Mint a human-signed, tighten-only delegated policy envelope.
    Mint {
        #[arg(long)]
        workspace: String,
        #[arg(long, default_value = "twin_repro_patch")]
        template: String,
        #[arg(long)]
        custom_cedar: Option<PathBuf>,
        #[arg(long)]
        max_usd_total_micro: u64,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: i64,
        #[arg(long)]
        issuer_pubkey: Option<String>,
        #[arg(long)]
        signature: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List delegated policy envelopes, freeze state, and denial count.
    List {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        include_revoked: bool,
        #[arg(long, default_value_t = 64)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Preview a template or custom Cedar overlay without minting.
    DryRun {
        #[arg(long, default_value = "twin_repro_patch")]
        template: String,
        #[arg(long)]
        custom_cedar: Option<PathBuf>,
        #[arg(long, default_value_t = 100_000)]
        max_usd_total_micro: u64,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: i64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke one envelope or freeze all delegated envelopes on `Lane::Control`.
    Revoke {
        #[arg(long)]
        envelope_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx ratify`.
#[derive(Debug, Clone, Subcommand)]
pub enum RatifyAction {
    /// List queued `ratification_proposals` rows.
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Ratify or reject one pending proposal with a receipt digest.
    Decide {
        proposal_id: String,
        #[arg(long)]
        ratify: bool,
        #[arg(long)]
        reject: bool,
        #[arg(long)]
        receipt_blake3: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn parse_hex_exact<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], String> {
    let clean = raw.trim().replace('-', "");
    let expected = N * 2;
    if clean.len() != expected || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be {expected} hex characters"));
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &clean[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|e| format!("invalid {label} hex: {e}"))?;
    }
    Ok(out)
}

fn format_scope_summary(template: EnvelopeTemplateId) -> String {
    format!(
        "Permission Scope [{}]: {}",
        template.as_str(),
        template.summary()
    )
}

#[cfg(unix)]
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(unix)]
fn read_optional_cedar(path: Option<PathBuf>) -> Result<Option<String>, String> {
    match path {
        Some(p) => {
            let bytes = srx_sys::read_regular_file_capped(
                &p,
                srx_proto::MAX_ENVELOPE_CEDAR_BYTES as u64,
                "custom Cedar file",
            )
            .map_err(|e| format!("read custom Cedar file '{}': {e}", p.display()))?;
            let text = String::from_utf8(bytes).map_err(|e| {
                format!(
                    "custom Cedar file '{}' is not valid UTF-8: {e}",
                    p.display()
                )
            })?;
            Ok(Some(text))
        }
        None => Ok(None),
    }
}

/// Executes a `srx envelope` subcommand.
pub fn cmd_envelope(action: EnvelopeAction, global_json: bool) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (
            action,
            global_json,
            parse_hex_exact::<16>,
            format_scope_summary,
        );
        Err("srx envelope requires Unix domain sockets".to_owned())
    }
    #[cfg(unix)]
    {
        match action {
            EnvelopeAction::Mint {
                workspace,
                template,
                custom_cedar,
                max_usd_total_micro,
                ttl_secs,
                issuer_pubkey,
                signature,
                state_dir,
                json,
            } => {
                if ttl_secs <= 0 {
                    return Err("ttl_secs must be positive".to_owned());
                }
                let template_id =
                    EnvelopeTemplateId::parse(&template).map_err(|e| e.to_string())?;
                let workspace_id = parse_hex_exact::<16>(&workspace, "workspace")?;
                let issuer_pubkey = match issuer_pubkey.as_deref() {
                    Some(raw) => parse_hex_exact::<32>(raw, "issuer_pubkey")?,
                    None => [0u8; 32],
                };
                let signature = match signature.as_deref() {
                    Some(raw) => parse_hex_exact::<64>(raw, "signature")?.to_vec(),
                    None => vec![0u8; 64],
                };
                let req = EnvelopeMintReqV1 {
                    workspace_id,
                    template_id,
                    custom_cedar_overlay: read_optional_cedar(custom_cedar)?,
                    issuer_pubkey,
                    signature,
                    max_usd_total_micro,
                    ttl_ns: ttl_secs.saturating_mul(1_000_000_000),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: DelegatedPolicyEnvelopeV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_DELEGATED_ENVELOPE_MINT,
                        &req,
                        &[EXT_CAP_DELEGATED_POLICY_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "envelope={} {}",
                    hex_lower(&resp.envelope_id),
                    format_scope_summary(resp.template_id)
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EnvelopeAction::List {
                workspace,
                include_revoked,
                limit,
                state_dir,
                json,
            } => {
                let workspace_id = workspace
                    .as_deref()
                    .map(|raw| parse_hex_exact::<16>(raw, "workspace"))
                    .transpose()?;
                let req = EnvelopeListReqV1 {
                    workspace_id,
                    include_revoked,
                    limit: Some(limit),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EnvelopeListRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_DELEGATED_ENVELOPE_LIST,
                    &req,
                    &[EXT_CAP_DELEGATED_POLICY_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "envelopes={} frozen={} denials_total={}",
                    resp.envelopes.len(),
                    resp.frozen,
                    resp.denials_total
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EnvelopeAction::DryRun {
                template,
                custom_cedar,
                max_usd_total_micro,
                ttl_secs,
                state_dir,
                json,
            } => {
                if ttl_secs <= 0 {
                    return Err("ttl_secs must be positive".to_owned());
                }
                let template_id =
                    EnvelopeTemplateId::parse(&template).map_err(|e| e.to_string())?;
                let req = EnvelopeDryRunReqV1 {
                    template_id,
                    custom_cedar_overlay: read_optional_cedar(custom_cedar)?,
                    max_usd_total_micro,
                    ttl_ns: ttl_secs.saturating_mul(1_000_000_000),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EnvelopeDryRunRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_DELEGATED_ENVELOPE_DRY_RUN,
                    &req,
                    &[EXT_CAP_DELEGATED_POLICY_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "tighten_only_verified={} {}",
                    resp.tighten_only_verified,
                    format_scope_summary(resp.template_id)
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EnvelopeAction::Revoke {
                envelope_id,
                all,
                reason,
                state_dir,
                json,
            } => {
                let id = envelope_id
                    .as_deref()
                    .map(|raw| parse_hex_exact::<16>(raw, "envelope_id"))
                    .transpose()?;
                if !all && id.is_none() {
                    return Err("pass --envelope-id or --all".to_owned());
                }
                let req = EnvelopeRevokeReqV1 {
                    envelope_id: id,
                    revoke_all: all,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EnvelopeRevokeRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_DELEGATED_ENVELOPE_REVOKE,
                    &req,
                    &[EXT_CAP_DELEGATED_POLICY_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "revoked_count={} scope={} policy_epoch={} freeze_epoch={}",
                    resp.revoked_count, resp.scope, resp.policy_epoch, resp.freeze_epoch
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
        }
    }
}

/// Executes a `srx ratify` subcommand.
pub fn cmd_ratify(action: RatifyAction, global_json: bool) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (action, global_json);
        Err("srx ratify requires Unix domain sockets".to_owned())
    }
    #[cfg(unix)]
    {
        match action {
            RatifyAction::List {
                status,
                limit,
                state_dir,
                json,
            } => {
                let status_filter = status
                    .as_deref()
                    .map(RatificationStatus::parse)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                let req = RatifyProposalListReqV1 {
                    status_filter,
                    limit: Some(limit),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: RatifyProposalListRespV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_RATIFY_PROPOSAL_LIST,
                        &req,
                        &[EXT_CAP_DELEGATED_POLICY_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!("proposals={}", resp.proposals.len());
                crate::print_or_json(&val, json || global_json, &human)
            }
            RatifyAction::Decide {
                proposal_id,
                ratify,
                reject,
                receipt_blake3,
                reason,
                state_dir,
                json,
            } => {
                if ratify == reject {
                    return Err("pass exactly one of --ratify or --reject".to_owned());
                }
                let req = RatifyProposalDecideReqV1 {
                    proposal_id: parse_hex_exact::<16>(&proposal_id, "proposal_id")?,
                    ratify,
                    decision_receipt_blake3: parse_hex_exact::<32>(
                        &receipt_blake3,
                        "receipt_blake3",
                    )?,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: RatifyProposalDecideRespV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_RATIFY_PROPOSAL_DECIDE,
                        &req,
                        &[EXT_CAP_DELEGATED_POLICY_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "proposal={} status={}",
                    hex_lower(&resp.proposal.proposal_id),
                    resp.proposal.status.as_str()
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
    fn envelopes_cli_parses_hex_and_formats_permission_scope_summary() {
        assert!(parse_hex_exact::<16>(&"ab".repeat(16), "workspace").is_ok());
        assert!(parse_hex_exact::<16>("00112233-4455-6677-8899-aabbccddeeff", "workspace").is_ok());
        assert!(parse_hex_exact::<32>(&"cd".repeat(32), "receipt").is_ok());
        assert!(parse_hex_exact::<32>("short", "receipt").is_err());

        let summary = format_scope_summary(EnvelopeTemplateId::TwinReproPatch);
        assert!(summary.contains("Permission Scope [twin_repro_patch]"));
        assert!(summary.contains("isolated twin"));
    }

    #[cfg(unix)]
    #[test]
    fn hardening_read_optional_cedar_rejects_symlink_and_oversize()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-envelopes-cedar-hardening-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;

        let valid = dir.join("valid.cedar");
        fs::write(&valid, "permit(principal, action, resource);\n")?;
        assert!(read_optional_cedar(Some(valid.clone()))?.is_some());

        let link = dir.join("link.cedar");
        std::os::unix::fs::symlink(&valid, &link)?;
        assert!(
            read_optional_cedar(Some(link)).is_err(),
            "expected symlink custom Cedar file to be rejected"
        );

        let oversized = dir.join("oversized.cedar");
        let file = fs::File::create(&oversized)?;
        file.set_len(srx_proto::MAX_ENVELOPE_CEDAR_BYTES as u64 + 1)?;
        assert!(
            read_optional_cedar(Some(oversized)).is_err(),
            "expected oversized custom Cedar file to be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
