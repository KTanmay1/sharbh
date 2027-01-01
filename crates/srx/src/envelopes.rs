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
    let trimmed = raw.trim();
    let expected = N * 2;
    let is_uuid = N == 16 && trimmed.len() == 36;
    let mut hex_bytes = Vec::with_capacity(expected);
    for (idx, b) in trimmed.bytes().enumerate() {
        if is_uuid && matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(format!("{label} must be {expected} hex characters"));
            }
            continue;
        }
        if !b.is_ascii_hexdigit() {
            return Err(format!("{label} must be {expected} hex characters"));
        }
        hex_bytes.push(b);
    }
    if hex_bytes.len() != expected {
        return Err(format!("{label} must be {expected} hex characters"));
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = char::from(hex_bytes[idx * 2])
            .to_digit(16)
            .ok_or_else(|| format!("invalid {label} hex"))?;
        let lo = char::from(hex_bytes[idx * 2 + 1])
            .to_digit(16)
            .ok_or_else(|| format!("invalid {label} hex"))?;
        *slot = u8::try_from((hi << 4) | lo).map_err(|_| format!("invalid {label} hex"))?;
    }
    if out.iter().all(|&b| b == 0) {
        return Err(format!("{label} must not be all-zero"));
    }
    Ok(out)
}

fn ttl_secs_to_ns(ttl_secs: i64) -> Result<i64, String> {
    if ttl_secs <= 0 {
        return Err("ttl_secs must be positive".to_owned());
    }
    ttl_secs
        .checked_mul(1_000_000_000)
        .ok_or_else(|| "ttl_secs overflows nanoseconds".to_owned())
}

fn validate_list_limit(limit: u32, max: usize, label: &str) -> Result<u32, String> {
    let limit_usize =
        usize::try_from(limit).map_err(|_| format!("{label} must be in 1..={max}"))?;
    if limit_usize == 0 || limit_usize > max {
        return Err(format!("{label} must be in 1..={max}"));
    }
    Ok(limit)
}

fn validate_optional_reason(reason: Option<String>) -> Result<Option<String>, String> {
    if let Some(ref r) = reason {
        if r.len() > srx_proto::MAX_ENVELOPE_TEXT_BYTES {
            return Err(format!(
                "reason exceeds maximum of {} bytes",
                srx_proto::MAX_ENVELOPE_TEXT_BYTES
            ));
        }
        if r.chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
        {
            return Err("reason must not contain control or invisible characters".to_owned());
        }
    }
    Ok(reason)
}

fn sanitize_cli_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek().copied() == Some('\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control() || srx_proto::is_invisible_or_control(c) {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    out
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
            .map_err(|e| {
                format!(
                    "read custom Cedar file '{}': {}",
                    sanitize_cli_text(&p.display().to_string(), 256),
                    sanitize_cli_text(&e.to_string(), 256)
                )
            })?;
            let text = String::from_utf8(bytes).map_err(|e| {
                format!(
                    "custom Cedar file '{}' is not valid UTF-8: {}",
                    sanitize_cli_text(&p.display().to_string(), 256),
                    sanitize_cli_text(&e.to_string(), 256)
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
                let ttl_ns = ttl_secs_to_ns(ttl_secs)?;
                if issuer_pubkey.is_some() != signature.is_some() {
                    return Err(
                        "pass both --issuer-pubkey and --signature together, or omit both"
                            .to_owned(),
                    );
                }
                let template_id = EnvelopeTemplateId::parse(&template)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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
                    ttl_ns,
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
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let val = serde_json::to_value(&resp)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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
                let limit = validate_list_limit(limit, srx_proto::MAX_ENVELOPE_LIST, "limit")?;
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
                .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let val = serde_json::to_value(&resp)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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
                let ttl_ns = ttl_secs_to_ns(ttl_secs)?;
                let template_id = EnvelopeTemplateId::parse(&template)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let req = EnvelopeDryRunReqV1 {
                    template_id,
                    custom_cedar_overlay: read_optional_cedar(custom_cedar)?,
                    max_usd_total_micro,
                    ttl_ns,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EnvelopeDryRunRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_DELEGATED_ENVELOPE_DRY_RUN,
                    &req,
                    &[EXT_CAP_DELEGATED_POLICY_V1],
                )
                .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let val = serde_json::to_value(&resp)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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
                if all && id.is_some() {
                    return Err("pass either --envelope-id or --all, not both".to_owned());
                }
                if !all && id.is_none() {
                    return Err("pass --envelope-id or --all".to_owned());
                }
                let reason = validate_optional_reason(reason)?;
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
                .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let val = serde_json::to_value(&resp)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let human = format!(
                    "revoked_count={} scope={} policy_epoch={} freeze_epoch={}",
                    resp.revoked_count,
                    sanitize_cli_text(&resp.scope, srx_proto::MAX_ENVELOPE_TEXT_BYTES),
                    resp.policy_epoch,
                    resp.freeze_epoch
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
                let limit =
                    validate_list_limit(limit, srx_proto::MAX_RATIFY_PROPOSAL_LIST, "limit")?;
                let status_filter = status
                    .as_deref()
                    .map(RatificationStatus::parse)
                    .transpose()
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let val = serde_json::to_value(&resp)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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
                let reason = validate_optional_reason(reason)?;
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
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
                let val = serde_json::to_value(&resp)
                    .map_err(|e| sanitize_cli_text(&e.to_string(), 256))?;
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

    #[test]
    fn hardening_envelopes_cli_validators() {
        // Reject dash-stuffing, misplaced hyphens, non-UUID hyphens, and all-zero values.
        let stuffed = format!("{}{}", "-".repeat(1000), "ab".repeat(16));
        assert!(parse_hex_exact::<16>(&stuffed, "workspace").is_err());
        assert!(parse_hex_exact::<16>("001122334455-6677-8899-aabbccddeeff", "workspace").is_err());
        assert!(
            parse_hex_exact::<32>(
                &format!("{}-{}", "cd".repeat(16), "ef".repeat(16)),
                "receipt"
            )
            .is_err()
        );
        assert!(parse_hex_exact::<16>(&"00".repeat(16), "workspace").is_err());
        assert!(parse_hex_exact::<32>(&"00".repeat(32), "receipt").is_err());
        assert!(parse_hex_exact::<64>(&"00".repeat(64), "signature").is_err());

        // Reject zero, negative, and overflowing TTL values.
        assert!(ttl_secs_to_ns(0).is_err());
        assert!(ttl_secs_to_ns(-5).is_err());
        assert!(ttl_secs_to_ns(i64::MAX).is_err());
        assert_eq!(ttl_secs_to_ns(2), Ok(2_000_000_000));

        // Reject out-of-bounds list limits.
        assert!(validate_list_limit(0, srx_proto::MAX_ENVELOPE_LIST, "limit").is_err());
        assert!(
            validate_list_limit(
                (srx_proto::MAX_ENVELOPE_LIST as u32) + 1,
                srx_proto::MAX_ENVELOPE_LIST,
                "limit"
            )
            .is_err()
        );
        assert_eq!(
            validate_list_limit(16, srx_proto::MAX_ENVELOPE_LIST, "limit"),
            Ok(16)
        );

        // Reject oversized, ANSI/control, and BiDi reason values.
        assert!(
            validate_optional_reason(Some("x".repeat(srx_proto::MAX_ENVELOPE_TEXT_BYTES + 1)))
                .is_err()
        );
        assert!(validate_optional_reason(Some("bad\x1b[31mreason".to_owned())).is_err());
        assert!(validate_optional_reason(Some("bad\u{202e}reason".to_owned())).is_err());
        assert!(validate_optional_reason(Some("operator approved".to_owned())).is_ok());

        // Sanitize ANSI CSI and BiDi characters from terminal summaries.
        let cleaned = sanitize_cli_text("all\x1b[31m\u{202e}\x1b]0;title\x07-ok", 64);
        assert_eq!(cleaned, "all-ok");
    }
}
