//! Plain-English `srx speculate` CLI commands (`RFC-H1B`, `0x0BE0..=0x0BE3`).

#[cfg(unix)]
use crate::client::rpc_call_structured_with_ext_caps;
#[cfg(unix)]
use crate::default_state_dir;
#[cfg(unix)]
use crate::print_or_json;
use clap::Subcommand;
#[cfg(unix)]
use srx_proto::{
    EXT_CAP_SPECULATE_V1, SocketPlane, SpeculateDraftDiscardReqV1, SpeculateDraftDiscardRespV1,
    SpeculateDraftListReqV1, SpeculateDraftListRespV1, SpeculateDraftOpenReqV1,
    SpeculateDraftOpenRespV1, SpeculateFreezeReqV1, SpeculateFreezeRespV1, rpc_kind,
};
use std::path::PathBuf;

/// Subcommands under `srx speculate` (`0x0BE0..=0x0BE3`).
#[derive(Debug, Subcommand)]
pub enum SpeculateAction {
    /// List speculative drafts and telemetry counters.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        head_oid: Option<String>,
        #[arg(long, default_value_t = 32)]
        limit: u16,
        #[arg(long)]
        json: bool,
    },
    /// Open a verified Ready speculative draft.
    Open {
        draft_id: String,
        #[arg(long)]
        head_oid: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Discard a speculative draft and unpin its CAS evidence.
    Discard {
        draft_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Freeze or unfreeze speculative drafts on Lane::Control.
    Freeze {
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn is_safe_mode_env_value(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[cfg(any(unix, test))]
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

#[cfg(any(unix, test))]
fn sanitize_terminal_field(raw: &str) -> String {
    const MAX_LEN: usize = 160;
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

#[cfg(any(unix, test))]
fn hex_16_lower(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(any(unix, test))]
pub(crate) fn parse_hex_vec(
    raw: &str,
    allowed_lens: &[usize],
    label: &str,
) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!("{label} must be even-length hexadecimal"));
    }
    let byte_len = trimmed.len() / 2;
    if !allowed_lens.contains(&byte_len) {
        return Err(format!("{label} has invalid byte length {byte_len}"));
    }
    let mut out = Vec::with_capacity(byte_len);
    for idx in (0..trimmed.len()).step_by(2) {
        let b = u8::from_str_radix(&trimmed[idx..idx + 2], 16)
            .map_err(|_| format!("{label} contains non-hex characters"))?;
        out.push(b);
    }
    if out.iter().all(|&b| b == 0) {
        return Err(format!("{label} must not be all-zero"));
    }
    Ok(out)
}

#[cfg(any(unix, test))]
pub(crate) fn parse_hex_16(raw: &str, label: &str) -> Result<[u8; 16], String> {
    let trimmed = raw.trim();
    let compact = if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_owned()
    } else if trimmed.len() == 36
        && trimmed.bytes().enumerate().all(|(idx, b)| match idx {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        let mut buf = String::with_capacity(32);
        for (idx, ch) in trimmed.chars().enumerate() {
            if !matches!(idx, 8 | 13 | 18 | 23) {
                buf.push(ch);
            }
        }
        buf
    } else {
        return Err(format!(
            "{label} must be 32 hex chars or a canonical hyphenated UUID"
        ));
    };
    let bytes = parse_hex_vec(&compact, &[16], label)?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 16 bytes"))
}

#[cfg(unix)]
fn format_list_human(resp: &SpeculateDraftListRespV1, safe_mode: bool) -> String {
    let mut lines = Vec::new();
    if safe_mode {
        lines.push("Safe mode disables speculative draft execution.".to_owned());
    }
    lines.push(format!(
        "frozen={} speculative_evictions_total={} ac_power_skips_total={}",
        resp.frozen, resp.speculative_evictions_total, resp.ac_power_skips_total
    ));
    if resp.drafts.is_empty() {
        lines.push("No speculative drafts found.".to_owned());
        return lines.join("\n");
    }
    for d in &resp.drafts {
        let id_hex = hex_16_lower(&d.draft_id);
        lines.push(format!(
            "  {id_hex} state={} plan={} cloud_micro_usd={}",
            d.state.as_str(),
            sanitize_terminal_field(&d.plan_item_id),
            d.cloud_spend_micro_usd
        ));
    }
    lines.join("\n")
}

/// Executes `srx speculate` subcommands against `srxd` with `EXT_CAP_SPECULATE_V1`.
pub fn cmd_speculate(
    action: SpeculateAction,
    global_json: bool,
    cli_safe_mode: bool,
) -> Result<(), String> {
    let safe_mode = cli_safe_mode
        || std::env::var("SRX_SAFE_MODE")
            .ok()
            .is_some_and(|v| is_safe_mode_env_value(&v));
    #[cfg(not(unix))]
    {
        let _ = (action, global_json, safe_mode);
        Err("srx speculate requires Unix daemon IPC".to_owned())
    }
    #[cfg(unix)]
    match action {
        SpeculateAction::List {
            state_dir,
            workspace_id,
            head_oid,
            limit,
            json,
        } => {
            let sd = match state_dir {
                Some(p) => p,
                None => default_state_dir(),
            };
            let ws = match workspace_id.as_deref() {
                Some(raw) => Some(parse_hex_16(raw, "workspace_id")?),
                None => None,
            };
            let head = match head_oid.as_deref() {
                Some(raw) => Some(parse_hex_vec(raw, &[20, 32], "head_oid")?),
                None => None,
            };
            if limit == 0 || usize::from(limit) > srx_proto::MAX_SPECULATE_DRAFT_LIST {
                return Err(format!(
                    "limit must be within 1..={}",
                    srx_proto::MAX_SPECULATE_DRAFT_LIST
                ));
            }
            let req = SpeculateDraftListReqV1 {
                workspace_id: ws,
                current_head_oid: head,
                limit,
            };
            let resp: SpeculateDraftListRespV1 = rpc_call_structured_with_ext_caps(
                &sd,
                SocketPlane::Client,
                rpc_kind::CMD_SPECULATE_DRAFT_LIST,
                &req,
                &[EXT_CAP_SPECULATE_V1],
            )
            .map_err(|e| e.to_string())?;
            let human = format_list_human(&resp, safe_mode);
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(&val, json || global_json, &human)
        }
        SpeculateAction::Open {
            draft_id,
            head_oid,
            state_dir,
            json,
        } => {
            if safe_mode {
                return Err(
                    "Safe mode disables speculative drafts. Remove --safe-mode to open a draft."
                        .to_owned(),
                );
            }
            let sd = match state_dir {
                Some(p) => p,
                None => default_state_dir(),
            };
            let req = SpeculateDraftOpenReqV1 {
                draft_id: parse_hex_16(&draft_id, "draft_id")?,
                current_head_oid: parse_hex_vec(&head_oid, &[20, 32], "head_oid")?,
            };
            let resp: SpeculateDraftOpenRespV1 = rpc_call_structured_with_ext_caps(
                &sd,
                SocketPlane::Client,
                rpc_kind::CMD_SPECULATE_DRAFT_OPEN,
                &req,
                &[EXT_CAP_SPECULATE_V1],
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "draft={} state={}{}",
                hex_16_lower(&resp.draft_id),
                resp.state.as_str(),
                resp.evicted_reason
                    .as_deref()
                    .map(|r| format!(" reason={}", sanitize_terminal_field(r)))
                    .unwrap_or_default()
            );
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(&val, json || global_json, &human)
        }
        SpeculateAction::Discard {
            draft_id,
            reason,
            state_dir,
            json,
        } => {
            let sd = match state_dir {
                Some(p) => p,
                None => default_state_dir(),
            };
            if let Some(raw) = reason.as_deref() {
                srx_proto::validate_speculate_text(raw, 256, "discard reason")
                    .map_err(|e| e.to_string())?;
            }
            let req = SpeculateDraftDiscardReqV1 {
                draft_id: parse_hex_16(&draft_id, "draft_id")?,
                reason,
            };
            let resp: SpeculateDraftDiscardRespV1 = rpc_call_structured_with_ext_caps(
                &sd,
                SocketPlane::Client,
                rpc_kind::CMD_SPECULATE_DRAFT_DISCARD,
                &req,
                &[EXT_CAP_SPECULATE_V1],
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "draft={} state={} cas_unpinned={}",
                hex_16_lower(&resp.draft_id),
                resp.state.as_str(),
                resp.cas_unpinned
            );
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(&val, json || global_json, &human)
        }
        SpeculateAction::Freeze {
            clear,
            reason,
            state_dir,
            json,
        } => {
            let sd = match state_dir {
                Some(p) => p,
                None => default_state_dir(),
            };
            if let Some(raw) = reason.as_deref() {
                srx_proto::validate_speculate_text(raw, 256, "freeze reason")
                    .map_err(|e| e.to_string())?;
            }
            let req = SpeculateFreezeReqV1 {
                freeze: !clear,
                reason,
            };
            let resp: SpeculateFreezeRespV1 = rpc_call_structured_with_ext_caps(
                &sd,
                SocketPlane::Admin,
                rpc_kind::CMD_SPECULATE_FREEZE,
                &req,
                &[EXT_CAP_SPECULATE_V1],
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "scope={} frozen={} policy_epoch={} freeze_epoch={}",
                sanitize_terminal_field(&resp.scope),
                resp.frozen,
                resp.policy_epoch,
                resp.freeze_epoch
            );
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(&val, json || global_json, &human)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_helpers_validate_lengths_and_reject_bad_chars() {
        assert_eq!(parse_hex_16(&"ab".repeat(16), "id").ok(), Some([0xAB; 16]));
        assert!(parse_hex_16("zzzz", "id").is_err());
        assert_eq!(
            parse_hex_vec(&"01".repeat(20), &[20, 32], "oid")
                .ok()
                .map(|v| v.len()),
            Some(20)
        );
        assert!(parse_hex_vec("0102", &[20, 32], "oid").is_err());
    }

    #[test]
    fn speculate_hex_strictness_terminal_sanitization_and_safe_mode_env() {
        // Reject '+a' sign bypass in from_str_radix and all-zero OIDs.
        assert!(parse_hex_vec(&"+a".repeat(20), &[20], "oid").is_err());
        assert!(parse_hex_vec(&"00".repeat(20), &[20], "oid").is_err());

        // Accept canonical hyphenated UUID; reject dash-stuffing, misplaced dashes, and all-zero.
        assert_eq!(
            parse_hex_16("01234567-89ab-cdef-0123-456789abcdef", "id").ok(),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ])
        );
        let dash_stuffed = format!("{}{}", "-".repeat(100), "ab".repeat(16));
        assert!(parse_hex_16(&dash_stuffed, "id").is_err());
        let misplaced = format!("{}ab", "ab-".repeat(15));
        assert!(parse_hex_16(&misplaced, "id").is_err());
        assert!(parse_hex_16("00000000-0000-0000-0000-000000000000", "id").is_err());

        let dirty = format!("ok\x1b[31m\r\n\u{202E}{}", "z".repeat(220));
        let clean = sanitize_terminal_field(&dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.ends_with("..."));
        assert!(clean.len() <= 163);

        assert!(is_safe_mode_env_value("1"));
        assert!(is_safe_mode_env_value("true"));
        assert!(is_safe_mode_env_value("ON"));
        assert!(is_safe_mode_env_value(" 1 "));
        assert!(!is_safe_mode_env_value("0"));
        assert!(!is_safe_mode_env_value("false"));
        assert!(!is_safe_mode_env_value(""));
    }
}
