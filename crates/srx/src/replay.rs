//! Plain-English `srx replay` CLI commands (`ADR-0040`).

#[cfg(unix)]
use crate::client::rpc_call_structured;
#[cfg(unix)]
use crate::default_state_dir;
use crate::print_or_json;
use crate::review::parse_hex_or_uuid_16;
use clap::Subcommand;
#[cfg(unix)]
use srx_proto::{SocketPlane, rpc_kind};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Hard maximum byte size accepted when reading a replay tape JSON file (`4 MiB`).
pub const MAX_REPLAY_TAPE_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Subcommands under `srx replay`.
#[derive(Debug, Subcommand)]
pub enum ReplayAction {
    /// Verify an offline ReplayTapeV2 JSON file.
    Verify {
        #[arg(long)]
        tape: PathBuf,
        #[arg(long)]
        airgap: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect recorded replay_turns_v2 rows for one session.
    Inspect {
        #[arg(long)]
        session: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn read_tape_bytes_nofollow(path: &Path) -> Result<Vec<u8>, String> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err("tape path is empty, traverses '..', or contains unsafe chars".to_owned());
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "tape path must be a regular non-symlink file: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_REPLAY_TAPE_JSON_BYTES {
        return Err(format!(
            "tape file exceeds {MAX_REPLAY_TAPE_JSON_BYTES} bytes"
        ));
    }
    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_REPLAY_TAPE_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_REPLAY_TAPE_JSON_BYTES {
        return Err(format!(
            "tape file exceeds {MAX_REPLAY_TAPE_JSON_BYTES} bytes"
        ));
    }
    Ok(buf)
}

/// Executes a `srx replay` subcommand.
#[allow(deprecated)]
pub fn cmd_replay(action: ReplayAction, global_json: bool) -> Result<(), String> {
    match action {
        ReplayAction::Verify { tape, airgap, json } => {
            let use_json = json || global_json;
            let bytes = read_tape_bytes_nofollow(&tape)?;
            let raw: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid ReplayTapeV2 JSON: {e}"))?;
            let Some(obj) = raw.as_object() else {
                return Err("invalid ReplayTapeV2 JSON: expected top-level JSON object".to_owned());
            };
            let has_blake3 = obj.contains_key("tape_blake3");
            let has_sha256 = obj.contains_key("tape_sha256");
            if has_blake3 && has_sha256 {
                return Err(
                    "ambiguous ReplayTapeV2 JSON: contains both tape_blake3 and tape_sha256"
                        .to_owned(),
                );
            }
            if has_blake3 {
                #[allow(deprecated)]
                let parsed: srx_verify::replay::ReplayTapeV2 = serde_json::from_value(raw)
                    .map_err(|e| format!("invalid ReplayTapeV2 JSON: {e}"))?;
                #[allow(deprecated)]
                let outcome = srx_verify::replay::verify_replay_tape_v2(&parsed, airgap)
                    .map_err(|e| e.to_string())?;
                let human = format!(
                    "replay verified: turns={} stub_replayed={} live_re_executed={} trapped_outbox={}",
                    outcome.turn_count,
                    outcome.stub_replayed_turns,
                    outcome.live_re_executed_turns,
                    outcome.trapped_outbox_count
                );
                let val = serde_json::to_value(&outcome).map_err(|e| e.to_string())?;
                print_or_json(&val, use_json, &human)
            } else if has_sha256 {
                let parsed: srx_verify::replay_tape::ReplayTapeV2 = serde_json::from_value(raw)
                    .map_err(|e| format!("invalid prefix-fork ReplayTapeV2 JSON: {e}"))?;
                let outcome = srx_verify::replay_tape::replay_tape_v2_offline(&parsed, airgap, &[])
                    .map_err(|e| e.to_string())?;
                let human = format!(
                    "replay verified (prefix-fork): stub_replayed={} live_re_executed={} trapped_outbox={} live_upstream_calls={}",
                    outcome.stub_replayed_seqs.len(),
                    outcome.re_executed_live_seqs.len(),
                    outcome.trapped_outbox_count,
                    outcome.live_upstream_calls
                );
                let val = serde_json::to_value(&outcome).map_err(|e| e.to_string())?;
                print_or_json(&val, use_json, &human)
            } else {
                Err(
                    "invalid ReplayTapeV2 JSON: expected 'tape_blake3' (ledger v2) or 'tape_sha256' (prefix-fork v2)"
                        .to_owned(),
                )
            }
        }
        ReplayAction::Inspect {
            session,
            limit,
            state_dir,
            json,
        } => {
            let session_id = parse_hex_or_uuid_16(&session, "session")?;
            #[cfg(unix)]
            {
                let use_json = json || global_json;
                let req = serde_json::json!({
                    "session_id": session_id,
                    "limit": limit,
                });
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: serde_json::Value = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_REPLAY_TAPE_INSPECT,
                    &req,
                )
                .map_err(|e| e.to_string())?;
                let human = format!("replay inspect completed (limit={limit})");
                print_or_json(&resp, use_json, &human)
            }
            #[cfg(not(unix))]
            {
                let _ = (session_id, limit, state_dir, json, global_json);
                Err("srx replay inspect requires Unix domain sockets".to_owned())
            }
        }
    }
}
