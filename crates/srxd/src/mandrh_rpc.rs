//! Clean-room `AF_UNIX` host substrate RPC client for `Mandrh` (`0x0D90..=0x0D98`, `ADR-0040`).
//!
//! Keeps zero Cargo dependency on `./mandrh/`. Preserves the `12`-byte `HostRpcFrameHeader`
//! and appends an optional `EXT_TAG_TRACE_CTX` TLV trailer only after capability negotiation.

use crate::DaemonError;
use serde::{Deserialize, Serialize};
use srx_proto::rpc_kind::{
    CMD_MN_ATTEST_QUOTE, CMD_MN_HOST_STATUS, CMD_MN_HOST_STATUS_V2, CMD_MN_TWIN_REPLAY_STEP,
    CMD_MN_TWIN_SNAPSHOT_DIFF, CMD_MN_TWIN_SPAWN, CMD_MN_TWIN_TEARDOWN, CMD_MN_UKI_BLESS,
    CMD_MN_UKI_STATUS, CMD_MN_WORLD_ABORT, CMD_MN_WORLD_COMMIT, CMD_MN_WORLD_FORK,
    CMD_MN_WORLD_FORK_V2, MANDRH_RANGE_END, MANDRH_RANGE_START,
};
use srx_proto::{EXT_TAG_TRACE_CTX, is_invisible_or_control};
use std::path::{Component, Path};
use std::time::Duration;

/// Fixed byte width of the `Mandrh` `HostRpcFrameHeader`.
pub const HOST_RPC_HEADER_BYTES: usize = 12;

/// Negotiated header flag signaling an extension TLV trailer after the payload.
pub const HOST_RPC_FLAG_EXT_TLV: u16 = 0x0001;

/// Maximum payload size accepted on one `Mandrh` host RPC frame (`64 KiB`).
pub const MAX_MANDRH_HOST_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum `stderr_tail` length accepted inside [`MandrhHostStatusV2`] (`4 KiB`).
pub const MAX_MANDRH_STDERR_TAIL_BYTES: usize = 4 * 1024;

/// Per-op timeout for status, attestation, and UKI inspection calls (`5 s`).
pub const MANDRH_STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-op timeout for fork, commit, abort, and bless calls (`30 s`).
pub const MANDRH_FORK_COMMIT_TIMEOUT: Duration = Duration::from_secs(30);

const TRACE_CTX_BYTES: usize = 24;

/// Returns the fail-closed per-op timeout for a `MANDRH_RANGE` opcode.
pub const fn timeout_for_mandrh_op(op: u16) -> Duration {
    match op {
        CMD_MN_WORLD_FORK
        | CMD_MN_WORLD_FORK_V2
        | CMD_MN_WORLD_COMMIT
        | CMD_MN_WORLD_ABORT
        | CMD_MN_UKI_BLESS
        | CMD_MN_TWIN_SPAWN
        | CMD_MN_TWIN_REPLAY_STEP => MANDRH_FORK_COMMIT_TIMEOUT,
        CMD_MN_HOST_STATUS
        | CMD_MN_HOST_STATUS_V2
        | CMD_MN_ATTEST_QUOTE
        | CMD_MN_UKI_STATUS
        | CMD_MN_TWIN_SNAPSHOT_DIFF
        | CMD_MN_TWIN_TEARDOWN => MANDRH_STATUS_TIMEOUT,
        _ => MANDRH_STATUS_TIMEOUT,
    }
}

/// Decoded `Mandrh` host RPC frame with optional negotiated trace context trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHostRpcFrame {
    pub op: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: Vec<u8>,
    pub trace_ctx: Option<[u8; TRACE_CTX_BYTES]>,
}

/// Host health telemetry returned by `CMD_MN_HOST_STATUS_V2` (`0x0D97`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandrhHostStatusV2 {
    pub vm_boot_ms: u64,
    pub vm_uffd_fault_p99_us: u64,
    pub vm_oom_kills_total: u64,
    pub prng_reseed_verified: bool,
    pub stderr_tail: String,
}

impl MandrhHostStatusV2 {
    /// Validates `stderr_tail` size ceiling (`<= 4 KiB`).
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.stderr_tail.len() > MAX_MANDRH_STDERR_TAIL_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "Mandrh stderr_tail exceeds {MAX_MANDRH_STDERR_TAIL_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

/// MicroVM snapshot fork isolation tier (`DEF-MN-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MandrhForkTier {
    TierA,
    TierB,
}

/// Request DTO for `CMD_MN_WORLD_FORK_V2` (`0x0D98`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandrhWorldForkV2Req {
    pub world_id: String,
    pub fork_tier: MandrhForkTier,
    pub prng_reseed_verified: bool,
}

/// Response DTO for `CMD_MN_WORLD_FORK_V2` (`0x0D98`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandrhWorldForkV2Resp {
    pub child_world_id: String,
    pub fork_tier: MandrhForkTier,
}

/// Fails closed on `TierA` memory forks unless `host_status` reports `prng_reseed_verified == true`.
pub fn validate_world_fork_v2_gate(
    req: &MandrhWorldForkV2Req,
    host_status: Option<&MandrhHostStatusV2>,
) -> Result<(), DaemonError> {
    if req.world_id.trim().is_empty() || req.world_id.chars().any(is_invisible_or_control) {
        return Err(DaemonError::BadRequest(
            "Mandrh world_id must be non-empty and free of control or invisible chars".to_owned(),
        ));
    }
    if req.fork_tier == MandrhForkTier::TierA {
        let host_verified = host_status.is_some_and(|s| s.prng_reseed_verified);
        if !host_verified {
            return Err(DaemonError::Policy(
                "DEF-MN-02: TierA world fork refused without host prng_reseed_verified == true"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Encodes one `Mandrh` host RPC frame with optional post-payload `EXT_TAG_TRACE_CTX` trailer.
///
/// Older `N-1` peers (`peer_supports_ext_tlv == false`) always receive `flags = 0` and no trailer.
pub fn encode_host_rpc_frame(
    op: u16,
    seq: u32,
    payload: &[u8],
    trace_ctx: Option<[u8; TRACE_CTX_BYTES]>,
    peer_supports_ext_tlv: bool,
) -> Result<Vec<u8>, DaemonError> {
    if !(MANDRH_RANGE_START..=MANDRH_RANGE_END).contains(&op) {
        return Err(DaemonError::BadRequest(format!(
            "opcode {op:#06x} outside MANDRH_RANGE"
        )));
    }
    if payload.len() > MAX_MANDRH_HOST_PAYLOAD_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "Mandrh host RPC payload exceeds {MAX_MANDRH_HOST_PAYLOAD_BYTES} bytes"
        )));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| DaemonError::BadRequest("Mandrh payload length overflow".to_owned()))?;
    let include_trailer = peer_supports_ext_tlv && trace_ctx.is_some();
    let flags = if include_trailer {
        HOST_RPC_FLAG_EXT_TLV
    } else {
        0u16
    };
    let trailer_total = if include_trailer {
        2 + 2 + 2 + TRACE_CTX_BYTES
    } else {
        0
    };
    let mut out = Vec::with_capacity(HOST_RPC_HEADER_BYTES + payload.len() + trailer_total);
    out.extend_from_slice(&op.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(payload);
    if include_trailer && let Some(ctx) = trace_ctx {
        let trailer_len: u16 = (2 + 2 + TRACE_CTX_BYTES) as u16;
        out.extend_from_slice(&trailer_len.to_le_bytes());
        out.extend_from_slice(&EXT_TAG_TRACE_CTX.to_le_bytes());
        out.extend_from_slice(&(TRACE_CTX_BYTES as u16).to_le_bytes());
        out.extend_from_slice(&ctx);
    }
    Ok(out)
}

/// Decodes and validates one `Mandrh` host RPC frame, rejecting unknown flag bits and trailing bytes.
pub fn decode_host_rpc_frame(raw: &[u8]) -> Result<DecodedHostRpcFrame, DaemonError> {
    if raw.len() < HOST_RPC_HEADER_BYTES {
        return Err(DaemonError::Io(
            "Mandrh host RPC frame truncated before 12-byte header".to_owned(),
        ));
    }
    let op = u16::from_le_bytes([raw[0], raw[1]]);
    let flags = u16::from_le_bytes([raw[2], raw[3]]);
    let seq = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let payload_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    if flags & !HOST_RPC_FLAG_EXT_TLV != 0 {
        return Err(DaemonError::Io(format!(
            "Mandrh host RPC frame carries unsupported flags {flags:#06x}"
        )));
    }
    if payload_len > MAX_MANDRH_HOST_PAYLOAD_BYTES {
        return Err(DaemonError::Io(format!(
            "Mandrh host RPC payload length {payload_len} exceeds 64 KiB"
        )));
    }
    let payload_end = HOST_RPC_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or_else(|| DaemonError::Io("Mandrh host RPC payload offset overflow".to_owned()))?;
    if raw.len() < payload_end {
        return Err(DaemonError::Io(
            "Mandrh host RPC frame truncated inside payload".to_owned(),
        ));
    }
    let payload = raw[HOST_RPC_HEADER_BYTES..payload_end].to_vec();
    let mut trace_ctx = None;
    if flags & HOST_RPC_FLAG_EXT_TLV != 0 {
        if raw.len().saturating_sub(payload_end) < 2 {
            return Err(DaemonError::Io(
                "Mandrh host RPC frame missing EXT_TLV trailer length".to_owned(),
            ));
        }
        let trailer_len = usize::from(u16::from_le_bytes([raw[payload_end], raw[payload_end + 1]]));
        let trailer_start = payload_end + 2;
        let trailer_end = trailer_start.checked_add(trailer_len).ok_or_else(|| {
            DaemonError::Io("Mandrh host RPC EXT_TLV trailer offset overflow".to_owned())
        })?;
        if raw.len() != trailer_end {
            return Err(DaemonError::Io(
                "Mandrh host RPC EXT_TLV trailer length mismatch".to_owned(),
            ));
        }
        let mut pos = trailer_start;
        while pos < trailer_end {
            if trailer_end - pos < 4 {
                return Err(DaemonError::Io(
                    "Mandrh host RPC EXT_TLV entry header truncated".to_owned(),
                ));
            }
            let tag = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            let len = usize::from(u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]));
            pos += 4;
            if trailer_end - pos < len {
                return Err(DaemonError::Io(
                    "Mandrh host RPC EXT_TLV entry value truncated".to_owned(),
                ));
            }
            let val = &raw[pos..pos + len];
            pos += len;
            if tag == EXT_TAG_TRACE_CTX {
                if len != TRACE_CTX_BYTES {
                    return Err(DaemonError::Io(
                        "EXT_TAG_TRACE_CTX must be exactly 24 bytes".to_owned(),
                    ));
                }
                let mut ctx = [0u8; TRACE_CTX_BYTES];
                ctx.copy_from_slice(val);
                trace_ctx = Some(ctx);
            }
        }
    } else if raw.len() != payload_end {
        return Err(DaemonError::Io(
            "Mandrh host RPC frame carries unexpected trailing bytes".to_owned(),
        ));
    }
    Ok(DecodedHostRpcFrame {
        op,
        flags,
        seq,
        payload,
        trace_ctx,
    })
}

#[cfg(unix)]
fn validate_unix_host_socket(socket_path: &Path) -> Result<(), DaemonError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let raw = socket_path
        .to_str()
        .ok_or_else(|| DaemonError::BadRequest("Mandrh socket path must be UTF-8".to_owned()))?;
    if raw.is_empty()
        || raw.chars().any(is_invisible_or_control)
        || !socket_path.is_absolute()
        || socket_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(DaemonError::BadRequest(
            "Mandrh socket path must be absolute and free of '..' or control chars".to_owned(),
        ));
    }
    let meta = std::fs::symlink_metadata(socket_path)
        .map_err(|e| DaemonError::Io(format!("stat Mandrh socket failed: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(DaemonError::Policy(
            "Mandrh host RPC path must be a non-symlink Unix domain socket".to_owned(),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(DaemonError::Policy(format!(
            "Mandrh host RPC socket must have mode 0600, found {mode:#o}"
        )));
    }
    Ok(())
}

/// Calls a `Mandrh` host RPC endpoint over a `0600` Unix domain socket with peer-UID verification
/// and per-op deadlines (`5 s` status / `30 s` fork-commit).
#[cfg(unix)]
pub fn call_mandrh_host_rpc_unix(
    socket_path: &Path,
    op: u16,
    seq: u32,
    payload: &[u8],
    trace_ctx: Option<[u8; TRACE_CTX_BYTES]>,
    peer_supports_ext_tlv: bool,
) -> Result<DecodedHostRpcFrame, DaemonError> {
    use srx_proto::{LocalIpcTransport, PeerEvidence, UnixUdsTransport};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    validate_unix_host_socket(socket_path)?;
    let frame = encode_host_rpc_frame(op, seq, payload, trace_ctx, peer_supports_ext_tlv)?;
    let timeout = Some(timeout_for_mandrh_op(op));

    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| DaemonError::Io(format!("connect Mandrh host RPC socket failed: {e}")))?;
    let expected_uid = srx_sandbox::current_euid()
        .map_err(|e| DaemonError::Policy(format!("current_euid failed: {e}")))?;
    let peer_uid = match UnixUdsTransport.query_peer_evidence(&stream) {
        Ok(PeerEvidence::Linux { uid, .. } | PeerEvidence::MacOs { uid, .. }) => uid,
        Ok(other) => {
            return Err(DaemonError::Policy(format!(
                "unexpected Unix peer evidence: {other:?}"
            )));
        }
        Err(err) => {
            return Err(DaemonError::Policy(format!(
                "query Mandrh socket peer credential failed: {err}"
            )));
        }
    };
    if peer_uid != expected_uid {
        return Err(DaemonError::Policy(format!(
            "Mandrh socket peer uid {peer_uid} does not match daemon euid {expected_uid}"
        )));
    }
    stream
        .set_read_timeout(timeout)
        .map_err(|e| DaemonError::Io(format!("set Mandrh read timeout failed: {e}")))?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| DaemonError::Io(format!("set Mandrh write timeout failed: {e}")))?;

    stream
        .write_all(&frame)
        .map_err(|e| DaemonError::Io(format!("write Mandrh host RPC frame failed: {e}")))?;

    let mut hdr = [0u8; HOST_RPC_HEADER_BYTES];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| DaemonError::Io(format!("read Mandrh host RPC reply header failed: {e}")))?;
    let reply_flags = u16::from_le_bytes([hdr[2], hdr[3]]);
    if reply_flags & !HOST_RPC_FLAG_EXT_TLV != 0 {
        return Err(DaemonError::Io(format!(
            "Mandrh reply carries unsupported flags {reply_flags:#06x}"
        )));
    }
    let reply_payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if reply_payload_len > MAX_MANDRH_HOST_PAYLOAD_BYTES {
        return Err(DaemonError::Io(format!(
            "Mandrh reply payload length {reply_payload_len} exceeds 64 KiB"
        )));
    }
    let mut full = Vec::with_capacity(HOST_RPC_HEADER_BYTES + reply_payload_len);
    full.extend_from_slice(&hdr);
    let mut payload_buf = vec![0u8; reply_payload_len];
    stream
        .read_exact(&mut payload_buf)
        .map_err(|e| DaemonError::Io(format!("read Mandrh host RPC reply payload failed: {e}")))?;
    full.extend_from_slice(&payload_buf);
    if reply_flags & HOST_RPC_FLAG_EXT_TLV != 0 {
        let mut tlen_buf = [0u8; 2];
        stream
            .read_exact(&mut tlen_buf)
            .map_err(|e| DaemonError::Io(format!("read Mandrh EXT_TLV length failed: {e}")))?;
        let tlen = usize::from(u16::from_le_bytes(tlen_buf));
        let mut tbuf = vec![0u8; tlen];
        stream
            .read_exact(&mut tbuf)
            .map_err(|e| DaemonError::Io(format!("read Mandrh EXT_TLV body failed: {e}")))?;
        full.extend_from_slice(&tlen_buf);
        full.extend_from_slice(&tbuf);
    }
    decode_host_rpc_frame(&full)
}
