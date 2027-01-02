#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-lsp` worker entry.

use srx_lsp::LspSessionManager;
use srx_proto::{
    FrameFlags, ProtoVersion, RpcEnvelope, RpcErrorPayload, StreamSeqTracker, decode_worker_frame,
    decode_worker_frame_header, encode_worker_frame,
};
use std::env;
use std::io::{self, ErrorKind, Read, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--help" | "-h") => {
            println!("srx-lsp serves host IPC for CMD_LSP_*.");
            println!("Start a language server only after the first file of that language opens.");
            Ok(())
        }
        Some("--version" | "-V") => {
            println!("srx-lsp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--workspace-root") => {
            let _ = args.next();
            serve_stdio()
        }
        Some(other) => Err(format!("unknown argument {other}")),
        None => serve_stdio(),
    }
}

fn serve_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut tracker = StreamSeqTracker::new();
    let mut next_tx_seq = 0u64;
    let mut mgr = LspSessionManager::new();
    loop {
        let Some(env) = recv_worker_frame(&mut reader, &mut tracker)? else {
            return Ok(());
        };
        let (flags, body_bytes) = match mgr.handle_lsp_rpc(env.kind, &env.body_bytes) {
            Ok(bytes) => (FrameFlags::RESPONSE, bytes),
            Err((code, message)) => {
                let err_body = serde_json::to_vec(&RpcErrorPayload { code, message })
                    .unwrap_or_else(|_| {
                        b"{\"code\":\"encode_error\",\"message\":\"error\"}".to_vec()
                    });
                (FrameFlags::RESPONSE | FrameFlags::ERROR, err_body)
            }
        };
        let resp_env = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: env.kind,
            ext_bytes: env.ext_bytes,
            body_bytes,
        };
        let wire = encode_worker_frame(flags, next_tx_seq, &resp_env)
            .map_err(|e| format!("encode_worker_frame: {e}"))?;
        next_tx_seq = next_tx_seq.saturating_add(1);
        if writer.write_all(&wire).is_err() || writer.flush().is_err() {
            return Ok(());
        }
    }
}

fn recv_worker_frame<R: Read>(
    reader: &mut R,
    tracker: &mut StreamSeqTracker,
) -> Result<Option<RpcEnvelope>, String> {
    let mut hdr_buf = [0u8; srx_proto::FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < srx_proto::FRAME_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err("truncated WorkerPipe frame header".to_owned()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read WorkerPipe frame header: {e}")),
        }
    }
    let hdr = decode_worker_frame_header(&hdr_buf)
        .map_err(|e| format!("decode_worker_frame_header: {e}"))?;
    let total_len = srx_proto::FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or_else(|| "WorkerPipe frame length overflow".to_owned())?;
    let mut frame_buf = vec![0u8; total_len];
    frame_buf[..srx_proto::FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
    if hdr.payload_len > 0 {
        reader
            .read_exact(&mut frame_buf[srx_proto::FRAME_HEADER_LEN..])
            .map_err(|e| format!("read WorkerPipe frame body: {e}"))?;
    }
    let (_hdr, env) = decode_worker_frame(&frame_buf, tracker)
        .map_err(|e| format!("decode_worker_frame: {e}"))?;
    Ok(Some(env))
}
