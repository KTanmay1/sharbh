//! Host editor worker. Owns durable revisions and undo.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_editor::host_store::HostEditorStore;
use srx_proto::{
    CMD_EDITOR_APPLY, CMD_EDITOR_CHUNK, CMD_EDITOR_COMMIT, CMD_EDITOR_OPEN, CMD_EDITOR_REVIEW,
    CMD_EDITOR_SAVE, CMD_EDITOR_UNDO, EditorHostChunkReq, EditorHostCommitReq, EditorHostOpReq,
    EditorOpenRequest, FrameFlags, ProtoVersion, RpcEnvelope, RpcErrorPayload, StreamSeqTracker,
    decode_worker_frame, decode_worker_frame_header, encode_worker_frame,
};
use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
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
    let mut state_dir = None;
    let mut workspace_root = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => {
                state_dir = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "missing --state-dir value".to_owned())?,
                ));
            }
            "--workspace-root" => {
                workspace_root =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "missing --workspace-root value".to_owned()
                    })?));
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let state_dir = state_dir.ok_or_else(|| "missing --state-dir <path>".to_owned())?;
    let workspace_root = workspace_root.unwrap_or_else(|| PathBuf::from("."));
    let mut store = HostEditorStore::open(&state_dir)?;
    serve_stdio(&mut store, &workspace_root)
}

fn serve_stdio(store: &mut HostEditorStore, workspace_root: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut tracker = StreamSeqTracker::new();
    let mut next_tx_seq = 0u64;
    loop {
        let Some(env) = recv_worker_frame(&mut reader, &mut tracker)? else {
            return Ok(());
        };
        let (flags, body_bytes) = match handle(store, workspace_root, env.kind, &env.body_bytes) {
            Ok(bytes) => (FrameFlags::RESPONSE, bytes),
            Err(message) => {
                let err_body = serde_json::to_vec(&RpcErrorPayload {
                    code: "editor_worker".to_owned(),
                    message,
                })
                .unwrap_or_else(|_| b"{\"code\":\"encode_error\",\"message\":\"error\"}".to_vec());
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

fn handle(
    store: &mut HostEditorStore,
    workspace_root: &Path,
    kind: u16,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    match kind {
        CMD_EDITOR_OPEN => {
            let req: EditorOpenRequest =
                serde_json::from_slice(body).map_err(|e| format!("open json: {e}"))?;
            let path = req
                .paths
                .first()
                .ok_or_else(|| "open requires one path".to_owned())?;
            let text = read_workspace_file(workspace_root, path)?;
            let resp = store.open_doc(path, path, text)?;
            serde_json::to_vec(&resp).map_err(|e| format!("open encode: {e}"))
        }
        CMD_EDITOR_APPLY => {
            let req: EditorHostOpReq =
                serde_json::from_slice(body).map_err(|e| format!("apply json: {e}"))?;
            let resp = store.apply(&req)?;
            serde_json::to_vec(&resp).map_err(|e| format!("apply encode: {e}"))
        }
        CMD_EDITOR_UNDO => {
            let req: EditorHostOpReq =
                serde_json::from_slice(body).map_err(|e| format!("undo json: {e}"))?;
            let resp = store.undo(&req)?;
            serde_json::to_vec(&resp).map_err(|e| format!("undo encode: {e}"))
        }
        CMD_EDITOR_REVIEW | CMD_EDITOR_SAVE => {
            let req: EditorHostOpReq =
                serde_json::from_slice(body).map_err(|e| format!("review json: {e}"))?;
            let resp = if kind == CMD_EDITOR_SAVE {
                store.save_snapshot(&req)?.1
            } else {
                store.review(&req)?
            };
            serde_json::to_vec(&resp).map_err(|e| format!("review encode: {e}"))
        }
        CMD_EDITOR_COMMIT => {
            let req: EditorHostCommitReq =
                serde_json::from_slice(body).map_err(|e| format!("commit json: {e}"))?;
            let resp = store.commit_ready(&req)?.1;
            serde_json::to_vec(&resp).map_err(|e| format!("commit encode: {e}"))
        }
        CMD_EDITOR_CHUNK => {
            let req: EditorHostChunkReq =
                serde_json::from_slice(body).map_err(|e| format!("chunk json: {e}"))?;
            match store.push_chunk(&req)? {
                Some(op_bytes) => {
                    let apply = EditorHostOpReq {
                        session_id: req.session_id,
                        doc_id: req.doc_id,
                        host_rev: req.host_rev,
                        op_bytes,
                    };
                    let resp = store.apply(&apply)?;
                    serde_json::to_vec(&resp).map_err(|e| format!("chunk encode: {e}"))
                }
                None => {
                    let resp = srx_proto::EditorHostOpResp {
                        doc_id: req.doc_id,
                        host_rev: req.host_rev,
                        result: "chunk accepted".to_owned(),
                    };
                    serde_json::to_vec(&resp).map_err(|e| format!("chunk encode: {e}"))
                }
            }
        }
        other => Err(format!("unsupported editor worker opcode {other:#06x}")),
    }
}

fn read_workspace_file(root: &Path, rel: &str) -> Result<String, String> {
    if rel.is_empty()
        || Path::new(rel).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err("invalid editor open path".to_owned());
    }
    let path = root.join(rel);
    if !path.exists() {
        return Ok(String::new());
    }
    fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))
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
