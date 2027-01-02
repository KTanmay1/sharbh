//! Supervises the out-of-process `srx-editor-worker` over framed stdio IPC.
//!
//! `srxd` does not link `srx-editor`. The worker owns durable revisions and undo.

use crate::DaemonError;
use srx_proto::{
    FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope, RpcErrorPayload, StreamSeqTracker,
    decode_worker_frame, decode_worker_frame_header, encode_worker_frame,
};
use srx_sandbox::{
    ChildProcessHandle, JailPlan, scrub_child_env, spawn_confined_process, terminate_process_group,
};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, ChildStdout};
use std::time::{Duration, Instant};

const REAP_TIMEOUT: Duration = Duration::from_secs(2);

struct ActiveEditorChild {
    handle: ChildProcessHandle,
    stdin: ChildStdin,
    stdout: ChildStdout,
    next_tx_seq: u64,
    rx_tracker: StreamSeqTracker,
    last_active: Instant,
}

impl ActiveEditorChild {
    fn round_trip(&mut self, kind: u16, req_json: &[u8]) -> Result<(FrameFlags, Vec<u8>), String> {
        let env = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind,
            ext_bytes: Vec::new(),
            body_bytes: req_json.to_vec(),
        };
        let wire = encode_worker_frame(FrameFlags::empty(), self.next_tx_seq, &env)
            .map_err(|e| format!("encode_worker_frame: {e}"))?;
        self.next_tx_seq = self.next_tx_seq.saturating_add(1);
        self.stdin
            .write_all(&wire)
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("write srx-editor-worker pipe: {e}"))?;

        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        while filled < FRAME_HEADER_LEN {
            match self.stdout.read(&mut hdr_buf[filled..]) {
                Ok(0) => return Err("srx-editor-worker closed pipe".to_owned()),
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read srx-editor-worker header: {e}")),
            }
        }
        let hdr = decode_worker_frame_header(&hdr_buf)
            .map_err(|e| format!("decode_worker_frame_header: {e}"))?;
        let total_len = FRAME_HEADER_LEN
            .checked_add(hdr.payload_len as usize)
            .ok_or_else(|| "srx-editor-worker frame length overflow".to_owned())?;
        let mut frame_buf = vec![0u8; total_len];
        frame_buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 {
            self.stdout
                .read_exact(&mut frame_buf[FRAME_HEADER_LEN..])
                .map_err(|e| format!("read srx-editor-worker body: {e}"))?;
        }
        let (decoded_hdr, resp_env) = decode_worker_frame(&frame_buf, &mut self.rx_tracker)
            .map_err(|e| format!("decode_worker_frame: {e}"))?;
        self.last_active = Instant::now();
        Ok((decoded_hdr.flags, resp_env.body_bytes))
    }

    fn terminate(mut self) {
        drop(self.stdin);
        drop(self.stdout);
        let _ = terminate_process_group(&mut self.handle, REAP_TIMEOUT);
    }
}

/// Lazily spawned host editor worker held inside [`crate::DaemonRuntime`].
pub(crate) struct EditorWorkerSupervisor {
    state_dir: PathBuf,
    workspace_root: PathBuf,
    bin_override: Option<PathBuf>,
    child: Option<ActiveEditorChild>,
}

impl EditorWorkerSupervisor {
    pub(crate) fn new(state_dir: PathBuf, workspace_root: PathBuf) -> Self {
        Self {
            state_dir,
            workspace_root,
            bin_override: None,
            child: None,
        }
    }

    pub(crate) fn set_bin_override(&mut self, bin: PathBuf) -> Result<(), DaemonError> {
        if !srx_sys::is_safe_helper_file(&bin) {
            return Err(DaemonError::BadRequest(format!(
                "srx-editor-worker binary '{}' is missing, a symlink, or not a safe executable",
                bin.display()
            )));
        }
        self.bin_override = Some(bin);
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) {
        if let Some(child) = self.child.take() {
            child.terminate();
        }
    }

    fn spawn(&mut self) -> Result<(), DaemonError> {
        let bin = match self.bin_override.clone() {
            Some(p) => p,
            None => crate::sup::locate_sibling_or_path("srx-editor-worker").ok_or_else(|| {
                DaemonError::Io("srx-editor-worker binary unavailable".to_owned())
            })?,
        };
        let mut safe_env = BTreeMap::new();
        for (k, v) in std::env::vars() {
            if matches!(
                k.as_str(),
                "PATH" | "LANG" | "LC_ALL" | "TMPDIR" | "TERM" | "HOME" | "LOCALAPPDATA"
            ) {
                safe_env.insert(k, v);
            }
        }
        let writable = self.state_dir.to_string_lossy().into_owned();
        let plan = JailPlan {
            worktree_root: self.workspace_root.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            writable_dirs: vec![writable],
            command: vec![
                bin.to_string_lossy().into_owned(),
                "--state-dir".to_owned(),
                self.state_dir.to_string_lossy().into_owned(),
                "--workspace-root".to_owned(),
                self.workspace_root.to_string_lossy().into_owned(),
            ],
            clean_env: scrub_child_env(&safe_env),
            deny_network: true,
            allow_loopback_port: None,
            allow_loopback_bind: false,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir: None,
            allow_metal: false,
            metal_cache_dir: None,
            restrict_socket_umask: false,
            stdio_piped: true,
            use_seatbelt_if_available: false,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let mut handle = spawn_confined_process(&plan)
            .map_err(|e| DaemonError::Io(format!("spawn srx-editor-worker failed: {e}")))?;
        let Some(stdin) = handle.take_stdin() else {
            let _ = terminate_process_group(&mut handle, REAP_TIMEOUT);
            return Err(DaemonError::Io(
                "srx-editor-worker missing stdin pipe".to_owned(),
            ));
        };
        let Some(stdout) = handle.take_stdout() else {
            drop(stdin);
            let _ = terminate_process_group(&mut handle, REAP_TIMEOUT);
            return Err(DaemonError::Io(
                "srx-editor-worker missing stdout pipe".to_owned(),
            ));
        };
        if let Some(mut stderr) = handle.take_stderr() {
            std::thread::spawn(move || {
                let mut sink = [0u8; 4096];
                while let Ok(n) = stderr.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
        self.child = Some(ActiveEditorChild {
            handle,
            stdin,
            stdout,
            next_tx_seq: 0,
            rx_tracker: StreamSeqTracker::new(),
            last_active: Instant::now(),
        });
        Ok(())
    }

    /// Sends one framed editor RPC. Restarts the worker once after death.
    pub(crate) fn call(&mut self, kind: u16, req_json: &[u8]) -> Result<Vec<u8>, DaemonError> {
        for attempt in 0..2u8 {
            if self.child.is_none() {
                self.spawn()?;
            }
            let result = match self.child.as_mut() {
                Some(child) => child.round_trip(kind, req_json),
                None => Err("srx-editor-worker child unavailable".to_owned()),
            };
            match result {
                Ok((flags, body)) => {
                    if flags.contains(FrameFlags::ERROR) {
                        if let Ok(err) = serde_json::from_slice::<RpcErrorPayload>(&body) {
                            return Err(DaemonError::BadRequest(err.message));
                        }
                        return Err(DaemonError::Io(
                            "srx-editor-worker returned error frame".to_owned(),
                        ));
                    }
                    return Ok(body);
                }
                Err(err) => {
                    self.shutdown();
                    if attempt == 1 {
                        return Err(DaemonError::Io(err));
                    }
                }
            }
        }
        Err(DaemonError::Io(
            "srx-editor-worker retry exhausted".to_owned(),
        ))
    }
}

impl Drop for EditorWorkerSupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}
