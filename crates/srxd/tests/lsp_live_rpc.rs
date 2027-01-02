//! Integration tests for `srxd` `Lane::Lsp` RPCs (`0x0830..=0x083E`) routed via lazy
//! `srx-lsp` and a `PATH` mock language server.

use srx_proto::{
    CMD_LSP_COMPLETION, CMD_LSP_DIAGNOSTICS, CMD_LSP_DID_CHANGE, CMD_LSP_DID_OPEN, CMD_LSP_HOVER,
    CMD_LSP_START, CMD_LSP_STOP, LspAckResp, LspCompletionReq, LspCompletionResp,
    LspDiagnosticsReq, LspDiagnosticsResp, LspDidChangeReq, LspDidOpenReq, LspHoverReq, LspPosDto,
    LspStartReq, LspStartResp, LspStopReq, RpcEnvelope, SocketPlane,
};
use srxd::{DaemonConfig, DaemonError, DaemonRuntime};
use std::path::{Path, PathBuf};
use std::process::Command;

fn locate_built_bin(rel_from_target_debug: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug")
            .join(rel_from_target_debug),
        std::env::current_exe()
            .ok()
            .and_then(|p| {
                p.parent()
                    .and_then(|d| d.parent())
                    .map(|d| d.join(rel_from_target_debug))
            })
            .unwrap_or_default(),
    ];
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .and_then(|p| p.canonicalize().ok())
}

fn call_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    rt: &DaemonRuntime,
    kind: u16,
    req: &Req,
) -> Resp {
    let env = RpcEnvelope {
        proto_version: srxd::DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(req).unwrap_or_default(),
        ext_bytes: Vec::new(),
    };
    let (raw, _) = rt
        .handle_rpc(SocketPlane::Client, &env)
        .unwrap_or_else(|e| panic!("LSP RPC {kind:#x} failed: {e}"));
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("decode LSP resp {kind:#x} failed: {e}"))
}

fn call_err<Req: serde::Serialize>(rt: &DaemonRuntime, kind: u16, req: &Req) -> DaemonError {
    let env = RpcEnvelope {
        proto_version: srxd::DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(req).unwrap_or_default(),
        ext_bytes: Vec::new(),
    };
    match rt.handle_rpc(SocketPlane::Client, &env) {
        Err(err) => err,
        Ok(_) => panic!("LSP RPC {kind:#x} must fail closed"),
    }
}

fn prepend_path(bin_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(old) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&old));
    }
    std::env::join_paths(paths).unwrap_or_else(|e| panic!("join PATH: {e}"))
}

fn reexec_live_child(test_name: &str, bin_dir: &Path, base: &Path) -> bool {
    if std::env::var_os("SRX_LSP_LIVE_CHILD").is_some() {
        return false;
    }
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
    let status = Command::new(exe)
        .env("PATH", prepend_path(bin_dir))
        .env("SRX_LSP_LIVE_CHILD", "1")
        .env("SRX_LSP_LIVE_BASE", base)
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .status()
        .unwrap_or_else(|e| panic!("reexec live LSP test: {e}"));
    assert!(status.success(), "child live LSP test failed: {status}");
    true
}

#[test]
fn lsp_rpcs_reject_worker_plane() {
    let base = std::env::temp_dir().join(format!(
        "srxd-lsp-plane-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let state_dir = base.join("state");
    let work_dir = base.join("work");
    std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::create_dir_all(&work_dir).unwrap_or_else(|e| panic!("mkdir work: {e}"));
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, work_dir))
        .unwrap_or_else(|e| panic!("open runtime: {e}"));

    for op in [
        CMD_LSP_START,
        CMD_LSP_DID_OPEN,
        CMD_LSP_DID_CHANGE,
        CMD_LSP_HOVER,
        CMD_LSP_COMPLETION,
        CMD_LSP_DIAGNOSTICS,
        CMD_LSP_STOP,
    ] {
        let env = RpcEnvelope {
            proto_version: srxd::DAEMON_PROTO_VERSION,
            kind: op,
            body_bytes: b"{}".to_vec(),
            ext_bytes: Vec::new(),
        };
        assert!(
            matches!(
                rt.handle_rpc(SocketPlane::Worker, &env),
                Err(DaemonError::UnauthorizedPlane(got)) if got == op
            ),
            "expected UnauthorizedPlane for opcode {op:#x}"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn lsp_start_refuses_caller_supplied_language_server_path() {
    let base = std::env::temp_dir().join(format!(
        "srxd-lsp-refuse-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let state_dir = base.join("state");
    let work_dir = base.join("work");
    std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::create_dir_all(&work_dir).unwrap_or_else(|e| panic!("mkdir work: {e}"));
    let rt = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, work_dir.clone()))
        .unwrap_or_else(|e| panic!("open runtime: {e}"));
    let err = call_err(
        &rt,
        CMD_LSP_START,
        &LspStartReq {
            language_id: "rust".to_owned(),
            command: "/usr/bin/rust-analyzer".to_owned(),
            args: Vec::new(),
            workspace_root: work_dir.to_string_lossy().into_owned(),
        },
    );
    match err {
        DaemonError::BadRequest(msg) => {
            assert_eq!(msg, "Caller-supplied language server path is refused.");
        }
        other => panic!("expected caller-path refuse, got {other}"),
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn lsp_live_lifecycle_and_secret_scrubbing_via_srx_lsp_worker() {
    let Some(lsp_bin) = locate_built_bin("srx-lsp") else {
        if std::env::var_os("SRX_REQUIRE_LSP_WORKER_TEST").is_some() {
            panic!("srx-lsp binary missing; run `cargo build -p srx-lsp --bin srx-lsp`");
        }
        eprintln!("skipping live LSP worker test: srx-lsp not built");
        return;
    };
    let Some(mock_lsp_src) = locate_built_bin("examples/mock_lsp_server") else {
        if std::env::var_os("SRX_REQUIRE_LSP_WORKER_TEST").is_some() {
            panic!(
                "mock_lsp_server missing; run `cargo build -p srx-index --example mock_lsp_server`"
            );
        }
        eprintln!("skipping live LSP worker test: mock_lsp_server not built");
        return;
    };

    let base = std::env::var_os("SRX_LSP_LIVE_BASE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "srxd-lsp-live-{}-{}",
                std::process::id(),
                uuid::Uuid::now_v7()
            ))
        });
    let state_dir = base.join("state");
    let work_dir = base.join("work");
    let bin_dir = base.join("bin");
    std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::create_dir_all(&work_dir).unwrap_or_else(|e| panic!("mkdir work: {e}"));
    std::fs::create_dir_all(&bin_dir).unwrap_or_else(|e| panic!("mkdir bin: {e}"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod bin_dir: {e}"));
    }
    let server_path = bin_dir.join("rust-analyzer");
    std::fs::copy(&mock_lsp_src, &server_path)
        .unwrap_or_else(|e| panic!("copy mock_lsp_server: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&server_path, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod rust-analyzer: {e}"));
    }

    if reexec_live_child(
        "lsp_live_lifecycle_and_secret_scrubbing_via_srx_lsp_worker",
        &bin_dir,
        &base,
    ) {
        let _ = std::fs::remove_dir_all(&base);
        return;
    }

    let rt = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, work_dir.clone()))
        .unwrap_or_else(|e| panic!("open runtime: {e}"));
    rt.set_lsp_worker_bin(lsp_bin)
        .unwrap_or_else(|e| panic!("set lsp_worker bin: {e}"));

    let file_uri = format!("file://{}/src/lib.rs", work_dir.display());
    let started: LspStartResp = call_json(
        &rt,
        CMD_LSP_START,
        &LspStartReq {
            language_id: "rust".to_owned(),
            command: String::new(),
            args: Vec::new(),
            workspace_root: work_dir.to_string_lossy().into_owned(),
        },
    );
    assert_eq!(started.language_id, "rust");
    assert!(started.completion && started.pull_diagnostics);

    let opened: LspAckResp = call_json(
        &rt,
        CMD_LSP_DID_OPEN,
        &LspDidOpenReq {
            language_id: "rust".to_owned(),
            uri: file_uri.clone(),
            version: 1,
            text: "fn   compute_delta_hash() {}\n".to_owned(),
        },
    );
    assert!(opened.ok);

    let changed: LspAckResp = call_json(
        &rt,
        CMD_LSP_DID_CHANGE,
        &LspDidChangeReq {
            language_id: "rust".to_owned(),
            uri: file_uri.clone(),
            version: 2,
            text: "fn   compute_delta_hash() {}\n".to_owned(),
        },
    );
    assert!(changed.ok);

    let hover_err = call_err(
        &rt,
        CMD_LSP_HOVER,
        &LspHoverReq {
            language_id: "rust".to_owned(),
            uri: file_uri.clone(),
            pos: LspPosDto {
                line: 0,
                character: 5,
            },
        },
    );
    match hover_err {
        DaemonError::BadRequest(msg) => {
            assert_eq!(msg, "LSP opcode waits for a later layer");
        }
        other => panic!("expected later-layer hover refuse, got {other}"),
    }

    let comp: LspCompletionResp = call_json(
        &rt,
        CMD_LSP_COMPLETION,
        &LspCompletionReq {
            language_id: "rust".to_owned(),
            uri: file_uri.clone(),
            pos: LspPosDto {
                line: 0,
                character: 5,
            },
        },
    );
    assert_eq!(comp.items.len(), 1);
    assert_eq!(comp.items[0].label, "compute_delta_hash");

    let diags: LspDiagnosticsResp = call_json(
        &rt,
        CMD_LSP_DIAGNOSTICS,
        &LspDiagnosticsReq {
            language_id: "rust".to_owned(),
            uri: file_uri,
            previous_result_id: None,
        },
    );
    assert_eq!(diags.diagnostics.len(), 1);
    assert!(
        !diags.diagnostics[0]
            .message
            .contains("ghp_1234567890abcdefghijklmnopqrstuvwx"),
        "expected secret token redacted in diagnostic message: {:?}",
        diags.diagnostics[0].message
    );

    let stopped: LspAckResp = call_json(
        &rt,
        CMD_LSP_STOP,
        &LspStopReq {
            language_id: "rust".to_owned(),
        },
    );
    assert!(stopped.ok);

    let _ = std::fs::remove_dir_all(&base);
}
