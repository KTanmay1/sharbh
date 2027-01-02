//! Live Windows Named Pipe `CMD_PING` against `srxd`.

#![cfg(windows)]

use srx_proto::{CMD_PING, LocalRpcClient, SocketPlane, ipc_endpoint};
use srxd::{DaemonConfig, DaemonRuntime, DaemonStatus, server::serve_daemon};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srxd-win-ping-{tag}-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

#[tokio::test]
async fn windows_named_pipe_cmd_ping_round_trip() {
    let state_dir = temp_dir("state");
    let work_dir = temp_dir("work");
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime: {e}")),
    );
    let client_pipe = ipc_endpoint(&state_dir, SocketPlane::Client);
    assert_eq!(
        client_pipe.to_string_lossy(),
        r"\\.\pipe\srx-client",
        "client plane must bind the workday Named Pipe name"
    );
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    let client_pipe_t = client_pipe.clone();
    let ping = tokio::task::spawn_blocking(move || {
        let mut last_err = String::from("Named Pipe was not ready");
        for _ in 0..80 {
            match LocalRpcClient::connect(&client_pipe_t, SocketPlane::Client) {
                Ok(mut client) => {
                    let ping_bytes = client
                        .call_raw(CMD_PING, Vec::new())
                        .unwrap_or_else(|e| panic!("CMD_PING: {e}"));
                    let status: DaemonStatus = serde_json::from_slice(&ping_bytes)
                        .unwrap_or_else(|e| panic!("ping json: {e}"));
                    assert_eq!(status.proto_major, 1);
                    return;
                }
                Err(err) => {
                    last_err = err.to_string();
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        panic!("Named Pipe CMD_PING did not connect: {last_err}");
    })
    .await;
    ping.unwrap_or_else(|e| panic!("ping task: {e}"));

    shutdown.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}
