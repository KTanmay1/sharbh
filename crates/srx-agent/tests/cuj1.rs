//! Wire-faithful `CUJ 1` edit-and-undo receipt for `0.1.0-alpha.1`.

use srx_agent::{
    AgentLoopConfig, AgentLoopRunner, AgentTurnEvent, BuiltinWorkspaceTools, CancelToken,
    KeychainCheckpointKeys, LoopbackProxyTransport, WireProtocol, compute_line_anchor,
    open_turn_checkpoints,
};
use srx_sandbox_sys::keychain::InMemoryKeychainStore;
use srx_store::CheckpointKeyStore;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-agent-cuj1-{tag}-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn http_sse(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn keys() -> Arc<dyn CheckpointKeyStore> {
    Arc::new(KeychainCheckpointKeys::new(InMemoryKeychainStore::new()))
}

#[tokio::test]
async fn wire_faithful_edit_and_undo() {
    let ws = temp_dir("edit-undo");
    let state = temp_dir("edit-undo-state");
    git(&ws, &["init", "-b", "main"]);
    git(&ws, &["config", "user.name", "Test"]);
    git(&ws, &["config", "user.email", "test@example.com"]);
    std::fs::write(ws.join("hello.txt"), "old line\n").unwrap_or_else(|e| panic!("write: {e}"));
    git(&ws, &["add", "hello.txt"]);
    git(&ws, &["commit", "-m", "seed"]);
    let (_h, tag) = compute_line_anchor("old line");
    let tag_str = std::str::from_utf8(&tag).unwrap_or("000").to_owned();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let turn_counter = Arc::new(AtomicUsize::new(0));
    let counter_bg = Arc::clone(&turn_counter);
    let tag_bg = tag_str.clone();

    tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let step = counter_bg.fetch_add(1, Ordering::SeqCst);
                let body = match step {
                    0 => concat!(
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"read_\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"file\",\"arguments\":\"\\\"hello.txt\\\"}\"}}]}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                        "data: [DONE]\n\n",
                    )
                    .to_owned(),
                    1 => {
                        let call = format!(
                            "```json\n{{\"name\":\"edit_file\",\"arguments\":{{\"path\":\"hello.txt\",\"line\":1,\"anchor\":\"{tag_bg}\",\"replacement\":\"new line\"}}}}\n```"
                        );
                        let payload = serde_json::json!({
                            "choices": [{ "delta": { "content": call }, "finish_reason": "stop" }],
                            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
                        });
                        format!("data: {payload}\n\ndata: [DONE]\n\n")
                    }
                    _ => {
                        let payload = serde_json::json!({
                            "choices": [{ "delta": { "content": "Updated hello.txt" }, "finish_reason": "stop" }],
                            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
                        });
                        format!("data: {payload}\n\ndata: [DONE]\n\n")
                    }
                };
                let _ = sock.write_all(http_sse(&body).as_bytes()).await;
            }
        }
    });

    let keys = keys();
    let transport = LoopbackProxyTransport::new("127.0.0.1", port)
        .unwrap_or_else(|e| panic!("transport: {e}"))
        .with_protocol(WireProtocol::OpenAiChat);
    let cfg = AgentLoopConfig::for_workspace(ws.clone(), "gpt-test");
    let session_id = cfg.session_id;
    let mut runner = AgentLoopRunner::new(transport, cfg)
        .unwrap_or_else(|e| panic!("runner: {e}"))
        .with_checkpoint_store(
            open_turn_checkpoints(&state, &ws, keys.clone())
                .unwrap_or_else(|e| panic!("store: {e}")),
        );
    let mut deltas = Vec::new();
    let outcome = runner
        .run_prompt("Update hello.txt", CancelToken::new(), |ev| {
            if let AgentTurnEvent::AssistantDelta { text, .. } = ev {
                deltas.push(text.clone());
            }
        })
        .await
        .unwrap_or_else(|e| panic!("run_prompt: {e}"));

    for delta in &deltas {
        assert!(
            !delta.contains("```srx-tool"),
            "assistant delta leaked srx-tool fence: {delta}"
        );
        assert!(
            !delta.contains("\"tool_calls\""),
            "assistant delta leaked raw tool_calls JSON: {delta}"
        );
    }

    assert!(!outcome.halted, "turn halted: {}", outcome.final_text);
    assert_eq!(outcome.tool_calls_executed, 2);
    assert_eq!(
        std::fs::read_to_string(ws.join("hello.txt")).unwrap_or_default(),
        "new line\n"
    );
    let diff = git(&ws, &["diff", "--", "hello.txt"]);
    assert!(
        diff.contains("-old line"),
        "git diff missed the edit: {diff}"
    );
    assert!(
        diff.contains("+new line"),
        "git diff missed the edit: {diff}"
    );

    let mut tools = BuiltinWorkspaceTools::new(&ws)
        .unwrap_or_else(|e| panic!("tools: {e}"))
        .with_checkpoint_store(
            open_turn_checkpoints(&state, &ws, keys).unwrap_or_else(|e| panic!("store: {e}")),
            session_id,
        );
    tools
        .undo_turn_durable(None, false)
        .unwrap_or_else(|e| panic!("undo: {e}"));
    assert_eq!(
        std::fs::read_to_string(ws.join("hello.txt")).unwrap_or_default(),
        "old line\n"
    );
    let clean = git(&ws, &["diff", "--", "hello.txt"]);
    assert!(clean.trim().is_empty(), "undo left a diff: {clean}");

    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&state);
}
