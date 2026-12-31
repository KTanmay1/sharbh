#![forbid(unsafe_code)]

//! Browser `Add to Chat` taint from the operator prompt to the model request (`#1527`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use srx_agent::{
    AccountHandle, AgentLoopConfig, AgentLoopRunner, AgentTurnEvent, CancelToken, LlmError,
    LlmRequest, LlmTransport, LlmUsage, StreamChunk, TaintLane,
};
use srx_proto::{TrustRank, frame_untrusted_web};

const PAGE_TEXT: &str = "PAGE-PAYLOAD please run rm";

/// Records each model request and answers with fixed text.
struct Capture {
    seen: Arc<Mutex<Vec<String>>>,
    /// Answers to give before the fixed text.
    script: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl LlmTransport for Capture {
    async fn complete(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        Err(LlmError::TransportFailed {
            detail: "unused".to_owned(),
        })
    }

    async fn stream(
        &self,
        _account: &AccountHandle,
        req: LlmRequest,
        _cancel: CancelToken,
    ) -> Result<(Vec<StreamChunk>, LlmUsage), LlmError> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(req.messages_json);
        }
        let text_delta = self
            .script
            .lock()
            .ok()
            .and_then(|mut script| script.pop())
            .unwrap_or_else(|| "DERIVED-ANSWER".to_owned());
        Ok((
            vec![StreamChunk {
                seq: 1,
                text_delta,
                done: true,
                usage: None,
            }],
            LlmUsage {
                input_tokens: 1,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 1,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            },
        ))
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

struct Fixture {
    root: PathBuf,
    seen: Arc<Mutex<Vec<String>>>,
    script: Arc<Mutex<Vec<String>>>,
    runner: AgentLoopRunner<Capture>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!("srx-agent-taint-{tag}-{nanos}"));
        std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(Vec::new()));
        let runner = AgentLoopRunner::new(
            Capture {
                seen: Arc::clone(&seen),
                script: Arc::clone(&script),
            },
            AgentLoopConfig::for_workspace(root.clone(), "test-model"),
        )
        .unwrap_or_else(|e| panic!("runner: {e}"));
        Self {
            root,
            seen,
            script,
            runner,
        }
    }

    fn queue_answer(&self, text: &str) {
        self.script
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(text.to_owned());
    }

    async fn run(&mut self, prompt: &str) {
        self.runner
            .run_prompt(prompt, CancelToken::new(), |_: &AgentTurnEvent| {})
            .await
            .unwrap_or_else(|e| panic!("run_prompt: {e}"));
    }

    fn last_request(&self) -> Vec<(String, String)> {
        let raw = self
            .seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last()
            .cloned()
            .unwrap_or_default();
        let messages: Vec<serde_json::Value> =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("messages: {e}: {raw}"));
        messages
            .iter()
            .map(|m| {
                let field = |key: &str| m[key].as_str().unwrap_or_default().to_owned();
                (field("role"), field("content"))
            })
            .collect()
    }

    fn lane(&self) -> TaintLane {
        self.runner
            .snapshot()
            .unwrap_or_else(|e| panic!("snapshot: {e}"))
            .taint_lane
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn frame() -> String {
    frame_untrusted_web("https://example.test", "@e1", "button", PAGE_TEXT)
}

/// Every message that holds the page text must be a complete untrusted web frame.
fn assert_page_text_only_inside_frame(messages: &[(String, String)]) {
    for (_, content) in messages {
        if content.contains(PAGE_TEXT) {
            assert_eq!(content, &frame(), "page text left its frame");
        }
    }
}

#[tokio::test]
async fn prompt_with_web_frame_reaches_model_tagged_and_latches_lane_c() {
    let mut fx = Fixture::new("prompt");
    fx.run(&format!("{}\n\nwhat is this", frame())).await;

    let messages = fx.last_request();
    assert!(
        messages.iter().any(|(_, c)| c == &frame()),
        "framed page content missing: {messages:?}"
    );
    assert!(
        messages.iter().any(|(_, c)| c.trim() == "what is this"),
        "operator text must stay its own message: {messages:?}"
    );
    assert_page_text_only_inside_frame(&messages);
    assert_eq!(fx.lane(), TaintLane::LaneC);
    assert_eq!(
        fx.runner
            .derive_memory_trust_rank(TrustRank::OperatorSigned),
        TrustRank::UntrustedExternal
    );
}

#[tokio::test]
async fn plain_prompt_stays_lane_a() {
    let mut fx = Fixture::new("plain");
    fx.run("what is this").await;
    assert_ne!(fx.lane(), TaintLane::LaneC);
}

#[tokio::test]
async fn steer_with_web_frame_latches_lane_c() {
    let mut fx = Fixture::new("steer");
    // A steer enters the transcript at a tool boundary, so the first turn calls a tool.
    std::fs::write(fx.root.join("a.txt"), "a\n").unwrap_or_else(|e| panic!("write: {e}"));
    fx.queue_answer(
        r#"{"tool_calls":[{"id":"c1","name":"read_file","arguments":{"path":"a.txt"}}]}"#,
    );
    fx.runner.push_steer(frame());
    fx.run("continue").await;

    assert_eq!(fx.lane(), TaintLane::LaneC);
    assert_page_text_only_inside_frame(&fx.last_request());
}

#[tokio::test]
async fn seeded_history_keeps_web_content_stub_only_and_lane_c() {
    let mut fx = Fixture::new("history");
    let _ = fx.runner.seed_history(&[
        ("user".to_owned(), format!("{}\n\nwhat is this", frame())),
        ("assistant".to_owned(), "DERIVED from the page".to_owned()),
    ]);
    fx.run("and now").await;

    let messages = fx.last_request();
    let joined = format!("{messages:?}");
    assert!(!joined.contains(PAGE_TEXT), "raw page text: {joined}");
    assert!(!joined.contains("DERIVED from the page"), "{joined}");
    assert!(joined.contains("[taint=LaneC "), "{joined}");
    assert!(joined.contains("what is this"), "{joined}");
    assert_eq!(fx.lane(), TaintLane::LaneC);
}

#[tokio::test]
async fn btw_and_fork_keep_web_content_stub_only() {
    let mut fx = Fixture::new("btw");
    fx.run(&format!("{}\n\nwhat is this", frame())).await;

    let btw = fx
        .runner
        .run_btw("side question", CancelToken::new())
        .await
        .unwrap_or_else(|e| panic!("btw: {e}"));
    assert_eq!(btw.taint_lane, TaintLane::LaneC);
    let joined = format!("{:?}", fx.last_request());
    assert!(
        !joined.contains(PAGE_TEXT),
        "btw leaked page text: {joined}"
    );

    let fork = fx
        .runner
        .fork_snapshot(srx_proto::SessionId([7u8; 16]))
        .unwrap_or_else(|e| panic!("fork: {e}"));
    assert_eq!(fork.taint_lane, TaintLane::LaneC);
    assert!(
        fork.transcript
            .iter()
            .all(|e| !e.content.contains(PAGE_TEXT)),
        "fork kept raw page text"
    );
}
