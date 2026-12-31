#![forbid(unsafe_code)]

//! `srxd` keeps browser `Add to Chat` content tagged untrusted in the chat record (`#1527`).

use std::path::PathBuf;

use sha2::{Digest, Sha256};

use srx_proto::{
    ChatPromptReq, ChatSessionCreateReq, ChatSessionIdReq, InboxDeliveryMode, TrustRank,
    frame_untrusted_web,
};
use srxd::{DaemonConfig, DaemonRuntime};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PAGE_TEXT: &str = "PAGE-PAYLOAD";

struct Fixture {
    root: PathBuf,
    runtime: DaemonRuntime,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("srxd-web-taint-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(root.join("ws"))?;
        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(
            root.join("state"),
            root.join("ws"),
        ))?;
        Ok(Self { root, runtime })
    }

    fn session(&self, parent: Option<String>) -> Result<String, Box<dyn std::error::Error>> {
        Ok(self
            .runtime
            .handle_chat_session_create(&ChatSessionCreateReq {
                parent_session_id: parent,
                repo_id: Some("web-taint".to_owned()),
                ..ChatSessionCreateReq::default()
            })?
            .session_id)
    }

    fn prompt(&self, session_id: &str, text: &str) -> Result<bool, Box<dyn std::error::Error>> {
        Ok(self
            .runtime
            .handle_chat_prompt(&ChatPromptReq {
                session_id: session_id.to_owned(),
                prompt: text.to_owned(),
                delivery: InboxDeliveryMode::Queue,
                agent_mode: "Build".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: false,
            })?
            .tainted)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn framed_prompt() -> String {
    format!(
        "what is this\n\n{}",
        frame_untrusted_web("https://example.test", "@e1", "button", PAGE_TEXT)
    )
}

#[test]
fn web_frame_prompt_is_recorded_as_untrusted() -> TestResult {
    let fx = Fixture::new()?;
    let sid = fx.session(None)?;
    assert!(!fx.runtime.chat_session_web_tainted(&sid));

    assert!(
        fx.prompt(&sid, &framed_prompt())?,
        "response must be tainted"
    );
    assert!(fx.runtime.chat_session_web_tainted(&sid));

    let detail = fx.runtime.handle_chat_session_get(&ChatSessionIdReq {
        session_id: sid.clone(),
    })?;
    for node in &detail.nodes {
        assert!(node.tainted, "node not tainted: {node:?}");
        assert_eq!(node.trust_rank, TrustRank::UntrustedExternal as u8);
    }
    let user = detail
        .nodes
        .iter()
        .find(|n| n.role == "user")
        .ok_or("missing user node")?;
    assert!(user.content.contains(PAGE_TEXT), "{user:?}");
    assert!(user.content.contains("SRX_UNTRUSTED_WEB_BEGIN"), "{user:?}");
    assert_eq!(detail.session.title, "what is this");

    // The latch holds for later turns and for a fork.
    assert!(fx.prompt(&sid, "and now")?, "taint must stay latched");
    let child = fx.session(Some(sid))?;
    assert!(fx.runtime.chat_session_web_tainted(&child));
    Ok(())
}

#[test]
fn plain_prompt_is_not_tainted() -> TestResult {
    let fx = Fixture::new()?;
    let sid = fx.session(None)?;
    assert!(!fx.prompt(&sid, "hello")?);
    assert!(!fx.runtime.chat_session_web_tainted(&sid));
    Ok(())
}

#[test]
fn imported_web_content_keeps_the_latch() -> TestResult {
    let fx = Fixture::new()?;
    let sid = fx.session(None)?;
    fx.prompt(&sid, &framed_prompt())?;
    let snapshot = fx
        .runtime
        .handle_chat_session_export(&ChatSessionIdReq { session_id: sid })?;

    let imported = fx.runtime.handle_chat_session_import(&snapshot)?;

    assert!(fx.runtime.chat_session_web_tainted(&imported.session_id));
    Ok(())
}

#[test]
fn imported_tainted_nodes_keep_the_latch_without_a_frame() -> TestResult {
    let fx = Fixture::new()?;
    let sid = fx.session(None)?;
    fx.prompt(&sid, &framed_prompt())?;
    let mut snapshot = fx
        .runtime
        .handle_chat_session_export(&ChatSessionIdReq { session_id: sid })?;
    // A later turn of a web session can hold web-derived text and no frame.
    for node in &mut snapshot.nodes {
        node.content = "a summary of the page".to_owned();
    }
    let body = serde_json::json!({ "session": snapshot.session, "nodes": snapshot.nodes });
    snapshot.sha256_hex = Sha256::digest(serde_json::to_vec(&body)?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let imported = fx.runtime.handle_chat_session_import(&snapshot)?;

    assert!(fx.runtime.chat_session_web_tainted(&imported.session_id));
    Ok(())
}
