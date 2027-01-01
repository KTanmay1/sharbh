//! Pure-Rust Agent-to-Agent (`A2A v1.0`) AgentCard validation and task dispatcher (`ADR-0035`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_kernel::mcp_wire::{MAX_JSON_NESTING_DEPTH, check_json_depth, precheck_json_depth};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{EgressTier, TrustRank, is_invisible_or_control};
use std::collections::BTreeMap;
use thiserror::Error;

/// Supported A2A protocol version.
pub const A2A_PROTOCOL_VERSION: &str = "1.0";

/// Standard well-known path for AgentCard discovery.
pub const A2A_WELL_KNOWN_PATH: &str = "/.well-known/agent-card.json";

/// Maximum accepted AgentCard JSON document size (`64 KiB`).
pub const MAX_A2A_CARD_BYTES: usize = 64 * 1024;

/// Maximum accepted A2A JSON-RPC payload size (`1 MiB`).
pub const MAX_A2A_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum active tasks retained by [`A2aTaskDispatcher`].
pub const MAX_A2A_TASKS: usize = 128;

/// Errors returned by A2A validation and task dispatch helpers.
#[derive(Debug, Error)]
pub enum A2aError {
    #[error("A2A denied in AirgapLocal: {0}")]
    AirgapBlocked(String),
    #[error("invalid A2A AgentCard: {0}")]
    InvalidCard(String),
    #[error("A2A outbound secret blocked: {0}")]
    SecretEgressBlocked(String),
    #[error("invalid A2A frame: {0}")]
    InvalidFrame(String),
    #[error("A2A task not found: {0}")]
    TaskNotFound(String),
    #[error("unsupported A2A method: {0}")]
    MethodNotFound(String),
}

/// Optional capability flags advertised by an [`A2aAgentCard`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aCapabilities {
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub push_notifications: bool,
}

/// Skill descriptor declared inside an [`A2aAgentCard`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aSkill {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
}

/// Validated A2A v1.0 AgentCard descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aAgentCard {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub url: String,
    pub version: String,
    #[serde(default)]
    pub capabilities: A2aCapabilities,
    #[serde(default)]
    pub skills: Vec<A2aSkill>,
}

/// Lifecycle state for an [`A2aTask`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum A2aTaskState {
    Submitted,
    Working,
    InputRequired,
    Completed,
    Canceled,
    Failed,
}

/// Content part carried inside an [`A2aMessage`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum A2aPart {
    Text { text: String },
    Data { data: Value },
}

/// A2A message exchanged between agents.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2aMessage {
    pub role: String,
    pub parts: Vec<A2aPart>,
}

/// Tracked A2A task stamped with [`TrustRank::UntrustedExternal`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2aTask {
    pub id: String,
    pub context_id: String,
    pub state: A2aTaskState,
    pub messages: Vec<A2aMessage>,
    pub trust_rank: TrustRank,
}

fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let auth = rest.split('/').next().unwrap_or(rest);
    if auth.contains('@') {
        return false;
    }
    if let Some(after) = auth.strip_prefix("[::1]") {
        after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port > 0))
    } else if let Some(after) = auth.strip_prefix("127.0.0.1") {
        after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port > 0))
    } else {
        false
    }
}

fn extract_a2a_origin(url: &str) -> Result<String, A2aError> {
    if url.is_empty()
        || url.trim() != url
        || url.contains('\\')
        || url.contains('#')
        || url.chars().any(is_invisible_or_control)
    {
        return Err(A2aError::InvalidCard(
            "AgentCard URL is empty or contains unsafe characters".to_owned(),
        ));
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(A2aError::InvalidCard(
            "AgentCard URL must use https:// or loopback http://".to_owned(),
        ));
    };
    let auth = rest.split('/').next().unwrap_or(rest);
    if auth.is_empty() || auth.contains('@') || auth.contains('?') {
        return Err(A2aError::InvalidCard(
            "AgentCard URL authority is invalid or contains userinfo".to_owned(),
        ));
    }
    let origin = format!("{scheme}://{auth}").to_ascii_lowercase();
    if scheme == "http" && !is_loopback_http(&origin) {
        return Err(A2aError::InvalidCard(
            "plain http:// AgentCard URL is permitted only on loopback".to_owned(),
        ));
    }
    Ok(origin)
}

/// Parses and validates an A2A v1.0 AgentCard JSON payload fail-closed.
pub fn parse_and_validate_agent_card(
    raw_json: &[u8],
    expected_origin: &str,
    egress_tier: EgressTier,
) -> Result<A2aAgentCard, A2aError> {
    if egress_tier == EgressTier::AirgapLocal {
        return Err(A2aError::AirgapBlocked(
            "remote A2A AgentCard discovery is disabled in AirgapLocal".to_owned(),
        ));
    }
    if raw_json.is_empty() || raw_json.len() > MAX_A2A_CARD_BYTES {
        return Err(A2aError::InvalidCard(
            "AgentCard payload must be 1..=64 KiB".to_owned(),
        ));
    }
    precheck_json_depth(raw_json, MAX_JSON_NESTING_DEPTH).map_err(A2aError::InvalidCard)?;
    let text = std::str::from_utf8(raw_json)
        .map_err(|_| A2aError::InvalidCard("AgentCard must be valid UTF-8".to_owned()))?;
    if text
        .chars()
        .any(|c| !matches!(c, '\n' | '\r' | '\t') && is_invisible_or_control(c))
    {
        return Err(A2aError::InvalidCard(
            "AgentCard contains control or invisible characters".to_owned(),
        ));
    }
    let card: A2aAgentCard = serde_json::from_str(text)
        .map_err(|e| A2aError::InvalidCard(format!("invalid AgentCard JSON: {e}")))?;
    if card.name.is_empty() || card.version.is_empty() {
        return Err(A2aError::InvalidCard(
            "AgentCard requires non-empty name and version".to_owned(),
        ));
    }
    let expected = extract_a2a_origin(expected_origin.trim_end_matches('/'))?;
    let actual = extract_a2a_origin(&card.url)?;
    if actual != expected {
        return Err(A2aError::InvalidCard(format!(
            "AgentCard URL origin '{actual}' does not match expected '{expected}'"
        )));
    }
    Ok(card)
}

/// Validated `TrustRank 0` cross-company A2A contract step ready for CAS pinning (`RFC-H2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedA2aContractStep {
    pub card: A2aAgentCard,
    pub peer_card_blake3: [u8; 32],
    pub payload_cas_blake3: [u8; 32],
    pub peer_trust_rank: TrustRank,
}

/// Validates a remote A2A AgentCard and counteroffer payload at `TrustRank::UntrustedExternal` (`0`).
pub fn prepare_a2a_contract_step(
    raw_card_json: &[u8],
    expected_origin: &str,
    payload_bytes: &[u8],
    egress_tier: EgressTier,
) -> Result<PreparedA2aContractStep, A2aError> {
    let card = parse_and_validate_agent_card(raw_card_json, expected_origin, egress_tier)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_A2A_FRAME_BYTES {
        return Err(A2aError::InvalidCard(
            "A2A contract payload must be 1..=MAX_A2A_FRAME_BYTES bytes".to_owned(),
        ));
    }
    let matcher = LinearSecretMatcher::default();
    if matches!(
        matcher.scan(payload_bytes),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err(A2aError::InvalidCard(
            "A2A contract payload contains secret material".to_owned(),
        ));
    }
    Ok(PreparedA2aContractStep {
        card,
        peer_card_blake3: *blake3::hash(raw_card_json).as_bytes(),
        payload_cas_blake3: *blake3::hash(payload_bytes).as_bytes(),
        peer_trust_rank: TrustRank::UntrustedExternal,
    })
}

fn scrub_message(msg: &mut A2aMessage, matcher: &LinearSecretMatcher) {
    for part in &mut msg.parts {
        match part {
            A2aPart::Text { text } => {
                let (clean, hits) = matcher.redact(text);
                if hits > 0 {
                    *text = clean;
                }
            }
            A2aPart::Data { data } => {
                let mut stack: Vec<(&mut Value, usize)> = vec![(data, 0)];
                while let Some((node, depth)) = stack.pop() {
                    if depth > MAX_JSON_NESTING_DEPTH {
                        *node = Value::String("[REDACTED_SECRET]".to_owned());
                        continue;
                    }
                    match node {
                        Value::String(s) => {
                            let (clean, hits) = matcher.redact(s);
                            if hits > 0 {
                                *s = clean;
                            }
                        }
                        Value::Array(items) => {
                            for item in items {
                                stack.push((item, depth + 1));
                            }
                        }
                        Value::Object(map) => {
                            for v in map.values_mut() {
                                stack.push((v, depth + 1));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

/// Bounded in-memory A2A v1.0 JSON-RPC 2.0 task dispatcher (`message/send`, `tasks/get`, `tasks/cancel`).
#[derive(Default)]
pub struct A2aTaskDispatcher {
    tasks: BTreeMap<String, A2aTask>,
    next_seq: u64,
    matcher: LinearSecretMatcher,
}

impl A2aTaskDispatcher {
    /// Creates an empty A2A task dispatcher.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
            next_seq: 1,
            matcher: LinearSecretMatcher::new(),
        }
    }

    /// Dispatches one A2A JSON-RPC 2.0 request envelope and returns a JSON-RPC 2.0 response.
    pub fn handle_jsonrpc(&mut self, raw: &[u8]) -> Result<Value, A2aError> {
        if raw.is_empty() || raw.len() > MAX_A2A_FRAME_BYTES {
            return Err(A2aError::InvalidFrame(
                "A2A frame empty or exceeds 1 MiB cap".to_owned(),
            ));
        }
        precheck_json_depth(raw, MAX_JSON_NESTING_DEPTH).map_err(A2aError::InvalidFrame)?;
        let req: Value = serde_json::from_slice(raw)
            .map_err(|e| A2aError::InvalidFrame(format!("invalid A2A JSON: {e}")))?;
        check_json_depth(&req, MAX_JSON_NESTING_DEPTH).map_err(A2aError::InvalidFrame)?;
        if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(A2aError::InvalidFrame(
                "A2A request must carry jsonrpc '2.0'".to_owned(),
            ));
        }
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").unwrap_or(&Value::Null);
        match method {
            "message/send" => {
                if self.tasks.len() >= MAX_A2A_TASKS {
                    return Err(A2aError::InvalidFrame(format!(
                        "A2A task limit ({MAX_A2A_TASKS}) exceeded"
                    )));
                }
                let mut msg: A2aMessage =
                    serde_json::from_value(params.get("message").cloned().unwrap_or(Value::Null))
                        .map_err(|e| {
                        A2aError::InvalidFrame(format!("invalid A2A message params: {e}"))
                    })?;
                scrub_message(&mut msg, &self.matcher);
                let task_id = format!("a2a-{}", self.next_seq);
                self.next_seq = self.next_seq.saturating_add(1);
                let context_id = params
                    .get("contextId")
                    .and_then(Value::as_str)
                    .unwrap_or(&task_id)
                    .to_owned();
                let task = A2aTask {
                    id: task_id.clone(),
                    context_id,
                    state: A2aTaskState::Submitted,
                    messages: vec![msg],
                    trust_rank: TrustRank::UntrustedExternal,
                };
                self.tasks.insert(task_id, task.clone());
                let result = serde_json::to_value(task)
                    .map_err(|e| A2aError::InvalidFrame(e.to_string()))?;
                Ok(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }
            "tasks/get" => {
                let tid = params
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| A2aError::InvalidFrame("tasks/get missing id".to_owned()))?;
                let task = self
                    .tasks
                    .get(tid)
                    .ok_or_else(|| A2aError::TaskNotFound(tid.to_owned()))?;
                let result = serde_json::to_value(task)
                    .map_err(|e| A2aError::InvalidFrame(e.to_string()))?;
                Ok(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }
            "tasks/cancel" => {
                let tid = params
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| A2aError::InvalidFrame("tasks/cancel missing id".to_owned()))?;
                let task = self
                    .tasks
                    .get_mut(tid)
                    .ok_or_else(|| A2aError::TaskNotFound(tid.to_owned()))?;
                task.state = A2aTaskState::Canceled;
                let result = serde_json::to_value(task.clone())
                    .map_err(|e| A2aError::InvalidFrame(e.to_string()))?;
                Ok(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }
            other => Err(A2aError::MethodNotFound(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_agent_card_and_blocks_airgap_origin_mismatch_and_userinfo() {
        let valid = br#"{
            "name": "Sharbh Peer",
            "url": "https://peer.example.com/a2a",
            "version": "1.0",
            "capabilities": { "streaming": true },
            "skills": [{ "id": "review", "name": "Code Review" }]
        }"#;
        assert!(matches!(
            parse_and_validate_agent_card(
                valid,
                "https://peer.example.com",
                EgressTier::AirgapLocal
            ),
            Err(A2aError::AirgapBlocked(_))
        ));
        assert!(
            parse_and_validate_agent_card(
                valid,
                "https://peer.example.com",
                EgressTier::InternetRelay
            )
            .is_ok()
        );
        assert!(
            parse_and_validate_agent_card(
                valid,
                "https://other.example.com",
                EgressTier::InternetRelay
            )
            .is_err()
        );
        let userinfo = br#"{"name":"Bad","url":"https://u@peer.example.com/a2a","version":"1.0"}"#;
        assert!(
            parse_and_validate_agent_card(
                userinfo,
                "https://peer.example.com",
                EgressTier::InternetRelay
            )
            .is_err()
        );
    }

    #[test]
    fn task_dispatcher_roundtrip_scrubs_secrets_and_clamps_trust()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let mut dispatcher = A2aTaskDispatcher::new();
        let send_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "contextId": "ctx-1",
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": format!("token {fake_secret}") }]
                }
            }
        });
        let resp = dispatcher.handle_jsonrpc(&serde_json::to_vec(&send_req)?)?;
        let task_id = resp["result"]["id"]
            .as_str()
            .ok_or("missing task id")?
            .to_owned();
        assert_eq!(resp["result"]["state"], "submitted");
        assert_eq!(
            resp["result"]["trust_rank"],
            TrustRank::UntrustedExternal as u8
        );
        assert!(!resp.to_string().contains(&fake_secret));

        let get_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tasks/get",
            "params": { "id": task_id }
        });
        let got = dispatcher.handle_jsonrpc(&serde_json::to_vec(&get_req)?)?;
        assert_eq!(got["result"]["context_id"], "ctx-1");

        let cancel_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tasks/cancel",
            "params": { "id": task_id }
        });
        let canceled = dispatcher.handle_jsonrpc(&serde_json::to_vec(&cancel_req)?)?;
        assert_eq!(canceled["result"]["state"], "canceled");
        Ok(())
    }

    #[test]
    fn prepare_a2a_contract_step_locks_trust_rank_zero_and_blocks_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        let card = r#"{"name":"PartnerBot","version":"1.0","url":"https://partner.example/a2a"}"#;
        let payload = br#"{"proposal":"expand-v2"}"#;
        let prepared = prepare_a2a_contract_step(
            card.as_bytes(),
            "https://partner.example",
            payload,
            EgressTier::InternetRelay,
        )?;
        assert_eq!(prepared.peer_trust_rank, TrustRank::UntrustedExternal);
        assert_eq!(prepared.peer_trust_rank as u8, 0);
        assert_eq!(
            prepared.peer_card_blake3,
            *blake3::hash(card.as_bytes()).as_bytes()
        );
        assert_eq!(
            prepared.payload_cas_blake3,
            *blake3::hash(payload).as_bytes()
        );

        // AirgapLocal must reject remote A2A cards.
        assert!(
            prepare_a2a_contract_step(
                card.as_bytes(),
                "https://partner.example",
                payload,
                EgressTier::AirgapLocal,
            )
            .is_err()
        );

        // Secret material in payload must be denied.
        let secret_payload = format!(r#"{{"tok":"sk-{}"}}"#, "a".repeat(32));
        assert!(
            prepare_a2a_contract_step(
                card.as_bytes(),
                "https://partner.example",
                secret_payload.as_bytes(),
                EgressTier::InternetRelay,
            )
            .is_err()
        );
        Ok(())
    }
}
