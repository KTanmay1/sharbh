//! Isolated MCP Apps (`ui://`) HTML frame grant and postMessage bridge (`ADR-0015`, `ADR-0035`).

use crate::TrustRank;
use crate::hooks::{SecretRedactor, default_redactor, is_invisible_or_control};
use crate::types::WebviewError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Strict iframe `sandbox` attribute enforced for MCP Apps HTML frames.
pub const MCP_UI_IFRAME_SANDBOX: &str = "allow-scripts";

/// Strict default CSP header applied to MCP Apps HTML frames.
pub const MCP_UI_FRAME_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

/// Maximum accepted HTML payload size for an MCP Apps `ui://` frame (`256 KiB`).
pub const MAX_MCP_UI_HTML_BYTES: usize = 256 * 1024;

/// Maximum accepted JSON-RPC `postMessage` bridge payload (`64 KiB`).
pub const MAX_MCP_UI_RPC_BYTES: usize = 64 * 1024;

/// Maximum bridge messages allowed per sliding 1-second window before session termination.
pub const MAX_MCP_UI_MSGS_PER_SEC: usize = 30;

/// Mount request for an MCP Apps (`ui://`) HTML resource frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUiFrameRequest {
    pub server_id: String,
    pub resource_uri: String,
    pub title: String,
    pub mime_type: String,
    pub html_payload: String,
    pub max_payload_bytes: usize,
}

/// Fail-closed mount grant issued for a validated MCP Apps `ui://` HTML frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUiFrameGrant {
    pub server_id: String,
    pub resource_uri: String,
    pub title: String,
    pub sandbox_attr: String,
    pub csp_header: String,
    pub html_blake3_hex: String,
    pub allow_vault_autofill: bool,
    pub allow_downloads: bool,
    pub trust_rank: TrustRank,
    pub max_payload_bytes: usize,
}

/// Parsed intent produced by [`McpUiBridgeSession::handle_post_message`].
///
/// Tool and resource requests are never executed inside the webview; the host must enforce
/// `Cedar` and session grants before forwarding them to `srx-mcp`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum McpUiBridgeIntent {
    Initialized {
        protocol_version: String,
    },
    RequiresCedarAndGrant {
        server_id: String,
        rpc_method: String,
        target: String,
        sanitized_params: Value,
    },
    Resize {
        width: u32,
        height: u32,
    },
    DisplayMessage {
        text: String,
    },
}

fn validate_mcp_server_id(server_id: &str) -> Result<(), WebviewError> {
    if server_id.is_empty()
        || server_id.len() > 64
        || !server_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI server_id must be 1..=64 ASCII [A-Za-z0-9._-] bytes".to_owned(),
        ));
    }
    Ok(())
}

fn validate_mcp_ui_uri(uri: &str) -> Result<(), WebviewError> {
    if uri.len() > 256 {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI resource_uri exceeds 256 bytes".to_owned(),
        ));
    }
    let Some(rest) = uri.strip_prefix("ui://") else {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI resource_uri must use ui:// scheme".to_owned(),
        ));
    };
    if rest.is_empty()
        || !uri.is_ascii()
        || uri
            .chars()
            .any(|c| is_invisible_or_control(c) || c.is_whitespace())
        || uri
            .bytes()
            .any(|b| matches!(b, b'\\' | b'?' | b'#' | b'@' | b'%'))
        || rest.contains(':')
        || rest
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI resource_uri contains disallowed characters or traversal".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an [`McpUiFrameRequest`] and issues a sandboxed [`McpUiFrameGrant`].
pub fn validate_mcp_ui_frame(req: &McpUiFrameRequest) -> Result<McpUiFrameGrant, WebviewError> {
    validate_mcp_server_id(&req.server_id)?;
    validate_mcp_ui_uri(&req.resource_uri)?;
    if req.title.is_empty()
        || req.title.len() > 128
        || req.title.chars().any(is_invisible_or_control)
    {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI title must be 1..=128 printable bytes".to_owned(),
        ));
    }
    let mime = req.mime_type.trim().to_ascii_lowercase();
    if mime != "text/html+mcp" && mime != "text/html;profile=mcp-app" {
        return Err(WebviewError::PluginFrameDenied(format!(
            "unsupported MCP UI MIME type '{mime}'"
        )));
    }
    if req.html_payload.is_empty()
        || req.html_payload.len() > MAX_MCP_UI_HTML_BYTES
        || req.html_payload.contains('\0')
    {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI HTML payload must be 1..=256 KiB and NUL-free".to_owned(),
        ));
    }
    let lower_html = req.html_payload.to_ascii_lowercase();
    if lower_html.contains("<meta http-equiv=\"refresh\"")
        || lower_html.contains("<meta http-equiv='refresh'")
        || lower_html.contains("<base ")
        || lower_html.contains("allow-same-origin")
    {
        return Err(WebviewError::PluginFrameDenied(
            "MCP UI HTML contains forbidden redirect, base, or sandbox-escape directive".to_owned(),
        ));
    }
    if req.max_payload_bytes == 0 || req.max_payload_bytes > MAX_MCP_UI_RPC_BYTES {
        return Err(WebviewError::PluginFrameDenied(format!(
            "MCP UI max_payload_bytes must be in 1..={MAX_MCP_UI_RPC_BYTES}"
        )));
    }
    let digest = blake3::hash(req.html_payload.as_bytes())
        .to_hex()
        .to_string();
    Ok(McpUiFrameGrant {
        server_id: req.server_id.clone(),
        resource_uri: req.resource_uri.clone(),
        title: req.title.clone(),
        sandbox_attr: MCP_UI_IFRAME_SANDBOX.to_owned(),
        csp_header: MCP_UI_FRAME_CSP.to_owned(),
        html_blake3_hex: digest,
        allow_vault_autofill: false,
        allow_downloads: false,
        trust_rank: TrustRank::UntrustedExternal,
        max_payload_bytes: req.max_payload_bytes,
    })
}

fn scrub_value_secrets(value: &mut Value, redactor: &dyn SecretRedactor) {
    let mut stack: Vec<(&mut Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > crate::MAX_JSON_NESTING_DEPTH {
            *node = Value::String("[REDACTED_SECRET]".to_owned());
            continue;
        }
        match node {
            Value::String(s) => {
                let outcome = redactor.redact_str(s);
                if outcome.redacted_count > 0 {
                    *s = outcome.text;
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

/// Rate-limited `postMessage` JSON-RPC bridge for one granted MCP Apps `ui://` frame.
pub struct McpUiBridgeSession {
    grant: McpUiFrameGrant,
    window_start_ms: u64,
    msgs_in_window: usize,
    terminated: bool,
    redactor: &'static dyn SecretRedactor,
}

impl McpUiBridgeSession {
    /// Creates a new bridge session bound to a validated [`McpUiFrameGrant`].
    #[must_use]
    pub fn new(grant: McpUiFrameGrant) -> Self {
        Self::new_with_redactor(grant, default_redactor())
    }

    /// Creates a new bridge session with an injected [`SecretRedactor`].
    #[must_use]
    pub fn new_with_redactor(
        grant: McpUiFrameGrant,
        redactor: &'static dyn SecretRedactor,
    ) -> Self {
        Self {
            grant,
            window_start_ms: 0,
            msgs_in_window: 0,
            terminated: false,
            redactor,
        }
    }

    /// Returns the active mount grant.
    #[must_use]
    pub fn grant(&self) -> &McpUiFrameGrant {
        &self.grant
    }

    /// Returns `true` if the session was terminated due to flooding.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Validates, rate-limits, scrubs, and classifies one incoming `postMessage` JSON frame.
    pub fn handle_post_message(
        &mut self,
        raw_json: &[u8],
        now_ms: u64,
    ) -> Result<McpUiBridgeIntent, WebviewError> {
        if self.terminated {
            return Err(WebviewError::PluginFrameDenied(
                "MCP UI bridge session terminated".to_owned(),
            ));
        }
        if now_ms.saturating_sub(self.window_start_ms) >= 1000 {
            self.window_start_ms = now_ms;
            self.msgs_in_window = 0;
        }
        self.msgs_in_window = self.msgs_in_window.saturating_add(1);
        if self.msgs_in_window > MAX_MCP_UI_MSGS_PER_SEC {
            self.terminated = true;
            return Err(WebviewError::PluginFrameDenied(
                "MCP UI bridge flood limit exceeded; session terminated".to_owned(),
            ));
        }
        if raw_json.is_empty() || raw_json.len() > self.grant.max_payload_bytes {
            return Err(WebviewError::PluginFrameDenied(
                "MCP UI bridge payload empty or exceeds cap".to_owned(),
            ));
        }
        crate::precheck_json_depth(raw_json, crate::MAX_JSON_NESTING_DEPTH)?;
        let val: Value = serde_json::from_slice(raw_json)
            .map_err(|e| WebviewError::PluginFrameDenied(format!("invalid bridge JSON: {e}")))?;
        if val.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(WebviewError::PluginFrameDenied(
                "MCP UI bridge frame must carry jsonrpc '2.0'".to_owned(),
            ));
        }
        let method = val.get("method").and_then(Value::as_str).unwrap_or("");
        let mut params = val.get("params").cloned().unwrap_or(Value::Null);
        scrub_value_secrets(&mut params, self.redactor);
        match method {
            "ui/initialize" => Ok(McpUiBridgeIntent::Initialized {
                protocol_version: "2025-11-25".to_owned(),
            }),
            "tools/call" => {
                let target = params
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        WebviewError::PluginFrameDenied(
                            "MCP UI tools/call missing params.name".to_owned(),
                        )
                    })?
                    .to_owned();
                if target.is_empty() || target.chars().any(is_invisible_or_control) {
                    return Err(WebviewError::PluginFrameDenied(
                        "MCP UI tools/call has invalid tool name".to_owned(),
                    ));
                }
                Ok(McpUiBridgeIntent::RequiresCedarAndGrant {
                    server_id: self.grant.server_id.clone(),
                    rpc_method: "tools/call".to_owned(),
                    target,
                    sanitized_params: params,
                })
            }
            "resources/read" => {
                let target = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        WebviewError::PluginFrameDenied(
                            "MCP UI resources/read missing params.uri".to_owned(),
                        )
                    })?
                    .to_owned();
                if target.is_empty() || target.chars().any(is_invisible_or_control) {
                    return Err(WebviewError::PluginFrameDenied(
                        "MCP UI resources/read has invalid uri".to_owned(),
                    ));
                }
                Ok(McpUiBridgeIntent::RequiresCedarAndGrant {
                    server_id: self.grant.server_id.clone(),
                    rpc_method: "resources/read".to_owned(),
                    target,
                    sanitized_params: params,
                })
            }
            "ui/size-changed" => {
                let w = params
                    .get("width")
                    .and_then(Value::as_u64)
                    .unwrap_or(640)
                    .clamp(1, 8192) as u32;
                let h = params
                    .get("height")
                    .and_then(Value::as_u64)
                    .unwrap_or(480)
                    .clamp(1, 8192) as u32;
                Ok(McpUiBridgeIntent::Resize {
                    width: w,
                    height: h,
                })
            }
            "ui/message" => {
                let text = params
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                Ok(McpUiBridgeIntent::DisplayMessage { text })
            }
            other => Err(WebviewError::PluginFrameDenied(format!(
                "unsupported MCP UI bridge method '{other}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_req() -> McpUiFrameRequest {
        McpUiFrameRequest {
            server_id: "analytics.mcp".to_owned(),
            resource_uri: "ui://analytics/panel".to_owned(),
            title: "Analytics".to_owned(),
            mime_type: "text/html+mcp".to_owned(),
            html_payload: "<!doctype html><html><body>ok</body></html>".to_owned(),
            max_payload_bytes: 16 * 1024,
        }
    }

    #[test]
    fn validates_grant_and_rejects_unsafe_mime_uri_and_html() -> Result<(), WebviewError> {
        let grant = validate_mcp_ui_frame(&valid_req())?;
        assert_eq!(grant.sandbox_attr, "allow-scripts");
        assert!(!grant.allow_vault_autofill);
        assert!(!grant.allow_downloads);
        assert_eq!(grant.trust_rank, TrustRank::UntrustedExternal);

        let mut bad_mime = valid_req();
        bad_mime.mime_type = "text/javascript".to_owned();
        assert!(validate_mcp_ui_frame(&bad_mime).is_err());

        let mut bad_uri = valid_req();
        bad_uri.resource_uri = "ui://analytics/../secret".to_owned();
        assert!(validate_mcp_ui_frame(&bad_uri).is_err());

        let mut bad_html = valid_req();
        bad_html.html_payload =
            "<meta http-equiv=\"refresh\" content=\"0;url=https://evil\">".to_owned();
        assert!(validate_mcp_ui_frame(&bad_html).is_err());
        Ok(())
    }

    #[test]
    fn bridge_scrubs_secrets_routes_to_cedar_and_terminates_on_flood() -> Result<(), WebviewError> {
        let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let mut session = McpUiBridgeSession::new(validate_mcp_ui_frame(&valid_req())?);
        let init = session.handle_post_message(
            br#"{"jsonrpc":"2.0","id":1,"method":"ui/initialize","params":{}}"#,
            100,
        )?;
        assert_eq!(
            init,
            McpUiBridgeIntent::Initialized {
                protocol_version: "2025-11-25".to_owned()
            }
        );

        let call_bytes = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"query\",\"arguments\":{{\"q\":\"{fake_secret}\"}}}}}}"
        );
        let intent = session.handle_post_message(call_bytes.as_bytes(), 150)?;
        match intent {
            McpUiBridgeIntent::RequiresCedarAndGrant {
                rpc_method,
                target,
                sanitized_params,
                ..
            } => {
                assert_eq!(rpc_method, "tools/call");
                assert_eq!(target, "query");
                assert!(!sanitized_params.to_string().contains(&fake_secret));
            }
            other => {
                return Err(WebviewError::PluginFrameDenied(format!(
                    "unexpected intent: {other:?}"
                )));
            }
        }

        // Flood beyond MAX_MCP_UI_MSGS_PER_SEC terminates the session.
        let mut saw_err = false;
        for _ in 0..=MAX_MCP_UI_MSGS_PER_SEC {
            if session
                .handle_post_message(
                    br#"{"jsonrpc":"2.0","id":3,"method":"ui/message","params":{"text":"hi"}}"#,
                    200,
                )
                .is_err()
            {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err);
        assert!(session.is_terminated());
        Ok(())
    }
}
