#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Isolated out-of-process browser core, visual PDF preview, vault blocklist, and `@eN` worker.

pub mod browser_core;
#[cfg(feature = "worker")]
pub mod cdp;
pub mod css;
pub(crate) mod font;
pub mod hooks;
pub mod html;
#[cfg(feature = "html")]
pub mod html_fetch;
#[cfg(feature = "html")]
pub mod html_session;
#[cfg(feature = "worker")]
pub mod image_preview;
#[cfg(feature = "worker")]
pub mod ipc;
pub mod layout;
pub mod mcp_ui;
#[cfg(feature = "html")]
pub mod paint;
pub mod pdf;
pub mod plugin_frame;
pub mod preview;
#[cfg(feature = "worker")]
pub mod profile;
#[cfg(feature = "html")]
pub mod quick;
#[cfg(feature = "worker")]
pub mod svg_preview;
pub mod text;
pub mod types;
pub mod vault;

pub(crate) const MAX_JSON_NESTING_DEPTH: usize = 64;

pub(crate) use hooks::is_invisible_format;

#[cfg(not(feature = "worker"))]
pub use hooks::{BrowserEgressTier as EgressTier, BrowserTrustRank as TrustRank};
#[cfg(feature = "worker")]
pub use srx_proto::{EgressTier, TrustRank};

pub(crate) fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), WebviewError> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for &b in bytes {
        if b == 0 {
            return Err(WebviewError::Ipc(
                "JSON payload contains embedded NUL byte".to_owned(),
            ));
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(WebviewError::Ipc(format!(
                        "JSON nesting depth exceeds {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

pub use browser_core::{BrowserCoreEngine, MAX_CORE_PROFILES, MAX_CORE_SNAPSHOT_REFS};
#[cfg(feature = "worker")]
pub use cdp::{
    ALLOWED_CDP_METHODS, BrowserExecutionTier, CdpAllowlistMediator, CdpPipeTransport, DirtyRect,
    DirtyRectFrame, EphemeralTierAProfileDir, MAX_CDP_DOM_DEPTH, MAX_CDP_FRAME_BYTES,
    MAX_CDP_NODE_NAME_BYTES, MAX_CDP_NODE_ROLE_BYTES, MAX_CDP_READ_FRAMES,
    MAX_CDP_SNAPSHOT_NODES_SCANNED, MAX_CDP_SNAPSHOT_REFS, MAX_DIRTY_RECTS_PER_FRAME,
    MAX_TIER_A_SESSIONS, MAX_TIER_B_SESSIONS, MAX_VIEWPORT_DIM, MAX_VIEWPORT_FPS, MAX_VSOCK_BPS,
    MandrhViewportEndpoint, OriginTierRouter, TAKEOVER_REQUEST_TTL_NS, TIER_A_IDLE_REAP_NS,
    TIER_A_PROFILE_MAX_BYTES, TakeoverSession, TakeoverState, TierACdpChildSession,
    TierACdpLaunchSpec, TierACdpSessionPool, TierAFrameOutcome, TierAOpenOutcome,
    discover_tier_a_cdp_binary, discover_tier_a_cdp_binary_with_auto, parse_ax_tree_element_refs,
    parse_dom_document_element_refs, sweep_orphaned_tier_a_profiles, validate_tier_a_launch_args,
    validate_tier_b_endpoint,
};
pub use html::{HtmlDocument, MAX_DOM_NODES, MAX_HTML_BYTES, parse_html_document};
#[cfg(feature = "html")]
pub use html_fetch::{
    HtmlFetchOutcome, HtmlFetchRequest, MAX_HTML_RESPONSE_HEADER_BYTES, fetch_html_document,
};
#[cfg(feature = "html")]
pub use html_session::{
    HTML_IDLE_REAP_NS, HtmlOpenOutcome, HtmlSession, HtmlSessionPool, MAX_HTML_SESSIONS,
};
#[cfg(feature = "worker")]
pub use image_preview::{
    MAX_RASTER_DIM, MAX_RASTER_FILE_BYTES, MAX_RASTER_RGBA_BYTES, RasterPreviewOutput,
    decode_raster_preview,
};
#[cfg(feature = "worker")]
pub use ipc::{
    BROWSER_IDLE_REAP_SECS, IPC_TAG_BINARY_MEDIA, IPC_TAG_JSON, IpcElementSeed,
    MAX_IPC_FRAME_BYTES, MAX_IPC_IO_TIMEOUT_SECS, MEDIA_IDLE_REAP_SECS, TaggedIpcFrame,
    WebviewIpcRequest, WebviewIpcResponse, WebviewRole, decode_tagged_frame, dispatch_ipc_json,
    dispatch_ipc_json_for_role, dispatch_ipc_request, dispatch_ipc_request_for_role,
    encode_tagged_frame,
};
#[cfg(all(feature = "worker", unix))]
pub use ipc::{WebviewIpcClient, WebviewIpcServer};
pub use layout::{HtmlLayout, MAX_HTML_VIEWPORT_DIM, layout_html_document};
pub use mcp_ui::{
    MAX_MCP_UI_HTML_BYTES, MAX_MCP_UI_MSGS_PER_SEC, MAX_MCP_UI_RPC_BYTES, MCP_UI_FRAME_CSP,
    MCP_UI_IFRAME_SANDBOX, McpUiBridgeIntent, McpUiBridgeSession, McpUiFrameGrant,
    McpUiFrameRequest, validate_mcp_ui_frame,
};
#[cfg(feature = "html")]
pub use paint::{HtmlScreenshot, screenshot_html_layout};
pub use pdf::{
    MAX_PDF_BYTES, MAX_PDF_EXCERPT_BYTES, MAX_PDF_PAGES, MAX_PDF_RENDER_DIM, PdfPageVisual,
    PdfPreviewOutput, render_pdf_visual_preview, render_pdf_visual_preview_with_redactor,
};
pub use plugin_frame::{
    MAX_PLUGIN_UI_TITLE_BYTES, MAX_PLUGIN_UI_URI_BYTES, MAX_WIDGET_FRAME_BYTES,
    PLUGIN_UI_FRAME_CSP, PLUGIN_UI_IFRAME_SANDBOX, PluginUiFrameGrant, PluginUiFrameSpec,
    validate_plugin_ui_frame_mount,
};
#[cfg(feature = "worker")]
pub use preview::validate_link_preview_request;
pub use preview::{
    DEFAULT_MAX_REDIRECTS, LinkPreviewCard, LinkPreviewRequest, MAX_PREVIEW_DESC_BYTES,
    MAX_PREVIEW_TITLE_BYTES, MAX_RESOLVED_IPS, MAX_URL_BYTES, PinnedPreviewTarget,
    PreviewRedirectHop, extract_url_host, extract_url_origin, extract_url_port,
    is_loopback_host_or_ip, sanitize_link_preview_card, sanitize_link_preview_card_with_redactor,
    validate_link_preview_core,
};
#[cfg(feature = "worker")]
pub use profile::{
    FrameElementSpec, IsolatedWebviewEngine, MAX_PROFILE_KV_BYTES, MAX_PROFILE_KV_ENTRIES,
    MAX_SNAPSHOT_REFS, MAX_WEBVIEW_PROFILES, ProfileStorageLayout,
};
#[cfg(feature = "html")]
pub use quick::{HtmlPage, MAX_HTML_EXTRACT_BYTES, load_html_page};
#[cfg(feature = "worker")]
pub use srx_policy::WebviewApprovalReceipt;
#[cfg(feature = "worker")]
pub use svg_preview::{
    MAX_SVG_INPUT_BYTES, MAX_SVG_RENDER_DIM, MAX_SVG_RGBA_BYTES, render_svg_preview,
};
pub use types::{
    AddToChatSelection, BrowserLogsSnapshot, BrowserProfileId, ConsoleLogEntry, ElementRef,
    MAX_ACCESSIBLE_NAME_BYTES, MAX_LOG_ENTRIES, MAX_PROFILE_ID_BYTES, MAX_USER_AGENT_BYTES,
    NetworkRequestSummary, WebviewError, WebviewPolicy, parse_element_handle_index,
};
#[cfg(feature = "worker")]
pub use types::{WebviewAction, WebviewHost};
pub use vault::{DEFAULT_VAULT_BLOCKED_DOMAINS, is_vault_domain_blocked};

#[cfg(test)]
mod invisible_format_tests {
    use super::is_invisible_format;

    #[test]
    fn blocks_hangul_filler_and_invisible_format_chars() {
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{115F}'));
        assert!(is_invisible_format('\u{1160}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(is_invisible_format('\u{200B}'));
        assert!(is_invisible_format('\u{202E}'));
        assert!(!is_invisible_format('a'));
        assert!(!is_invisible_format(' '));
    }
}
