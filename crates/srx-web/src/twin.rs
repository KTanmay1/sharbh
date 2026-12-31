//! Zero-JS SSR HTML renderer for `RFC-C2` live incident twins (`GET /twin`).

use crate::review::{escape_review_html, render_rfc_page_shell};
use srx_proto::TwinStatusEntry;
use std::fmt::Write as _;

fn hex_16_lower(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// View model for `GET /twin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinStatusPageModel {
    pub items: Vec<TwinStatusEntry>,
    pub csrf_token: String,
    pub notice: Option<String>,
    pub read_only: bool,
}

/// Renders the `0 B JS` live incident twin status page under `DOCUMENT_CSP`.
pub fn render_twin_status_page(model: &TwinStatusPageModel) -> String {
    let mut body = String::with_capacity(2048);
    body.push_str(
        "<section class=\"card\"><h1>Live Incident Twins</h1>\
         <p>Sealed AirgapLocal runtime twins with scrubbed OTLP skeletons.</p>",
    );
    if let Some(notice) = &model.notice {
        let _ = write!(
            body,
            "<p role=\"status\">{}</p>",
            escape_review_html(notice)
        );
    }
    if model.read_only {
        body.push_str("<p>Read-only session: stop actions are disabled.</p>");
    }
    if model.items.is_empty() {
        body.push_str("<p>No active live incident twins.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Twin</th><th>Backend</th>\
             <th>Status</th><th>Memory</th><th>Elapsed</th><th>Action</th></tr></thead><tbody>",
        );
        for item in &model.items {
            let id_hex = hex_16_lower(&item.twin_id);
            let action_html =
                if !model.read_only && item.state == srx_proto::TwinLifecycleState::Active {
                    format!(
                        "<form method=\"post\" action=\"/twin/{id_hex}/stop\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
                     <button type=\"submit\">Stop</button></form>",
                        escape_review_html(&model.csrf_token)
                    )
                } else {
                    "-".to_owned()
                };
            let _ = write!(
                body,
                "<tr><td>{id_hex}</td><td>{}</td><td>{}</td><td>{} MiB</td><td>{} ms</td><td>{action_html}</td></tr>",
                escape_review_html(item.backend.as_str()),
                escape_review_html(item.state.dev_label()),
                item.memory_mib,
                item.elapsed_ms,
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    render_rfc_page_shell("Live Incident Twins", "Twin navigation", None, &body)
}
