//! Zero-JS SSR HTML renderer for `RFC-H1C` `Lane 1` `.wasm` checkers (`GET /checkers`).

use crate::review::{escape_review_html, render_rfc_page_shell};
use srx_proto::{CheckerLibraryStatV1, CheckerLifecycleState, GraphCompleteness};
use std::fmt::Write as _;

/// View model for `GET /checkers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckersPageModel {
    pub items: Vec<CheckerLibraryStatV1>,
    pub quarantined_count: u64,
    pub pruned_total: u64,
    pub occ_enabled: bool,
    pub graph_completeness: GraphCompleteness,
    pub tier2_fallback_count: u64,
    pub csrf_token: String,
    pub notice: Option<String>,
    pub read_only: bool,
}

/// Renders the `0 B JS` checker lifecycle and OCC status page under `DOCUMENT_CSP`.
pub fn render_checkers_page(model: &CheckersPageModel) -> String {
    let mut body = String::with_capacity(2048);
    let partial_badge = if model.graph_completeness != GraphCompleteness::Exact {
        " <span class=\"badge\">Partial code index</span>"
    } else {
        ""
    };
    let _ = write!(
        body,
        "<section class=\"card\"><h1>Lane 1 Checkers{partial_badge}</h1>\
         <p>quarantined={} | pruned_total={} | occ_enabled={} | tier2_fallbacks={}</p>",
        model.quarantined_count, model.pruned_total, model.occ_enabled, model.tier2_fallback_count
    );
    if let Some(notice) = model.notice.as_deref() {
        let _ = write!(
            body,
            "<p class=\"notice\">{}</p>",
            escape_review_html(notice)
        );
    }
    if model.items.is_empty() {
        body.push_str("<p>No registered checkers.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Checker</th><th>State</th>\
             <th>Runs</th><th>Catches</th><th>False Positives</th><th>Actions</th></tr></thead><tbody>",
        );
        for item in &model.items {
            let id_escaped = escape_review_html(&item.checker_id);
            let tombstone = if item.state == CheckerLifecycleState::Quarantined {
                " <span class=\"badge\">WalkthroughRequired</span>"
            } else {
                ""
            };
            let actions = if model.read_only || item.state == CheckerLifecycleState::Retired {
                "-".to_owned()
            } else {
                let mut btns = String::new();
                if item.state == CheckerLifecycleState::Quarantined {
                    let _ = write!(
                        btns,
                        "<form method=\"post\" action=\"/checkers/{id_escaped}/restore\">\
                         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
                         <button type=\"submit\">Restore</button></form>",
                        escape_review_html(&model.csrf_token)
                    );
                }
                let _ = write!(
                    btns,
                    "<form method=\"post\" action=\"/checkers/{id_escaped}/retire\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
                     <input type=\"text\" name=\"approval_blake3\" placeholder=\"64-hex approval\">\
                     <button type=\"submit\">Retire</button></form>",
                    escape_review_html(&model.csrf_token)
                );
                btns
            };
            let _ = write!(
                body,
                "<tr><td>{id_escaped}</td><td>{}{tombstone}</td><td>{}</td><td>{}</td><td>{}</td><td>{actions}</td></tr>",
                escape_review_html(item.state.as_str()),
                item.runs_total,
                item.catches_total,
                item.false_positives_total
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    render_rfc_page_shell("Lane 1 Checkers", "Checkers navigation", None, &body)
}
