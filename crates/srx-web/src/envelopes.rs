//! Zero-JS SSR HTML renderer for `RFC-H2` delegated policy envelopes (`GET /envelopes`).

use crate::review::{escape_review_html, render_rfc_page_shell};
use srx_proto::{DelegatedPolicyEnvelopeV1, RatificationProposalV1, RatificationStatus};
use std::fmt::Write as _;

/// View model for `GET /envelopes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopesPageModel {
    pub envelopes: Vec<DelegatedPolicyEnvelopeV1>,
    pub proposals: Vec<RatificationProposalV1>,
    pub frozen: bool,
    pub denials_total: u64,
    pub csrf_token: String,
    pub notice: Option<String>,
    pub read_only: bool,
}

fn hex_lower_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Renders the `0 B JS` delegated policy envelopes and ratification queue page under `DOCUMENT_CSP`.
pub fn render_envelopes_page(model: &EnvelopesPageModel) -> String {
    let mut body = String::with_capacity(3072);
    let frozen_badge = if model.frozen {
        " <span class=\"badge\">Frozen</span>"
    } else {
        ""
    };
    let _ = write!(
        body,
        "<section class=\"card\"><h1>Delegated Policy Envelopes{frozen_badge}</h1>\
         <p>active_envelopes={} | proposals={} | denials_total={}</p>",
        model.envelopes.len(),
        model.proposals.len(),
        model.denials_total
    );
    if let Some(notice) = model.notice.as_deref() {
        let _ = write!(
            body,
            "<p class=\"notice\">{}</p>",
            escape_review_html(notice)
        );
    }
    if !model.read_only {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/envelopes/revoke-all\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
             <button type=\"submit\">Revoke All</button></form>",
            escape_review_html(&model.csrf_token)
        );
    }
    if model.envelopes.is_empty() {
        body.push_str("<p>No active delegated envelopes.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Envelope</th><th>Template</th>\
             <th>Permission Scope</th><th>Budget (micro-USD)</th><th>State</th></tr></thead><tbody>",
        );
        for env in &model.envelopes {
            let state = if env.revoked_ns.is_some() {
                "Revoked"
            } else {
                "Active"
            };
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td></tr>",
                escape_review_html(&hex_lower_16(&env.envelope_id)),
                escape_review_html(env.template_id.as_str()),
                escape_review_html(env.template_id.summary()),
                env.spent_micro_usd,
                env.max_usd_total_micro,
                state
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("<h2>Ratification Proposals</h2>");
    if model.proposals.is_empty() {
        body.push_str("<p>No ratification proposals.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Proposal</th><th>Loop</th>\
             <th>Status</th><th>Actions</th></tr></thead><tbody>",
        );
        for prop in &model.proposals {
            let id_hex = hex_lower_16(&prop.proposal_id);
            let id_escaped = escape_review_html(&id_hex);
            let actions = if model.read_only || prop.status != RatificationStatus::Pending {
                "-".to_owned()
            } else {
                let csrf = escape_review_html(&model.csrf_token);
                format!(
                    "<form method=\"post\" action=\"/ratify/{id_escaped}/ratify\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
                     <input type=\"text\" name=\"receipt_blake3\" placeholder=\"64-hex receipt\">\
                     <button type=\"submit\">Ratify</button></form>\
                     <form method=\"post\" action=\"/ratify/{id_escaped}/reject\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
                     <input type=\"text\" name=\"receipt_blake3\" placeholder=\"64-hex receipt\">\
                     <button type=\"submit\">Reject</button></form>"
                )
            };
            let _ = write!(
                body,
                "<tr><td>{id_escaped}</td><td>{}</td><td>{}</td><td>{actions}</td></tr>",
                escape_review_html(prop.loop_kind.as_str()),
                escape_review_html(prop.status.as_str())
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    render_rfc_page_shell(
        "Delegated Policy Envelopes",
        "Envelopes navigation",
        None,
        &body,
    )
}
