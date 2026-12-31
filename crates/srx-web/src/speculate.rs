//! Zero-JS SSR HTML renderer for `RFC-H1B` speculative drafts (`GET /speculate`).

use crate::review::{escape_review_html, render_rfc_page_shell};
use srx_proto::{SpeculateDraftRecordV1, SpeculateDraftState};
use std::fmt::Write as _;

fn hex_16_lower(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// View model for `GET /speculate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculatePageModel {
    pub items: Vec<SpeculateDraftRecordV1>,
    pub frozen: bool,
    pub speculative_evictions_total: u64,
    pub ac_power_skips_total: u64,
    pub csrf_token: String,
    pub notice: Option<String>,
    pub read_only: bool,
}

/// Renders the `0 B JS` speculative draft queue page under `DOCUMENT_CSP`.
pub fn render_speculate_page(model: &SpeculatePageModel) -> String {
    let mut body = String::with_capacity(2048);
    let badge = if model.frozen {
        "Speculative Draft (Frozen)"
    } else {
        "Speculative Draft"
    };
    let _ = write!(
        body,
        "<section class=\"card\"><h1><span class=\"badge\">{badge}</span> Queue</h1>\
         <p>AC-only airgapped pre-builds. Default cloud cap is 0 micro-USD.</p>\
         <p>Evictions: {} | AC power skips: {} | Frozen: {}</p>",
        model.speculative_evictions_total, model.ac_power_skips_total, model.frozen
    );
    if let Some(notice) = &model.notice {
        let _ = write!(
            body,
            "<p role=\"status\">{}</p>",
            escape_review_html(notice)
        );
    }
    if model.read_only {
        body.push_str("<p>Read-only session: open, discard, and freeze actions are disabled.</p>");
    } else {
        let next_label = if model.frozen { "Unfreeze" } else { "Freeze" };
        let next_val = if model.frozen { "false" } else { "true" };
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/speculate/freeze\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
             <input type=\"hidden\" name=\"freeze\" value=\"{next_val}\">\
             <button type=\"submit\">{next_label}</button></form>",
            escape_review_html(&model.csrf_token)
        );
    }
    if model.items.is_empty() {
        body.push_str("<p>No speculative drafts queued.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Draft</th><th>Plan</th>\
             <th>State</th><th>Cloud Spend</th><th>Actions</th></tr></thead><tbody>",
        );
        for item in &model.items {
            let id_hex = hex_16_lower(&item.draft_id);
            let head_hex: String = item
                .base_head_oid
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let actions = if model.read_only {
                "-".to_owned()
            } else {
                let mut btns = String::new();
                if item.state == SpeculateDraftState::Ready && !model.frozen {
                    let _ = write!(
                        btns,
                        "<form method=\"post\" action=\"/speculate/{id_hex}/open\">\
                         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
                         <input type=\"hidden\" name=\"head_oid\" value=\"{head_hex}\">\
                         <button type=\"submit\">Open</button></form>",
                        escape_review_html(&model.csrf_token)
                    );
                }
                if matches!(
                    item.state,
                    SpeculateDraftState::Queued
                        | SpeculateDraftState::Building
                        | SpeculateDraftState::Ready
                ) {
                    let _ = write!(
                        btns,
                        "<form method=\"post\" action=\"/speculate/{id_hex}/discard\">\
                         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
                         <button type=\"submit\">Discard</button></form>",
                        escape_review_html(&model.csrf_token)
                    );
                }
                if btns.is_empty() {
                    "-".to_owned()
                } else {
                    btns
                }
            };
            let _ = write!(
                body,
                "<tr><td>{id_hex}</td><td>{}</td><td>{}</td><td>{}</td><td>{actions}</td></tr>",
                escape_review_html(&item.plan_item_id),
                escape_review_html(item.state.as_str()),
                item.cloud_spend_micro_usd,
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    render_rfc_page_shell("Speculative Drafts", "Speculate navigation", None, &body)
}
