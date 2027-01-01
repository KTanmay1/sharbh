//! Zero-JS SSR HTML renderer for `RFC-H3` off-box LoRA and evolution (`GET /evolution`).

use crate::review::{escape_review_html, render_rfc_page_shell};
use srx_proto::{EvolutionCandidateV1, LoraAdapterRecordV1};
use std::fmt::Write as _;

/// View model for `GET /evolution`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionPageModel {
    pub adapters: Vec<LoraAdapterRecordV1>,
    pub candidates: Vec<EvolutionCandidateV1>,
    pub frozen: bool,
    pub total_adapters: u64,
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

/// Renders the `0 B JS` off-box GPU LoRA and evolution page under `STATIC_NO_JS_CSP`.
pub fn render_evolution_page(model: &EvolutionPageModel) -> String {
    let mut body = String::with_capacity(3072);
    let frozen_badge = if model.frozen {
        " <span class=\"badge\">Frozen</span>"
    } else {
        ""
    };
    let _ = write!(
        body,
        "<section class=\"card\"><h1>Off-Box LoRA &amp; Evolution{frozen_badge}</h1>\
         <p>lora_adapters_total={} | candidates={}</p>",
        model.total_adapters,
        model.candidates.len()
    );
    if let Some(notice) = model.notice.as_deref() {
        let _ = write!(
            body,
            "<p class=\"notice\">{}</p>",
            escape_review_html(notice)
        );
    }
    if !model.read_only {
        let next_action = if model.frozen { "0" } else { "1" };
        let button_label = if model.frozen {
            "Unfreeze Evolution"
        } else {
            "Freeze Evolution"
        };
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/evolution/freeze\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
             <input type=\"hidden\" name=\"freeze\" value=\"{next_action}\">\
             <button type=\"submit\">{button_label}</button></form>",
            escape_review_html(&model.csrf_token)
        );
    }
    body.push_str("<h2>LoRA Adapters</h2>");
    if model.adapters.is_empty() {
        body.push_str("<p>No LoRA adapters registered.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Adapter</th><th>VRAM (GiB)</th>\
             <th>Canary</th><th>pass^3 Delta (bp)</th><th>State</th></tr></thead><tbody>",
        );
        for adapter in &model.adapters {
            let canary = if adapter.canary_pass {
                "Pass"
            } else {
                "Pending"
            };
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{canary}</td><td>{}</td><td>{}</td></tr>",
                escape_review_html(&hex_lower_16(&adapter.adapter_id)),
                adapter.min_host_vram_gib,
                adapter.eval_pass3_delta_bp,
                escape_review_html(adapter.state.as_str())
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("<h2>Evolution Candidates</h2>");
    if model.candidates.is_empty() {
        body.push_str("<p>No evolution candidates queued.</p>");
    } else {
        body.push_str(
            "<table class=\"srx-table\"><thead><tr><th>Candidate</th><th>Min Trust Rank</th>\
             <th>pass^3 (bp)</th><th>USD/Outcome (micro)</th><th>State</th></tr></thead><tbody>",
        );
        for cand in &model.candidates {
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_review_html(&hex_lower_16(&cand.candidate_id)),
                cand.source_min_trust_rank,
                cand.eval_pass3_bp,
                cand.usd_per_outcome_micro,
                escape_review_html(cand.state.as_str())
            );
        }
        body.push_str("</tbody></table>");
    }
    body.push_str("</section>");
    render_rfc_page_shell(
        "Off-Box LoRA and Evolution",
        "Evolution navigation",
        None,
        &body,
    )
}
