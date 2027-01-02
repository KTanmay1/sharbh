//! Zero-JS SSR HTML renderers for `RFC-A` (`B3-Review`, Phase A1) review queue and walkthroughs.

use srx_proto::{
    FutureCostBadgesV1, GraphCompleteness, ProofObligation, ReviewQueueStatusResp,
    ReviewReceiptCard, ReviewTier, TastePriorV1, WalkthroughPayload, is_bidi_override,
    is_invisible_format,
};
use std::fmt::Write as _;

/// Strips BiDi/invisible/control characters and escapes HTML special characters.
pub fn escape_review_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_bidi_override(ch)
            || is_invisible_format(ch)
            || (ch.is_control() && ch != '\n' && ch != '\t')
        {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn hex_16_lower(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_32_lower(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn dev_tier_label(tier: ReviewTier) -> &'static str {
    match tier {
        ReviewTier::AutoVerified => "Auto-Verified",
        ReviewTier::StandardReview => "Standard Review",
        ReviewTier::WalkthroughRequired => "Walkthrough Required",
    }
}

/// One row shown inside `GET /review`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewQueueListItem {
    pub review_id: [u8; 16],
    pub change_id: String,
    pub tier: ReviewTier,
    pub trigger_sentence: String,
    pub batch_approval_required: bool,
}

/// View model rendered by [`render_review_queue_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewQueuePageModel {
    pub status: ReviewQueueStatusResp,
    pub items: Vec<ReviewQueueListItem>,
    pub csrf_token: String,
    pub notice: Option<String>,
    pub read_only: bool,
}

/// View model rendered by [`render_review_detail_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDetailPageModel {
    pub receipt: ReviewReceiptCard,
    pub obligations: Vec<ProofObligation>,
    pub walkthrough: Option<WalkthroughPayload>,
    pub future_cost: Option<FutureCostBadgesV1>,
    pub taste_priors: Vec<TastePriorV1>,
    pub repo_root_hash: [u8; 32],
    pub expected_reset_epoch: u64,
    pub global_epoch: u64,
    pub repo_epoch: u64,
    pub proof_bundle_blake3: [u8; 32],
    pub wave_digest: [u8; 32],
    pub active_step: usize,
    pub csrf_token: String,
    pub notice: Option<String>,
    pub read_only: bool,
}

/// Wraps RFC-A/B/C zero-JS SSR pages in the shared Sharbh dark-theme shell.
pub(crate) fn render_rfc_page_shell(
    title: &str,
    nav_label: &str,
    main_extra_class: Option<&str>,
    body_html: &str,
) -> String {
    let main_class = match main_extra_class {
        Some(extra) if !extra.is_empty() => format!("wrap srx-prose {extra}"),
        _ => "wrap srx-prose".to_owned(),
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} · Sharbh</title>\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\
<link rel=\"stylesheet\" href=\"/assets/theme/sharbh/dark/std.css\">\
</head><body>\
<header class=\"site-header\"><div class=\"header-inner\">\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">SR</span>SHARBH WEB <span class=\"badge badge-ok\">0 B JS</span></a>\
<nav class=\"nav-primary\" aria-label=\"{}\">\
<a href=\"/\">Workspace</a>\
<a href=\"/workspace\">Workbench</a>\
<a href=\"/review\">Review</a>\
<a href=\"/contracts\">Contracts</a>\
<a href=\"/repro\">Repro</a>\
<a href=\"/twin\">Twin</a>\
<a href=\"/speculate\">Speculate</a>\
<a href=\"/checkers\">Checkers</a>\
<a href=\"/envelopes\">Envelopes</a>\
<a href=\"/evolution\">Evolution</a>\
<a href=\"/browser\">Browser</a>\
<a href=\"/spaces\">Spaces</a>\
<a href=\"/frontier\">Frontier</a>\
</nav></div></header>\
<main class=\"{main_class}\">{body_html}</main>\
<footer class=\"footer\">Sharbh Web &middot; Apache-2.0 &middot; 0 Web Storage &middot; 0 B JS</footer>\
</body></html>",
        escape_review_html(title),
        escape_review_html(nav_label)
    )
}

fn render_page_shell(title: &str, body_html: &str) -> String {
    render_rfc_page_shell(
        title,
        "Review navigation",
        Some("srx-review-page"),
        body_html,
    )
}

fn render_item_list(items: &[&ReviewQueueListItem]) -> String {
    if items.is_empty() {
        return "<p>No review items in this tier.</p>".to_owned();
    }
    let mut out = String::from("<ul>");
    for item in items {
        let id_hex = hex_16_lower(&item.review_id);
        let _ = write!(
            out,
            "<li><a href=\"/review/{id_hex}\">{}</a> — {}</li>",
            escape_review_html(&item.change_id),
            escape_review_html(&item.trigger_sentence)
        );
    }
    out.push_str("</ul>");
    out
}

/// Renders the pure `0 B JS` `GET /review` 3-tier queue page.
pub fn render_review_queue_page(model: &ReviewQueuePageModel) -> String {
    let mut body = String::new();
    let _ = write!(
        body,
        "<h1>Sharbh Review Queue</h1><p>review load: {}/{} | paused: {} | frozen: {} | epochs: ({}, {})</p>",
        model.status.pending_human_count,
        model.status.max_pending_human,
        if model.status.dispatch_paused {
            "yes"
        } else {
            "no"
        },
        if model.status.effective_frozen {
            "Frozen"
        } else {
            "Active"
        },
        model.status.global_epoch,
        model.status.repo_epoch
    );
    if let Some(ref notice) = model.notice {
        let _ = write!(
            body,
            "<p role=\"status\">{}</p>",
            escape_review_html(notice)
        );
    }

    let walkthrough: Vec<&ReviewQueueListItem> = model
        .items
        .iter()
        .filter(|i| i.tier == ReviewTier::WalkthroughRequired)
        .collect();
    let standard: Vec<&ReviewQueueListItem> = model
        .items
        .iter()
        .filter(|i| i.tier == ReviewTier::StandardReview)
        .collect();
    let auto_verified: Vec<&ReviewQueueListItem> = model
        .items
        .iter()
        .filter(|i| i.tier == ReviewTier::AutoVerified)
        .collect();

    let _ = write!(
        body,
        "<section><h2>Walkthrough Required ({})</h2>{}</section>",
        walkthrough.len(),
        render_item_list(&walkthrough)
    );
    let _ = write!(
        body,
        "<section><h2>Standard Review ({})</h2>{}</section>",
        standard.len(),
        render_item_list(&standard)
    );
    let _ = write!(
        body,
        "<section><details><summary>Auto-Verified ({})</summary>{}</details></section>",
        auto_verified.len(),
        render_item_list(&auto_verified)
    );

    if !model.read_only {
        let csrf = escape_review_html(&model.csrf_token);
        let _ = write!(
            body,
            "<section><h2>Queue Actions</h2>\
             <form method=\"POST\" action=\"/review/batch-approve\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
             <button type=\"submit\">Batch approve Auto-Verified</button></form>\
             <form method=\"POST\" action=\"/review/freeze-autoclear\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
             <label>Scope <input type=\"text\" name=\"scope\" value=\"global\"></label>\
             <label>Reason <input type=\"text\" name=\"reason\" required></label>\
             <button type=\"submit\">Freeze auto-clear</button></form></section>"
        );
    }

    render_page_shell("Sharbh Review Queue", &body)
}

/// Renders the pure `0 B JS` `GET /review/<id>?step=N` detail and failure walkthrough page.
pub fn render_review_detail_page(model: &ReviewDetailPageModel) -> String {
    let id_hex = hex_16_lower(&model.receipt.review_id);
    let mut body = String::new();
    let _ = write!(
        body,
        "<nav><a href=\"/review\">Back to review queue</a></nav>\
         <h1>Review Item {}</h1>\
         <p>Tier: {} | Frozen: {} | Epoch: {}</p>\
         <section><h2>proof receipt</h2><p>{}</p><p>{}</p>",
        escape_review_html(&id_hex[..16]),
        dev_tier_label(model.receipt.tier),
        if model.receipt.effective_frozen {
            "Frozen"
        } else {
            "Active"
        },
        model.receipt.policy_epoch,
        escape_review_html(&model.receipt.trigger_sentence),
        escape_review_html(&model.receipt.claim_proven),
    );
    if !model.receipt.unverified_assumptions.is_empty() {
        body.push_str("<h3>Assumptions</h3><ul>");
        for item in &model.receipt.unverified_assumptions {
            let _ = write!(body, "<li>{}</li>", escape_review_html(item));
        }
        body.push_str("</ul>");
    }
    body.push_str("</section>");

    if let Some(ref fc) = model.future_cost {
        let partial_tag = if fc.graph_completeness != GraphCompleteness::Exact {
            " <span>Partial code index</span>"
        } else {
            ""
        };
        let churn_text = match fc.churn_30d {
            Some(c) => c.to_string(),
            None => "unavailable".to_owned(),
        };
        let _ = write!(
            body,
            "<section><h2>Future-Cost Badges</h2><ul>\
             <li>Reverse fan-out: {}{partial_tag}</li>\
             <li>30-day churn: {churn_text}</li>\
             </ul></section>",
            fc.reverse_fan_out
        );
    }

    let active_priors: Vec<&TastePriorV1> = model
        .taste_priors
        .iter()
        .filter(|p| p.forgotten_ns.is_none())
        .collect();
    body.push_str("<section><h2>Taste Priors</h2>");
    if active_priors.is_empty() {
        body.push_str("<p>No active taste priors.</p>");
    } else {
        let repo_hash_hex = hex_32_lower(&model.repo_root_hash);
        let csrf = escape_review_html(&model.csrf_token);
        body.push_str("<ul>");
        for prior in active_priors {
            let key_esc = escape_review_html(&prior.decision_key);
            let val_esc = escape_review_html(&prior.default_value);
            let pin_esc = escape_review_html(prior.pinned_rule_id.as_deref().unwrap_or("none"));
            let _ = write!(
                body,
                "<li><code>{key_esc}</code> = <code>{val_esc}</code> \
                 (accept={}, reject={}, pinned={pin_esc})",
                prior.accept_count, prior.reject_count
            );
            if !model.read_only {
                let _ = write!(
                    body,
                    "<form method=\"POST\" action=\"/review/taste/pin\">\
                     <input type=\"hidden\" name=\"review_id\" value=\"{id_hex}\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"repo_root_hash\" value=\"{repo_hash_hex}\">\
                     <input type=\"hidden\" name=\"decision_key\" value=\"{key_esc}\">\
                     <input type=\"hidden\" name=\"expected_reset_epoch\" value=\"{}\">\
                     <label>Rule ID <input type=\"text\" name=\"pinned_rule_id\"></label>\
                     <button type=\"submit\">Pin as repo rule</button></form>\
                     <form method=\"POST\" action=\"/review/taste/forget\">\
                     <input type=\"hidden\" name=\"review_id\" value=\"{id_hex}\">\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"repo_root_hash\" value=\"{repo_hash_hex}\">\
                     <input type=\"hidden\" name=\"decision_key\" value=\"{key_esc}\">\
                     <input type=\"hidden\" name=\"expected_reset_epoch\" value=\"{}\">\
                     <button type=\"submit\">Forget</button></form>",
                    model.expected_reset_epoch, model.expected_reset_epoch
                );
            }
            body.push_str("</li>");
        }
        body.push_str("</ul>");
    }
    body.push_str("</section>");

    body.push_str("<section><details><summary>Proof obligations (");
    let _ = write!(body, "{})</summary><ul>", model.obligations.len());
    for ob in &model.obligations {
        let _ = write!(
            body,
            "<li>{} — {} (satisfied={})</li>",
            escape_review_html(&ob.scope_symbol),
            escape_review_html(ob.kind.as_str()),
            if ob.satisfied { "yes" } else { "no" }
        );
    }
    body.push_str("</ul></details></section>");

    if let Some(ref notice) = model.notice {
        let _ = write!(
            body,
            "<p role=\"status\">{}</p>",
            escape_review_html(notice)
        );
    }

    if let Some(ref walk) = model.walkthrough {
        body.push_str("<section><h2>failure walkthrough</h2>");
        match walk {
            WalkthroughPayload::Counterexample(card) => {
                let total = card.state_steps.len();
                let clamped = if total == 0 {
                    0
                } else {
                    model.active_step.min(total - 1)
                };
                let _ = write!(
                    body,
                    "<p>Input: <code>{}</code></p><p>Expected: <code>{}</code></p><p>Actual: <code>{}</code></p>",
                    escape_review_html(&card.concrete_input),
                    escape_review_html(&card.expected),
                    escape_review_html(&card.actual),
                );
                if total > 0 {
                    let prev_idx = clamped.saturating_sub(1);
                    let next_idx = (clamped + 1).min(total - 1);
                    let _ = write!(
                        body,
                        "<p>Step {} of {}: {}</p><nav><a href=\"/review/{id_hex}?step={prev_idx}\">Previous step</a> | <a href=\"/review/{id_hex}?step={next_idx}\">Next step</a></nav>",
                        clamped + 1,
                        total,
                        escape_review_html(&card.state_steps[clamped]),
                    );
                }
            }
            WalkthroughPayload::EscalationPath {
                entry_symbol,
                protected_root,
                call_chain_summary,
                missing_edge_reason,
            } => {
                let _ = write!(
                    body,
                    "<p>Entry: <code>{}</code></p><p>Protected root: <code>{}</code></p><p>Chain: {}</p><p>Reason: {}</p>",
                    escape_review_html(entry_symbol),
                    escape_review_html(protected_root.as_deref().unwrap_or("none")),
                    escape_review_html(call_chain_summary),
                    escape_review_html(missing_edge_reason),
                );
            }
        }
        body.push_str("</section>");
    }

    if !model.read_only {
        let csrf = escape_review_html(&model.csrf_token);
        let bundle_hex = hex_32_lower(&model.proof_bundle_blake3);
        let wave_hex = hex_32_lower(&model.wave_digest);
        let _ = write!(
            body,
            "<section><h2>Decision</h2>\
             <form method=\"POST\" action=\"/review/{id_hex}/decide\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
             <input type=\"hidden\" name=\"expected_global_epoch\" value=\"{}\">\
             <input type=\"hidden\" name=\"expected_repo_epoch\" value=\"{}\">\
             <input type=\"hidden\" name=\"expected_tier\" value=\"{}\">\
             <input type=\"hidden\" name=\"expected_proof_bundle_blake3\" value=\"{bundle_hex}\">\
             <input type=\"hidden\" name=\"expected_wave_digest\" value=\"{wave_hex}\">\
             <label>Disposition <select name=\"disposition\">\
             <option value=\"fix-code\">FixCode</option>\
             <option value=\"accept-risk\">AcceptRisk</option>\
             <option value=\"batch-approve\">BatchApprove</option>\
             <option value=\"break-glass\">BreakGlass</option>\
             </select></label>\
             <label>Reason <input type=\"text\" name=\"reason\"></label>\
             <label>Expires (ns) <input type=\"text\" name=\"expires_ns\"></label>\
             <button type=\"submit\">Submit decision</button></form></section>",
            model.global_epoch,
            model.repo_epoch,
            escape_review_html(model.receipt.tier.as_str()),
        );
    }

    render_page_shell("Review Item", &body)
}

/// Count of outcomes from one batch approval pass.
///
/// Each field counts units. The sum of `approved`, `frozen`, `not_ready` and
/// `refused` equals `total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchApprovalOutcome {
    /// Total review units that the pass examined.
    pub total: usize,
    /// Units that the daemon approved in this pass.
    pub approved: usize,
    /// Units skipped because the review scope is frozen.
    pub frozen: usize,
    /// Units skipped because they are not ready for batch approval.
    pub not_ready: usize,
    /// Units that the daemon refused.
    pub refused: usize,
}

impl BatchApprovalOutcome {
    /// Returns `true` only when every examined unit was approved.
    pub fn is_full_success(&self) -> bool {
        self.total > 0 && self.approved == self.total
    }
}

/// Builds a fixed-text result sentence from one batch approval pass.
///
/// The text uses only fixed words and the checked integer counts. It never
/// contains text from the request. Zero approvals never read as a success.
pub fn summarize_batch_approval(outcome: &BatchApprovalOutcome) -> String {
    if outcome.total == 0 {
        return "No reviews were ready for batch approval.".to_owned();
    }
    let mut text = format!(
        "Approved {} of {} reviews.",
        outcome.approved, outcome.total
    );
    if outcome.frozen > 0 {
        let _ = write!(
            text,
            " Skipped {} because the review scope is frozen.",
            outcome.frozen
        );
    }
    if outcome.not_ready > 0 {
        let _ = write!(
            text,
            " Skipped {} because they are not ready for batch approval.",
            outcome.not_ready
        );
    }
    if outcome.refused > 0 {
        let _ = write!(text, " The daemon refused {}.", outcome.refused);
    }
    text
}

/// Maps a `GET /review/<id>` notice code to fixed text.
///
/// Only known codes map to text so a crafted link cannot inject free text.
pub fn review_detail_notice(code: Option<&str>) -> Option<String> {
    match code {
        Some("decided") => Some("Recorded review decision.".to_owned()),
        Some("taste_pinned") => Some("Pinned taste prior as a repository rule.".to_owned()),
        Some("taste_forgotten") => Some("Forgot taste prior.".to_owned()),
        _ => None,
    }
}

/// Maps a `GET /review` notice code to fixed text.
///
/// Only known codes map to text. An unknown or absent code returns `None`, so a
/// crafted link cannot put free text on the page.
pub fn review_queue_notice(code: Option<&str>) -> Option<String> {
    match code {
        Some("batch_approved") => Some("Approved all ready reviews.".to_owned()),
        Some("frozen") => Some("Froze the review scope.".to_owned()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_units_is_not_a_success() {
        let out = BatchApprovalOutcome::default();
        assert!(!out.is_full_success());
        assert_eq!(
            summarize_batch_approval(&out),
            "No reviews were ready for batch approval."
        );
    }

    #[test]
    fn frozen_scope_reports_zero_approved() {
        let out = BatchApprovalOutcome {
            total: 3,
            approved: 0,
            frozen: 3,
            not_ready: 0,
            refused: 0,
        };
        assert!(!out.is_full_success());
        assert_eq!(
            summarize_batch_approval(&out),
            "Approved 0 of 3 reviews. Skipped 3 because the review scope is frozen."
        );
    }

    #[test]
    fn partial_pass_reports_true_count_and_reasons() {
        let out = BatchApprovalOutcome {
            total: 5,
            approved: 2,
            frozen: 1,
            not_ready: 2,
            refused: 0,
        };
        assert!(!out.is_full_success());
        assert_eq!(
            summarize_batch_approval(&out),
            "Approved 2 of 5 reviews. Skipped 1 because the review scope is frozen. \
Skipped 2 because they are not ready for batch approval."
        );
    }

    #[test]
    fn refused_units_appear_in_the_count() {
        let out = BatchApprovalOutcome {
            total: 4,
            approved: 1,
            frozen: 0,
            not_ready: 0,
            refused: 3,
        };
        assert!(!out.is_full_success());
        assert_eq!(
            summarize_batch_approval(&out),
            "Approved 1 of 4 reviews. The daemon refused 3."
        );
    }

    #[test]
    fn all_approved_is_a_success() {
        let out = BatchApprovalOutcome {
            total: 2,
            approved: 2,
            frozen: 0,
            not_ready: 0,
            refused: 0,
        };
        assert!(out.is_full_success());
        assert_eq!(summarize_batch_approval(&out), "Approved 2 of 2 reviews.");
    }

    #[test]
    fn notice_allowlist_rejects_free_text() {
        assert_eq!(
            review_queue_notice(Some("batch_approved")).as_deref(),
            Some("Approved all ready reviews.")
        );
        assert_eq!(
            review_queue_notice(Some("frozen")).as_deref(),
            Some("Froze the review scope.")
        );
        assert_eq!(review_queue_notice(Some("5 of 5 approved")), None);
        assert_eq!(review_queue_notice(Some("<script>")), None);
        assert_eq!(review_queue_notice(None), None);
    }
}
