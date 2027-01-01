//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 6 `srx-kit` widget models.

use crate::widgets::escape_clean_html;
use srx_kit::{
    EmptyStateCardModel, SearchFilterBarModel, SplitDividerModel, SplitTabOrientation,
    StepperWizardModel, TabPanelContainerModel, ToastSeverity,
};

const MAX_TAB_PAGES: usize = 16;
const MAX_TAB_ROWS: usize = 128;
const MAX_WIZARD_STEPS: usize = 16;

const fn empty_severity_class(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "srx-widget-pass",
        ToastSeverity::Warn => "srx-widget-warn",
        ToastSeverity::Fail => "srx-widget-fail",
        ToastSeverity::Info => "srx-widget-info",
    }
}

/// Renders a [`SplitDividerModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_split_divider_html(id: &str, model: &SplitDividerModel) -> String {
    let orient = match model.orientation() {
        SplitTabOrientation::Row => "vertical",
        SplitTabOrientation::Column => "horizontal",
    };
    let pct = model.effective_ratio_bp() / 100;
    let state_cls = if model.is_disabled() {
        " srx-widget-muted"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-split-divider{state_cls}\" data-widget-id=\"{id}\" role=\"separator\" aria-orientation=\"{orient}\" aria-valuenow=\"{pct}\" aria-label=\"{label}\">{label}: {pct}%</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    )
}

/// Renders a [`SearchFilterBarModel`], returning empty when dismissed.
#[must_use]
pub fn render_search_filter_bar_html(id: &str, model: &SearchFilterBarModel) -> String {
    if model.is_dismissed() {
        return String::new();
    }
    let mut flags = String::new();
    if model.case_sensitive() {
        flags.push_str(" [Aa]");
    }
    if model.whole_word() {
        flags.push_str(" [W]");
    }
    let body = if model.query().is_empty() {
        format!(
            "<span class=\"srx-widget-muted\">{}</span>",
            escape_clean_html(model.placeholder())
        )
    } else {
        escape_clean_html(model.query())
    };
    format!(
        "<div class=\"srx-widget srx-widget-search-bar\" data-widget-id=\"{id}\" role=\"search\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label}:</span> {body} <span class=\"srx-widget-muted\">({idx}/{count}){flags}</span></div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        idx = model.match_index(),
        count = model.match_count(),
    )
}

/// Renders an [`EmptyStateCardModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_empty_state_card_html(id: &str, model: &EmptyStateCardModel) -> String {
    let sev_cls = empty_severity_class(model.severity());
    let action_html = match model.action_label() {
        Some(action) => {
            let cls = if model.can_activate() {
                "badge srx-widget-accent"
            } else {
                "badge srx-widget-muted"
            };
            format!(
                " <span class=\"{cls}\">{}</span>",
                escape_clean_html(action)
            )
        }
        None => String::new(),
    };
    format!(
        "<section class=\"srx-widget srx-widget-empty-state {sev_cls}\" data-widget-id=\"{id}\">\
<strong>{title}</strong> <p>{body}</p>{action_html}</section>",
        id = escape_clean_html(id),
        title = escape_clean_html(model.title()),
        body = escape_clean_html(model.body()),
    )
}

/// Renders a [`TabPanelContainerModel`] as zero-JS semantic `tablist` and `tabpanel` HTML.
#[must_use]
pub fn render_tab_panel_container_html(
    id: &str,
    model: &TabPanelContainerModel,
    max_rows: usize,
) -> String {
    let active = model.active_index();
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-tab-panels\" data-widget-id=\"{id}\">\
<div role=\"tablist\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for (idx, page) in model.pages().iter().take(MAX_TAB_PAGES).enumerate() {
        let is_sel = idx == active;
        let cls = if page.tab.disabled {
            "badge srx-widget-muted"
        } else if is_sel {
            "badge srx-widget-accent"
        } else {
            "badge"
        };
        out.push_str(&format!(
            "<span role=\"tab\" aria-selected=\"{is_sel}\" class=\"{cls}\">{}</span>",
            escape_clean_html(&page.format_marker(is_sel)),
        ));
    }
    out.push_str("</div><div role=\"tabpanel\">");
    for line in model.visible_lines(max_rows.min(MAX_TAB_ROWS)) {
        out.push_str(&format!("<div>{}</div>", escape_clean_html(line)));
    }
    out.push_str("</div></div>");
    out
}

/// Renders a [`StepperWizardModel`] as zero-JS semantic `<ol>` HTML.
#[must_use]
pub fn render_stepper_wizard_html(id: &str, model: &StepperWizardModel) -> String {
    let active = model.active_index();
    let mut out = format!(
        "<ol class=\"srx-widget srx-widget-stepper\" data-widget-id=\"{id}\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for (idx, step) in model.steps().iter().take(MAX_WIZARD_STEPS).enumerate() {
        let current_attr = if idx == active {
            " aria-current=\"step\""
        } else {
            ""
        };
        let detail_html = if step.detail.is_empty() {
            String::new()
        } else {
            format!(
                " <span class=\"srx-widget-muted\">{}</span>",
                escape_clean_html(&step.detail)
            )
        };
        out.push_str(&format!(
            "<li{current_attr}>{}{}</li>",
            escape_clean_html(&step.format_row()),
            detail_html,
        ));
    }
    out.push_str("</ol>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{TabPanelPage, WizardStep, WizardStepStatus};

    #[test]
    fn batch6_html_presenters_escape_xss_emit_zero_js_and_respect_dismissal() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let divider = SplitDividerModel::new(1, xss, SplitTabOrientation::Row, 5_000, 4);
        let mut search = SearchFilterBarModel::new(2, xss, xss)
            .with_query(xss)
            .with_case_sensitive(true)
            .with_whole_word(true)
            .with_matches(1, 3);
        let empty = EmptyStateCardModel::new(3, ToastSeverity::Info, xss, xss).with_action(xss);
        let panel = TabPanelContainerModel::new(
            4,
            xss,
            vec![TabPanelPage::new(1, xss, vec![xss.to_owned()])],
        );
        let wizard = StepperWizardModel::new(
            5,
            xss,
            vec![WizardStep::new(1, xss, xss).with_status(WizardStepStatus::Active)],
        );

        for html in [
            render_split_divider_html(xss, &divider),
            render_search_filter_bar_html(xss, &search),
            render_empty_state_card_html(xss, &empty),
            render_tab_panel_container_html(xss, &panel, 4),
            render_stepper_wizard_html(xss, &wizard),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;script&gt;"));
            assert!(!html.contains("onclick=\"x\""));
        }

        let empty_search = SearchFilterBarModel::new(6, xss, xss);
        let empty_search_html = render_search_filter_bar_html(xss, &empty_search);
        assert!(!empty_search_html.contains("<script"));
        assert!(empty_search_html.contains("&lt;script&gt;"));

        assert!(search.handle_escape());
        assert!(search.handle_escape());
        assert!(render_search_filter_bar_html("s", &search).is_empty());
    }

    #[test]
    fn batch6_html_presenters_strip_ansi_bidi_and_cap_rows() {
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";
        let divider = SplitDividerModel::new(1, hostile, SplitTabOrientation::Row, 5_000, 4);
        let mut search = SearchFilterBarModel::new(2, hostile, hostile).with_query(hostile);
        let empty =
            EmptyStateCardModel::new(3, ToastSeverity::Info, hostile, hostile).with_action(hostile);
        let tab_rows: Vec<String> = (0..256).map(|i| format!("{hostile}-{i}")).collect();
        let panel =
            TabPanelContainerModel::new(4, hostile, vec![TabPanelPage::new(1, hostile, tab_rows)]);
        let wizard = StepperWizardModel::new(
            5,
            hostile,
            vec![WizardStep::new(1, hostile, hostile).with_status(WizardStepStatus::Active)],
        );

        let panel_html = render_tab_panel_container_html(hostile, &panel, 500);
        assert_eq!(panel_html.matches("<div>").count(), MAX_TAB_ROWS);

        for html in [
            render_split_divider_html(hostile, &divider),
            render_search_filter_bar_html(hostile, &search),
            render_empty_state_card_html(hostile, &empty),
            panel_html,
            render_stepper_wizard_html(hostile, &wizard),
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains("spoof"));
            assert!(!html.chars().any(srx_kit::is_unsafe_ui_char));
            assert!(html.contains("okclean"));
        }

        assert!(search.handle_escape());
        assert!(search.handle_escape());
        assert!(render_search_filter_bar_html(hostile, &search).is_empty());
    }
}
