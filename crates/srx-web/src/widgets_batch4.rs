//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 4 `srx-kit` widget models.

use crate::widgets::escape_html;
use srx_kit::{
    AlertBannerModel, PaginationBarModel, PropertyInspectorModel, RadioGroupModel,
    RangeSliderModel, ToastSeverity,
};

const MAX_RADIO_OPTIONS: usize = 64;
const MAX_PROPERTY_ROWS: usize = 128;

fn escape_clean_html(input: &str) -> String {
    let mut cleaned = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if srx_kit::is_unsafe_ui_char(ch) {
            continue;
        }
        cleaned.push(ch);
    }
    escape_html(&cleaned)
}

const fn alert_severity_class(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "srx-widget-pass",
        ToastSeverity::Warn => "srx-widget-warn",
        ToastSeverity::Fail => "srx-widget-fail",
        ToastSeverity::Info => "srx-widget-info",
    }
}

/// Renders a [`RangeSliderModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_range_slider_html(id: &str, model: &RangeSliderModel) -> String {
    let state_cls = if model.is_disabled() || model.is_read_only() {
        " srx-widget-muted"
    } else {
        ""
    };
    let (min, max) = model.bounds_range();
    format!(
        "<div class=\"srx-widget srx-widget-slider{state_cls}\" data-widget-id=\"{id}\" data-min=\"{min}\" data-max=\"{max}\">\
<span class=\"srx-widget-muted\">{label}:</span> {display}\
</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        display = escape_clean_html(&model.format_display()),
    )
}

/// Renders a [`RadioGroupModel`] as zero-JS semantic HTML with non-color markers.
#[must_use]
pub fn render_radio_group_html(id: &str, model: &RadioGroupModel) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-radio-group\" data-widget-id=\"{id}\" role=\"radiogroup\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    let selected = model.selected_index();
    for (idx, opt) in model.options().iter().take(MAX_RADIO_OPTIONS).enumerate() {
        let is_sel = selected == Some(idx);
        let cls = if opt.disabled {
            "srx-widget-muted"
        } else if is_sel {
            "srx-widget-accent"
        } else {
            ""
        };
        out.push_str(&format!(
            "<span role=\"radio\" aria-checked=\"{is_sel}\" class=\"badge {cls}\">{}</span>",
            escape_clean_html(&opt.format_marker(is_sel)),
        ));
    }
    out.push_str("</div>");
    out
}

/// Renders a [`PaginationBarModel`] as zero-JS semantic `<nav>` HTML.
#[must_use]
pub fn render_pagination_bar_html(
    id: &str,
    model: &PaginationBarModel,
    max_chars: usize,
) -> String {
    format!(
        "<nav class=\"srx-widget srx-widget-pagination\" data-widget-id=\"{id}\" aria-label=\"{label}\">{bar}</nav>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        bar = escape_clean_html(&model.format_bar(max_chars)),
    )
}

/// Renders a [`PropertyInspectorModel`] as zero-JS semantic `<dl>` HTML.
#[must_use]
pub fn render_property_inspector_html(
    id: &str,
    model: &PropertyInspectorModel,
    max_rows: usize,
) -> String {
    let mut out = format!(
        "<dl class=\"srx-widget srx-widget-inspector\" data-widget-id=\"{id}\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for entry in model.visible_entries(max_rows.min(MAX_PROPERTY_ROWS)) {
        let ro = if entry.read_only { " [RO]" } else { "" };
        out.push_str(&format!(
            "<dt>[{}] {}</dt><dd>{}{ro}</dd>",
            escape_clean_html(&entry.section),
            escape_clean_html(&entry.key),
            escape_clean_html(&entry.value),
        ));
    }
    out.push_str("</dl>");
    out
}

/// Renders an [`AlertBannerModel`], returning empty when dismissed.
#[must_use]
pub fn render_alert_banner_html(id: &str, model: &AlertBannerModel) -> String {
    if model.is_dismissed() {
        return String::new();
    }
    let sev_cls = alert_severity_class(model.severity());
    format!(
        "<div class=\"srx-widget srx-widget-alert {sev_cls}\" role=\"status\" data-widget-id=\"{id}\">{banner}</div>",
        id = escape_clean_html(id),
        banner = escape_clean_html(&model.format_banner()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{PropertyEntry, RadioOption, RadioOrientation};

    #[test]
    fn batch4_html_presenters_escape_xss_emit_zero_js_and_respect_dismissal() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let slider = RangeSliderModel::single(1, xss, 0, 100, 1, 50).with_unit("%");
        let radio = RadioGroupModel::new(
            2,
            xss,
            vec![RadioOption::new(1, xss)],
            RadioOrientation::Horizontal,
        )
        .with_selected(0);
        let pager = PaginationBarModel::new(3, xss, 1, 4);
        let inspector = PropertyInspectorModel::new(
            4,
            xss,
            vec![PropertyEntry::new(1, xss, xss, xss).with_read_only(true)],
        );
        let mut alert =
            AlertBannerModel::new(5, ToastSeverity::Fail, xss, xss).with_dismissible(true);

        for html in [
            render_range_slider_html(xss, &slider),
            render_radio_group_html(xss, &radio),
            render_pagination_bar_html(xss, &pager, 32),
            render_property_inspector_html(xss, &inspector, 10),
            render_alert_banner_html(xss, &alert),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;script&gt;"));
        }
        assert!(alert.dismiss());
        assert!(render_alert_banner_html("a", &alert).is_empty());
    }

    #[test]
    fn batch4_html_presenters_strip_ansi_bidi_and_cap_rows() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n<img src=x>";

        let slider = RangeSliderModel::single(1, dirty, 0, 100, 10, 50).with_unit(dirty);
        let radio_opts = (0..100)
            .map(|i| RadioOption::new(i, format!("{dirty}opt-{i}")))
            .collect();
        let radio = RadioGroupModel::new(2, dirty, radio_opts, RadioOrientation::Horizontal);
        let pager = PaginationBarModel::new(3, dirty, 1, 5);
        let entries = (0..200)
            .map(|i| PropertyEntry::new(i, dirty, format!("{dirty}k{i}"), dirty))
            .collect();
        let inspector = PropertyInspectorModel::new(4, dirty, entries);
        let alert = AlertBannerModel::new(5, ToastSeverity::Fail, dirty, dirty);

        let radio_html = render_radio_group_html(dirty, &radio);
        let radio_count = radio_html.matches("role=\"radio\"").count();
        assert!(radio_count > 0 && radio_count <= MAX_RADIO_OPTIONS);
        let insp_html = render_property_inspector_html(dirty, &inspector, 250);
        let insp_count = insp_html.matches("<dt>").count();
        assert!(insp_count > 0 && insp_count <= MAX_PROPERTY_ROWS);

        for html in [
            render_range_slider_html(dirty, &slider),
            radio_html,
            render_pagination_bar_html(dirty, &pager, 32),
            insp_html,
            render_alert_banner_html(dirty, &alert),
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains('\u{202E}'));
            assert!(!html.contains('\n'));
            assert!(!html.contains("<img"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;img src=x&gt;"));
            assert!(html.contains("Redtxt"));
        }
    }
}
