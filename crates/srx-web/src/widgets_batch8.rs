//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 8 `srx-kit` widget models.

use crate::widgets::escape_clean_html;
use srx_kit::{
    HotkeyRecorderModel, MetricBarChartModel, NotificationCenterModel, RatingControlModel,
    TimeInputModel, ToastSeverity,
};

const MAX_CHART_BARS: usize = 64;
const MAX_NOTIFICATION_ROWS: usize = 128;

const fn severity_class(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "srx-widget-pass",
        ToastSeverity::Warn => "srx-widget-warn",
        ToastSeverity::Fail => "srx-widget-fail",
        ToastSeverity::Info => "srx-widget-info",
    }
}

/// Renders a [`HotkeyRecorderModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_hotkey_recorder_html(id: &str, model: &HotkeyRecorderModel) -> String {
    let tag = if model.is_recording() {
        " [REC]"
    } else if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    let cls = if model.is_disabled() {
        " srx-widget-muted"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-hotkey{cls}\" data-widget-id=\"{id}\">\
<span class=\"srx-widget-muted\">{label}:</span> <kbd>{chord}</kbd>{tag}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        chord = escape_clean_html(&model.display_chord()),
    )
}

/// Renders a [`RatingControlModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_rating_control_html(id: &str, model: &RatingControlModel) -> String {
    let ro = if model.is_read_only() { " [RO]" } else { "" };
    let cls = if model.is_disabled() || model.is_read_only() {
        " srx-widget-muted"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-rating{cls}\" data-widget-id=\"{id}\" role=\"meter\" aria-valuenow=\"{val}\" aria-valuemax=\"{max}\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label}:</span> {stars} ({val}/{max}){ro}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        stars = escape_clean_html(&model.format_stars()),
        val = model.value(),
        max = model.max_stars(),
    )
}

/// Renders a [`TimeInputModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_time_input_html(id: &str, model: &TimeInputModel) -> String {
    let cls = if model.is_disabled() {
        " srx-widget-muted"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-time-input{cls}\" data-widget-id=\"{id}\">\
<span class=\"srx-widget-muted\">{label}:</span> <time>{display}</time> <span class=\"badge\">[{seg}]</span></div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        display = escape_clean_html(&model.format_display()),
        seg = escape_clean_html(model.active_segment().tag()),
    )
}

/// Renders a [`MetricBarChartModel`] using semantic `<dl>` rows with `data-ratio-bps` (zero inline styles).
#[must_use]
pub fn render_metric_bar_chart_html(id: &str, model: &MetricBarChartModel) -> String {
    let mut out = format!(
        "<dl class=\"srx-widget srx-widget-bar-chart\" data-widget-id=\"{id}\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    let unit = escape_clean_html(model.unit());
    for bar in model.bars().iter().take(MAX_CHART_BARS) {
        let ratio = model.bar_ratio_bps(bar.value);
        let sev_cls = severity_class(bar.severity);
        out.push_str(&format!(
            "<dt class=\"{sev_cls}\">{} {}</dt><dd data-ratio-bps=\"{ratio}\">{}{unit}</dd>",
            escape_clean_html(bar.severity_marker()),
            escape_clean_html(&bar.label),
            bar.value,
        ));
    }
    out.push_str("</dl>");
    out
}

/// Renders a [`NotificationCenterModel`] inbox as zero-JS semantic HTML.
#[must_use]
pub fn render_notification_center_html(
    id: &str,
    model: &NotificationCenterModel,
    max_rows: usize,
) -> String {
    let mut out = format!(
        "<section class=\"srx-widget srx-widget-notifications\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<div><span class=\"srx-widget-muted\">{label}</span> <span class=\"badge\">unread={unread}</span></div><ul>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        unread = model.unread_count(),
    );
    for entry in model.visible_entries(max_rows.min(MAX_NOTIFICATION_ROWS)) {
        let sev_cls = severity_class(entry.severity);
        out.push_str(&format!(
            "<li class=\"{sev_cls}\">{}</li>",
            escape_clean_html(&entry.format_row()),
        ));
    }
    out.push_str("</ul></section>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{ChartBar, KeyBinding, NotificationEntry, TimeValue};

    #[test]
    fn batch8_html_presenters_escape_xss_and_emit_zero_js() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let hotkey = HotkeyRecorderModel::new(
            1,
            xss,
            Some(KeyBinding::new(true, false, false, false, xss)),
        );
        let rating = RatingControlModel::new(2, xss, 5, 3).with_read_only(true);
        let time = TimeInputModel::new(3, xss, TimeValue::new(12, 5, 0));
        let chart =
            MetricBarChartModel::new(4, xss, vec![ChartBar::new(1, xss, 50, ToastSeverity::Pass)])
                .with_unit(xss);
        let mut inbox = NotificationCenterModel::new(5, xss);
        inbox.push(NotificationEntry::new(1, ToastSeverity::Warn, xss, xss, 1).with_read(true));
        inbox.push(NotificationEntry::new(2, ToastSeverity::Fail, xss, xss, 2));

        for html in [
            render_hotkey_recorder_html(xss, &hotkey),
            render_rating_control_html(xss, &rating),
            render_time_input_html(xss, &time),
            render_metric_bar_chart_html(xss, &chart),
            render_notification_center_html(xss, &inbox, 4),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;script&gt;"));
            assert!(!html.contains("onclick=\"x\""));
        }

        inbox.set_unread_only(true);
        let filtered = render_notification_center_html("inbox", &inbox, 4);
        assert_eq!(filtered.matches("<li").count(), 1);
    }

    #[test]
    fn batch8_html_presenters_strip_ansi_bidi_and_cap_rows() {
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}<script>alert(1)</script>";
        let chart = MetricBarChartModel::new(
            10,
            hostile,
            (0..80u64)
                .map(|i| ChartBar::new(i + 1, hostile, i + 1, ToastSeverity::Pass))
                .collect(),
        )
        .with_unit(hostile);
        let chart_html = render_metric_bar_chart_html(hostile, &chart);
        assert!(chart_html.matches("<dt ").count() <= MAX_CHART_BARS);

        let mut inbox = NotificationCenterModel::new(11, hostile);
        for i in 0..160u64 {
            inbox.push(NotificationEntry::new(
                i + 1,
                ToastSeverity::Warn,
                hostile,
                hostile,
                i,
            ));
        }
        let inbox_html = render_notification_center_html(hostile, &inbox, 500);
        assert!(inbox_html.matches("<li ").count() <= MAX_NOTIFICATION_ROWS);

        for html in [chart_html, inbox_html] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains('\u{202E}'));
            assert!(!html.contains('\u{200B}'));
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
        }
    }
}
