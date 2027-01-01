//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 10 `srx-kit` widget models.

use crate::widgets::escape_clean_html;
use srx_kit::{
    CollapsibleSectionModel, CommandBarModel, GaugeZone, MeterGaugeModel, TagInputModel,
    TimelineFeedModel, ToastSeverity,
};

const MAX_COLLAPSIBLE_ROWS: usize = 128;
const MAX_TAGS: usize = 64;
const MAX_COMMAND_ITEMS: usize = 64;
const MAX_TIMELINE_ROWS: usize = 128;

const fn zone_class(zone: GaugeZone) -> &'static str {
    match zone {
        GaugeZone::Optimum => "srx-widget-pass",
        GaugeZone::Suboptimal => "srx-widget-warn",
        GaugeZone::Critical => "srx-widget-fail",
    }
}

const fn severity_class(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "srx-widget-pass",
        ToastSeverity::Warn => "srx-widget-warn",
        ToastSeverity::Fail => "srx-widget-fail",
        ToastSeverity::Info => "srx-widget-info",
    }
}

/// Renders a [`CollapsibleSectionModel`] as semantic `<details>` HTML with zero JS.
#[must_use]
pub fn render_collapsible_section_html(
    id: &str,
    model: &CollapsibleSectionModel,
    max_rows: usize,
) -> String {
    let open_attr = if model.is_expanded() { " open" } else { "" };
    let disabled_tag = if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    let mut out = format!(
        "<details class=\"srx-widget srx-widget-collapsible\" data-widget-id=\"{id}\"{open_attr}>\
<summary>{summary}{disabled_tag}</summary>",
        id = escape_clean_html(id),
        summary = escape_clean_html(model.summary()),
    );
    if model.is_expanded() {
        out.push_str("<ul>");
        for line in model
            .lines()
            .iter()
            .take(max_rows.min(MAX_COLLAPSIBLE_ROWS))
        {
            out.push_str(&format!("<li>{}</li>", escape_clean_html(line)));
        }
        out.push_str("</ul>");
    }
    out.push_str("</details>");
    out
}

/// Renders a [`MeterGaugeModel`] as semantic `<meter>` HTML with `data-ratio-bps` (zero inline styles).
#[must_use]
pub fn render_meter_gauge_html(id: &str, model: &MeterGaugeModel) -> String {
    let zone = model.zone();
    let cls = zone_class(zone);
    let mut attrs = format!(
        "min=\"{}\" max=\"{}\" value=\"{}\"",
        model.min(),
        model.max(),
        model.value()
    );
    if let Some(low) = model.low() {
        attrs.push_str(&format!(" low=\"{low}\""));
    }
    if let Some(high) = model.high() {
        attrs.push_str(&format!(" high=\"{high}\""));
    }
    if let Some(optimum) = model.optimum() {
        attrs.push_str(&format!(" optimum=\"{optimum}\""));
    }
    format!(
        "<div class=\"srx-widget srx-widget-meter {cls}\" data-widget-id=\"{id}\" data-ratio-bps=\"{ratio}\">\
<span class=\"srx-widget-muted\">{label}:</span> <meter {attrs} aria-label=\"{label}\">{value}{unit}</meter> \
<span class=\"badge {cls}\">{value}{unit} {tag}</span></div>",
        id = escape_clean_html(id),
        ratio = model.ratio_bps(),
        label = escape_clean_html(model.label()),
        value = model.value(),
        unit = escape_clean_html(model.unit()),
        tag = escape_clean_html(zone.tag()),
    )
}

/// Renders a [`TagInputModel`] as zero-JS semantic badge chips.
#[must_use]
pub fn render_tag_input_html(id: &str, model: &TagInputModel) -> String {
    let cls = if model.is_disabled() {
        " srx-widget-muted"
    } else {
        ""
    };
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-tags{cls}\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label}:</span> ",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    if model.tags().is_empty() {
        out.push_str("<span class=\"srx-widget-muted\">(none)</span>");
    } else {
        for tag in model.tags().iter().take(MAX_TAGS) {
            out.push_str(&format!(
                "<span class=\"badge\">{}</span> ",
                escape_clean_html(tag)
            ));
        }
    }
    if !model.draft().is_empty() {
        out.push_str(&format!(
            "<span class=\"badge srx-widget-accent\">+ {}</span>",
            escape_clean_html(model.draft())
        ));
    }
    if model.is_disabled() {
        out.push_str(" [disabled]");
    }
    out.push_str("</div>");
    out
}

/// Renders a [`CommandBarModel`] as a zero-JS read-only `role="toolbar"` strip (no `<button>`).
#[must_use]
pub fn render_command_bar_html(id: &str, model: &CommandBarModel) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-command-bar\" data-widget-id=\"{id}\" role=\"toolbar\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label}:</span> ",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for item in model.items().iter().take(MAX_COMMAND_ITEMS) {
        let item_cls = if item.disabled {
            "badge srx-widget-muted"
        } else if item.pressed {
            "badge srx-widget-accent"
        } else {
            "badge"
        };
        out.push_str(&format!(
            "<span class=\"{item_cls}\">{}</span> ",
            escape_clean_html(&item.format_chip())
        ));
    }
    out.push_str("</div>");
    out
}

/// Renders a bounded slice of [`TimelineFeedModel`] events as semantic `<ol>` HTML.
#[must_use]
pub fn render_timeline_feed_html(id: &str, model: &TimelineFeedModel, max_rows: usize) -> String {
    let mut out = format!(
        "<section class=\"srx-widget srx-widget-timeline\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<div class=\"srx-widget-muted\">{label} ({total} events)</div><ol>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        total = model.events().len(),
    );
    for ev in model.visible_events(max_rows.min(MAX_TIMELINE_ROWS)) {
        out.push_str(&format!(
            "<li class=\"{}\">{}</li>",
            severity_class(ev.severity),
            escape_clean_html(&ev.format_row())
        ));
    }
    out.push_str("</ol></section>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{CommandBarItem, TimelineEvent};

    #[test]
    fn batch10_html_presenters_escape_xss_and_emit_zero_js() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let mut section = CollapsibleSectionModel::new(1, xss, vec![xss.to_owned()], false);
        let closed_html = render_collapsible_section_html(xss, &section, 4);
        assert!(!closed_html.contains(" open>"));
        assert!(!closed_html.contains("<ul>"));
        section.set_expanded(true);
        let open_html = render_collapsible_section_html(xss, &section, 4);
        assert!(open_html.contains(" open>"));
        assert!(open_html.contains("<li>"));

        let meter = MeterGaugeModel::new(2, xss, 0, 100, 75)
            .with_unit(xss)
            .with_thresholds(50, 85, 0);
        let mut tags = TagInputModel::new(3, xss, vec![xss.to_owned()]);
        tags.set_draft(xss);
        let bar = CommandBarModel::new(
            4,
            xss,
            vec![CommandBarItem::button(1, xss).with_shortcut(xss)],
        );
        let feed = TimelineFeedModel::new(
            5,
            xss,
            vec![TimelineEvent::new(1, ToastSeverity::Warn, xss, xss, xss)],
        );

        for html in [
            open_html,
            render_meter_gauge_html(xss, &meter),
            render_tag_input_html(xss, &tags),
            render_command_bar_html(xss, &bar),
            render_timeline_feed_html(xss, &feed, 4),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(!html.contains("<button"));
            assert!(html.contains("&lt;script&gt;"));
            assert!(!html.contains("onclick=\"x\""));
        }
    }

    #[test]
    fn batch10_html_presenters_strip_ansi_bidi_and_cap_rows() {
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}<script>alert(1)</script>";
        let section = CollapsibleSectionModel::new(
            10,
            hostile,
            (0..150).map(|i| format!("{hostile}-{i}")).collect(),
            true,
        );
        let section_html = render_collapsible_section_html(hostile, &section, 500);
        assert!(section_html.matches("<li>").count() <= MAX_COLLAPSIBLE_ROWS);

        let meter = MeterGaugeModel::new(11, hostile, 0, 100, 50).with_unit(hostile);
        let mut tags =
            TagInputModel::new(12, hostile, (0..80).map(|_| hostile.to_owned()).collect());
        tags.set_draft(hostile);
        let tags_html = render_tag_input_html(hostile, &tags);
        assert!(tags_html.matches("class=\"badge\"").count() <= MAX_TAGS);

        let bar = CommandBarModel::new(
            13,
            hostile,
            (0..80)
                .map(|i| CommandBarItem::button(i + 1, hostile).with_shortcut(hostile))
                .collect(),
        );
        let bar_html = render_command_bar_html(hostile, &bar);
        assert!(bar_html.matches("<span class=\"badge").count() <= MAX_COMMAND_ITEMS);

        let feed = TimelineFeedModel::new(
            14,
            hostile,
            (0..180u64)
                .map(|i| TimelineEvent::new(i + 1, ToastSeverity::Info, hostile, hostile, hostile))
                .collect(),
        );
        let feed_html = render_timeline_feed_html(hostile, &feed, 500);
        assert_eq!(feed_html.matches("<li ").count(), MAX_TIMELINE_ROWS);

        for html in [
            section_html,
            render_meter_gauge_html(hostile, &meter),
            tags_html,
            bar_html,
            feed_html,
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains('\u{202E}'));
            assert!(!html.contains('\u{200B}'));
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(!html.contains("javascript:"));
        }
    }
}
