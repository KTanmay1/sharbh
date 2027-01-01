//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 5 `srx-kit` widget models.

use crate::widgets::escape_clean_html;
use srx_kit::{
    ComboboxModel, KpiStatCardModel, SegmentedControlModel, TextAreaModel, ToastSeverity,
    TooltipPopoverModel,
};

const MAX_TEXT_AREA_ROWS: usize = 128;
const MAX_COMBOBOX_ROWS: usize = 64;
const MAX_SEGMENT_ITEMS: usize = 16;
const MAX_KPI_SAMPLES: usize = 24;

const fn kpi_severity_class(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "srx-widget-pass",
        ToastSeverity::Warn => "srx-widget-warn",
        ToastSeverity::Fail => "srx-widget-fail",
        ToastSeverity::Info => "srx-widget-info",
    }
}

/// Renders a bounded multi-line [`TextAreaModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_text_area_html(id: &str, model: &TextAreaModel, max_rows: usize) -> String {
    let state_cls = if model.is_disabled() || model.is_read_only() {
        " srx-widget-muted"
    } else {
        ""
    };
    let ro_tag = if model.is_read_only() { " [RO]" } else { "" };
    let empty = model.total_bytes() == 0 && model.line_count() == 1;
    let body = if empty {
        format!(
            "<p class=\"srx-widget-muted\">{}</p>",
            escape_clean_html(model.placeholder())
        )
    } else {
        let mut lines_html = String::new();
        for line in model.lines().iter().take(max_rows.min(MAX_TEXT_AREA_ROWS)) {
            lines_html.push_str(&format!("<div>{}</div>", escape_clean_html(line)));
        }
        lines_html
    };
    format!(
        "<div class=\"srx-widget srx-widget-textarea{state_cls}\" data-widget-id=\"{id}\" data-lines=\"{lc}\" data-bytes=\"{tb}\">\
<div class=\"srx-widget-muted\">{label}{ro_tag} ({lc}L {tb}B)</div>{body}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        lc = model.line_count(),
        tb = model.total_bytes(),
    )
}

/// Renders a filterable [`ComboboxModel`] as zero-JS HTML; suppresses popup when `safety_sealed`.
#[must_use]
pub fn render_combobox_html(
    id: &str,
    model: &ComboboxModel,
    max_rows: usize,
    safety_sealed: bool,
) -> String {
    let display = if !model.query().is_empty() {
        model.query().to_owned()
    } else if let Some(sel) = model.selected_index() {
        model
            .options()
            .get(sel)
            .map_or_else(|| model.placeholder().to_owned(), |o| o.label.clone())
    } else {
        model.placeholder().to_owned()
    };
    let marker = if safety_sealed {
        "[sealed]"
    } else if model.is_open() {
        "[^]"
    } else {
        "[v]"
    };
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-combobox\" data-widget-id=\"{id}\" role=\"combobox\" aria-expanded=\"{expanded}\">\
<div class=\"srx-widget-combobox-trigger\"><span class=\"srx-widget-muted\">{label}:</span> {display} <span class=\"srx-widget-marker\">{marker}</span></div>",
        id = escape_clean_html(id),
        expanded = model.is_open() && !safety_sealed,
        label = escape_clean_html(model.label()),
        display = escape_clean_html(&display),
    );
    if model.is_open() && !safety_sealed {
        out.push_str("<ul class=\"srx-widget-combobox-list\" role=\"listbox\">");
        for &raw_idx in model
            .filtered_indices()
            .iter()
            .take(max_rows.min(MAX_COMBOBOX_ROWS))
        {
            if let Some(opt) = model.options().get(raw_idx) {
                let is_sel = model.selected_index() == Some(raw_idx);
                let cls = if opt.disabled {
                    "srx-widget-muted"
                } else if is_sel {
                    "srx-widget-accent"
                } else {
                    ""
                };
                out.push_str(&format!(
                    "<li role=\"option\" aria-selected=\"{is_sel}\" class=\"{cls}\">{}</li>",
                    escape_clean_html(&opt.label),
                ));
            }
        }
        out.push_str("</ul>");
    }
    out.push_str("</div>");
    out
}

/// Renders a horizontal [`SegmentedControlModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_segmented_control_html(id: &str, model: &SegmentedControlModel) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-segmented\" data-widget-id=\"{id}\" role=\"radiogroup\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    let selected = model.selected_index();
    for (idx, item) in model.items().iter().take(MAX_SEGMENT_ITEMS).enumerate() {
        let is_sel = selected == Some(idx);
        let cls = if item.disabled {
            "srx-widget-muted"
        } else if is_sel {
            "srx-widget-accent"
        } else {
            ""
        };
        out.push_str(&format!(
            "<span role=\"radio\" aria-checked=\"{is_sel}\" class=\"badge {cls}\">{}</span>",
            escape_clean_html(&item.format_marker(is_sel)),
        ));
    }
    out.push_str("</div>");
    out
}

/// Renders a Band-1 [`TooltipPopoverModel`]; returns empty when closed or `safety_sealed`.
#[must_use]
pub fn render_tooltip_popover_html(
    id: &str,
    model: &TooltipPopoverModel,
    safety_sealed: bool,
) -> String {
    if !model.is_open() || safety_sealed {
        return String::new();
    }
    format!(
        "<aside class=\"srx-widget srx-widget-tooltip\" role=\"tooltip\" data-widget-id=\"{id}\">\
<strong>{title}</strong> <span>{body}</span></aside>",
        id = escape_clean_html(id),
        title = escape_clean_html(model.title()),
        body = escape_clean_html(model.body()),
    )
}

/// Renders a telemetry [`KpiStatCardModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_kpi_stat_card_html(id: &str, model: &KpiStatCardModel) -> String {
    let sev_cls = kpi_severity_class(model.severity());
    format!(
        "<div class=\"srx-widget srx-widget-kpi {sev_cls}\" data-widget-id=\"{id}\" data-samples=\"{sc}\">{summary}</div>",
        id = escape_clean_html(id),
        sc = model.samples().len().min(MAX_KPI_SAMPLES),
        summary = escape_clean_html(&model.format_summary()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{ActionItemModel, SegmentItem};

    #[test]
    fn batch5_html_presenters_escape_xss_emit_zero_js_and_respect_safety_seal() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let area = TextAreaModel::new(1, xss, xss).with_text(xss);
        let mut combo = ComboboxModel::new(2, xss, xss, vec![ActionItemModel::new(1, xss, xss)])
            .with_selected(0);
        combo.open();
        let seg =
            SegmentedControlModel::new(3, xss, vec![SegmentItem::new(1, xss)]).with_selected(0);
        let tip = TooltipPopoverModel::new(4, xss, xss, 0, 0, true);
        let mut kpi = KpiStatCardModel::new(5, xss, xss, ToastSeverity::Warn).with_unit(xss);
        kpi.push_sample(5_000);

        for html in [
            render_text_area_html(xss, &area, 4),
            render_combobox_html(xss, &combo, 4, false),
            render_segmented_control_html(xss, &seg),
            render_tooltip_popover_html(xss, &tip, false),
            render_kpi_stat_card_html(xss, &kpi),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;script&gt;"));
            assert!(!html.contains("onclick=\"x\""));
        }

        let empty_area = TextAreaModel::new(6, xss, xss);
        let empty_html = render_text_area_html(xss, &empty_area, 4);
        assert!(!empty_html.contains("<script"));
        assert!(empty_html.contains("&lt;script&gt;"));

        let sealed_combo = render_combobox_html("cb", &combo, 4, true);
        assert!(!sealed_combo.contains("role=\"listbox\""));
        assert!(sealed_combo.contains("[sealed]"));
        assert!(render_tooltip_popover_html("tip", &tip, true).is_empty());
    }

    #[test]
    fn batch5_html_presenters_strip_ansi_bidi_and_cap_rows() {
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";
        let area_text_body: String = (0..256)
            .map(|i| format!("{hostile}-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let area = TextAreaModel::new(1, hostile, hostile).with_text(&area_text_body);
        let options: Vec<ActionItemModel> = (0..128)
            .map(|i| ActionItemModel::new(i, format!("{hostile}-{i}"), ""))
            .collect();
        let mut combo = ComboboxModel::new(2, hostile, hostile, options).with_selected(0);
        combo.open();
        let seg = SegmentedControlModel::new(3, hostile, vec![SegmentItem::new(1, hostile)])
            .with_selected(0);
        let tip = TooltipPopoverModel::new(4, hostile, hostile, 0, 0, true);
        let kpi =
            KpiStatCardModel::new(5, hostile, hostile, ToastSeverity::Warn).with_unit(hostile);

        let area_html = render_text_area_html(hostile, &area, 500);
        assert_eq!(area_html.matches("<div>").count(), MAX_TEXT_AREA_ROWS);

        let combo_html = render_combobox_html(hostile, &combo, 500, false);
        assert_eq!(
            combo_html.matches("role=\"option\"").count(),
            MAX_COMBOBOX_ROWS
        );
        assert!(!render_combobox_html(hostile, &combo, 500, true).contains("role=\"listbox\""));
        assert!(render_tooltip_popover_html(hostile, &tip, true).is_empty());

        for html in [
            area_html,
            combo_html,
            render_segmented_control_html(hostile, &seg),
            render_tooltip_popover_html(hostile, &tip, false),
            render_kpi_stat_card_html(hostile, &kpi),
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains("spoof"));
            assert!(!html.chars().any(srx_kit::is_unsafe_ui_char));
            assert!(html.contains("okclean"));
        }
    }
}
