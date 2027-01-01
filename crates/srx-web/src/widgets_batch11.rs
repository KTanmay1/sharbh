//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 11 `srx-kit` widget models.

use crate::widgets::escape_clean_html;
use srx_kit::{
    CopyableCodeChipModel, DualRangeSliderModel, JsonTreeInspectorModel, LinkButtonModel,
    RangeThumb, TransferListModel, TransferSide,
};

const MAX_JSON_ROWS: usize = 128;
const MAX_TRANSFER_ITEMS: usize = 128;

fn dual_range_track_ascii(low_bps: u16, high_bps: u16) -> String {
    const CELLS: usize = 12;
    let lo = (usize::from(low_bps.min(10_000)) * CELLS) / 10_000;
    let hi = (usize::from(high_bps.min(10_000)) * CELLS) / 10_000;
    let start = lo.min(CELLS.saturating_sub(1));
    let end = hi.max(start + 1).min(CELLS);
    let mut out = String::with_capacity(CELLS);
    for i in 0..CELLS {
        out.push(if i >= start && i < end { '=' } else { '.' });
    }
    out
}

/// Renders a [`CopyableCodeChipModel`] using `display_value()` only (never exposes masked secrets).
#[must_use]
pub fn render_copyable_code_chip_html(id: &str, model: &CopyableCodeChipModel) -> String {
    let mut tags = String::new();
    if model.is_masked() {
        let mask_tag = if model.is_revealed() {
            " [REVEALED]"
        } else {
            " [MASKED]"
        };
        tags.push_str(mask_tag);
    }
    if model.is_copied() {
        tags.push_str(" [COPIED]");
    }
    if model.is_disabled() {
        tags.push_str(" [disabled]");
    }
    format!(
        "<div class=\"srx-widget srx-widget-code-chip\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label}:</span> <code>{val}</code>{tags}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        val = escape_clean_html(&model.display_value()),
    )
}

/// Renders a [`DualRangeSliderModel`] as zero-JS semantic HTML with `data-*` bounds.
#[must_use]
pub fn render_dual_range_slider_html(id: &str, model: &DualRangeSliderModel) -> String {
    let track = dual_range_track_ascii(model.low_ratio_bps(), model.high_ratio_bps());
    let unit_suffix = if model.unit().is_empty() {
        String::new()
    } else {
        format!(" {}", escape_clean_html(model.unit()))
    };
    let thumb_tag = match model.active_thumb() {
        RangeThumb::Low => "[LO]",
        RangeThumb::High => "[HI]",
    };
    let cls = if model.is_disabled() {
        " srx-widget-muted"
    } else {
        ""
    };
    let disabled_tag = if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-dual-range{cls}\" data-widget-id=\"{id}\" \
data-min=\"{min}\" data-max=\"{max}\" data-low=\"{low}\" data-high=\"{high}\" \
aria-label=\"{label}\"><span class=\"srx-widget-muted\">{label}:</span> \
<code>[{track}]</code> <span class=\"badge\">{low}..={high}{unit_suffix} {thumb_tag}</span>{disabled_tag}</div>",
        id = escape_clean_html(id),
        min = model.min(),
        max = model.max(),
        low = model.low(),
        high = model.high(),
        label = escape_clean_html(model.label()),
    )
}

/// Renders a [`LinkButtonModel`]; emits `<a href>` only when validated and enabled.
#[must_use]
pub fn render_link_button_html(id: &str, model: &LinkButtonModel) -> String {
    let visited = if model.is_visited() { " [visited]" } else { "" };
    let safe_href = if model.is_valid() {
        model.href().and_then(srx_kit::validate_safe_href)
    } else {
        None
    };
    if !model.is_disabled()
        && let Some(href) = safe_href.as_deref()
    {
        return format!(
            "<a class=\"srx-widget srx-widget-link\" data-widget-id=\"{id}\" href=\"{href}\" \
rel=\"noopener noreferrer\">{tag} {label}{visited}</a>",
            id = escape_clean_html(id),
            href = escape_clean_html(href),
            tag = escape_clean_html(model.kind().tag()),
            label = escape_clean_html(model.label()),
        );
    }
    let reason = if safe_href.is_none() {
        " [invalid]"
    } else {
        " [disabled]"
    };
    format!(
        "<span class=\"srx-widget srx-widget-link srx-widget-muted\" data-widget-id=\"{id}\">\
{tag} {label}{visited}{reason}</span>",
        id = escape_clean_html(id),
        tag = escape_clean_html(model.kind().tag()),
        label = escape_clean_html(model.label()),
    )
}

/// Renders a bounded slice of [`JsonTreeInspectorModel`] nodes as zero-JS semantic HTML.
#[must_use]
pub fn render_json_tree_inspector_html(
    id: &str,
    model: &JsonTreeInspectorModel,
    max_rows: usize,
) -> String {
    let mut out = format!(
        "<section class=\"srx-widget srx-widget-json-tree\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<div class=\"srx-widget-muted\">{label} ({total} nodes)</div><ul class=\"srx-json-tree\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        total = model.nodes().len(),
    );
    let visible = model.visible_nodes(max_rows.clamp(1, MAX_JSON_ROWS));
    let indices = model.visible_indices();
    let start = model.scroll_row().min(indices.len());
    for (offset, node) in visible.into_iter().enumerate() {
        let active_attr = if indices.get(start + offset).copied() == Some(model.active_index()) {
            " data-active=\"true\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<li{active_attr}><code>{}</code></li>",
            escape_clean_html(&node.format_row())
        ));
    }
    out.push_str("</ul></section>");
    out
}

/// Renders a [`TransferListModel`] as zero-JS two-column semantic HTML.
#[must_use]
pub fn render_transfer_list_html(id: &str, model: &TransferListModel, max_rows: usize) -> String {
    let limit = max_rows.clamp(1, MAX_TRANSFER_ITEMS);
    let disabled_tag = if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    let mut out = format!(
        "<section class=\"srx-widget srx-widget-transfer\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<div class=\"srx-widget-muted\">{label} (avail={avail} sel={sel}){disabled_tag}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        avail = model.available().len(),
        sel = model.selected().len(),
    );
    for (side, side_name, heading, items) in [
        (
            TransferSide::Available,
            "available",
            "Available",
            model.available(),
        ),
        (
            TransferSide::Selected,
            "selected",
            "Selected",
            model.selected(),
        ),
    ] {
        let side_active = model.active_side() == side;
        let side_attr = if side_active {
            " data-active=\"true\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<div data-side=\"{side_name}\"{side_attr}><span>{heading} ({})</span><ul>",
            items.len()
        ));
        for (idx, item) in items.iter().take(limit).enumerate() {
            let row_attr = if side_active && idx == model.active_index() {
                " data-active=\"true\""
            } else {
                ""
            };
            out.push_str(&format!(
                "<li{row_attr}>{}</li>",
                escape_clean_html(&item.label)
            ));
        }
        out.push_str("</ul></div>");
    }
    out.push_str("</section>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{JsonTreeNode, JsonValueKind, LinkTargetKind, TransferItem};

    #[test]
    fn batch11_html_presenters_escape_xss_hide_secrets_and_emit_zero_js() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let chip = CopyableCodeChipModel::new(1, xss, "TOP-SECRET-VALUE").with_masked(true);
        let chip_html = render_copyable_code_chip_html(xss, &chip);
        assert!(!chip_html.contains("TOP-SECRET-VALUE"));
        assert!(chip_html.contains("********"));
        assert!(chip_html.contains("[MASKED]"));

        let slider = DualRangeSliderModel::new(2, xss, 0, 100, 10, 60, 5).with_unit(xss);
        let slider_html = render_dual_range_slider_html(xss, &slider);
        assert!(slider_html.contains("data-low=\"10\""));
        assert!(slider_html.contains("data-high=\"60\""));

        let valid_link = LinkButtonModel::new(
            3,
            xss,
            "https://docs.sharbh.dev/guide",
            LinkTargetKind::Docs,
        );
        let valid_html = render_link_button_html("valid-link", &valid_link);
        assert!(valid_html.contains("<a class=\"srx-widget srx-widget-link\""));
        assert!(valid_html.contains("rel=\"noopener noreferrer\""));

        let bad_link =
            LinkButtonModel::new(4, xss, "javascript:alert(1)", LinkTargetKind::External);
        let bad_html = render_link_button_html("bad-link", &bad_link);
        assert!(bad_html.contains("<span "));
        assert!(bad_html.contains("[invalid]"));
        assert!(!bad_html.contains("javascript:"));

        let tree = JsonTreeInspectorModel::new(
            5,
            xss,
            vec![
                JsonTreeNode::container(1, None, 0, xss, JsonValueKind::Object, true),
                JsonTreeNode::leaf(2, Some(0), 1, xss, JsonValueKind::String, xss),
            ],
        );
        let tree_html = render_json_tree_inspector_html(xss, &tree, 4);
        assert!(tree_html.contains("data-active=\"true\""));

        let xfer = TransferListModel::new(
            6,
            xss,
            vec![TransferItem::new(1, xss)],
            vec![TransferItem::new(2, xss)],
        );
        let xfer_html = render_transfer_list_html(xss, &xfer, 3);
        assert!(xfer_html.contains("data-side=\"available\" data-active=\"true\""));

        for html in [
            chip_html,
            slider_html,
            valid_html,
            bad_html,
            tree_html,
            xfer_html,
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(!html.contains("onclick=\"x\""));
        }
    }

    #[test]
    fn batch11_html_presenters_strip_ansi_bidi_validate_href_and_cap_rows() {
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}<script>alert(1)</script>";
        let bad_link =
            LinkButtonModel::new(10, hostile, "javascript:alert(1)", LinkTargetKind::External);
        let bad_html = render_link_button_html(hostile, &bad_link);
        assert!(bad_html.contains("<span "));
        assert!(bad_html.contains("[invalid]"));
        assert!(!bad_html.contains('\x1b'));
        assert!(!bad_html.contains('\u{202E}'));
        assert!(!bad_html.contains('\u{200B}'));
        assert!(!bad_html.contains("<script"));
        assert!(!bad_html.contains("javascript:"));

        let ok_link =
            LinkButtonModel::new(11, hostile, "https://docs.sharbh.dev", LinkTargetKind::Docs);
        let ok_html = render_link_button_html(hostile, &ok_link);
        assert!(ok_html.contains("<a class=\"srx-widget srx-widget-link\""));
        assert!(ok_html.contains("rel=\"noopener noreferrer\""));
        assert!(!ok_html.contains('\u{202E}'));

        let nodes: Vec<JsonTreeNode> = (0..150u64)
            .map(|i| JsonTreeNode::leaf(i + 1, None, 0, "k", JsonValueKind::String, "v"))
            .collect();
        let tree = JsonTreeInspectorModel::new(12, hostile, nodes);
        let tree_html = render_json_tree_inspector_html(hostile, &tree, 500);
        assert_eq!(tree_html.matches("<li").count(), MAX_JSON_ROWS);
        assert!(!tree_html.contains('\x1b'));

        let avail: Vec<TransferItem> = (0..64u64)
            .map(|i| TransferItem::new(i + 1, format!("cap-{i}")))
            .collect();
        let xfer = TransferListModel::new(13, hostile, avail, Vec::new());
        let xfer_html = render_transfer_list_html(hostile, &xfer, 500);
        assert!(xfer_html.matches("<li>").count() <= MAX_TRANSFER_ITEMS);
        let xfer_min = render_transfer_list_html(hostile, &xfer, 0);
        assert_eq!(xfer_min.matches("<li").count(), 1);
    }
}
