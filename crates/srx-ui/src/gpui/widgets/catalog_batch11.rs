//! GPUI presenters for code-level Prangri M3B Batch 11 models (`73/73` catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    CopyableCodeChipModel, DualRangeSliderModel, JsonTreeInspectorModel, LinkButtonModel,
    TransferListModel, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_JSON_ROWS: usize = 256;
const MAX_TRANSFER_ITEMS: usize = 128;

fn safe_link_status(model: &LinkButtonModel) -> String {
    if !model.is_valid() {
        return "[BLOCKED]".to_owned();
    }
    let Some(safe_href) = model.href().and_then(srx_kit::validate_safe_href) else {
        return "[BLOCKED]".to_owned();
    };
    if model.is_disabled() {
        "[-]".to_owned()
    } else if model.is_visited() {
        "[VISITED]".to_owned()
    } else {
        sanitize_ui_text(&safe_href)
    }
}

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a [`CopyableCodeChipModel`] with masked/revealed display and copy status tag.
pub fn render_copyable_code_chip_div(
    id: impl Into<String>,
    model: &CopyableCodeChipModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("copyable-code-chip", &id.into());
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let status = if model.is_disabled() {
        " [-]"
    } else if model.is_copied() {
        " [COPIED]"
    } else {
        ""
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .text_color(fg)
                .child(format!("{}{status}", sanitize_ui_text(model.label()))),
        )
        .child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(style.border)
                .text_color(style.muted)
                .child(sanitize_ui_text(&model.display_value())),
        )
}

/// Renders a [`CopyableCodeChipModel`] element.
pub fn render_copyable_code_chip(
    id: &'static str,
    model: &CopyableCodeChipModel,
    style: &ControlStyle,
) -> AnyElement {
    render_copyable_code_chip_div(id, model, style).into_any_element()
}

/// Renders a [`DualRangeSliderModel`] showing normalized interval track and bounds.
pub fn render_dual_range_slider_div(
    id: impl Into<String>,
    model: &DualRangeSliderModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("dual-range-slider", &id.into());
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let track_w = 220.0_f32;
    let lo_px = (f32::from(model.low_ratio_bps().min(10_000)) / 10_000.0) * track_w;
    let hi_px = (f32::from(model.high_ratio_bps().min(10_000)) / 10_000.0) * track_w;
    let span_w = (hi_px - lo_px).clamp(4.0, (track_w - lo_px).max(4.0));
    let unit = sanitize_ui_text(model.unit());
    let readout = if unit.is_empty() {
        format!("{} .. {}", model.low(), model.high())
    } else {
        format!("{}{unit} .. {}{unit}", model.low(), model.high())
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(div().text_color(style.muted).child(readout)),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .w(px(track_w))
                .max_w_full()
                .h(px(6.0))
                .rounded(px(3.0))
                .bg(style.border)
                .overflow_hidden()
                .child(div().w(px(lo_px)).h(px(6.0)))
                .child(
                    div()
                        .w(px(span_w))
                        .h(px(6.0))
                        .rounded(px(3.0))
                        .bg(style.accent),
                ),
        )
}

/// Renders a [`DualRangeSliderModel`] element.
pub fn render_dual_range_slider(
    id: &'static str,
    model: &DualRangeSliderModel,
    style: &ControlStyle,
) -> AnyElement {
    render_dual_range_slider_div(id, model, style).into_any_element()
}

/// Renders a [`LinkButtonModel`] showing safe target tag and fail-closed state.
pub fn render_link_button_div(
    id: impl Into<String>,
    model: &LinkButtonModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("link-button", &id.into());
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.accent
    };
    let status = safe_link_status(model);

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(div().text_color(fg).child(format!(
            "{} {}",
            sanitize_ui_text(model.kind().tag()),
            sanitize_ui_text(model.label()),
        )))
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_color(style.muted)
                .child(status),
        )
}

/// Renders a [`LinkButtonModel`] element.
pub fn render_link_button(
    id: &'static str,
    model: &LinkButtonModel,
    style: &ControlStyle,
) -> AnyElement {
    render_link_button_div(id, model, style).into_any_element()
}

/// Renders a cycle-safe [`JsonTreeInspectorModel`] with bounded visible rows.
pub fn render_json_tree_inspector_div(
    id: impl Into<String>,
    model: &JsonTreeInspectorModel,
    visible_rows: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("json-tree-inspector", &id.into());
    let ring = model.is_focused() && show_ring(style);

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(3.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(
                    div()
                        .text_color(style.muted)
                        .child(format!("{} nodes", model.nodes().len())),
                ),
        );

    for node in model.visible_nodes(visible_rows.clamp(1, MAX_JSON_ROWS)) {
        root = root.child(
            div()
                .min_w_0()
                .truncate()
                .text_color(style.muted)
                .child(sanitize_ui_text(&node.format_row())),
        );
    }
    root
}

/// Renders a [`JsonTreeInspectorModel`] element.
pub fn render_json_tree_inspector(
    id: &'static str,
    model: &JsonTreeInspectorModel,
    visible_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_json_tree_inspector_div(id, model, visible_rows, style).into_any_element()
}

/// Renders a two-column [`TransferListModel`] shuttle with bounded visible items.
pub fn render_transfer_list_div(
    id: impl Into<String>,
    model: &TransferListModel,
    max_visible: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("transfer-list", &id.into());
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let limit = max_visible.clamp(1, MAX_TRANSFER_ITEMS);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let dis = if model.is_disabled() { " [-]" } else { "" };

    let mut avail_col = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .gap(px(2.0))
        .child(
            div()
                .text_color(style.muted)
                .child(format!("Available ({})", model.available().len())),
        );
    for item in model.available().iter().take(limit) {
        avail_col = avail_col.child(
            div()
                .min_w_0()
                .truncate()
                .text_color(fg)
                .child(format!("[ ] {}", sanitize_ui_text(&item.label))),
        );
    }

    let mut sel_col = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .gap(px(2.0))
        .child(
            div()
                .text_color(style.muted)
                .child(format!("Selected ({})", model.selected().len())),
        );
    for item in model.selected().iter().take(limit) {
        sel_col = sel_col.child(
            div()
                .min_w_0()
                .truncate()
                .text_color(fg)
                .child(format!("[x] {}", sanitize_ui_text(&item.label))),
        );
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .text_color(fg)
                .child(format!("{}{dis}", sanitize_ui_text(model.label()))),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(8.0))
                .min_w_0()
                .child(avail_col)
                .child(sel_col),
        )
}

/// Renders a [`TransferListModel`] element.
pub fn render_transfer_list(
    id: &'static str,
    model: &TransferListModel,
    max_visible: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_transfer_list_div(id, model, max_visible, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{JsonTreeNode, JsonValueKind, LinkTargetKind, TransferItem};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch11_blocks_unsafe_hrefs_and_sanitizes_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let js_link =
            LinkButtonModel::new(1, dirty, "javascript:alert(1)", LinkTargetKind::External);
        assert_eq!(safe_link_status(&js_link), "[BLOCKED]");
        let data_link =
            LinkButtonModel::new(2, dirty, "data:text/html,x", LinkTargetKind::External);
        assert_eq!(safe_link_status(&data_link), "[BLOCKED]");
        let ok_link =
            LinkButtonModel::new(3, dirty, "https://docs.sharbh.dev", LinkTargetKind::Docs);
        assert_eq!(safe_link_status(&ok_link), "https://docs.sharbh.dev");

        let style = test_style();
        let chip = CopyableCodeChipModel::new(4, dirty, dirty);
        let slider = DualRangeSliderModel::new(5, dirty, 0, 100, 10, 80, 5);
        let json = JsonTreeInspectorModel::new(
            6,
            dirty,
            (0..300)
                .map(|i| JsonTreeNode::leaf(i, None, 0, dirty, JsonValueKind::String, dirty))
                .collect(),
        );
        let transfer = TransferListModel::new(
            7,
            dirty,
            (0..100).map(|i| TransferItem::new(i, dirty)).collect(),
            (0..100)
                .map(|i| TransferItem::new(i + 200, dirty))
                .collect(),
        );

        let _ = render_copyable_code_chip_div(dirty, &chip, &style);
        let _ = render_dual_range_slider_div(dirty, &slider, &style);
        let _ = render_link_button_div(dirty, &js_link, &style);
        let _ = render_link_button_div(dirty, &ok_link, &style);
        let _ = render_json_tree_inspector_div(dirty, &json, usize::MAX, &style);
        let _ = render_transfer_list_div(dirty, &transfer, usize::MAX, &style);
    }
}
