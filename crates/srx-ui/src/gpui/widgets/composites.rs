//! GPUI presenters for code-level Prangri M3B controls and composites (`K-INV-15a`).

use gpui::{
    AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div,
    prelude::FluentBuilder, px,
};
use srx_kit::{
    ActionListModel, MAX_VISUAL_INDENT, SelectModel, StatusToastBarModel, ThemePickerModel,
    ToastSeverity, ToggleModel, TreeViewModel, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_STATUS_SEGMENTS: usize = 32;
const MAX_VISIBLE_TOASTS: usize = 16;
const MAX_TREE_ROWS: usize = 256;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

fn severity_color(severity: ToastSeverity, style: &ControlStyle) -> gpui::Rgba {
    match severity {
        ToastSeverity::Fail => style.danger,
        ToastSeverity::Pass | ToastSeverity::Info => style.accent,
        ToastSeverity::Warn => style.fg,
    }
}

/// Renders a [`ToggleModel`] (`Checkbox` or `Switch`) as a composable [`Div`].
pub fn render_toggle_div(id: impl Into<String>, model: &ToggleModel, style: &ControlStyle) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else if model.is_invalid() {
        style.danger
    } else if model.is_checked() {
        style.accent
    } else {
        style.fg
    };
    let border = if ring {
        style.accent
    } else if model.is_invalid() {
        style.danger
    } else {
        style.border
    };
    let id = id.into();
    let selector = sanitized_selector("toggle", &id);
    let mut row = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .items_center()
        .min_h(px(min_target))
        .px(px(10.0))
        .gap(px(8.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .child(model.marker())
        .child(sanitize_ui_text(model.label()));

    if let Some(detail) = model.detail() {
        let detail = sanitize_ui_text(detail);
        if !detail.is_empty() {
            row = row.child(div().text_color(style.muted).child(detail));
        }
    }
    row
}

/// Renders a [`ToggleModel`] (`Checkbox` or `Switch`) with non-color ASCII marker.
pub fn render_toggle(id: &'static str, model: &ToggleModel, style: &ControlStyle) -> AnyElement {
    render_toggle_div(id, model, style).into_any_element()
}

/// Renders a [`SelectModel`] trigger and optional bounded popup list.
pub fn render_select(id: &'static str, model: &SelectModel, style: &ControlStyle) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let border = if ring { style.accent } else { style.border };
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let chevron = if model.is_open() { "[^]" } else { "[v]" };
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("select", id);
    let trigger_sel = format!("select-trigger:{clean_id}");
    let trigger = div()
        .debug_selector(move || trigger_sel.clone())
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .min_h(px(min_target))
        .px(px(10.0))
        .gap(px(8.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .child(format!(
            "{}: {}",
            sanitize_ui_text(model.label()),
            sanitize_ui_text(model.display_label())
        ))
        .child(chevron);

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .min_w_0()
        .gap(px(2.0))
        .child(trigger);

    if model.is_open() && !model.is_disabled() {
        let popup_sel = format!("select-popup:{clean_id}");
        let mut popup = div()
            .debug_selector(move || popup_sel.clone())
            .flex()
            .flex_col()
            .min_w_0()
            .rounded(px((style.radius_px - 2.0).max(0.0)))
            .bg(style.bg)
            .border_1()
            .border_color(style.border);

        for (idx, item) in model.options().iter().take(8).enumerate() {
            let is_sel = model.selected_index() == Some(idx);
            let is_focus = model.focused_index() == Some(idx);
            let mark = if item.disabled {
                "[-]"
            } else if is_sel {
                "[*]"
            } else if is_focus {
                "[>]"
            } else {
                "[ ]"
            };
            let item_fg = if item.disabled {
                style.muted
            } else if is_sel || is_focus {
                style.accent
            } else {
                style.fg
            };
            let opt_sel = format!("select-option:{clean_id}:{idx}");
            popup = popup.child(
                div()
                    .debug_selector(move || opt_sel.clone())
                    .flex()
                    .flex_row()
                    .items_center()
                    .min_h(px(min_target))
                    .px(px(10.0))
                    .gap(px(6.0))
                    .text_color(item_fg)
                    .child(format!("{mark} {}", sanitize_ui_text(&item.label))),
            );
        }
        root = root.child(popup);
    }

    root.into_any_element()
}

/// Renders a tickless [`StatusToastBarModel`] with persistent segments and active toasts.
pub fn render_status_toast_bar(
    id: &'static str,
    model: &StatusToastBarModel,
    now_ms: u64,
    safety_sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && show_ring(style);
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("status-toast-bar", id);
    let bar_sel = format!("status-bar:{clean_id}");

    let mut bar = div()
        .debug_selector(move || bar_sel.clone())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .min_h(px(min_target))
        .px(px(10.0))
        .py(px(4.0))
        .gap(px(10.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border });

    for seg in model.segments().iter().take(MAX_STATUS_SEGMENTS) {
        bar = bar.child(
            div()
                .text_color(severity_color(seg.severity, style))
                .child(format!(
                    "{} {}",
                    seg.severity.marker(),
                    sanitize_ui_text(&seg.label)
                )),
        );
    }

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .gap(px(4.0));

    if !safety_sealed {
        for toast in model
            .toasts()
            .iter()
            .rev()
            .filter(|t| !t.is_expired_at(now_ms))
            .take(MAX_VISIBLE_TOASTS)
        {
            let tid = toast.id;
            let toast_sel = format!("toast:{clean_id}:{tid}");
            root = root.child(
                div()
                    .debug_selector(move || toast_sel.clone())
                    .flex()
                    .flex_row()
                    .items_center()
                    .min_h(px(min_target))
                    .px(px(10.0))
                    .gap(px(8.0))
                    .rounded(px((style.radius_px - 2.0).max(0.0)))
                    .bg(style.bg)
                    .border_1()
                    .border_color(severity_color(toast.severity, style))
                    .text_color(severity_color(toast.severity, style))
                    .child(format!(
                        "{} {}",
                        toast.severity.marker(),
                        sanitize_ui_text(&toast.message)
                    )),
            );
        }
    }

    root.child(bar).into_any_element()
}

/// Renders a presets-only [`ThemePickerModel`] as a composable [`Div`].
pub fn render_theme_picker_div(
    id: &'static str,
    model: &ThemePickerModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && show_ring(style);
    let cvd_tag = if model.cvd_safe() {
        "[CVD:ON]"
    } else {
        "[CVD:OFF]"
    };
    let selector = sanitized_selector("theme-picker", id);

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .min_h(px(min_target))
        .px(px(10.0))
        .gap(px(8.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_color(style.fg)
        .child(format!(
            "{}: {} [{}]",
            sanitize_ui_text(model.label()),
            model.selected_theme().slug(),
            model.polarity().as_str()
        ))
        .child(
            div()
                .text_color(if model.cvd_safe() {
                    style.accent
                } else {
                    style.muted
                })
                .child(cvd_tag),
        )
}

/// Renders a presets-only [`ThemePickerModel`] over `ThemeId::ALL` and CVD-safe toggle state.
pub fn render_theme_picker(
    id: &'static str,
    model: &ThemePickerModel,
    style: &ControlStyle,
) -> AnyElement {
    render_theme_picker_div(id, model, style).into_any_element()
}

/// Renders a filtered, bounded-indent [`TreeViewModel`].
pub fn render_tree_view(
    id: &'static str,
    model: &TreeViewModel,
    style: &ControlStyle,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && show_ring(style);
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("tree-view", id);
    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .min_w_0()
        .gap(px(2.0))
        .bg(style.bg)
        .rounded(px(style.radius_px))
        .border_1()
        .border_color(if ring { style.accent } else { style.border });

    for idx in model
        .filtered_visible_indices()
        .into_iter()
        .take(MAX_TREE_ROWS)
    {
        let Some(node) = model.nodes().get(idx) else {
            continue;
        };
        let is_active = model.active_node() == Some(idx);
        let indent_px = f32::from(node.visual_indent().min(MAX_VISUAL_INDENT)) * 12.0;
        let marker = if node.is_branch {
            if node.expanded { "[-]" } else { "[+]" }
        } else {
            " * "
        };
        let fg = if node.disabled {
            style.muted
        } else if is_active {
            style.accent
        } else {
            style.fg
        };
        let node_id = node.id;
        let node_sel = format!("tree-node:{clean_id}:{node_id}");
        root = root.child(
            div()
                .debug_selector(move || node_sel.clone())
                .flex()
                .flex_row()
                .items_center()
                .min_h(px(min_target))
                .pl(px(10.0 + indent_px))
                .pr(px(10.0))
                .gap(px(6.0))
                .when(is_active && ring && !node.disabled, |el| {
                    el.border_1().border_color(style.accent)
                })
                .text_color(fg)
                .child(format!("{marker} {}", sanitize_ui_text(&node.label))),
        );
    }

    root.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{ActionItemModel, StatusSegment, ToastItem, TreeNodeModel};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn composites_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let toggle = ToggleModel::checkbox(1, dirty, true).with_detail(dirty);
        let opts = (0..20u64)
            .map(|i| ActionItemModel::new(i, dirty, dirty))
            .collect();
        let mut select = SelectModel::new(2, dirty, dirty, opts);
        let _ = select.open_popup(false);
        let segs = (0..40u64)
            .map(|i| StatusSegment::new(i, dirty, ToastSeverity::Info))
            .collect();
        let mut bar = StatusToastBarModel::new(3, dirty, segs);
        for i in 0..40u64 {
            bar.push_toast(ToastItem::new(i, dirty, ToastSeverity::Warn, 0, 10_000));
        }
        let picker = ThemePickerModel::new(4, dirty, ThemeId::SharbhDark, true);
        let mut nodes = vec![TreeNodeModel::branch(0, None, 0, dirty, true)];
        for i in 1..300u64 {
            nodes.push(TreeNodeModel::leaf(i, Some(0), 1, dirty));
        }
        let tree = TreeViewModel::new(5, dirty, nodes);

        let _ = render_toggle_div(dirty, &toggle, &style);
        let _ = render_select(dirty, &select, &style);
        let _ = render_status_toast_bar(dirty, &bar, 100, false, &style);
        let _ = render_status_toast_bar(dirty, &bar, 100, true, &style);
        let _ = render_theme_picker_div(dirty, &picker, &style);
        let _ = render_tree_view(dirty, &tree, &style);
    }
}
