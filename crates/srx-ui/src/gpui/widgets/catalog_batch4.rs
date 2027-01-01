//! GPUI presenters for code-level Prangri M3B Batch 4 models (`38/43` catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    ActionListModel, AlertBannerModel, PaginationBarModel, PropertyInspectorModel, RadioGroupModel,
    RadioOrientation, RangeSliderModel, ToastSeverity, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_RADIO_OPTIONS: usize = 64;
const MAX_PROPERTY_ROWS: usize = 128;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a bounded single- or dual-thumb [`RangeSliderModel`] as a styled [`Div`].
pub fn render_range_slider_div(
    id: impl Into<String>,
    model: &RangeSliderModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("range-slider", &id);
    let ring = model.is_focused() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let start_pct = if model.is_range() {
        (f32::from(model.thumb_ratio_bps(model.low()).min(10_000)) / 10_000.0).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let end_pct =
        (f32::from(model.thumb_ratio_bps(model.high()).min(10_000)) / 10_000.0).clamp(0.0, 1.0);
    let width_pct = (end_pct - start_pct).clamp(0.0, 1.0);

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .min_h(px(min_target))
        .px(px(10.0))
        .py(px(6.0))
        .gap(px(5.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .justify_between()
                .w_full()
                .min_w_0()
                .gap(px(6.0))
                .text_xs()
                .child(div().text_color(fg).child(sanitize_ui_text(model.label())))
                .child(
                    div()
                        .text_color(if model.is_read_only() {
                            style.muted
                        } else {
                            style.accent
                        })
                        .child(sanitize_ui_text(&model.format_display())),
                ),
        )
        .child(
            div()
                .relative()
                .w_full()
                .h(px(6.0))
                .rounded(px(3.0))
                .bg(style.border)
                .overflow_hidden()
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .left(gpui::relative(start_pct.clamp(0.0, 1.0)))
                        .w(gpui::relative(width_pct))
                        .rounded(px(3.0))
                        .bg(if model.is_disabled() {
                            style.muted
                        } else {
                            style.accent
                        }),
                ),
        )
}

/// Renders a bounded [`RangeSliderModel`] element.
pub fn render_range_slider(
    id: &'static str,
    model: &RangeSliderModel,
    style: &ControlStyle,
) -> AnyElement {
    render_range_slider_div(id, model, style).into_any_element()
}

/// Renders a mutually exclusive [`RadioGroupModel`] as a styled [`Div`].
pub fn render_radio_group_div(
    id: impl Into<String>,
    model: &RadioGroupModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("radio-group", &id);
    let selected = model.selected_index();
    let active = model.active_index();
    let ring = model.is_focused() && show_ring(style);

    let mut items = div()
        .flex()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(6.0));
    items = match model.orientation() {
        RadioOrientation::Vertical => items.flex_col(),
        RadioOrientation::Horizontal => items.flex_row().flex_wrap(),
    };
    for (idx, opt) in model.options().iter().take(MAX_RADIO_OPTIONS).enumerate() {
        let is_selected = selected == Some(idx);
        let is_active = active == Some(idx);
        let border_c = if is_selected || (is_active && ring) {
            style.accent
        } else {
            style.border
        };
        let fg_c = if opt.disabled {
            style.muted
        } else if is_selected {
            style.accent
        } else {
            style.fg
        };
        items = items.child(
            div()
                .flex()
                .items_center()
                .min_w_0()
                .min_h(px(min_target.min(28.0)))
                .px(px(8.0))
                .py(px(3.0))
                .rounded(px((style.radius_px - 2.0).max(0.0)))
                .bg(style.bg)
                .border_1()
                .border_color(border_c)
                .text_xs()
                .text_color(fg_c)
                .child(sanitize_ui_text(&opt.format_marker(is_selected))),
        );
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(5.0))
        .child(
            div()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(items)
}

/// Renders a mutually exclusive [`RadioGroupModel`] element.
pub fn render_radio_group(
    id: &'static str,
    model: &RadioGroupModel,
    style: &ControlStyle,
) -> AnyElement {
    render_radio_group_div(id, model, style).into_any_element()
}

/// Renders a responsive [`PaginationBarModel`] as a styled [`Div`].
pub fn render_pagination_bar_div(
    id: impl Into<String>,
    model: &PaginationBarModel,
    max_chars: usize,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("pagination-bar", &id);
    let ring = model.is_focused() && show_ring(style);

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
        .min_h(px(min_target))
        .gap(px(8.0))
        .px(px(10.0))
        .py(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(
            div()
                .text_color(style.fg)
                .child(sanitize_ui_text(&model.format_bar(max_chars.min(256)))),
        )
}

/// Renders a responsive [`PaginationBarModel`] element.
pub fn render_pagination_bar(
    id: &'static str,
    model: &PaginationBarModel,
    max_chars: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_pagination_bar_div(id, model, max_chars, style).into_any_element()
}

/// Renders a filterable key/value [`PropertyInspectorModel`] as a styled [`Div`].
pub fn render_property_inspector_div(
    id: impl Into<String>,
    model: &PropertyInspectorModel,
    max_rows: usize,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("property-inspector", &id);
    let mut container = div()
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
        .border_color(style.border)
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .w_full()
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label()))
                .child(format!("{} rows", model.filtered_count())),
        );

    let limit = max_rows.min(MAX_PROPERTY_ROWS);
    for entry in model.visible_entries(limit) {
        let ro_tag = if entry.read_only { " [RO]" } else { "" };
        container = container.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .justify_between()
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .gap(px(6.0))
                .text_xs()
                .child(div().min_w_0().text_color(style.muted).child(format!(
                    "[{}] {}{}",
                    sanitize_ui_text(&entry.section),
                    sanitize_ui_text(&entry.key),
                    ro_tag
                )))
                .child(
                    div()
                        .min_w_0()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(&entry.value)),
                ),
        );
    }
    container
}

/// Renders a filterable [`PropertyInspectorModel`] element.
pub fn render_property_inspector(
    id: &'static str,
    model: &PropertyInspectorModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_property_inspector_div(id, model, max_rows, style).into_any_element()
}

/// Renders an inline [`AlertBannerModel`]; collapses to `0x0` when dismissed.
pub fn render_alert_banner_div(
    id: impl Into<String>,
    model: &AlertBannerModel,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("alert-banner", &id);
    if model.is_dismissed() {
        return div()
            .debug_selector(move || selector.clone())
            .w_0()
            .h_0()
            .overflow_hidden();
    }
    let border_c = match model.severity() {
        ToastSeverity::Fail => style.danger,
        ToastSeverity::Pass | ToastSeverity::Warn => style.accent,
        ToastSeverity::Info => style.border,
    };
    let fg_c = if model.severity() == ToastSeverity::Fail {
        style.danger
    } else {
        style.fg
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .px(px(10.0))
        .py(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(border_c)
        .text_xs()
        .text_color(fg_c)
        .child(sanitize_ui_text(&model.format_banner()))
}

/// Renders an inline [`AlertBannerModel`] element.
pub fn render_alert_banner(
    id: &'static str,
    model: &AlertBannerModel,
    style: &ControlStyle,
) -> AnyElement {
    render_alert_banner_div(id, model, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{PropertyEntry, RadioOption};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch4_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let slider = RangeSliderModel::range(1, dirty, 0, 100, 1, 20, 80).with_unit(dirty);
        let options = (0..100u64).map(|i| RadioOption::new(i, dirty)).collect();
        let radio =
            RadioGroupModel::new(2, dirty, options, RadioOrientation::Vertical).with_selected(0);
        let pager = PaginationBarModel::new(3, dirty, 2, 10);
        let entries = (0..200u64)
            .map(|i| PropertyEntry::new(i, dirty, dirty, dirty))
            .collect();
        let inspector = PropertyInspectorModel::new(4, dirty, entries);
        let banner =
            AlertBannerModel::new(5, ToastSeverity::Fail, dirty, dirty).with_action_label(dirty);
        let mut dismissed = banner.clone();
        dismissed.dismiss();

        let _ = render_range_slider_div(dirty, &slider, &style);
        let _ = render_radio_group_div(dirty, &radio, &style);
        let _ = render_pagination_bar_div(dirty, &pager, usize::MAX, &style);
        let _ = render_property_inspector_div(dirty, &inspector, usize::MAX, &style);
        let _ = render_alert_banner_div(dirty, &banner, &style);
        let _ = render_alert_banner_div(dirty, &dismissed, &style);
    }
}
