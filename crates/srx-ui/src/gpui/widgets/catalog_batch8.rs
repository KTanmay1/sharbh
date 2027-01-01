//! GPUI presenters for code-level Prangri M3B Batch 8 models (`58`-widget catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    HotkeyRecorderModel, MetricBarChartModel, NotificationCenterModel, RatingControlModel,
    TimeInputModel, ToastSeverity, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_CHART_BARS: usize = 64;
const MAX_NOTIFICATION_ROWS: usize = 128;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a [`HotkeyRecorderModel`] with state tag and chord badge.
pub fn render_hotkey_recorder_div(
    id: impl Into<String>,
    model: &HotkeyRecorderModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("hotkey-recorder", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let state_tag = if model.is_recording() {
        " [REC]"
    } else if model.is_disabled() {
        " [-]"
    } else {
        ""
    };
    let border_c = if model.is_recording() || ring {
        style.accent
    } else {
        style.border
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
        .border_color(border_c)
        .text_xs()
        .child(
            div()
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(format!("{}{}", sanitize_ui_text(model.label()), state_tag)),
        )
        .child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if model.is_recording() {
                    style.accent
                } else {
                    style.border
                })
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(sanitize_ui_text(&model.display_chord())),
        )
}

/// Renders a [`HotkeyRecorderModel`] element.
pub fn render_hotkey_recorder(
    id: &'static str,
    model: &HotkeyRecorderModel,
    style: &ControlStyle,
) -> AnyElement {
    render_hotkey_recorder_div(id, model, style).into_any_element()
}

/// Renders a [`RatingControlModel`] with non-color ASCII star cells.
pub fn render_rating_control_div(
    id: impl Into<String>,
    model: &RatingControlModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("rating-control", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let tag = if model.is_disabled() {
        " [-]"
    } else if model.is_read_only() {
        " [RO]"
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
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(format!("{}{}", sanitize_ui_text(model.label()), tag)),
        )
        .child(
            div()
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.accent
                })
                .child(sanitize_ui_text(&model.format_stars())),
        )
}

/// Renders a [`RatingControlModel`] element.
pub fn render_rating_control(
    id: &'static str,
    model: &RatingControlModel,
    style: &ControlStyle,
) -> AnyElement {
    render_rating_control_div(id, model, style).into_any_element()
}

/// Renders a segmented [`TimeInputModel`] with active segment badge and formatted time.
pub fn render_time_input_div(
    id: impl Into<String>,
    model: &TimeInputModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("time-input", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let tag = if model.is_disabled() { " [-]" } else { "" };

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
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(format!(
                    "{} {}{}",
                    sanitize_ui_text(model.label()),
                    sanitize_ui_text(model.active_segment().tag()),
                    tag
                )),
        )
        .child(
            div()
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(sanitize_ui_text(&model.format_display())),
        )
}

/// Renders a [`TimeInputModel`] element.
pub fn render_time_input(
    id: &'static str,
    model: &TimeInputModel,
    style: &ControlStyle,
) -> AnyElement {
    render_time_input_div(id, model, style).into_any_element()
}

/// Renders an overflow-safe horizontal [`MetricBarChartModel`].
pub fn render_metric_bar_chart_div(
    id: impl Into<String>,
    model: &MetricBarChartModel,
    max_bars: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("metric-bar-chart", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let unit = sanitize_ui_text(model.unit());

    let mut rows = div().flex().flex_col().w_full().min_w_0().gap(px(4.0));
    for (idx, bar) in model
        .bars()
        .iter()
        .take(max_bars.min(MAX_CHART_BARS))
        .enumerate()
    {
        let ratio_bp = model.bar_ratio_bps(bar.value).min(10_000);
        let fill_grow = f32::from(ratio_bp.max(1));
        let rest_grow = f32::from(10_000u16.saturating_sub(ratio_bp).max(1));
        let bar_color = match bar.severity {
            ToastSeverity::Fail => style.danger,
            ToastSeverity::Pass | ToastSeverity::Warn => style.accent,
            ToastSeverity::Info => style.muted,
        };
        let active = idx == model.active_index() && model.is_focused();
        rows = rows.child(
            div()
                .flex()
                .flex_col()
                .w_full()
                .min_w_0()
                .gap(px(2.0))
                .text_xs()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .justify_between()
                        .w_full()
                        .min_w_0()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_color(if active { style.fg } else { style.muted })
                                .child(format!(
                                    "{} {}",
                                    sanitize_ui_text(bar.severity_marker()),
                                    sanitize_ui_text(&bar.label)
                                )),
                        )
                        .child(
                            div()
                                .text_color(style.fg)
                                .child(format!("{}{unit}", bar.value)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .w_full()
                        .min_w_0()
                        .h(px(6.0))
                        .rounded(px(2.0))
                        .overflow_hidden()
                        .bg(style.border)
                        .child(div().h(px(6.0)).flex_grow(fill_grow).bg(bar_color))
                        .child(div().h(px(6.0)).flex_grow(rest_grow)),
                ),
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
        .gap(px(5.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .w_full()
                .min_w_0()
                .text_xs()
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(div().text_color(style.muted).child(if unit.is_empty() {
                    format!("max {}", model.effective_max_value())
                } else {
                    format!("max {}{unit}", model.effective_max_value())
                })),
        )
        .child(rows)
}

/// Renders a [`MetricBarChartModel`] element.
pub fn render_metric_bar_chart(
    id: &'static str,
    model: &MetricBarChartModel,
    max_bars: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_metric_bar_chart_div(id, model, max_bars, style).into_any_element()
}

/// Renders a [`NotificationCenterModel`] with unread badge and filter indicator.
pub fn render_notification_center_div(
    id: impl Into<String>,
    model: &NotificationCenterModel,
    max_rows: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("notification-center", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let filter_tag = if model.unread_only() {
        "[Unread]"
    } else {
        "[All]"
    };

    let mut rows = div().flex().flex_col().w_full().min_w_0().gap(px(3.0));
    for (idx, entry) in model
        .visible_entries(max_rows.min(MAX_NOTIFICATION_ROWS))
        .into_iter()
        .enumerate()
    {
        let active = idx == model.active_index() && model.is_focused();
        let row_color = match entry.severity {
            ToastSeverity::Fail => style.danger,
            ToastSeverity::Pass | ToastSeverity::Warn => style.fg,
            ToastSeverity::Info => {
                if entry.read {
                    style.muted
                } else {
                    style.fg
                }
            }
        };
        rows = rows.child(
            div()
                .min_w_0()
                .px(px(4.0))
                .py(px(2.0))
                .rounded(px(2.0))
                .border_1()
                .border_color(if active { style.accent } else { style.bg })
                .text_xs()
                .text_color(row_color)
                .child(sanitize_ui_text(&entry.format_row())),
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
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(
                    div()
                        .text_color(if model.unread_count() > 0 {
                            style.accent
                        } else {
                            style.muted
                        })
                        .child(format!("{} unread · {filter_tag}", model.unread_count())),
                ),
        )
        .child(rows)
}

/// Renders a [`NotificationCenterModel`] element.
pub fn render_notification_center(
    id: &'static str,
    model: &NotificationCenterModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_notification_center_div(id, model, max_rows, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{ChartBar, KeyBinding, NotificationEntry, TimeValue};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch8_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let hk = HotkeyRecorderModel::new(
            1,
            dirty,
            Some(KeyBinding::new(true, false, false, false, dirty)),
        );
        let rating = RatingControlModel::new(2, dirty, 5, 3);
        let time = TimeInputModel::new(3, dirty, TimeValue::new(8, 0, 0));
        let chart = MetricBarChartModel::new(
            4,
            dirty,
            (0..100u64)
                .map(|i| ChartBar::new(i + 1, dirty, i + 1, ToastSeverity::Info))
                .collect(),
        )
        .with_unit(dirty);
        let mut inbox = NotificationCenterModel::new(5, dirty);
        for i in 0..200u64 {
            inbox.push(NotificationEntry::new(
                i + 1,
                ToastSeverity::Warn,
                dirty,
                dirty,
                i,
            ));
        }

        let _ = render_hotkey_recorder_div(dirty, &hk, &style);
        let _ = render_rating_control_div(dirty, &rating, &style);
        let _ = render_time_input_div(dirty, &time, &style);
        let _ = render_metric_bar_chart_div(dirty, &chart, usize::MAX, &style);
        let _ = render_notification_center_div(dirty, &inbox, usize::MAX, &style);
    }
}
