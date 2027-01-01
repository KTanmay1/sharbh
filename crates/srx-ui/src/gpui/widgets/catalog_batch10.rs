//! GPUI presenters for code-level Prangri M3B Batch 10 models (`68/68` catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    CollapsibleSectionModel, CommandBarModel, MeterGaugeModel, TagInputModel, TimelineFeedModel,
    should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_SECTION_LINES: usize = 128;
const MAX_TAGS: usize = 64;
const MAX_COMMAND_ITEMS: usize = 64;
const MAX_TIMELINE_EVENTS: usize = 128;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a [`CollapsibleSectionModel`] showing body lines only when expanded.
pub fn render_collapsible_section_div(
    id: impl Into<String>,
    model: &CollapsibleSectionModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("collapsible-section", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let marker = if model.is_expanded() { "[v]" } else { "[>]" };
    let dis = if model.is_disabled() { " [-]" } else { "" };
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };

    let mut root = div()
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
        .child(div().min_w_0().truncate().text_color(fg).child(format!(
            "{marker} {}{dis}",
            sanitize_ui_text(model.summary())
        )));

    if model.is_expanded() {
        for line in model.lines().iter().take(MAX_SECTION_LINES) {
            root = root.child(
                div()
                    .pl(px(10.0))
                    .min_w_0()
                    .truncate()
                    .text_color(style.muted)
                    .child(sanitize_ui_text(line)),
            );
        }
    }
    root
}

/// Renders a [`CollapsibleSectionModel`] element.
pub fn render_collapsible_section(
    id: &'static str,
    model: &CollapsibleSectionModel,
    style: &ControlStyle,
) -> AnyElement {
    render_collapsible_section_div(id, model, style).into_any_element()
}

/// Renders a [`MeterGaugeModel`] with non-color zone tag and proportional bar.
pub fn render_meter_gauge_div(
    id: impl Into<String>,
    model: &MeterGaugeModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("meter-gauge", &id.into());
    let pct = f32::from(model.ratio_bps().min(10_000)) / 10_000.0;
    let fill_w = (pct * 220.0).clamp(0.0, 220.0);
    let zone_tag = sanitize_ui_text(model.zone().tag());
    let unit = sanitize_ui_text(model.unit());
    let readout = if unit.is_empty() {
        format!("{zone_tag} {} / {}", model.value(), model.max())
    } else {
        format!("{zone_tag} {}{unit} / {}{unit}", model.value(), model.max())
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
        .border_color(style.border)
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
                .w(px(220.0))
                .max_w_full()
                .h(px(6.0))
                .rounded(px(3.0))
                .bg(style.border)
                .overflow_hidden()
                .child(
                    div()
                        .w(px(fill_w))
                        .h(px(6.0))
                        .rounded(px(3.0))
                        .bg(style.accent),
                ),
        )
}

/// Renders a [`MeterGaugeModel`] element.
pub fn render_meter_gauge(
    id: &'static str,
    model: &MeterGaugeModel,
    style: &ControlStyle,
) -> AnyElement {
    render_meter_gauge_div(id, model, style).into_any_element()
}

/// Renders a [`TagInputModel`] with tag chips and scrubbed live draft readout.
pub fn render_tag_input_div(
    id: impl Into<String>,
    model: &TagInputModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("tag-input", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let dis = if model.is_disabled() { " [-]" } else { "" };

    let mut chips = div().flex().flex_row().flex_wrap().gap(px(4.0)).min_w_0();
    for tag in model.tags().iter().take(MAX_TAGS) {
        chips = chips.child(
            div()
                .px(px(6.0))
                .py(px(1.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(style.border)
                .text_color(fg)
                .child(format!("[{}]", sanitize_ui_text(tag))),
        );
    }
    if !model.draft().is_empty() || (model.is_focused() && !model.is_disabled()) {
        let cursor = if model.is_focused() && !model.is_disabled() {
            "_"
        } else {
            ""
        };
        chips = chips.child(
            div()
                .text_color(style.muted)
                .child(format!("{}{cursor}", sanitize_ui_text(model.draft()))),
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
        .child(div().text_color(fg).child(format!(
            "{} ({}){dis}",
            sanitize_ui_text(model.label()),
            model.tags().len()
        )))
        .child(chips)
}

/// Renders a [`TagInputModel`] element.
pub fn render_tag_input(
    id: &'static str,
    model: &TagInputModel,
    style: &ControlStyle,
) -> AnyElement {
    render_tag_input_div(id, model, style).into_any_element()
}

/// Renders a [`CommandBarModel`] with bounded item chips and `(+N)` overflow indicator.
pub fn render_command_bar_div(
    id: impl Into<String>,
    model: &CommandBarModel,
    max_visible: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("command-bar", &id.into());
    let limit = max_visible.clamp(1, MAX_COMMAND_ITEMS);
    let overflow = model.items().len().saturating_sub(limit);
    let ring = model.is_focused() && show_ring(style);

    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(4.0))
        .min_w_0();

    for (idx, item) in model.items().iter().take(limit).enumerate() {
        let focused = model.is_item_focused(idx);
        let color = if !item.is_focusable() {
            style.muted
        } else {
            style.fg
        };
        row = row.child(
            div()
                .px(px(5.0))
                .py(px(1.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if focused { style.accent } else { style.border })
                .text_color(color)
                .child(sanitize_ui_text(&item.format_chip())),
        );
    }

    if overflow > 0 {
        row = row.child(
            div()
                .text_color(style.muted)
                .child(format!("(+{overflow})")),
        );
    }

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
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(row)
}

/// Renders a [`CommandBarModel`] element.
pub fn render_command_bar(
    id: &'static str,
    model: &CommandBarModel,
    max_visible: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_command_bar_div(id, model, max_visible, style).into_any_element()
}

/// Renders a [`TimelineFeedModel`] with bounded visible chronological rows.
pub fn render_timeline_feed_div(
    id: impl Into<String>,
    model: &TimelineFeedModel,
    visible_rows: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("timeline-feed", &id.into());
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
                        .child(format!("{} events", model.events().len())),
                ),
        );

    for ev in model.visible_events(visible_rows.clamp(1, MAX_TIMELINE_EVENTS)) {
        root = root.child(
            div()
                .min_w_0()
                .truncate()
                .text_color(style.muted)
                .child(sanitize_ui_text(&ev.format_row())),
        );
    }
    root
}

/// Renders a [`TimelineFeedModel`] element.
pub fn render_timeline_feed(
    id: &'static str,
    model: &TimelineFeedModel,
    visible_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_timeline_feed_div(id, model, visible_rows, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{CommandBarItem, TimelineEvent, ToastSeverity};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch10_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let section = CollapsibleSectionModel::new(
            1,
            dirty,
            (0..200).map(|_| dirty.to_owned()).collect(),
            true,
        );
        let gauge = MeterGaugeModel::new(2, dirty, 0, 100, 150);
        let tags = TagInputModel::new(3, dirty, (0..100).map(|_| dirty.to_owned()).collect());
        let cmd_bar = CommandBarModel::new(
            4,
            dirty,
            (0..100)
                .map(|i| CommandBarItem::button(i, dirty).with_shortcut(dirty))
                .collect(),
        );
        let timeline = TimelineFeedModel::new(
            5,
            dirty,
            (0..200)
                .map(|i| TimelineEvent::new(i, ToastSeverity::Info, dirty, dirty, dirty))
                .collect(),
        );

        let _ = render_collapsible_section_div(dirty, &section, &style);
        let _ = render_meter_gauge_div(dirty, &gauge, &style);
        let _ = render_tag_input_div(dirty, &tags, &style);
        let _ = render_command_bar_div(dirty, &cmd_bar, usize::MAX, &style);
        let _ = render_timeline_feed_div(dirty, &timeline, usize::MAX, &style);
    }
}
