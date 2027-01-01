//! GPUI presenters for code-level Prangri M3B Batch 3 models (`33/43` catalog parity).

use gpui::{
    AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div,
    prelude::FluentBuilder, px,
};
use srx_kit::{
    ActionListModel, ChipGroupModel, ContextMenuModel, LogStreamViewerModel, MenuItemKind,
    NumericStepperModel, ShortcutHelpSheetModel, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_CHIPS: usize = 64;
const MAX_CONTEXT_MENU_ITEMS: usize = 64;
const MAX_LOG_STREAM_ROWS: usize = 256;
const MAX_SHORTCUT_ROWS: usize = 128;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a bounded [`NumericStepperModel`] as a styled [`Div`].
pub fn render_numeric_stepper_div(
    id: impl Into<String>,
    model: &NumericStepperModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("numeric-stepper", &id);
    let ring = model.is_focused() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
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
        .min_h(px(min_target))
        .gap(px(8.0))
        .px(px(10.0))
        .py(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .text_xs()
                .text_color(fg)
                .child(sanitize_ui_text(model.label())),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .border_1()
                        .border_color(style.border)
                        .text_xs()
                        .text_color(fg)
                        .child("[-]"),
                )
                .child(
                    div()
                        .px(px(8.0))
                        .text_xs()
                        .text_color(if model.is_read_only() {
                            style.muted
                        } else {
                            fg
                        })
                        .child(sanitize_ui_text(&model.format_display())),
                )
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .border_1()
                        .border_color(style.border)
                        .text_xs()
                        .text_color(fg)
                        .child("[+]"),
                ),
        )
}

/// Renders a bounded [`NumericStepperModel`] element.
pub fn render_numeric_stepper(
    id: &'static str,
    model: &NumericStepperModel,
    style: &ControlStyle,
) -> AnyElement {
    render_numeric_stepper_div(id, model, style).into_any_element()
}

/// Renders a roving [`ChipGroupModel`] with wrapped chip markers as a styled [`Div`].
pub fn render_chip_group_div(
    id: impl Into<String>,
    model: &ChipGroupModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("chip-group", &id);
    let active = model.active_index();
    let ring = model.is_focused() && show_ring(style);

    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(6.0));
    for (idx, chip) in model.chips().iter().take(MAX_CHIPS).enumerate() {
        let is_active = active == Some(idx);
        let border_c = if chip.selected || (is_active && ring) {
            style.accent
        } else {
            style.border
        };
        let fg_c = if chip.disabled {
            style.muted
        } else if chip.selected {
            style.accent
        } else {
            style.fg
        };
        row = row.child(
            div()
                .flex()
                .items_center()
                .min_h(px(min_target.min(28.0)))
                .px(px(8.0))
                .py(px(3.0))
                .rounded(px((style.radius_px - 2.0).max(0.0)))
                .bg(style.bg)
                .border_1()
                .border_color(border_c)
                .text_xs()
                .text_color(fg_c)
                .child(sanitize_ui_text(&chip.format_marker())),
        );
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(6.0))
        .child(
            div()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(row)
}

/// Renders a roving [`ChipGroupModel`] element.
pub fn render_chip_group(
    id: &'static str,
    model: &ChipGroupModel,
    style: &ControlStyle,
) -> AnyElement {
    render_chip_group_div(id, model, style).into_any_element()
}

/// Renders a flat non-cascading Band-1 [`ContextMenuModel`]; collapses when closed or sealed.
pub fn render_context_menu_div(
    id: impl Into<String>,
    model: &ContextMenuModel,
    sealed: bool,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("context-menu", &id);
    if !model.is_open() || sealed {
        return div()
            .debug_selector(move || selector.clone())
            .w_0()
            .h_0()
            .overflow_hidden();
    }
    let active = model.active_index();
    let ring = model.is_focused() && show_ring(style);

    let mut container = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(6.0))
        .gap(px(3.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        );

    for (idx, item) in model
        .items()
        .iter()
        .take(MAX_CONTEXT_MENU_ITEMS)
        .enumerate()
    {
        if item.kind == MenuItemKind::Separator {
            container = container.child(div().w_full().h(px(1.0)).bg(style.border));
            continue;
        }
        let is_active = active == Some(idx);
        let fg = if item.disabled { style.muted } else { style.fg };
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .w_full()
            .min_w_0()
            .overflow_hidden()
            .gap(px(8.0))
            .px(px(8.0))
            .py(px(4.0))
            .rounded(px(4.0))
            .when(is_active, |el| el.border_1().border_color(style.accent))
            .child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(fg)
                    .child(sanitize_ui_text(&item.label)),
            );
        if let Some(shortcut) = &item.shortcut {
            row = row.child(
                div()
                    .text_xs()
                    .text_color(style.muted)
                    .child(sanitize_ui_text(shortcut)),
            );
        }
        container = container.child(row);
    }
    container
}

/// Renders a flat Band-1 [`ContextMenuModel`] element.
pub fn render_context_menu(
    id: &'static str,
    model: &ContextMenuModel,
    sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    render_context_menu_div(id, model, sealed, style).into_any_element()
}

/// Renders a ring-bounded [`LogStreamViewerModel`] as a styled [`Div`].
pub fn render_log_stream_viewer_div(
    id: impl Into<String>,
    model: &LogStreamViewerModel,
    max_rows: usize,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("log-stream-viewer", &id);
    let tail_tag = if model.follow_tail() {
        "[TAIL]"
    } else {
        "[PAUSED]"
    };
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
                .flex_wrap()
                .justify_between()
                .w_full()
                .min_w_0()
                .gap(px(6.0))
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label()))
                .child(format!(
                    "{} {} ({})",
                    model.min_level().marker(),
                    tail_tag,
                    model.filtered_count()
                )),
        );

    let limit = max_rows.min(MAX_LOG_STREAM_ROWS);
    for entry in model.visible_entries(limit) {
        container = container.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .gap(px(6.0))
                .text_xs()
                .child(div().text_color(style.accent).child(entry.level.marker()))
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(&entry.source)),
                )
                .child(
                    div()
                        .min_w_0()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(&entry.message)),
                ),
        );
    }
    container
}

/// Renders a ring-bounded [`LogStreamViewerModel`] element.
pub fn render_log_stream_viewer(
    id: &'static str,
    model: &LogStreamViewerModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_log_stream_viewer_div(id, model, max_rows, style).into_any_element()
}

/// Renders a filterable Band-1 [`ShortcutHelpSheetModel`]; collapses when closed or sealed.
pub fn render_shortcut_help_sheet_div(
    id: impl Into<String>,
    model: &ShortcutHelpSheetModel,
    max_rows: usize,
    sealed: bool,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("shortcut-help-sheet", &id);
    if !model.is_open() || sealed {
        return div()
            .debug_selector(move || selector.clone())
            .w_0()
            .h_0()
            .overflow_hidden();
    }
    let limit = max_rows.min(MAX_SHORTCUT_ROWS);
    let matches = model.filtered_indices();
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
                .child(sanitize_ui_text(model.title()))
                .child(format!("{} shown", matches.len().min(limit))),
        );

    for idx in matches.into_iter().take(limit) {
        if let Some(entry) = model.entries().get(idx) {
            container = container.child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .justify_between()
                    .w_full()
                    .min_w_0()
                    .overflow_hidden()
                    .gap(px(8.0))
                    .text_xs()
                    .child(div().min_w_0().text_color(style.fg).child(format!(
                        "[{}] {}",
                        sanitize_ui_text(&entry.category),
                        sanitize_ui_text(&entry.chord)
                    )))
                    .child(
                        div()
                            .min_w_0()
                            .text_color(style.muted)
                            .child(sanitize_ui_text(&entry.description)),
                    ),
            );
        }
    }
    container
}

/// Renders a filterable Band-1 [`ShortcutHelpSheetModel`] element.
pub fn render_shortcut_help_sheet(
    id: &'static str,
    model: &ShortcutHelpSheetModel,
    max_rows: usize,
    sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    render_shortcut_help_sheet_div(id, model, max_rows, sealed, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{ChipItem, LogEntry, LogLevel, MenuItem, ShortcutEntry};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch3_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let stepper = NumericStepperModel::new(1, dirty, 0, 100, 1, 10).with_unit(dirty);
        let chips = (0..100u64).map(|i| ChipItem::new(i, dirty)).collect();
        let chip_group = ChipGroupModel::new(2, dirty, chips, true);
        let mut items = Vec::new();
        for i in 0..100u64 {
            if i == 1 {
                items.push(MenuItem::separator(i));
            } else {
                items.push(MenuItem::action(i, dirty).with_shortcut(dirty));
            }
        }
        let menu = ContextMenuModel::new(3, dirty, items, 10, 20, true);
        let mut logs = LogStreamViewerModel::new(4, dirty);
        for i in 0..400u64 {
            logs.push_entry(LogEntry::new(i, i, LogLevel::Warn, dirty, dirty));
        }
        let shortcuts = (0..200u64)
            .map(|i| ShortcutEntry::new(i, dirty, dirty, dirty))
            .collect();
        let sheet = ShortcutHelpSheetModel::new(5, dirty, shortcuts, true);

        let _ = render_numeric_stepper_div(dirty, &stepper, &style);
        let _ = render_chip_group_div(dirty, &chip_group, &style);
        let _ = render_context_menu_div(dirty, &menu, false, &style);
        let _ = render_context_menu_div(dirty, &menu, true, &style);
        let _ = render_log_stream_viewer_div(dirty, &logs, usize::MAX, &style);
        let _ = render_shortcut_help_sheet_div(dirty, &sheet, usize::MAX, false, &style);
        let _ = render_shortcut_help_sheet_div(dirty, &sheet, usize::MAX, true, &style);
    }
}
