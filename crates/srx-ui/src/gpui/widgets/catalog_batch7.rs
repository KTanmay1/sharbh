//! GPUI presenters for code-level Prangri M3B Batch 7 models (`53`-widget catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px, rgb};
use srx_kit::{
    CalendarDate, CalendarGridModel, ColorSwatchPickerModel, DrawerEdge, DrawerSheetModel,
    KanbanBoardModel, TerminalPaneModel, days_in_month, should_show_focus_ring, weekday_sun0,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_SWATCHES: usize = 64;
const MAX_DRAWER_ROWS: usize = 128;
const MAX_KANBAN_COLUMNS: usize = 16;
const MAX_KANBAN_CARDS_PER_COL: usize = 64;
const MAX_TERMINAL_ROWS: usize = 256;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a CVD-safe [`ColorSwatchPickerModel`] with RGB chips and `#RRGGBB` markers.
pub fn render_color_swatch_picker_div(
    id: impl Into<String>,
    model: &ColorSwatchPickerModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("color-swatch", &id.into());
    let ring = model.is_focused() && show_ring(style);

    let mut grid = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .w_full()
        .min_w_0()
        .gap(px(5.0))
        .text_xs();
    for (idx, sw) in model.swatches().iter().take(MAX_SWATCHES).enumerate() {
        let selected = model.selected_index() == Some(idx);
        let active = model.active_index() == idx && model.is_focused();
        grid = grid.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(4.0))
                .px(px(6.0))
                .py(px(3.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if selected || active {
                    style.accent
                } else {
                    style.border
                })
                .child(
                    div()
                        .w(px(10.0))
                        .h(px(10.0))
                        .rounded(px(2.0))
                        .border_1()
                        .border_color(style.border)
                        .bg(rgb(sw.argb & 0x00FF_FFFF)),
                )
                .child(
                    div()
                        .text_color(if sw.disabled {
                            style.muted
                        } else if selected {
                            style.fg
                        } else {
                            style.muted
                        })
                        .child(sanitize_ui_text(&sw.format_marker(selected))),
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
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(grid)
}

/// Renders a [`ColorSwatchPickerModel`] element.
pub fn render_color_swatch_picker(
    id: &'static str,
    model: &ColorSwatchPickerModel,
    style: &ControlStyle,
) -> AnyElement {
    render_color_swatch_picker_div(id, model, style).into_any_element()
}

/// Renders a 7-column Gregorian [`CalendarGridModel`] month view.
pub fn render_calendar_grid_div(
    id: impl Into<String>,
    model: &CalendarGridModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("calendar-grid", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let year = model.view_year();
    let month = model.view_month();
    let lead = usize::from(weekday_sun0(year, month, 1));
    let dim = usize::from(days_in_month(year, month));

    let mut header = div()
        .flex()
        .flex_row()
        .w_full()
        .min_w_0()
        .gap(px(2.0))
        .text_xs();
    for wd in ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"] {
        header = header.child(
            div()
                .flex_grow(1.0)
                .min_w(px(20.0))
                .text_color(style.muted)
                .child(wd),
        );
    }

    let total_cells = (lead + dim).div_ceil(7) * 7;
    let mut rows = div().flex().flex_col().w_full().min_w_0().gap(px(2.0));
    for week in 0..(total_cells / 7) {
        let mut row = div()
            .flex()
            .flex_row()
            .w_full()
            .min_w_0()
            .gap(px(2.0))
            .text_xs();
        for col in 0..7 {
            let slot = week * 7 + col;
            if slot < lead || slot >= lead + dim {
                row = row.child(div().flex_grow(1.0).min_w(px(20.0)).child(" "));
            } else {
                let day = (slot - lead + 1) as u8;
                let date = CalendarDate::new(year, month, day);
                let is_sel = model.selected() == date;
                let is_foc = model.focused_date() == date;
                let in_range = model.is_in_range(date);
                let txt = if is_sel {
                    format!("[*{day:02}*]")
                } else if is_foc {
                    format!("[{day:02}]")
                } else {
                    format!("{day:02}")
                };
                row = row.child(
                    div()
                        .flex_grow(1.0)
                        .min_w(px(20.0))
                        .text_color(if !in_range || model.is_disabled() {
                            style.muted
                        } else if is_sel {
                            style.accent
                        } else if is_foc {
                            style.fg
                        } else {
                            style.muted
                        })
                        .child(txt),
                );
            }
        }
        rows = rows.child(row);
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
                .child(div().text_color(style.fg).child(format!(
                    "{year:04}-{month:02} · {}",
                    model.selected().format_iso()
                ))),
        )
        .child(header)
        .child(rows)
}

/// Renders a [`CalendarGridModel`] element.
pub fn render_calendar_grid(
    id: &'static str,
    model: &CalendarGridModel,
    style: &ControlStyle,
) -> AnyElement {
    render_calendar_grid_div(id, model, style).into_any_element()
}

/// Renders an edge-docked [`DrawerSheetModel`], suppressed when closed or Band-2 sealed.
pub fn render_drawer_sheet_div(
    id: impl Into<String>,
    model: &DrawerSheetModel,
    max_rows: usize,
    sealed: bool,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("drawer-sheet", &id.into());
    if !model.is_open() || sealed {
        return div().debug_selector(move || selector.clone());
    }
    let ring = model.is_focused() && show_ring(style);
    let edge_tag = match model.edge() {
        DrawerEdge::Left => "[Left]",
        DrawerEdge::Right => "[Right]",
        DrawerEdge::Bottom => "[Bottom]",
    };

    let mut body = div().flex().flex_col().w_full().min_w_0().gap(px(2.0));
    for line in model.visible_lines(max_rows.min(MAX_DRAWER_ROWS)) {
        body = body.child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.fg)
                .child(sanitize_ui_text(line)),
        );
    }

    let mut root = div()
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
                .flex_wrap()
                .justify_between()
                .w_full()
                .min_w_0()
                .gap(px(6.0))
                .text_xs()
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(model.title())),
                )
                .child(div().text_color(style.muted).child(edge_tag)),
        )
        .child(body);

    if let Some(action) = model.action_label() {
        root = root.child(
            div()
                .flex()
                .flex_row()
                .w_full()
                .min_w_0()
                .pt(px(2.0))
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px((style.radius_px - 3.0).max(0.0)))
                        .border_1()
                        .border_color(style.accent)
                        .text_xs()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(action)),
                ),
        );
    }
    root
}

/// Renders a [`DrawerSheetModel`] element.
pub fn render_drawer_sheet(
    id: &'static str,
    model: &DrawerSheetModel,
    max_rows: usize,
    sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    render_drawer_sheet_div(id, model, max_rows, sealed, style).into_any_element()
}

/// Renders a multi-column [`KanbanBoardModel`] with non-color priority tags.
pub fn render_kanban_board_div(
    id: impl Into<String>,
    model: &KanbanBoardModel,
    max_cards_per_col: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("kanban-board", &id.into());
    let ring = model.is_focused() && show_ring(style);

    let mut cols = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .w_full()
        .min_w_0()
        .gap(px(6.0));
    let card_limit = max_cards_per_col.min(MAX_KANBAN_CARDS_PER_COL);
    for (col_idx, col) in model.columns().iter().take(MAX_KANBAN_COLUMNS).enumerate() {
        let mut col_el = div()
            .flex()
            .flex_col()
            .flex_grow(1.0)
            .min_w(px(120.0))
            .p(px(6.0))
            .gap(px(3.0))
            .rounded(px(3.0))
            .border_1()
            .border_color(if col_idx == model.active_column() && model.is_focused() {
                style.accent
            } else {
                style.border
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .w_full()
                    .min_w_0()
                    .text_xs()
                    .text_color(style.muted)
                    .child(sanitize_ui_text(&col.title))
                    .child(format!("{}", col.cards.len())),
            );
        for (card_idx, card) in col.cards.iter().take(card_limit).enumerate() {
            let active = col_idx == model.active_column() && card_idx == model.active_card();
            col_el = col_el.child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(if card.disabled {
                        style.muted
                    } else if active {
                        style.fg
                    } else {
                        style.muted
                    })
                    .child(sanitize_ui_text(&card.format_row(active))),
            );
        }
        cols = cols.child(col_el);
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
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(cols)
}

/// Renders a [`KanbanBoardModel`] element.
pub fn render_kanban_board(
    id: &'static str,
    model: &KanbanBoardModel,
    max_cards_per_col: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_kanban_board_div(id, model, max_cards_per_col, style).into_any_element()
}

/// Renders a virtualized [`TerminalPaneModel`] with `[TAIL]`/`[HOLD]` status badge.
pub fn render_terminal_pane_div(
    id: impl Into<String>,
    model: &TerminalPaneModel,
    max_rows: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("terminal-pane", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let tail_tag = if model.follow_tail() {
        "[TAIL]"
    } else {
        "[HOLD]"
    };

    let mut body = div().flex().flex_col().w_full().min_w_0().gap(px(2.0));
    for line in model.visible_lines(max_rows.min(MAX_TERMINAL_ROWS)) {
        body = body.child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.fg)
                .child(sanitize_ui_text(&line.format_row())),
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
                .justify_between()
                .w_full()
                .min_w_0()
                .text_xs()
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(
                    div()
                        .text_color(if model.follow_tail() {
                            style.accent
                        } else {
                            style.muted
                        })
                        .child(tail_tag),
                ),
        )
        .child(body)
}

/// Renders a [`TerminalPaneModel`] element.
pub fn render_terminal_pane(
    id: &'static str,
    model: &TerminalPaneModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_terminal_pane_div(id, model, max_rows, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{
        ColorSwatch, KanbanCard, KanbanColumn, KanbanPriority, TerminalLine, TerminalLineKind,
    };

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch7_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let picker = ColorSwatchPickerModel::new(
            1,
            dirty,
            (0..100)
                .map(|i| ColorSwatch::new(i, dirty, 0xFFD9_532F))
                .collect(),
            4,
        );
        let cal = CalendarGridModel::new(2, dirty, CalendarDate::new(2026, 12, 29));
        let drawer = DrawerSheetModel::new(
            3,
            DrawerEdge::Right,
            dirty,
            (0..256).map(|_| dirty.to_owned()).collect(),
            320,
            true,
        )
        .with_action(dirty);
        let board = KanbanBoardModel::new(
            4,
            dirty,
            (0..24)
                .map(|c| {
                    KanbanColumn::new(
                        c,
                        dirty,
                        (0..100)
                            .map(|k| KanbanCard::new(k, dirty, KanbanPriority::P1))
                            .collect(),
                    )
                })
                .collect(),
        );
        let mut term = TerminalPaneModel::new(5, dirty);
        for i in 0..400u64 {
            term.push_line(TerminalLine::new(i, TerminalLineKind::Output, dirty));
        }

        let _ = render_color_swatch_picker_div(dirty, &picker, &style);
        let _ = render_calendar_grid_div(dirty, &cal, &style);
        let _ = render_drawer_sheet_div(dirty, &drawer, usize::MAX, false, &style);
        let _ = render_drawer_sheet_div(dirty, &drawer, usize::MAX, true, &style);
        let _ = render_kanban_board_div(dirty, &board, usize::MAX, &style);
        let _ = render_terminal_pane_div(dirty, &term, usize::MAX, &style);
    }
}
