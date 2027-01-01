//! GPUI presenters for code-level Prangri M3B Batch 2 models (`28/28` catalog parity).

use gpui::{
    AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div,
    prelude::FluentBuilder, px,
};
use srx_kit::{
    AccordionGroupModel, ActionListModel, CrumbTrailModel, DataTableModel, DialogSheetModel,
    MAX_PROGRESS_BPS, ProgressMeterModel, should_show_focus_ring,
};

use super::controls::{ControlStyle, render_button_bar};
use super::{sanitize_ui_text, sanitized_selector};

const MAX_CRUMB_CHARS: usize = 256;
const MAX_ACCORDION_SECTIONS: usize = 64;
const MAX_TABLE_COLUMNS: usize = 32;
const MAX_TABLE_ROWS: usize = 256;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a tickless [`ProgressMeterModel`] as a styled [`Div`] with ASCII and static fill bars.
pub fn render_progress_meter_div(
    id: impl Into<String>,
    model: &ProgressMeterModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let pct = (f32::from(model.value_bps().min(MAX_PROGRESS_BPS)) / f32::from(MAX_PROGRESS_BPS))
        .clamp(0.0, 1.0);
    let fill_color = if model.value_bps() >= MAX_PROGRESS_BPS {
        style.accent
    } else {
        style.fg
    };
    let id = id.into();
    let selector = sanitized_selector("progress-meter", &id);

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .min_w_0()
        .min_h(px(min_target))
        .px(px(10.0))
        .py(px(6.0))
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
                .text_color(style.fg)
                .child(sanitize_ui_text(model.label()))
                .child(
                    div()
                        .text_color(fill_color)
                        .child(sanitize_ui_text(&model.format_ascii_bar())),
                ),
        )
        .child(
            div()
                .w_full()
                .h(px(6.0))
                .rounded(px(3.0))
                .bg(style.border)
                .child(
                    div()
                        .h_full()
                        .w(gpui::relative(pct))
                        .rounded(px(3.0))
                        .bg(fill_color),
                ),
        )
}

/// Renders a tickless [`ProgressMeterModel`] with ASCII bar and static fill bar.
pub fn render_progress_meter(
    id: &'static str,
    model: &ProgressMeterModel,
    style: &ControlStyle,
) -> AnyElement {
    render_progress_meter_div(id, model, style).into_any_element()
}

/// Renders a compact foldable [`CrumbTrailModel`] as a styled [`Div`].
pub fn render_crumb_trail_div(
    id: impl Into<String>,
    model: &CrumbTrailModel,
    max_chars: usize,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && show_ring(style);
    let id = id.into();
    let selector = sanitized_selector("crumb-trail", &id);

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .items_center()
        .min_w_0()
        .min_h(px(min_target))
        .px(px(10.0))
        .gap(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_color(style.fg)
        .child(sanitize_ui_text(
            &model.format_folded(max_chars.min(MAX_CRUMB_CHARS)),
        ))
}

/// Renders a compact foldable [`CrumbTrailModel`].
pub fn render_crumb_trail(
    id: &'static str,
    model: &CrumbTrailModel,
    max_chars: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_crumb_trail_div(id, model, max_chars, style).into_any_element()
}

/// Renders a collapsible [`AccordionGroupModel`] honoring single/multi-open state.
pub fn render_accordion_group(
    id: &'static str,
    model: &AccordionGroupModel,
    style: &ControlStyle,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && show_ring(style);
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("accordion-group", id);
    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .min_w_0()
        .gap(px(4.0))
        .bg(style.bg)
        .rounded(px(style.radius_px))
        .border_1()
        .border_color(if ring { style.accent } else { style.border });

    for (idx, sec) in model
        .sections()
        .iter()
        .take(MAX_ACCORDION_SECTIONS)
        .enumerate()
    {
        let is_active = model.active_index() == Some(idx);
        let marker = if sec.disabled {
            "[-]"
        } else if sec.expanded {
            "[v]"
        } else {
            "[>]"
        };
        let fg = if sec.disabled {
            style.muted
        } else if is_active {
            style.accent
        } else {
            style.fg
        };
        let sec_id = sec.id;
        let sec_sel = format!("accordion-section:{clean_id}:{sec_id}");
        let mut block = div()
            .debug_selector(move || sec_sel.clone())
            .flex()
            .flex_col()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .min_h(px(min_target))
                    .px(px(10.0))
                    .gap(px(6.0))
                    .when(is_active && ring && !sec.disabled, |el| {
                        el.border_1().border_color(style.accent)
                    })
                    .text_color(fg)
                    .child(format!("{marker} {}", sanitize_ui_text(&sec.title))),
            );
        if sec.expanded {
            let body = sanitize_ui_text(&sec.body);
            if !body.is_empty() {
                block = block.child(
                    div()
                        .px(px(24.0))
                        .pb(px(8.0))
                        .text_color(style.muted)
                        .child(body),
                );
            }
        }
        root = root.child(block);
    }

    root.into_any_element()
}

/// Renders a bounded [`DataTableModel`] with ASCII sort markers.
pub fn render_data_table(
    id: &'static str,
    model: &DataTableModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let ring = model.is_focused() && show_ring(style);
    let (sort_col, sort_order) = model.sort_state();
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("data-table", id);
    let header_sel = format!("data-table-header:{clean_id}");

    let mut header = div()
        .debug_selector(move || header_sel.clone())
        .flex()
        .flex_row()
        .items_center()
        .min_h(px(min_target))
        .px(px(10.0))
        .gap(px(12.0))
        .border_b_1()
        .border_color(style.border);

    for (idx, col) in model.columns().iter().take(MAX_TABLE_COLUMNS).enumerate() {
        let marker = if sort_col == Some(idx) {
            sort_order.marker()
        } else {
            ""
        };
        header = header.child(
            div()
                .flex_1()
                .min_w_0()
                .text_color(if sort_col == Some(idx) {
                    style.accent
                } else {
                    style.fg
                })
                .child(format!("{}{marker}", sanitize_ui_text(&col.title))),
        );
    }

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .min_w_0()
        .bg(style.bg)
        .rounded(px(style.radius_px))
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .child(header);

    let limit = max_rows.min(MAX_TABLE_ROWS);
    for (disp, &raw_idx) in model.display_order().iter().take(limit).enumerate() {
        let Some(row) = model.rows().get(raw_idx) else {
            continue;
        };
        let is_active = model.active_display_row() == Some(disp);
        let fg = if row.disabled {
            style.muted
        } else if is_active {
            style.accent
        } else {
            style.fg
        };
        let rid = row.id;
        let row_sel = format!("data-table-row:{clean_id}:{rid}");
        let mut row_el = div()
            .debug_selector(move || row_sel.clone())
            .flex()
            .flex_row()
            .items_center()
            .min_h(px(min_target))
            .px(px(10.0))
            .gap(px(12.0))
            .when(is_active && ring && !row.disabled, |el| {
                el.border_1().border_color(style.accent)
            })
            .text_color(fg);
        for cell in row.cells.iter().take(MAX_TABLE_COLUMNS) {
            row_el = row_el.child(div().flex_1().min_w_0().child(sanitize_ui_text(cell)));
        }
        root = root.child(row_el);
    }

    root.into_any_element()
}

/// Renders a non-safety [`DialogSheetModel`], suppressing output while `safety_sealed` is true.
pub fn render_dialog_sheet(
    id: &'static str,
    model: &DialogSheetModel,
    viewport_w: u32,
    safety_sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    if !model.is_visible(safety_sealed) {
        let sup_sel = sanitized_selector("dialog-sheet-suppressed", id);
        return div()
            .debug_selector(move || sup_sel.clone())
            .into_any_element();
    }
    let ring = model.is_focused() && show_ring(style);
    let bottom_sheet = model.is_bottom_sheet(viewport_w);
    let selector = sanitized_selector("dialog-sheet", id);

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .min_w_0()
        .p(px(12.0))
        .gap(px(8.0))
        .bg(style.bg)
        .rounded(px(style.radius_px))
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .when(bottom_sheet, |el| el.w_full())
        .child(
            div()
                .text_color(style.fg)
                .child(sanitize_ui_text(model.title())),
        )
        .child(
            div()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.body())),
        )
        .child(render_button_bar(id, model.actions(), style))
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{AccordionSection, ActionItemModel, CrumbSegment, TableColumn, TableRow};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn catalog_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let meter = ProgressMeterModel::new(1, dirty, u16::MAX);
        let crumbs = CrumbTrailModel::new(
            2,
            dirty,
            (0..20u64).map(|i| CrumbSegment::new(i, dirty)).collect(),
        );
        let acc = AccordionGroupModel::new(
            3,
            dirty,
            (0..100u64)
                .map(|i| AccordionSection::new(i, dirty, dirty, true))
                .collect(),
            true,
        );
        let cols: Vec<TableColumn> = (0..40u64).map(|i| TableColumn::new(i, dirty, 12)).collect();
        let rows: Vec<TableRow> = (0..300u64)
            .map(|i| TableRow::new(i, (0..40).map(|_| dirty.to_owned()).collect()))
            .collect();
        let table = DataTableModel::new(4, dirty, cols, rows);
        let dialog = DialogSheetModel::new(
            5,
            dirty,
            dirty,
            vec![ActionItemModel::new(1, dirty, dirty)],
            true,
        );

        let _ = render_progress_meter_div(dirty, &meter, &style);
        let _ = render_crumb_trail_div(dirty, &crumbs, usize::MAX, &style);
        let _ = render_accordion_group(dirty, &acc, &style);
        let _ = render_data_table(dirty, &table, usize::MAX, &style);
        let _ = render_dialog_sheet(dirty, &dialog, 320, false, &style);
        let _ = render_dialog_sheet(dirty, &dialog, 1280, true, &style);
    }
}
