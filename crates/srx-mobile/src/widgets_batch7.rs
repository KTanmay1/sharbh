//! Serializable companion widget snapshots for M3b Batch 7 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    CalendarGridModel, ColorSwatchPickerModel, DrawerEdge, DrawerSheetModel, KanbanBoardModel,
    TerminalLineKind, TerminalPaneModel, days_in_month, weekday_sun0,
};

const MAX_SWATCHES: usize = 64;
const MAX_DRAWER_ROWS: usize = 128;
const MAX_KANBAN_COLUMNS: usize = 16;
const MAX_KANBAN_CARDS_PER_COL: usize = 64;
const MAX_TERMINAL_ROWS: usize = 256;

const fn drawer_edge_name(edge: DrawerEdge) -> &'static str {
    match edge {
        DrawerEdge::Left => "left",
        DrawerEdge::Right => "right",
        DrawerEdge::Bottom => "bottom",
    }
}

const fn line_kind_name(kind: TerminalLineKind) -> &'static str {
    match kind {
        TerminalLineKind::Output => "output",
        TerminalLineKind::Command => "command",
        TerminalLineKind::Error => "error",
    }
}

/// One swatch entry inside [`MobileColorSwatchPickerView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileColorSwatchView {
    pub id: u64,
    pub label: String,
    pub hex_rgb: String,
    pub marker: String,
    pub selected: bool,
    pub disabled: bool,
    pub min_target_pt: u16,
}

/// Serializable color swatch picker snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileColorSwatchPickerView {
    pub id: String,
    pub label: String,
    pub columns: usize,
    pub swatches: Vec<MobileColorSwatchView>,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileColorSwatchPickerView {
    /// Projects a [`ColorSwatchPickerModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ColorSwatchPickerModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let min_target_pt = form.min_target_pt();
        let selected = model.selected_index();
        let swatches = model
            .swatches()
            .iter()
            .take(MAX_SWATCHES)
            .enumerate()
            .map(|(idx, sw)| {
                let is_sel = selected == Some(idx);
                MobileColorSwatchView {
                    id: sw.id,
                    label: sanitize_mobile_text(&sw.label),
                    hex_rgb: sanitize_mobile_text(&sw.hex_rgb()),
                    marker: sanitize_mobile_text(&sw.format_marker(is_sel)),
                    selected: is_sel,
                    disabled: sw.disabled,
                    min_target_pt,
                }
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            columns: model.columns(),
            swatches,
            read_only: form.is_read_only(),
            min_target_pt,
        }
    }
}

/// Serializable month calendar snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCalendarGridView {
    pub id: String,
    pub label: String,
    pub selected_iso: String,
    pub focused_iso: String,
    pub view_year: u16,
    pub view_month: u8,
    pub days_in_month: u8,
    pub first_weekday_sun0: u8,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileCalendarGridView {
    /// Projects a [`CalendarGridModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &CalendarGridModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let view_year = model.view_year();
        let view_month = model.view_month();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            selected_iso: sanitize_mobile_text(&model.selected().format_iso()),
            focused_iso: sanitize_mobile_text(&model.focused_date().format_iso()),
            view_year,
            view_month,
            days_in_month: days_in_month(view_year, view_month),
            first_weekday_sun0: weekday_sun0(view_year, view_month, 1),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable non-modal drawer sheet snapshot; collapses when closed or `safety_sealed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDrawerSheetView {
    pub id: String,
    pub edge: String,
    pub visible: bool,
    pub title: String,
    pub lines: Vec<String>,
    pub action_label: Option<String>,
    pub dismissible: bool,
    pub safety_sealed: bool,
    pub read_only: bool,
}

impl MobileDrawerSheetView {
    /// Projects a [`DrawerSheetModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &DrawerSheetModel,
        max_rows: usize,
        safety_sealed: bool,
        form: MobileSurfaceForm,
    ) -> Self {
        let visible = model.is_open() && !safety_sealed;
        Self {
            id: sanitize_mobile_text(&id.into()),
            edge: drawer_edge_name(model.edge()).to_owned(),
            visible,
            title: if visible {
                sanitize_mobile_text(model.title())
            } else {
                String::new()
            },
            lines: if visible {
                model
                    .visible_lines(max_rows.min(MAX_DRAWER_ROWS))
                    .iter()
                    .map(|line| sanitize_mobile_text(line))
                    .collect()
            } else {
                Vec::new()
            },
            action_label: if visible {
                model.action_label().map(sanitize_mobile_text)
            } else {
                None
            },
            dismissible: model.is_dismissible() && !form.is_read_only(),
            safety_sealed,
            read_only: form.is_read_only(),
        }
    }
}

/// One card inside [`MobileKanbanColumnView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileKanbanCardView {
    pub id: u64,
    pub title: String,
    pub priority_tag: String,
    pub row_text: String,
    pub active: bool,
    pub disabled: bool,
    pub min_target_pt: u16,
}

/// One column inside [`MobileKanbanBoardView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileKanbanColumnView {
    pub id: u64,
    pub title: String,
    pub cards: Vec<MobileKanbanCardView>,
}

/// Serializable Kanban board snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileKanbanBoardView {
    pub id: String,
    pub label: String,
    pub active_column: usize,
    pub active_card: usize,
    pub columns: Vec<MobileKanbanColumnView>,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileKanbanBoardView {
    /// Projects a [`KanbanBoardModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &KanbanBoardModel,
        max_cards_per_col: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let min_target_pt = form.min_target_pt();
        let active_column = model.active_column();
        let active_card = model.active_card();
        let card_cap = max_cards_per_col.min(MAX_KANBAN_CARDS_PER_COL);
        let columns = model
            .columns()
            .iter()
            .take(MAX_KANBAN_COLUMNS)
            .enumerate()
            .map(|(c_idx, col)| MobileKanbanColumnView {
                id: col.id,
                title: sanitize_mobile_text(&col.title),
                cards: col
                    .cards
                    .iter()
                    .take(card_cap)
                    .enumerate()
                    .map(|(card_idx, card)| {
                        let active = c_idx == active_column && card_idx == active_card;
                        MobileKanbanCardView {
                            id: card.id,
                            title: sanitize_mobile_text(&card.title),
                            priority_tag: sanitize_mobile_text(card.priority.tag()),
                            row_text: sanitize_mobile_text(&card.format_row(active)),
                            active,
                            disabled: card.disabled,
                            min_target_pt,
                        }
                    })
                    .collect(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            active_column,
            active_card,
            columns,
            read_only: form.is_read_only(),
            min_target_pt,
        }
    }
}

/// One row inside [`MobileTerminalPaneView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTerminalLineView {
    pub id: u64,
    pub kind: String,
    pub row_text: String,
}

/// Serializable terminal scrollback pane snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTerminalPaneView {
    pub id: String,
    pub label: String,
    pub follow_tail: bool,
    pub scroll_row: usize,
    pub lines: Vec<MobileTerminalLineView>,
    pub read_only: bool,
}

impl MobileTerminalPaneView {
    /// Projects a [`TerminalPaneModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TerminalPaneModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let lines = model
            .visible_lines(max_rows.min(MAX_TERMINAL_ROWS))
            .into_iter()
            .map(|entry| MobileTerminalLineView {
                id: entry.id,
                kind: line_kind_name(entry.kind).to_owned(),
                row_text: sanitize_mobile_text(&entry.format_row()),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            follow_tail: model.follow_tail(),
            scroll_row: model.scroll_row(),
            lines,
            read_only: form.is_read_only(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{
        CalendarDate, ColorSwatch, KanbanCard, KanbanColumn, KanbanPriority, TerminalLine,
    };

    #[test]
    fn batch7_snapshots_serialize_and_enforce_targets_and_safety_seal() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let picker = ColorSwatchPickerModel::new(
            1,
            "Swatches",
            vec![ColorSwatch::new(1, "Rust", 0xFFD9_532F)],
            2,
        )
        .with_selected(0);
        let sw_phone = MobileColorSwatchPickerView::from_model("sw", &picker, phone);
        assert_eq!(sw_phone.min_target_pt, 44);
        assert_eq!(sw_phone.swatches[0].hex_rgb, "#D9532F");

        let cal = CalendarGridModel::new(2, "Cal", CalendarDate::new(2026, 12, 29));
        let cal_tv = MobileCalendarGridView::from_model("cal", &cal, tv);
        assert_eq!(cal_tv.selected_iso, "2026-12-29");
        assert!(cal_tv.disabled);
        assert_eq!(cal_tv.min_target_pt, 64);

        let drawer = DrawerSheetModel::new(
            3,
            DrawerEdge::Right,
            "Drawer",
            vec!["row".to_owned()],
            300,
            true,
        )
        .with_action("Close");
        let open_d = MobileDrawerSheetView::from_model("d", &drawer, 4, false, phone);
        let sealed_d = MobileDrawerSheetView::from_model("d", &drawer, 4, true, phone);
        assert!(open_d.visible);
        assert!(open_d.dismissible);
        assert!(!sealed_d.visible);
        assert!(sealed_d.lines.is_empty());
        assert!(!MobileDrawerSheetView::from_model("d", &drawer, 4, false, tv).dismissible);

        let board = KanbanBoardModel::new(
            4,
            "Board",
            vec![KanbanColumn::new(
                1,
                "TODO",
                vec![KanbanCard::new(1, "Fix", KanbanPriority::P0)],
            )],
        );
        let board_view = MobileKanbanBoardView::from_model("b", &board, 4, phone);
        assert_eq!(board_view.columns[0].cards[0].priority_tag, "[P0]");

        let mut term = TerminalPaneModel::new(5, "Term");
        term.push_line(TerminalLine::new(1, TerminalLineKind::Command, "ls"));
        let term_view = MobileTerminalPaneView::from_model("t", &term, 4, tv);
        assert!(term_view.read_only);
        assert_eq!(term_view.lines[0].kind, "command");

        for res in [
            serde_json::to_string(&sw_phone),
            serde_json::to_string(&cal_tv),
            serde_json::to_string(&open_d),
            serde_json::to_string(&board_view),
            serde_json::to_string(&term_view),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }

    #[test]
    fn batch7_mobile_presenters_strip_ansi_bidi_and_cap_rows() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";

        let picker = ColorSwatchPickerModel::new(
            1,
            hostile,
            vec![ColorSwatch::new(1, hostile, 0xFFD9_532F)],
            2,
        );
        let sw = MobileColorSwatchPickerView::from_model(hostile, &picker, phone);
        assert_eq!(sw.id, "okclean");
        assert_eq!(sw.label, "okclean");
        assert_eq!(sw.swatches[0].label, "okclean");

        let cal = CalendarGridModel::new(2, hostile, CalendarDate::new(2026, 12, 29));
        let cal_view = MobileCalendarGridView::from_model(hostile, &cal, phone);
        assert_eq!(cal_view.id, "okclean");
        assert_eq!(cal_view.label, "okclean");

        let drawer_rows: Vec<String> = (0..256).map(|i| format!("{hostile}-{i}")).collect();
        let drawer = DrawerSheetModel::new(3, DrawerEdge::Right, hostile, drawer_rows, 300, true)
            .with_action(hostile);
        let drawer_view = MobileDrawerSheetView::from_model(hostile, &drawer, 500, false, phone);
        assert_eq!(drawer_view.id, "okclean");
        assert_eq!(drawer_view.title, "okclean");
        assert_eq!(drawer_view.action_label.as_deref(), Some("okclean"));
        assert_eq!(drawer_view.lines.len(), MAX_DRAWER_ROWS);
        assert!(!MobileDrawerSheetView::from_model(hostile, &drawer, 500, true, phone).visible);
        for line in &drawer_view.lines {
            assert!(!line.contains('\x1b'));
            assert!(!line.contains("spoof"));
            assert!(!line.chars().any(srx_kit::is_unsafe_ui_char));
        }

        let board = KanbanBoardModel::new(
            4,
            hostile,
            vec![KanbanColumn::new(
                1,
                hostile,
                vec![KanbanCard::new(1, hostile, KanbanPriority::P0)],
            )],
        );
        let board_view = MobileKanbanBoardView::from_model(hostile, &board, 500, phone);
        assert_eq!(board_view.id, "okclean");
        assert_eq!(board_view.label, "okclean");
        assert_eq!(board_view.columns[0].title, "okclean");
        assert_eq!(board_view.columns[0].cards[0].title, "okclean");
        assert!(!board_view.columns[0].cards[0].row_text.contains('\x1b'));
        assert!(
            !board_view.columns[0].cards[0]
                .row_text
                .chars()
                .any(srx_kit::is_unsafe_ui_char)
        );

        let mut term = TerminalPaneModel::new(5, hostile);
        for i in 0..400_u64 {
            term.push_line(TerminalLine::new(i, TerminalLineKind::Output, hostile));
        }
        let term_view = MobileTerminalPaneView::from_model(hostile, &term, 500, phone);
        assert_eq!(term_view.id, "okclean");
        assert_eq!(term_view.label, "okclean");
        assert_eq!(term_view.lines.len(), MAX_TERMINAL_ROWS);
        for line in &term_view.lines {
            assert!(!line.row_text.contains('\x1b'));
            assert!(!line.row_text.contains("spoof"));
            assert!(!line.row_text.chars().any(srx_kit::is_unsafe_ui_char));
        }
    }
}
