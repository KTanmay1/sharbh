//! Serializable companion widget snapshots for M3b Batch 3 `srx-kit` models.

use crate::widgets::MobileSurfaceForm;
use serde::{Deserialize, Serialize};
use srx_kit::{
    ChipGroupModel, ContextMenuModel, LogLevel, LogStreamViewerModel, MenuItemKind,
    NumericStepperModel, ShortcutHelpSheetModel,
};

const MAX_CHIPS: usize = 64;
const MAX_MENU_ITEMS: usize = 64;
const MAX_LOG_ROWS: usize = 256;
const MAX_SHORTCUT_ROWS: usize = 64;

fn sanitize_mobile_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if srx_kit::is_unsafe_ui_char(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

const fn log_level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "trace",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

/// Serializable numeric stepper snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileNumericStepperView {
    pub id: String,
    pub label: String,
    pub display: String,
    pub value: i64,
    pub min: i64,
    pub max: i64,
    pub step: i64,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileNumericStepperView {
    /// Projects a [`NumericStepperModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &NumericStepperModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let (min, max) = model.bounds_range();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            display: sanitize_mobile_text(&model.format_display()),
            value: model.value(),
            min,
            max,
            step: model.step(),
            disabled: model.is_disabled(),
            read_only: model.is_read_only() || form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One chip row inside [`MobileChipGroupView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileChipItemView {
    pub id: u64,
    pub label: String,
    pub marker: String,
    pub selected: bool,
    pub removable: bool,
    pub disabled: bool,
    pub active: bool,
    pub min_target_pt: u16,
}

/// Serializable chip group snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileChipGroupView {
    pub id: String,
    pub label: String,
    pub multi_select: bool,
    pub chips: Vec<MobileChipItemView>,
    pub read_only: bool,
}

impl MobileChipGroupView {
    /// Projects a [`ChipGroupModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ChipGroupModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let min_target_pt = form.min_target_pt();
        let active = model.active_index();
        let chips = model
            .chips()
            .iter()
            .take(MAX_CHIPS)
            .enumerate()
            .map(|(idx, chip)| MobileChipItemView {
                id: chip.id,
                label: sanitize_mobile_text(&chip.label),
                marker: sanitize_mobile_text(&chip.format_marker()),
                selected: chip.selected,
                removable: chip.removable,
                disabled: chip.disabled,
                active: active == Some(idx),
                min_target_pt,
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            multi_select: model.is_multi_select(),
            chips,
            read_only: form.is_read_only(),
        }
    }
}

/// One menu row inside [`MobileContextMenuView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMenuItemView {
    pub id: u64,
    pub is_separator: bool,
    pub label: String,
    pub shortcut: Option<String>,
    pub disabled: bool,
    pub active: bool,
    pub min_target_pt: u16,
}

/// Serializable context menu snapshot (suppressed when closed or safety-sealed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileContextMenuView {
    pub id: String,
    pub label: String,
    pub visible: bool,
    pub items: Vec<MobileMenuItemView>,
    pub read_only: bool,
}

impl MobileContextMenuView {
    /// Projects a [`ContextMenuModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ContextMenuModel,
        safety_sealed: bool,
        form: MobileSurfaceForm,
    ) -> Self {
        let visible = model.is_open() && !safety_sealed;
        if !visible {
            return Self {
                id: sanitize_mobile_text(&id.into()),
                label: String::new(),
                visible: false,
                items: Vec::new(),
                read_only: form.is_read_only(),
            };
        }
        let min_target_pt = form.min_target_pt();
        let active = model.active_index();
        let items = model
            .items()
            .iter()
            .take(MAX_MENU_ITEMS)
            .enumerate()
            .map(|(idx, item)| MobileMenuItemView {
                id: item.id,
                is_separator: item.kind == MenuItemKind::Separator,
                label: sanitize_mobile_text(&item.label),
                shortcut: item.shortcut.as_deref().map(sanitize_mobile_text),
                disabled: item.disabled,
                active: active == Some(idx),
                min_target_pt,
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            visible: true,
            items,
            read_only: form.is_read_only(),
        }
    }
}

/// One structured entry inside [`MobileLogStreamView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileLogEntryView {
    pub id: u64,
    pub level: String,
    pub marker: String,
    pub source: String,
    pub message: String,
}

/// Serializable ring-bounded log stream snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileLogStreamView {
    pub id: String,
    pub label: String,
    pub min_level: String,
    pub follow_tail: bool,
    pub entries: Vec<MobileLogEntryView>,
    pub read_only: bool,
}

impl MobileLogStreamView {
    /// Projects a [`LogStreamViewerModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &LogStreamViewerModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let entries = model
            .visible_entries(max_rows.min(MAX_LOG_ROWS))
            .into_iter()
            .map(|entry| MobileLogEntryView {
                id: entry.id,
                level: log_level_name(entry.level).to_owned(),
                marker: entry.level.marker().to_owned(),
                source: sanitize_mobile_text(&entry.source),
                message: sanitize_mobile_text(&entry.message),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            min_level: log_level_name(model.min_level()).to_owned(),
            follow_tail: model.follow_tail(),
            entries,
            read_only: form.is_read_only(),
        }
    }
}

/// One shortcut entry inside [`MobileShortcutHelpView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileShortcutEntryView {
    pub id: u64,
    pub category: String,
    pub chord: String,
    pub description: String,
}

/// Serializable shortcut help sheet snapshot (suppressed when closed or safety-sealed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileShortcutHelpView {
    pub id: String,
    pub title: String,
    pub visible: bool,
    pub entries: Vec<MobileShortcutEntryView>,
    pub read_only: bool,
}

impl MobileShortcutHelpView {
    /// Projects a [`ShortcutHelpSheetModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ShortcutHelpSheetModel,
        safety_sealed: bool,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let visible = model.is_open() && !safety_sealed;
        if !visible {
            return Self {
                id: sanitize_mobile_text(&id.into()),
                title: String::new(),
                visible: false,
                entries: Vec::new(),
                read_only: form.is_read_only(),
            };
        }
        let entries = model
            .filtered_indices()
            .into_iter()
            .take(max_rows.min(MAX_SHORTCUT_ROWS))
            .filter_map(|idx| {
                let entry = model.entries().get(idx)?;
                Some(MobileShortcutEntryView {
                    id: entry.id,
                    category: sanitize_mobile_text(&entry.category),
                    chord: sanitize_mobile_text(&entry.chord),
                    description: sanitize_mobile_text(&entry.description),
                })
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            title: sanitize_mobile_text(model.title()),
            visible: true,
            entries,
            read_only: form.is_read_only(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{ChipItem, LogEntry, MenuItem, ShortcutEntry};

    #[test]
    fn batch3_snapshots_serialize_and_enforce_targets_and_safety_seal() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let stepper = NumericStepperModel::new(1, "Buffer", 5, 50, 5, 20).with_unit("%");
        let phone_stepper = MobileNumericStepperView::from_model("buf", &stepper, phone);
        let tv_stepper = MobileNumericStepperView::from_model("buf", &stepper, tv);
        assert_eq!(phone_stepper.min_target_pt, 44);
        assert!(!phone_stepper.read_only);
        assert_eq!(tv_stepper.min_target_pt, 64);
        assert!(tv_stepper.read_only);

        let chips = ChipGroupModel::new(
            2,
            "Tags",
            vec![ChipItem::new(1, "rust").with_selected(true)],
            false,
        );
        let chips_view = MobileChipGroupView::from_model("tags", &chips, phone);
        assert_eq!(chips_view.chips.len(), 1);
        assert!(chips_view.chips[0].selected);

        let menu = ContextMenuModel::new(3, "Menu", vec![MenuItem::action(1, "Open")], 0, 0, true);
        let sealed_menu = MobileContextMenuView::from_model("m", &menu, true, phone);
        let open_menu = MobileContextMenuView::from_model("m", &menu, false, phone);
        assert!(!sealed_menu.visible);
        assert!(sealed_menu.items.is_empty());
        assert!(open_menu.visible);
        assert_eq!(open_menu.items.len(), 1);

        let mut logs = LogStreamViewerModel::new(4, "Events");
        logs.push_entry(LogEntry::new(1, 1, LogLevel::Warn, "diff", "high risk"));
        let log_view = MobileLogStreamView::from_model("events", &logs, 10, tv);
        assert_eq!(log_view.entries.len(), 1);
        assert_eq!(log_view.entries[0].marker, "[WRN]");

        let sheet = ShortcutHelpSheetModel::new(
            5,
            "Keys",
            vec![ShortcutEntry::new(1, "Nav", "j", "Down")],
            true,
        );
        assert!(!MobileShortcutHelpView::from_model("k", &sheet, true, 10, phone).visible);
        let sheet_view = MobileShortcutHelpView::from_model("k", &sheet, false, 10, phone);
        assert_eq!(sheet_view.entries.len(), 1);

        for res in [
            serde_json::to_string(&phone_stepper),
            serde_json::to_string(&chips_view),
            serde_json::to_string(&open_menu),
            serde_json::to_string(&log_view),
            serde_json::to_string(&sheet_view),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }

    #[test]
    fn batch3_mobile_presenters_strip_ansi_bidi_and_cap_rows() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";

        let stepper = NumericStepperModel::new(1, hostile, 0, 100, 1, 10).with_unit(hostile);
        let stepper_view = MobileNumericStepperView::from_model(hostile, &stepper, phone);
        assert_eq!(stepper_view.id, "okclean");
        assert_eq!(stepper_view.label, "okclean");
        assert!(!stepper_view.display.contains('\x1b'));
        assert!(!stepper_view.display.chars().any(srx_kit::is_unsafe_ui_char));

        let chips = ChipGroupModel::new(2, hostile, vec![ChipItem::new(1, hostile)], false);
        let chips_view = MobileChipGroupView::from_model(hostile, &chips, phone);
        assert_eq!(chips_view.id, "okclean");
        assert_eq!(chips_view.label, "okclean");
        assert_eq!(chips_view.chips[0].label, "okclean");

        let menu = ContextMenuModel::new(
            3,
            hostile,
            vec![MenuItem::action(1, hostile).with_shortcut(hostile)],
            0,
            0,
            true,
        );
        assert!(!MobileContextMenuView::from_model(hostile, &menu, true, phone).visible);
        let menu_view = MobileContextMenuView::from_model(hostile, &menu, false, phone);
        assert_eq!(menu_view.id, "okclean");
        assert_eq!(menu_view.label, "okclean");
        assert_eq!(menu_view.items[0].label, "okclean");
        assert_eq!(menu_view.items[0].shortcut.as_deref(), Some("okclean"));

        let mut logs = LogStreamViewerModel::new(4, hostile);
        for i in 0..400_u64 {
            logs.push_entry(LogEntry::new(i, i, LogLevel::Info, hostile, hostile));
        }
        let log_view = MobileLogStreamView::from_model(hostile, &logs, 500, phone);
        assert_eq!(log_view.id, "okclean");
        assert_eq!(log_view.label, "okclean");
        assert_eq!(log_view.entries.len(), MAX_LOG_ROWS);
        for entry in &log_view.entries {
            assert_eq!(entry.source, "okclean");
            assert_eq!(entry.message, "okclean");
        }

        let entries: Vec<ShortcutEntry> = (0..100_u64)
            .map(|i| ShortcutEntry::new(i, hostile, hostile, format!("{hostile}-{i}")))
            .collect();
        let sheet = ShortcutHelpSheetModel::new(5, hostile, entries, true);
        assert!(!MobileShortcutHelpView::from_model(hostile, &sheet, true, 500, phone).visible);
        let sheet_view = MobileShortcutHelpView::from_model(hostile, &sheet, false, 500, phone);
        assert_eq!(sheet_view.id, "okclean");
        assert_eq!(sheet_view.title, "okclean");
        assert_eq!(sheet_view.entries.len(), MAX_SHORTCUT_ROWS);
        for entry in &sheet_view.entries {
            assert_eq!(entry.category, "okclean");
            assert_eq!(entry.chord, "okclean");
            assert!(!entry.description.contains('\x1b'));
            assert!(!entry.description.contains("spoof"));
            assert!(!entry.description.chars().any(srx_kit::is_unsafe_ui_char));
        }
    }
}
