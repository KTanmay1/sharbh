//! Serializable phone, tablet, and TV view-model snapshots backed by `srx-kit` Prangri widgets.

pub use crate::widgets_batch3::*;
pub use crate::widgets_batch4::*;
pub use crate::widgets_batch5::*;
pub use crate::widgets_batch6::*;
pub use crate::widgets_batch7::*;
pub use crate::widgets_batch8::*;
pub use crate::widgets_batch9::*;
pub use crate::widgets_batch10::*;
pub use crate::widgets_batch11::*;
pub use crate::widgets_batch12::*;

use serde::{Deserialize, Serialize};
use srx_kit::{
    AccordionGroupModel, ActionListModel, CrumbTrailModel, DataTableModel, DialogSheetModel,
    MAX_PROGRESS_BPS, MAX_VISUAL_INDENT, OverflowBarItem, ProgressMeterModel,
    SPLIT_COLLAPSE_WIDTH_PX, SelectModel, StatusToastBarModel, TextFieldModel, TextFieldValidation,
    ThemePickerModel, ToastSeverity, ToggleModel, TreeViewModel, pack_overflow_bar,
};

const MAX_OVERFLOW_ITEMS: usize = 64;
const MAX_ACTION_ITEMS: usize = 128;
const MAX_TOASTS: usize = 16;
const MAX_STATUS_SEGMENTS: usize = 32;
const MAX_TREE_ROWS: usize = 256;
const MAX_TABLE_COLUMNS: usize = 32;
const MAX_TABLE_ROWS: usize = 256;
const MAX_ACCORDION_SECTIONS: usize = 64;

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

const fn severity_name(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "pass",
        ToastSeverity::Warn => "warn",
        ToastSeverity::Fail => "fail",
        ToastSeverity::Info => "info",
    }
}

/// Companion surface form factor governing hit targets and read-only kiosk mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileSurfaceForm {
    /// Narrow handheld touch surface (`44 pt` minimum target, bottom-sheet dialogs).
    Phone,
    /// Wide touch surface (`44 pt` minimum target, centered modal dialogs).
    Tablet,
    /// 10-foot read-only D-pad surface (`64 pt` minimum target, read-only).
    Tv10ft,
}

impl MobileSurfaceForm {
    /// Resolves the companion form factor from logical viewport width and TV flag.
    #[must_use]
    pub const fn from_viewport(viewport_w: u32, is_tv: bool) -> Self {
        if is_tv {
            Self::Tv10ft
        } else if viewport_w < SPLIT_COLLAPSE_WIDTH_PX {
            Self::Phone
        } else {
            Self::Tablet
        }
    }

    /// Returns the minimum hit-target edge in logical points (`44 pt` touch, `64 pt` TV).
    #[must_use]
    pub const fn min_target_pt(self) -> u16 {
        ActionListModel::min_target_px(true, matches!(self, Self::Tv10ft))
    }

    /// Reports whether this surface enforces read-only kiosk posture.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::Tv10ft)
    }
}

/// Serializable toggle/switch snapshot with non-color ASCII marker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileToggleView {
    pub id: String,
    pub label: String,
    pub marker: String,
    pub checked: bool,
    pub disabled: bool,
    pub invalid: bool,
    pub detail: Option<String>,
    pub min_target_pt: u16,
    pub read_only: bool,
}

impl MobileToggleView {
    /// Projects a [`ToggleModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(id: impl Into<String>, model: &ToggleModel, form: MobileSurfaceForm) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            marker: sanitize_mobile_text(model.marker()),
            checked: model.is_checked(),
            disabled: model.is_disabled(),
            invalid: model.is_invalid(),
            detail: model
                .detail()
                .filter(|d| !d.is_empty())
                .map(sanitize_mobile_text),
            min_target_pt: form.min_target_pt(),
            read_only: form.is_read_only(),
        }
    }
}

/// One option row inside [`MobileSelectView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSelectOptionView {
    pub label: String,
    pub disabled: bool,
    pub selected: bool,
    pub focused: bool,
    pub marker: String,
}

/// Serializable select dropdown snapshot with bounded popup rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSelectView {
    pub id: String,
    pub label: String,
    pub display_label: String,
    pub open: bool,
    pub disabled: bool,
    pub options: Vec<MobileSelectOptionView>,
    pub min_target_pt: u16,
    pub read_only: bool,
}

impl MobileSelectView {
    /// Projects a [`SelectModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(id: impl Into<String>, model: &SelectModel, form: MobileSurfaceForm) -> Self {
        let options = if model.is_open() && !model.is_disabled() {
            model
                .options()
                .iter()
                .take(8)
                .enumerate()
                .map(|(idx, opt)| {
                    let selected = model.selected_index() == Some(idx);
                    let focused = model.focused_index() == Some(idx);
                    let marker = if opt.disabled {
                        "[-]"
                    } else if selected {
                        "[*]"
                    } else if focused {
                        "[>]"
                    } else {
                        "[ ]"
                    };
                    MobileSelectOptionView {
                        label: sanitize_mobile_text(&opt.label),
                        disabled: opt.disabled,
                        selected,
                        focused,
                        marker: marker.to_owned(),
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            display_label: sanitize_mobile_text(model.display_label()),
            open: model.is_open(),
            disabled: model.is_disabled(),
            options,
            min_target_pt: form.min_target_pt(),
            read_only: form.is_read_only(),
        }
    }
}

/// Serializable presets-only theme picker snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileThemePickerView {
    pub id: String,
    pub label: String,
    pub selected_slug: String,
    pub cvd_safe: bool,
    pub min_target_pt: u16,
    pub read_only: bool,
}

impl MobileThemePickerView {
    /// Projects a [`ThemePickerModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ThemePickerModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            selected_slug: sanitize_mobile_text(model.selected_theme().slug()),
            cvd_safe: model.cvd_safe(),
            min_target_pt: form.min_target_pt(),
            read_only: form.is_read_only(),
        }
    }
}

/// One actionable entry inside [`MobileActionListView`] or [`MobileDialogSheetView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileActionItemView {
    pub id: u64,
    pub label: String,
    pub detail: String,
    pub disabled: bool,
    pub selected: bool,
    pub focused: bool,
    pub marker: String,
    pub min_target_pt: u16,
}

/// Serializable filtered action list snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileActionListView {
    pub id: String,
    pub label: String,
    pub items: Vec<MobileActionItemView>,
    pub min_target_pt: u16,
    pub read_only: bool,
}

fn project_action_items(
    model: &ActionListModel,
    form: MobileSurfaceForm,
) -> Vec<MobileActionItemView> {
    let min_target_pt = form.min_target_pt();
    model
        .filtered_indices()
        .into_iter()
        .take(MAX_ACTION_ITEMS)
        .filter_map(|idx| {
            let item = model.items().get(idx)?;
            let selected = model.selection().contains(idx);
            let focused = model.focused_index() == Some(idx);
            let marker = if item.disabled {
                "[-]"
            } else if selected {
                "[*]"
            } else if focused {
                "[>]"
            } else {
                "[ ]"
            };
            Some(MobileActionItemView {
                id: item.id,
                label: sanitize_mobile_text(&item.label),
                detail: sanitize_mobile_text(&item.detail),
                disabled: item.disabled,
                selected,
                focused,
                marker: marker.to_owned(),
                min_target_pt,
            })
        })
        .collect()
}

impl MobileActionListView {
    /// Projects an [`ActionListModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ActionListModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            items: project_action_items(model, form),
            min_target_pt: form.min_target_pt(),
            read_only: form.is_read_only(),
        }
    }
}

/// One active toast entry inside [`MobileStatusToastView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileToastEntry {
    pub marker: String,
    pub message: String,
    pub severity: String,
}

/// One persistent status segment inside [`MobileStatusToastView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileStatusSegment {
    pub marker: String,
    pub label: String,
    pub severity: String,
}

/// Serializable tickless status bar and toast snapshot (suppresses toasts when safety-sealed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileStatusToastView {
    pub id: String,
    pub safety_sealed: bool,
    pub toasts: Vec<MobileToastEntry>,
    pub segments: Vec<MobileStatusSegment>,
}

impl MobileStatusToastView {
    /// Projects a [`StatusToastBarModel`] onto a companion snapshot at `now_ms`.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &StatusToastBarModel,
        now_ms: u64,
        safety_sealed: bool,
    ) -> Self {
        let toasts = if safety_sealed {
            Vec::new()
        } else {
            model
                .toasts()
                .iter()
                .rev()
                .filter(|t| !t.is_expired_at(now_ms))
                .take(MAX_TOASTS)
                .map(|t| MobileToastEntry {
                    marker: sanitize_mobile_text(t.severity.marker()),
                    message: sanitize_mobile_text(&t.message),
                    severity: severity_name(t.severity).to_owned(),
                })
                .collect()
        };
        let segments = model
            .segments()
            .iter()
            .take(MAX_STATUS_SEGMENTS)
            .map(|seg| MobileStatusSegment {
                marker: sanitize_mobile_text(seg.severity.marker()),
                label: sanitize_mobile_text(&seg.label),
                severity: severity_name(seg.severity).to_owned(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            safety_sealed,
            toasts,
            segments,
        }
    }
}

/// One visible tree row inside [`MobileTreeView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTreeRowView {
    pub label: String,
    pub depth: u8,
    pub marker: String,
    pub is_branch: bool,
    pub expanded: bool,
    pub disabled: bool,
    pub active: bool,
    pub min_target_pt: u16,
}

/// Serializable filtered tree snapshot with depth clamped to [`MAX_VISUAL_INDENT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTreeView {
    pub id: String,
    pub rows: Vec<MobileTreeRowView>,
    pub read_only: bool,
}

impl MobileTreeView {
    /// Projects a [`TreeViewModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TreeViewModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let min_target_pt = form.min_target_pt();
        let rows = model
            .filtered_visible_indices()
            .into_iter()
            .take(MAX_TREE_ROWS)
            .filter_map(|idx| {
                let node = model.nodes().get(idx)?;
                let marker = if node.is_branch {
                    if node.expanded { "[-]" } else { "[+]" }
                } else {
                    "*"
                };
                Some(MobileTreeRowView {
                    label: sanitize_mobile_text(&node.label),
                    depth: node.visual_indent().min(MAX_VISUAL_INDENT),
                    marker: marker.to_owned(),
                    is_branch: node.is_branch,
                    expanded: node.expanded,
                    disabled: node.disabled,
                    active: model.active_node() == Some(idx),
                    min_target_pt,
                })
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            rows,
            read_only: form.is_read_only(),
        }
    }
}

/// Serializable tickless determinate progress meter snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileProgressView {
    pub id: String,
    pub label: String,
    pub value_bps: u16,
    pub max_bps: u16,
    pub ascii_bar: String,
}

impl MobileProgressView {
    /// Projects a [`ProgressMeterModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(id: impl Into<String>, model: &ProgressMeterModel) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            value_bps: model.value_bps().min(MAX_PROGRESS_BPS),
            max_bps: MAX_PROGRESS_BPS,
            ascii_bar: sanitize_mobile_text(&model.format_ascii_bar()),
        }
    }
}

/// Serializable folded breadcrumb trail snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCrumbTrailView {
    pub id: String,
    pub label: String,
    pub folded: String,
}

impl MobileCrumbTrailView {
    /// Projects a [`CrumbTrailModel`] onto a companion snapshot capped to `max_chars`.
    #[must_use]
    pub fn from_model(id: impl Into<String>, model: &CrumbTrailModel, max_chars: usize) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            folded: sanitize_mobile_text(&model.format_folded(max_chars)),
        }
    }
}

/// One row inside [`MobileDataTableView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDataTableRowView {
    pub cells: Vec<String>,
    pub disabled: bool,
    pub active: bool,
}

/// Serializable bounded data table snapshot with ASCII sort markers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDataTableView {
    pub id: String,
    pub headers: Vec<String>,
    pub rows: Vec<MobileDataTableRowView>,
    pub read_only: bool,
}

impl MobileDataTableView {
    /// Projects a [`DataTableModel`] onto a companion snapshot limited to `max_rows`.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &DataTableModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let (sort_col, sort_order) = model.sort_state();
        let headers = model
            .columns()
            .iter()
            .take(MAX_TABLE_COLUMNS)
            .enumerate()
            .map(|(idx, col)| {
                let marker = if sort_col == Some(idx) {
                    sort_order.marker()
                } else {
                    ""
                };
                format!(
                    "{}{}",
                    sanitize_mobile_text(&col.title),
                    sanitize_mobile_text(marker),
                )
            })
            .collect();
        let rows = model
            .display_order()
            .iter()
            .take(max_rows.min(MAX_TABLE_ROWS))
            .enumerate()
            .filter_map(|(disp, &raw_idx)| {
                let row = model.rows().get(raw_idx)?;
                Some(MobileDataTableRowView {
                    cells: row
                        .cells
                        .iter()
                        .take(MAX_TABLE_COLUMNS)
                        .map(|c| sanitize_mobile_text(c))
                        .collect(),
                    disabled: row.disabled,
                    active: model.active_display_row() == Some(disp),
                })
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            headers,
            rows,
            read_only: form.is_read_only(),
        }
    }
}

/// Serializable non-safety dialog/bottom-sheet snapshot (suppressed when safety-sealed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDialogSheetView {
    pub id: String,
    pub visible: bool,
    pub bottom_sheet: bool,
    pub title: String,
    pub body: String,
    pub actions: Vec<MobileActionItemView>,
    pub read_only: bool,
}

impl MobileDialogSheetView {
    /// Projects a [`DialogSheetModel`] onto a companion snapshot with viewport adaptation.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &DialogSheetModel,
        viewport_w: u32,
        safety_sealed: bool,
        form: MobileSurfaceForm,
    ) -> Self {
        let visible = model.is_visible(safety_sealed);
        let bottom_sheet = model.is_bottom_sheet(viewport_w);
        let clean_id = sanitize_mobile_text(&id.into());
        if !visible {
            return Self {
                id: clean_id,
                visible: false,
                bottom_sheet,
                title: String::new(),
                body: String::new(),
                actions: Vec::new(),
                read_only: form.is_read_only(),
            };
        }
        Self {
            id: clean_id,
            visible: true,
            bottom_sheet,
            title: sanitize_mobile_text(model.title()),
            body: sanitize_mobile_text(model.body()),
            actions: project_action_items(model.actions(), form),
            read_only: form.is_read_only(),
        }
    }
}

/// One section entry inside [`MobileAccordionView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileAccordionSectionView {
    pub title: String,
    pub body: String,
    pub expanded: bool,
    pub disabled: bool,
    pub active: bool,
    pub marker: String,
    pub min_target_pt: u16,
}

/// Serializable collapsible accordion snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileAccordionView {
    pub id: String,
    pub sections: Vec<MobileAccordionSectionView>,
    pub read_only: bool,
}

impl MobileAccordionView {
    /// Projects an [`AccordionGroupModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &AccordionGroupModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let min_target_pt = form.min_target_pt();
        let sections = model
            .sections()
            .iter()
            .take(MAX_ACCORDION_SECTIONS)
            .enumerate()
            .map(|(idx, sec)| MobileAccordionSectionView {
                title: sanitize_mobile_text(&sec.title),
                body: if sec.expanded {
                    sanitize_mobile_text(&sec.body)
                } else {
                    String::new()
                },
                expanded: sec.expanded,
                disabled: sec.disabled,
                active: model.active_index() == Some(idx),
                marker: if sec.expanded { "[-]" } else { "[+]" }.to_owned(),
                min_target_pt,
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            sections,
            read_only: form.is_read_only(),
        }
    }
}

/// Serializable validated text-field snapshot including IME preedit text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTextFieldView {
    pub id: String,
    pub label: String,
    pub placeholder: String,
    pub text: String,
    pub preedit: String,
    pub error: Option<String>,
    pub min_target_pt: u16,
    pub read_only: bool,
}

impl MobileTextFieldView {
    /// Projects a [`TextFieldModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TextFieldModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let error = match model.validation() {
            TextFieldValidation::Invalid { message } => Some(sanitize_mobile_text(message)),
            _ => None,
        };
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            placeholder: sanitize_mobile_text(model.placeholder()),
            text: sanitize_mobile_text(model.text()),
            preedit: sanitize_mobile_text(model.preedit().text()),
            error,
            min_target_pt: form.min_target_pt(),
            read_only: form.is_read_only(),
        }
    }
}

/// Serializable priority-packed overflow bar snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileOverflowBarView {
    pub id: String,
    pub visible_ids: Vec<String>,
    pub overflow_ids: Vec<String>,
    pub used_width_px: u32,
}

impl MobileOverflowBarView {
    /// Packs prioritized `items` inside `budget_px` using `srx_kit::pack_overflow_bar`.
    #[must_use]
    pub fn pack(
        id: impl Into<String>,
        budget_px: u32,
        gap_px: u32,
        items: &[OverflowBarItem],
    ) -> Self {
        let bounded = &items[..items.len().min(MAX_OVERFLOW_ITEMS)];
        let packed = pack_overflow_bar(budget_px, gap_px, bounded);
        let visible_ids = packed
            .visible_indices
            .into_iter()
            .filter_map(|i| bounded.get(i).map(|item| sanitize_mobile_text(item.id)))
            .collect();
        let overflow_ids = packed
            .overflow_indices
            .into_iter()
            .filter_map(|i| bounded.get(i).map(|item| sanitize_mobile_text(item.id)))
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            visible_ids,
            overflow_ids,
            used_width_px: packed.used_width_px,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::theme::ThemeId;
    use srx_kit::{
        AccordionSection, ActionItemModel, ActionListOrientation, CrumbSegment, StatusSegment,
        TableColumn, TableRow, ToastItem, TreeNodeModel,
    };

    #[test]
    fn surface_form_enforces_44pt_touch_and_64pt_tv_targets() {
        let phone = MobileSurfaceForm::from_viewport(390, false);
        let tablet = MobileSurfaceForm::from_viewport(1024, false);
        let tv = MobileSurfaceForm::from_viewport(1920, true);

        assert_eq!(phone, MobileSurfaceForm::Phone);
        assert_eq!(tablet, MobileSurfaceForm::Tablet);
        assert_eq!(tv, MobileSurfaceForm::Tv10ft);

        assert_eq!(phone.min_target_pt(), 44);
        assert_eq!(tablet.min_target_pt(), 44);
        assert_eq!(tv.min_target_pt(), 64);

        assert!(!phone.is_read_only());
        assert!(!tablet.is_read_only());
        assert!(tv.is_read_only());
    }

    #[test]
    fn snapshots_enforce_safety_seal_bottom_sheet_and_overflow_priority() {
        let mut bar = StatusToastBarModel::new(
            1,
            "Status",
            vec![StatusSegment::new(1, "OK", ToastSeverity::Pass)],
        );
        bar.push_toast(ToastItem::new(1, "Saved", ToastSeverity::Info, 0, 5_000));
        let unsealed = MobileStatusToastView::from_model("status", &bar, 100, false);
        let sealed = MobileStatusToastView::from_model("status", &bar, 100, true);
        assert_eq!(unsealed.toasts.len(), 1);
        assert!(sealed.toasts.is_empty());
        assert_eq!(sealed.segments.len(), 1);

        let sheet = DialogSheetModel::new(
            2,
            "Export",
            "Ready",
            vec![ActionItemModel::new(1, "OK", "")],
            true,
        );
        let phone_sheet =
            MobileDialogSheetView::from_model("dlg", &sheet, 390, false, MobileSurfaceForm::Phone);
        assert!(phone_sheet.visible);
        assert!(phone_sheet.bottom_sheet);
        assert_eq!(phone_sheet.actions[0].min_target_pt, 44);

        let tablet_sheet = MobileDialogSheetView::from_model(
            "dlg",
            &sheet,
            1024,
            false,
            MobileSurfaceForm::Tablet,
        );
        assert!(tablet_sheet.visible);
        assert!(!tablet_sheet.bottom_sheet);

        let sealed_sheet =
            MobileDialogSheetView::from_model("dlg", &sheet, 390, true, MobileSurfaceForm::Phone);
        assert!(!sealed_sheet.visible);
        assert!(sealed_sheet.actions.is_empty());

        let items = [
            OverflowBarItem {
                id: "core",
                min_width_px: 100,
                priority: 0,
            },
            OverflowBarItem {
                id: "secondary",
                min_width_px: 120,
                priority: 1,
            },
            OverflowBarItem {
                id: "help",
                min_width_px: 90,
                priority: 3,
            },
        ];
        let packed = MobileOverflowBarView::pack("bar", 230, 8, &items);
        assert_eq!(packed.visible_ids, vec!["core", "secondary"]);
        assert_eq!(packed.overflow_ids, vec!["help"]);
        assert_eq!(packed.used_width_px, 228);
    }

    #[test]
    fn all_widget_snapshots_serialize_cleanly_to_json() {
        let form = MobileSurfaceForm::Tv10ft;
        let toggle = MobileToggleView::from_model(
            "cvd",
            &ToggleModel::checkbox(1, "CVD", true).with_detail("safe"),
            form,
        );
        assert_eq!(toggle.min_target_pt, 64);
        assert!(toggle.read_only);

        let mut select_model =
            SelectModel::new(2, "Mode", "pick", vec![ActionItemModel::new(1, "Fast", "")]);
        assert!(select_model.open_popup(false));
        let select = MobileSelectView::from_model("mode", &select_model, form);
        assert_eq!(select.options.len(), 1);

        let picker = MobileThemePickerView::from_model(
            "theme",
            &ThemePickerModel::new(3, "Theme", ThemeId::SharbhDark, true),
            form,
        );
        assert!(picker.cvd_safe);

        let actions = MobileActionListView::from_model(
            "acts",
            &ActionListModel::new(
                4,
                "Actions",
                vec![ActionItemModel::new(1, "Run", "now")],
                ActionListOrientation::Vertical,
            ),
            form,
        );
        assert_eq!(actions.items[0].min_target_pt, 64);

        let tree = MobileTreeView::from_model(
            "tree",
            &TreeViewModel::new(
                5,
                "Files",
                vec![
                    TreeNodeModel::branch(1, None, 0, "src", true),
                    TreeNodeModel::leaf(2, Some(0), 1, "lib.rs"),
                ],
            ),
            form,
        );
        assert_eq!(tree.rows.len(), 2);

        let progress =
            MobileProgressView::from_model("budget", &ProgressMeterModel::new(6, "Budget", 5_000));
        assert_eq!(progress.max_bps, MAX_PROGRESS_BPS);

        let crumbs = MobileCrumbTrailView::from_model(
            "crumbs",
            &CrumbTrailModel::new(
                7,
                "Path",
                vec![CrumbSegment::new(1, "crates"), CrumbSegment::new(2, "srx")],
            ),
            40,
        );
        assert!(crumbs.folded.contains("srx"));

        let table = MobileDataTableView::from_model(
            "table",
            &DataTableModel::new(
                8,
                "Peers",
                vec![TableColumn::new(1, "Name", 12)],
                vec![TableRow::new(1, vec!["mac".to_owned()])],
            ),
            5,
            form,
        );
        assert_eq!(table.rows.len(), 1);

        let accordion = MobileAccordionView::from_model(
            "acc",
            &AccordionGroupModel::new(
                9,
                "Help",
                vec![AccordionSection::new(1, "Keys", "D-pad", true)],
                true,
            ),
            form,
        );
        assert_eq!(accordion.sections[0].body, "D-pad");

        let mut field_model = TextFieldModel::new(10, "Query", "search...", 64);
        let _ = field_model.insert_str("abc");
        let field = MobileTextFieldView::from_model("query", &field_model, form);
        assert_eq!(field.text, "abc");

        let encoded = [
            serde_json::to_string(&toggle),
            serde_json::to_string(&select),
            serde_json::to_string(&picker),
            serde_json::to_string(&actions),
            serde_json::to_string(&tree),
            serde_json::to_string(&progress),
            serde_json::to_string(&crumbs),
            serde_json::to_string(&table),
            serde_json::to_string(&accordion),
            serde_json::to_string(&field),
        ];
        for res in encoded {
            match res {
                Ok(json) => assert!(json.starts_with('{')),
                Err(err) => panic!("snapshot serialization failed: {err}"),
            }
        }
    }

    #[test]
    fn core_snapshots_strip_ansi_bidi_and_cap_collections() {
        let form = MobileSurfaceForm::Phone;
        let hostile = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}\u{200B}txt\x1b\n";

        let toggle = MobileToggleView::from_model(
            hostile,
            &ToggleModel::checkbox(1, hostile, true).with_detail(hostile),
            form,
        );
        let mut select_model = SelectModel::new(
            2,
            hostile,
            hostile,
            vec![ActionItemModel::new(1, hostile, "")],
        );
        assert!(select_model.open_popup(false));
        let select = MobileSelectView::from_model(hostile, &select_model, form);
        let picker = MobileThemePickerView::from_model(
            hostile,
            &ThemePickerModel::new(3, hostile, ThemeId::SharbhDark, true),
            form,
        );
        let actions = MobileActionListView::from_model(
            hostile,
            &ActionListModel::new(
                4,
                hostile,
                (0..200)
                    .map(|i| ActionItemModel::new(i, format!("{hostile}-{i}"), hostile))
                    .collect(),
                ActionListOrientation::Vertical,
            ),
            form,
        );
        let mut bar_model = StatusToastBarModel::new(
            5,
            hostile,
            (0..60)
                .map(|i| StatusSegment::new(i, format!("{hostile}-{i}"), ToastSeverity::Pass))
                .collect(),
        );
        for i in 0..40 {
            bar_model.push_toast(ToastItem::new(
                i,
                format!("{hostile}-{i}"),
                ToastSeverity::Info,
                0,
                5_000,
            ));
        }
        let toast_bar = MobileStatusToastView::from_model(hostile, &bar_model, 100, false);
        let tree = MobileTreeView::from_model(
            hostile,
            &TreeViewModel::new(
                6,
                hostile,
                (0..320)
                    .map(|i| TreeNodeModel::leaf(i, None, 0, format!("{hostile}-{i}")))
                    .collect(),
            ),
            form,
        );
        let progress =
            MobileProgressView::from_model(hostile, &ProgressMeterModel::new(7, hostile, 5_000));
        let crumbs = MobileCrumbTrailView::from_model(
            hostile,
            &CrumbTrailModel::new(8, hostile, vec![CrumbSegment::new(1, hostile)]),
            40,
        );
        let table = MobileDataTableView::from_model(
            hostile,
            &DataTableModel::new(
                9,
                hostile,
                (0..50)
                    .map(|i| TableColumn::new(i, format!("{hostile}-c{i}"), 8))
                    .collect(),
                (0..320)
                    .map(|i| TableRow::new(i, (0..50).map(|_| hostile.to_owned()).collect()))
                    .collect(),
            ),
            500,
            form,
        );
        let sheet_model = DialogSheetModel::new(
            10,
            hostile,
            hostile,
            vec![ActionItemModel::new(1, hostile, "")],
            true,
        );
        let sheet_hidden =
            MobileDialogSheetView::from_model(hostile, &sheet_model, 390, true, form);
        let sheet_open = MobileDialogSheetView::from_model(hostile, &sheet_model, 390, false, form);
        let accordion = MobileAccordionView::from_model(
            hostile,
            &AccordionGroupModel::new(
                11,
                hostile,
                (0..90)
                    .map(|i| AccordionSection::new(i, format!("{hostile}-{i}"), hostile, true))
                    .collect(),
                true,
            ),
            form,
        );
        let mut field_model = TextFieldModel::new(12, hostile, hostile, 128);
        let _ = field_model.insert_str(hostile);
        field_model.set_preedit(hostile, &[]);
        field_model.validate_with(|_| TextFieldValidation::Invalid {
            message: hostile.to_owned(),
        });
        let field = MobileTextFieldView::from_model(hostile, &field_model, form);
        let overflow_items: Vec<_> = (0..100)
            .map(|i| OverflowBarItem {
                id: hostile,
                min_width_px: 1,
                priority: i as u8,
            })
            .collect();
        let overflow = MobileOverflowBarView::pack(hostile, 10_000, 1, &overflow_items);

        assert!(actions.items.len() <= MAX_ACTION_ITEMS);
        assert!(toast_bar.toasts.len() <= MAX_TOASTS);
        assert!(toast_bar.segments.len() <= MAX_STATUS_SEGMENTS);
        assert!(tree.rows.len() <= MAX_TREE_ROWS);
        assert!(table.headers.len() <= MAX_TABLE_COLUMNS);
        assert!(table.rows.len() <= MAX_TABLE_ROWS);
        assert!(
            table
                .rows
                .iter()
                .all(|r| r.cells.len() <= MAX_TABLE_COLUMNS)
        );
        assert!(accordion.sections.len() <= MAX_ACCORDION_SECTIONS);
        assert!(overflow.visible_ids.len() + overflow.overflow_ids.len() <= MAX_OVERFLOW_ITEMS);

        for res in [
            serde_json::to_string(&toggle),
            serde_json::to_string(&select),
            serde_json::to_string(&picker),
            serde_json::to_string(&actions),
            serde_json::to_string(&toast_bar),
            serde_json::to_string(&tree),
            serde_json::to_string(&progress),
            serde_json::to_string(&crumbs),
            serde_json::to_string(&table),
            serde_json::to_string(&sheet_hidden),
            serde_json::to_string(&sheet_open),
            serde_json::to_string(&accordion),
            serde_json::to_string(&field),
            serde_json::to_string(&overflow),
        ] {
            match res {
                Ok(json) => {
                    assert!(!json.contains("\\u001b"));
                    assert!(!json.contains('\u{202E}'));
                    assert!(!json.contains('\u{200B}'));
                }
                Err(err) => panic!("snapshot serialization failed: {err}"),
            }
        }
    }
}
