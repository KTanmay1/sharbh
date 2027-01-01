//! Code-level Prangri M2 control models: `ActionListModel`, `ButtonBarModel`, `SplitTabStripModel`.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use crate::components::{SelectionModel, fold_text_ascii};
use crate::secret_compat::LinearSecretMatcher;

/// Hard upper bound on UTF-8 bytes retained for toggle labels and details.
pub const MAX_TOGGLE_LABEL_BYTES: usize = 512;

/// Hard upper bound on items retained inside one [`ActionListModel`].
pub const MAX_ACTION_LIST_ITEMS: usize = 1_024;

/// Hard upper bound on UTF-8 bytes retained for action list and item labels or details.
pub const MAX_ACTION_LABEL_BYTES: usize = 512;

/// Hard upper bound on tabs retained inside one [`SplitTabStripModel`].
pub const MAX_SPLIT_TABS: usize = 64;

/// Hard upper bound on UTF-8 bytes retained for split-tab labels.
pub const MAX_TAB_LABEL_BYTES: usize = 256;

/// Minimum allowed split ratio in basis points (`5%`).
pub const MIN_SPLIT_RATIO_BP: u16 = 500;

/// Maximum allowed split ratio in basis points (`95%`).
pub const MAX_SPLIT_RATIO_BP: u16 = 9_500;

/// Viewport width threshold below which [`SplitTabStripModel`] collapses to one column.
pub const SPLIT_COLLAPSE_WIDTH_PX: u32 = 640;

fn sanitize_bounded(raw: &str, max_bytes: usize) -> String {
    sanitize_scrubbed_bounded(raw, max_bytes)
}

/// One actionable entry inside [`ActionListModel`] or [`ButtonBarModel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionItemModel {
    pub id: u64,
    pub label: String,
    pub detail: String,
    pub disabled: bool,
}

impl ActionItemModel {
    /// Creates a sanitized enabled action item.
    #[must_use]
    pub fn new(id: u64, label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id,
            label: sanitize_bounded(&label.into(), MAX_ACTION_LABEL_BYTES),
            detail: sanitize_bounded(&detail.into(), MAX_ACTION_LABEL_BYTES),
            disabled: false,
        }
    }

    /// Marks this item disabled so roving focus skips it.
    #[must_use]
    pub const fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// Axis layout for [`ActionListModel`] and [`ButtonBarModel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ActionListOrientation {
    #[default]
    Vertical,
    Horizontal,
}

/// Horizontal button-bar alias reusing [`ActionListModel`].
pub type ButtonBarModel = ActionListModel;

/// Generic action list model with disabled-skipping roving focus and folded substring filtering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionListModel {
    widget_id: u64,
    label: String,
    items: Vec<ActionItemModel>,
    orientation: ActionListOrientation,
    focused_idx: Option<usize>,
    filter: String,
    selection: SelectionModel,
}

impl ActionListModel {
    /// Creates an [`ActionListModel`] and focuses the first enabled item.
    #[must_use]
    pub fn new(
        widget_id: u64,
        label: impl Into<String>,
        mut items: Vec<ActionItemModel>,
        orientation: ActionListOrientation,
    ) -> Self {
        items.truncate(MAX_ACTION_LIST_ITEMS);
        let focused_idx = items.iter().position(|item| !item.disabled);
        Self {
            widget_id,
            label: sanitize_bounded(&label.into(), MAX_ACTION_LABEL_BYTES),
            items,
            orientation,
            focused_idx,
            filter: String::new(),
            selection: SelectionModel::new(),
        }
    }

    /// Returns the minimum hit-target edge in logical pixels (`34/44/64`).
    #[must_use]
    pub const fn min_target_px(touch: bool, tv_10ft: bool) -> u16 {
        if tv_10ft {
            64
        } else if touch {
            44
        } else {
            34
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn items(&self) -> &[ActionItemModel] {
        &self.items
    }

    #[must_use]
    pub const fn orientation(&self) -> ActionListOrientation {
        self.orientation
    }

    #[must_use]
    pub const fn focused_index(&self) -> Option<usize> {
        self.focused_idx
    }

    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    #[must_use]
    pub const fn selection(&self) -> &SelectionModel {
        &self.selection
    }

    pub fn selection_mut(&mut self) -> &mut SelectionModel {
        &mut self.selection
    }

    /// Sets the folded substring filter and moves focus to the first matching enabled item.
    pub fn set_filter(&mut self, query: &str) {
        self.filter = sanitize_bounded(query, MAX_ACTION_LABEL_BYTES);
        let visible = self.filtered_indices();
        self.focused_idx = visible
            .into_iter()
            .find(|&idx| self.items.get(idx).is_some_and(|i| !i.disabled));
    }

    /// Returns item indices matching the current folded substring filter.
    #[must_use]
    pub fn filtered_indices(&self) -> Vec<usize> {
        if self.filter.is_empty() {
            return (0..self.items.len()).collect();
        }
        let needle = fold_text_ascii(&self.filter);
        self.items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| {
                let label_fold = fold_text_ascii(&item.label);
                let detail_fold = fold_text_ascii(&item.detail);
                (label_fold.contains(&needle) || detail_fold.contains(&needle)).then_some(idx)
            })
            .collect()
    }

    /// Moves roving focus forward to the next enabled matching item.
    pub fn move_next(&mut self) -> Option<usize> {
        self.step_focus(1)
    }

    /// Moves roving focus backward to the previous enabled matching item.
    pub fn move_prev(&mut self) -> Option<usize> {
        self.step_focus(-1)
    }

    fn step_focus(&mut self, delta: isize) -> Option<usize> {
        let candidates: Vec<usize> = self
            .filtered_indices()
            .into_iter()
            .filter(|&idx| self.items.get(idx).is_some_and(|i| !i.disabled))
            .collect();
        if candidates.is_empty() {
            self.focused_idx = None;
            return None;
        }
        let cur_pos = self
            .focused_idx
            .and_then(|f| candidates.iter().position(|&c| c == f));
        let len = candidates.len() as isize;
        let next_pos = match cur_pos {
            Some(pos) => (pos as isize + delta).rem_euclid(len) as usize,
            None => 0,
        };
        let next = candidates.get(next_pos).copied();
        self.focused_idx = next;
        next
    }

    /// Returns the ID of the currently focused enabled item and records it in selection.
    pub fn activate_focused(&mut self) -> Option<u64> {
        let idx = self.focused_idx?;
        let item = self.items.get(idx)?;
        if item.disabled {
            return None;
        }
        self.selection.select_single(idx);
        Some(item.id)
    }

    /// Focuses and activates item at `idx` when enabled, skipping disabled or out-of-range indices.
    pub fn activate_index(&mut self, idx: usize) -> Option<u64> {
        let item = self.items.get(idx)?;
        if item.disabled {
            return None;
        }
        self.focused_idx = Some(idx);
        self.selection.select_single(idx);
        Some(item.id)
    }
}

/// One tab header entry inside [`SplitTabStripModel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitTabItem {
    pub id: u64,
    pub label: String,
    pub disabled: bool,
}

impl SplitTabItem {
    /// Creates a sanitized enabled tab entry.
    #[must_use]
    pub fn new(id: u64, label: impl Into<String>) -> Self {
        Self {
            id,
            label: sanitize_bounded(&label.into(), MAX_TAB_LABEL_BYTES),
            disabled: false,
        }
    }

    /// Marks this tab disabled so navigation skips it.
    #[must_use]
    pub const fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// Split orientation axis for [`SplitTabStripModel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SplitTabOrientation {
    #[default]
    Row,
    Column,
}

/// Tab strip and resizable split-pane model collapsing to one column below `640 px`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitTabStripModel {
    widget_id: u64,
    label: String,
    tabs: Vec<SplitTabItem>,
    active_tab: usize,
    orientation: SplitTabOrientation,
    committed_ratio_bp: u16,
    preview_ratio_bp: Option<u16>,
    dragging: bool,
}

impl SplitTabStripModel {
    /// Creates a [`SplitTabStripModel`] with ratio clamped to `500..=9_500` bp.
    #[must_use]
    pub fn new(
        widget_id: u64,
        label: impl Into<String>,
        mut tabs: Vec<SplitTabItem>,
        orientation: SplitTabOrientation,
        ratio_bp: u16,
    ) -> Self {
        tabs.truncate(MAX_SPLIT_TABS);
        let active_tab = tabs.iter().position(|t| !t.disabled).unwrap_or(0);
        Self {
            widget_id,
            label: sanitize_bounded(&label.into(), MAX_TAB_LABEL_BYTES),
            tabs,
            active_tab,
            orientation,
            committed_ratio_bp: ratio_bp.clamp(MIN_SPLIT_RATIO_BP, MAX_SPLIT_RATIO_BP),
            preview_ratio_bp: None,
            dragging: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn tabs(&self) -> &[SplitTabItem] {
        &self.tabs
    }

    #[must_use]
    pub const fn active_tab(&self) -> usize {
        self.active_tab
    }

    #[must_use]
    pub const fn orientation(&self) -> SplitTabOrientation {
        self.orientation
    }

    #[must_use]
    pub const fn committed_ratio_bp(&self) -> u16 {
        self.committed_ratio_bp
    }

    #[must_use]
    pub const fn effective_ratio_bp(&self) -> u16 {
        match self.preview_ratio_bp {
            Some(p) => p,
            None => self.committed_ratio_bp,
        }
    }

    #[must_use]
    pub const fn is_dragging(&self) -> bool {
        self.dragging
    }

    #[must_use]
    pub const fn is_collapsed_for_width(&self, viewport_w: u32) -> bool {
        viewport_w < SPLIT_COLLAPSE_WIDTH_PX
    }

    /// Selects `idx` if it exists and is enabled.
    pub fn select_tab(&mut self, idx: usize) -> bool {
        if self.tabs.get(idx).is_some_and(|t| !t.disabled) {
            self.active_tab = idx;
            true
        } else {
            false
        }
    }

    /// Advances selection to the next enabled tab.
    pub fn select_next_tab(&mut self) -> Option<usize> {
        self.step_tab(1)
    }

    /// Moves selection to the previous enabled tab.
    pub fn select_prev_tab(&mut self) -> Option<usize> {
        self.step_tab(-1)
    }

    fn step_tab(&mut self, delta: isize) -> Option<usize> {
        let enabled: Vec<usize> = self
            .tabs
            .iter()
            .enumerate()
            .filter_map(|(i, t)| (!t.disabled).then_some(i))
            .collect();
        if enabled.is_empty() {
            return None;
        }
        let cur = enabled.iter().position(|&i| i == self.active_tab);
        let len = enabled.len() as isize;
        let next_pos = match cur {
            Some(pos) => (pos as isize + delta).rem_euclid(len) as usize,
            None => 0,
        };
        let next = enabled.get(next_pos).copied()?;
        self.active_tab = next;
        Some(next)
    }

    /// Starts an interactive split-divider drag preview.
    pub fn begin_drag(&mut self) {
        self.dragging = true;
        self.preview_ratio_bp = Some(self.committed_ratio_bp);
    }

    /// Updates the clamped drag preview ratio without mutating the committed ratio.
    pub fn preview_ratio_bp(&mut self, ratio_bp: u16) -> u16 {
        let clamped = ratio_bp.clamp(MIN_SPLIT_RATIO_BP, MAX_SPLIT_RATIO_BP);
        self.preview_ratio_bp = Some(clamped);
        clamped
    }

    /// Commits the active drag preview ratio as the new committed split ratio.
    pub fn commit_drag(&mut self) -> u16 {
        if let Some(preview) = self.preview_ratio_bp.take() {
            self.committed_ratio_bp = preview;
        }
        self.dragging = false;
        self.committed_ratio_bp
    }

    /// Cancels an active drag preview and reverts to the last committed ratio.
    pub fn cancel_drag(&mut self) -> u16 {
        self.preview_ratio_bp = None;
        self.dragging = false;
        self.committed_ratio_bp
    }

    /// Nudges the committed split ratio by `delta_bp`, saturating before clamping to `500..=9_500`.
    pub fn nudge_ratio_bp(&mut self, delta_bp: i32) -> u16 {
        let next = i32::from(self.committed_ratio_bp)
            .saturating_add(delta_bp)
            .clamp(i32::from(MIN_SPLIT_RATIO_BP), i32::from(MAX_SPLIT_RATIO_BP))
            as u16;
        self.preview_ratio_bp = None;
        self.dragging = false;
        self.committed_ratio_bp = next;
        next
    }
}

pub(crate) fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

pub(crate) fn sanitize_scrubbed_bounded(raw: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let raw_cap = max_bytes.saturating_mul(4).max(512);
    let bounded = truncate_utf8_prefix(raw, raw_cap);
    let mut final_text =
        crate::secret_compat::scrub_ui_text_csi_safe(&LinearSecretMatcher::default(), bounded);
    if final_text.len() > max_bytes {
        let end = truncate_utf8_prefix(&final_text, max_bytes).len();
        final_text.truncate(end);
    }
    final_text
}

/// Bounds raw input scan, scrubs `K-INV-12` secrets before and after stripping `PN-ASSURE-03`
/// unsafe characters (blocking zero-width, BiDi, and control-split secret smuggling), and
/// truncates to `max_bytes` on a UTF-8 char boundary.
#[must_use]
pub fn sanitize_bounded_ui_text(raw: &str, max_bytes: usize) -> String {
    sanitize_scrubbed_bounded(raw, max_bytes)
}

pub(crate) fn step_cyclic_candidate(
    candidates: &[usize],
    current: Option<usize>,
    delta: isize,
) -> Option<usize> {
    if candidates.is_empty() {
        return None;
    }
    let cur_pos = current.and_then(|c| candidates.iter().position(|&item| item == c));
    let len = candidates.len() as isize;
    let next_pos = match cur_pos {
        Some(pos) => (pos as isize + delta).rem_euclid(len) as usize,
        None => 0,
    };
    candidates.get(next_pos).copied()
}

/// Visual presentation mode for [`ToggleModel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ToggleKind {
    #[default]
    Checkbox,
    Switch,
}

impl ToggleKind {
    /// Returns the non-color ASCII state marker for this kind.
    #[must_use]
    pub const fn marker(self, checked: bool, disabled: bool) -> &'static str {
        if disabled {
            return "[-]";
        }
        match (self, checked) {
            (Self::Checkbox, true) => "[x]",
            (Self::Checkbox, false) => "[ ]",
            (Self::Switch, true) => "[ON ]",
            (Self::Switch, false) => "[OFF]",
        }
    }
}

/// Accessible boolean toggle model supporting `Checkbox` and `Switch` modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToggleModel {
    widget_id: u64,
    kind: ToggleKind,
    label: String,
    detail: Option<String>,
    checked: bool,
    disabled: bool,
    invalid: bool,
    focused: bool,
}

impl ToggleModel {
    /// Creates a checkbox model.
    #[must_use]
    pub fn checkbox(widget_id: u64, label: impl Into<String>, checked: bool) -> Self {
        Self::new(widget_id, ToggleKind::Checkbox, label, checked)
    }

    /// Creates a switch model.
    #[must_use]
    pub fn switch(widget_id: u64, label: impl Into<String>, checked: bool) -> Self {
        Self::new(widget_id, ToggleKind::Switch, label, checked)
    }

    /// Creates a toggle model of the specified [`ToggleKind`].
    #[must_use]
    pub fn new(widget_id: u64, kind: ToggleKind, label: impl Into<String>, checked: bool) -> Self {
        Self {
            widget_id,
            kind,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_TOGGLE_LABEL_BYTES),
            detail: None,
            checked,
            disabled: false,
            invalid: false,
            focused: false,
        }
    }

    #[must_use]
    pub const fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    #[must_use]
    pub const fn with_invalid(mut self, invalid: bool) -> Self {
        self.invalid = invalid;
        self
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(sanitize_scrubbed_bounded(
            &detail.into(),
            MAX_TOGGLE_LABEL_BYTES,
        ));
        self
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub const fn kind(&self) -> ToggleKind {
        self.kind
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    #[must_use]
    pub const fn is_checked(&self) -> bool {
        self.checked
    }

    #[must_use]
    pub const fn is_disabled(&self) -> bool {
        self.disabled
    }

    #[must_use]
    pub const fn is_invalid(&self) -> bool {
        self.invalid
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    #[must_use]
    pub const fn marker(&self) -> &'static str {
        self.kind.marker(self.checked, self.disabled)
    }

    /// Toggles the boolean value when enabled, returning the new value if changed.
    pub fn toggle(&mut self) -> Option<bool> {
        if self.disabled {
            return None;
        }
        self.checked = !self.checked;
        Some(self.checked)
    }

    /// Sets the checked state when enabled and returns whether the value changed.
    pub fn set_checked(&mut self, checked: bool) -> bool {
        if self.disabled || self.checked == checked {
            return false;
        }
        self.checked = checked;
        true
    }
}
