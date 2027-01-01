//! Code-level Prangri M1-M3A UI primitives and core control models (`K-INV-15a`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use std::collections::BTreeSet;

/// Manhattan pixel threshold required before a pointer press promotes to a drag.
pub const DRAG_DEADZONE_PX: i32 = 4;

/// Lazy input-acceptance cooldown enforced after a `SafetyModal` mounts (`300 ms`).
pub const MODAL_COOLDOWN_MS: u64 = 300;

/// Maximum IME preedit clauses retained inside [`PreeditState`].
pub const MAX_PREEDIT_CLAUSES: usize = 64;

/// Maximum selected indices retained inside [`SelectionModel`].
pub const MAX_SELECTED_ITEMS: usize = 4_096;

/// Hard upper bound on UTF-8 bytes allowed for direct local text edits.
pub const MAX_LOCAL_EDIT_BYTES: usize = 1_023;

/// Hard upper bound on committed/preedit UTF-8 bytes accepted by [`TextFieldModel`].
pub const MAX_TEXT_FIELD_BYTES: usize = 65_536;

/// Hard upper bound on UTF-8 bytes retained for text-field metadata.
pub const MAX_TEXT_FIELD_META_BYTES: usize = 512;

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

/// ASD-STE100 micro-hint emitted when `Esc` is blocked by an active approval card.
pub const APPROVAL_ESC_HINT: &str =
    "Approval pending. Press Alt+A to minimize, or choose Allow or Deny.";

/// Returns `true` for control, BiDi, zero-width, invisible filler, or Unicode Tag characters.
#[must_use]
pub fn is_unsafe_ui_char(ch: char) -> bool {
    ch.is_control()
        || srx_proto::is_invisible_format(ch)
        || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Strips control, BiDi, invisible filler, and Unicode Tag characters (`INV-GUI-02`).
#[must_use]
pub fn strip_unsafe_ui_chars(raw: &str) -> String {
    raw.chars().filter(|&ch| !is_unsafe_ui_char(ch)).collect()
}

/// Deterministic ASCII and common Latin folding for case- and diacritic-insensitive filtering.
#[must_use]
pub fn fold_text_ascii(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(16_384));
    for ch in raw.chars() {
        match ch {
            'À'..='Å' | 'à'..='å' | 'Ā' | 'ā' | 'Ă' | 'ă' | 'Ą' | 'ą' => out.push('a'),
            'Æ' | 'æ' => out.push_str("ae"),
            'Ç' | 'ç' | 'Ć' | 'ć' | 'Č' | 'č' => out.push('c'),
            'Ð' | 'ð' | 'Ď' | 'ď' => out.push('d'),
            'È'..='Ë' | 'è'..='ë' | 'Ē' | 'ē' | 'Ę' | 'ę' | 'Ě' | 'ě' => out.push('e'),
            'Ì'..='Ï' | 'ì'..='ï' | 'Ī' | 'ī' => out.push('i'),
            'Ł' | 'ł' => out.push('l'),
            'Ñ' | 'ñ' | 'Ń' | 'ń' | 'Ň' | 'ň' => out.push('n'),
            'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' | 'Ō' | 'ō' => out.push('o'),
            'Œ' | 'œ' => out.push_str("oe"),
            'Ŕ' | 'ŕ' | 'Ř' | 'ř' => out.push('r'),
            'Ś' | 'ś' | 'Š' | 'š' | 'Ş' | 'ş' => out.push('s'),
            'ß' | 'ẞ' => out.push_str("ss"),
            'Ť' | 'ť' => out.push('t'),
            'Ù'..='Ü' | 'ù'..='ü' | 'Ū' | 'ū' | 'Ů' | 'ů' => out.push('u'),
            'Ý' | 'ý' | 'ÿ' => out.push('y'),
            'Ź' | 'ź' | 'Ż' | 'ż' | 'Ž' | 'ž' => out.push('z'),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬀ' => out.push_str("ff"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            c if c.is_ascii() => out.push(c.to_ascii_lowercase()),
            c => {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn sanitize_bounded(raw: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let bounded = crate::controls::truncate_utf8_prefix(raw, max_bytes.saturating_mul(4).max(512));
    let mut cleaned = strip_unsafe_ui_chars(bounded);
    if cleaned.len() > max_bytes {
        let end = crate::controls::truncate_utf8_prefix(&cleaned, max_bytes).len();
        cleaned.truncate(end);
    }
    cleaned
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut end = idx.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Input kind checked against the lazy `300 ms` `SafetyModal` cooldown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModalConfirmInput {
    PointerDown,
    PointerUp,
    KeyConfirm,
}

/// Pointer capture state machine with drag dead-zone, abort-on-modal, and lazy `300 ms` cooldown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PointerCapture {
    owner: Option<u64>,
    start_x: i32,
    start_y: i32,
    dragging: bool,
    modal_mount_ms: Option<u64>,
    modal_cooldown_until_ms: Option<u64>,
    fresh_down_after_cooldown: bool,
    cooldown_rejections: u64,
}

impl PointerCapture {
    /// Creates an idle pointer capture state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            owner: None,
            start_x: 0,
            start_y: 0,
            dragging: false,
            modal_mount_ms: None,
            modal_cooldown_until_ms: None,
            fresh_down_after_cooldown: false,
            cooldown_rejections: 0,
        }
    }

    #[must_use]
    pub const fn owner(&self) -> Option<u64> {
        self.owner
    }

    #[must_use]
    pub const fn is_dragging(&self) -> bool {
        self.dragging
    }

    #[must_use]
    pub const fn modal_cooldown_until_ms(&self) -> Option<u64> {
        self.modal_cooldown_until_ms
    }

    #[must_use]
    pub const fn cooldown_rejections(&self) -> u64 {
        self.cooldown_rejections
    }

    /// Begins pointer capture for `owner_id` at `(x, y)`.
    pub fn begin_capture(&mut self, owner_id: u64, x: i32, y: i32) {
        self.owner = Some(owner_id);
        self.start_x = x;
        self.start_y = y;
        self.dragging = false;
    }

    /// Updates pointer coordinates and promotes to drag once Manhattan delta reaches [`DRAG_DEADZONE_PX`].
    pub fn update_pointer(&mut self, x: i32, y: i32) -> bool {
        if self.owner.is_none() {
            return false;
        }
        if !self.dragging {
            let dx = i64::from(x) - i64::from(self.start_x);
            let dy = i64::from(y) - i64::from(self.start_y);
            if dx.abs().saturating_add(dy.abs()) >= i64::from(DRAG_DEADZONE_PX) {
                self.dragging = true;
            }
        }
        self.dragging
    }

    /// Releases active pointer capture and clears drag state.
    pub fn end_capture(&mut self) {
        self.owner = None;
        self.dragging = false;
    }

    /// Aborts active capture/drag and arms the lazy `300 ms` safety modal cooldown.
    pub fn on_safety_modal_mount(&mut self, now_ms: u64) {
        self.end_capture();
        self.modal_mount_ms = Some(now_ms);
        self.modal_cooldown_until_ms = Some(now_ms.saturating_add(MODAL_COOLDOWN_MS));
        self.fresh_down_after_cooldown = false;
    }

    /// Clears safety modal cooldown state after dismissal.
    pub fn on_safety_modal_dismiss(&mut self) {
        self.modal_mount_ms = None;
        self.modal_cooldown_until_ms = None;
        self.fresh_down_after_cooldown = false;
    }

    /// Checks whether a safety modal confirm input clears the lazy `300 ms` cooldown.
    ///
    /// Re-anchors the cooldown deadline when `now_ms < mount_ms` (clock regression).
    pub fn allow_modal_confirm(&mut self, input: ModalConfirmInput, now_ms: u64) -> bool {
        let Some(mount_ms) = self.modal_mount_ms else {
            return true;
        };
        let until_ms = self
            .modal_cooldown_until_ms
            .unwrap_or_else(|| mount_ms.saturating_add(MODAL_COOLDOWN_MS));
        if now_ms < mount_ms {
            self.modal_mount_ms = Some(now_ms);
            self.modal_cooldown_until_ms = Some(now_ms.saturating_add(MODAL_COOLDOWN_MS));
            self.fresh_down_after_cooldown = false;
            self.cooldown_rejections = self.cooldown_rejections.saturating_add(1);
            return false;
        }
        if now_ms < until_ms {
            self.cooldown_rejections = self.cooldown_rejections.saturating_add(1);
            return false;
        }
        match input {
            ModalConfirmInput::PointerDown => {
                self.fresh_down_after_cooldown = true;
                true
            }
            ModalConfirmInput::PointerUp => {
                if self.fresh_down_after_cooldown {
                    true
                } else {
                    self.cooldown_rejections = self.cooldown_rejections.saturating_add(1);
                    false
                }
            }
            ModalConfirmInput::KeyConfirm => true,
        }
    }
}

/// Input modality that caused the current focus state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FocusModality {
    Pointer,
    Keyboard,
    #[default]
    Programmatic,
}

/// Computes whether the outer focus ring should render for the active surface and modality.
#[must_use]
pub const fn should_show_focus_ring(
    modality: FocusModality,
    high_contrast: bool,
    tv_10ft: bool,
    _is_text_control: bool,
) -> bool {
    if high_contrast || tv_10ft {
        return true;
    }
    matches!(
        modality,
        FocusModality::Keyboard | FocusModality::Programmatic
    )
}

/// Result of resolving `Esc` through [`EscPrecedence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscOutcome {
    BlockedBySafetyModal(&'static str),
    CancelledPreedit,
    ClosedPopover,
    ClearedFilterOrSelection,
    DismissedOverlay,
    Ignored,
}

/// Deterministic `Esc` precedence chain placing unminimized safety modals first.
pub struct EscPrecedence;

impl EscPrecedence {
    /// Resolves `Esc` without requiring `feature = "editor"`.
    #[must_use]
    pub const fn resolve_core(
        safety_modal_active: bool,
        safety_minimized: bool,
        focus_in_safety_modal: bool,
        preedit_active: bool,
        popover_open: bool,
        has_filter_or_selection: bool,
        has_dismissible_overlay: bool,
    ) -> EscOutcome {
        if safety_modal_active && !safety_minimized {
            if focus_in_safety_modal && preedit_active {
                return EscOutcome::CancelledPreedit;
            }
            return EscOutcome::BlockedBySafetyModal(APPROVAL_ESC_HINT);
        }
        if preedit_active {
            return EscOutcome::CancelledPreedit;
        }
        if popover_open {
            return EscOutcome::ClosedPopover;
        }
        if has_filter_or_selection {
            return EscOutcome::ClearedFilterOrSelection;
        }
        if has_dismissible_overlay {
            return EscOutcome::DismissedOverlay;
        }
        EscOutcome::Ignored
    }

    /// Resolves `Esc` directly against an [`crate::overlay::OverlayDispatcher`].
    #[cfg(feature = "editor")]
    pub fn resolve_with_overlays(
        overlays: &mut crate::overlay::OverlayDispatcher,
        safety_minimized: bool,
        focus_in_safety_modal: bool,
        preedit_active: bool,
        popover_open: bool,
        has_filter_or_selection: bool,
    ) -> (EscOutcome, Option<crate::overlay::OverlayKind>) {
        let safety_active = overlays.contains(crate::overlay::OverlayKind::ApprovalCard);
        let outcome = Self::resolve_core(
            safety_active,
            safety_minimized,
            focus_in_safety_modal,
            preedit_active,
            popover_open,
            has_filter_or_selection,
            !overlays.is_empty(),
        );
        if outcome == EscOutcome::DismissedOverlay {
            let dismissed = overlays.handle_escape();
            if dismissed.is_some() {
                (EscOutcome::DismissedOverlay, dismissed)
            } else {
                (EscOutcome::Ignored, None)
            }
        } else {
            (outcome, None)
        }
    }
}

/// Fail-closed guard verifying local text edits match revision, mount generation, and limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalEditGuard {
    pub text_bytes: usize,
    pub ime_preedit_active: bool,
    pub is_focused: bool,
    pub is_enabled: bool,
    pub is_readonly: bool,
    pub safety_modal_active: bool,
    pub expected_rev: u64,
    pub actual_rev: u64,
    pub expected_mount_gen: u64,
    pub actual_mount_gen: u64,
}

impl LocalEditGuard {
    /// Returns `true` only when every edit safety precondition holds.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.text_bytes <= MAX_LOCAL_EDIT_BYTES
            && !self.ime_preedit_active
            && self.is_focused
            && self.is_enabled
            && !self.is_readonly
            && !self.safety_modal_active
            && self.expected_rev == self.actual_rev
            && self.expected_mount_gen == self.actual_mount_gen
    }
}

/// Byte span describing one highlighted IME preedit composition clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreeditClause {
    pub start_byte: usize,
    pub end_byte: usize,
    pub active: bool,
}

/// Bounded IME composition state with UTF-8 char-boundary validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreeditState {
    text: String,
    clauses: Vec<PreeditClause>,
}

impl PreeditState {
    /// Creates an empty preedit composition state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            text: String::new(),
            clauses: Vec::new(),
        }
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn clauses(&self) -> &[PreeditClause] {
        &self.clauses
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Updates preedit text and validates clause spans on UTF-8 char boundaries.
    pub fn set(&mut self, raw: &str, max_bytes: usize, clauses: &[PreeditClause]) -> bool {
        let cleaned = sanitize_bounded(raw, max_bytes);
        if clauses.len() > MAX_PREEDIT_CLAUSES {
            return false;
        }
        for clause in clauses {
            if clause.start_byte > clause.end_byte
                || clause.end_byte > cleaned.len()
                || !cleaned.is_char_boundary(clause.start_byte)
                || !cleaned.is_char_boundary(clause.end_byte)
            {
                return false;
            }
        }
        self.text = cleaned;
        self.clauses = clauses.to_vec();
        true
    }

    /// Clears all composition text and clauses.
    pub fn clear(&mut self) {
        self.text.clear();
        self.clauses.clear();
    }
}

/// Bounded single/multi/range selection model over item indices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionModel {
    selected: BTreeSet<usize>,
    anchor: Option<usize>,
}

impl SelectionModel {
    /// Creates an empty selection model.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            selected: BTreeSet::new(),
            anchor: None,
        }
    }

    #[must_use]
    pub fn contains(&self, idx: usize) -> bool {
        self.selected.contains(&idx)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.selected.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    /// Clears all selected indices and anchor state.
    pub fn clear(&mut self) {
        self.selected.clear();
        self.anchor = None;
    }

    /// Replaces selection with a single index.
    pub fn select_single(&mut self, idx: usize) {
        self.selected.clear();
        self.selected.insert(idx);
        self.anchor = Some(idx);
    }

    /// Toggles membership of `idx`, respecting [`MAX_SELECTED_ITEMS`].
    pub fn toggle(&mut self, idx: usize) -> bool {
        if self.selected.remove(&idx) {
            self.anchor = Some(idx);
            return false;
        }
        if self.selected.len() >= MAX_SELECTED_ITEMS {
            return false;
        }
        self.selected.insert(idx);
        self.anchor = Some(idx);
        true
    }

    /// Selects the inclusive range from the anchor to `end`, capped at [`MAX_SELECTED_ITEMS`].
    pub fn select_range_to(&mut self, end: usize) {
        let start = self.anchor.unwrap_or(end);
        let (lo, hi) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        self.selected.clear();
        for idx in lo..=hi {
            if self.selected.len() >= MAX_SELECTED_ITEMS {
                break;
            }
            self.selected.insert(idx);
        }
        self.anchor = Some(start);
    }
}

/// Validation result produced by a caller-supplied validator hook.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TextFieldValidation {
    #[default]
    Valid,
    Invalid {
        message: String,
    },
}

impl TextFieldValidation {
    /// Reports whether validation succeeded.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// Single-line text-field model with IME preedit freeze, sanitization, and validator hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextFieldModel {
    widget_id: u64,
    label: String,
    placeholder: String,
    text: String,
    cursor_byte: usize,
    preedit: PreeditState,
    buffer_rev: u64,
    focused: bool,
    disabled: bool,
    read_only: bool,
    max_bytes: usize,
    validation: TextFieldValidation,
}

impl TextFieldModel {
    /// Creates an empty [`TextFieldModel`] capped at `max_bytes` UTF-8 bytes.
    #[must_use]
    pub fn new(
        widget_id: u64,
        label: impl Into<String>,
        placeholder: impl Into<String>,
        max_bytes: usize,
    ) -> Self {
        Self {
            widget_id,
            label: crate::controls::sanitize_scrubbed_bounded(
                &label.into(),
                MAX_TEXT_FIELD_META_BYTES,
            ),
            placeholder: crate::controls::sanitize_scrubbed_bounded(
                &placeholder.into(),
                MAX_TEXT_FIELD_META_BYTES,
            ),
            text: String::new(),
            cursor_byte: 0,
            preedit: PreeditState::new(),
            buffer_rev: 0,
            focused: false,
            disabled: false,
            read_only: false,
            max_bytes: max_bytes.min(MAX_TEXT_FIELD_BYTES),
            validation: TextFieldValidation::Valid,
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
    pub fn placeholder(&self) -> &str {
        &self.placeholder
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns live field text scrubbed for K-INV-12 secrets and unsafe UI characters.
    #[must_use]
    pub fn display_text(&self) -> String {
        crate::controls::sanitize_scrubbed_bounded(&self.text, self.max_bytes)
    }

    /// Returns live IME preedit text scrubbed for K-INV-12 secrets and unsafe UI characters.
    #[must_use]
    pub fn display_preedit(&self) -> String {
        crate::controls::sanitize_scrubbed_bounded(self.preedit.text(), self.max_bytes)
    }

    #[must_use]
    pub const fn cursor_byte(&self) -> usize {
        self.cursor_byte
    }

    #[must_use]
    pub const fn preedit(&self) -> &PreeditState {
        &self.preedit
    }

    #[must_use]
    pub const fn buffer_rev(&self) -> u64 {
        self.buffer_rev
    }

    #[must_use]
    pub const fn validation(&self) -> &TextFieldValidation {
        &self.validation
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    #[must_use]
    pub const fn is_disabled(&self) -> bool {
        self.disabled
    }

    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused && !self.disabled;
    }

    pub fn set_disabled(&mut self, disabled: bool) {
        self.disabled = disabled;
        if disabled {
            self.focused = false;
        }
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// Inserts sanitized single-line text when editable and not composing IME preedit.
    pub fn insert_str(&mut self, raw: &str) -> bool {
        if self.disabled || self.read_only || !self.preedit.is_empty() {
            return false;
        }
        let remaining = self.max_bytes.saturating_sub(self.text.len());
        if remaining == 0 {
            return false;
        }
        let clean = sanitize_bounded(raw, remaining);
        if clean.is_empty() {
            return false;
        }
        self.cursor_byte = floor_char_boundary(&self.text, self.cursor_byte);
        self.text.insert_str(self.cursor_byte, &clean);
        self.cursor_byte = self.cursor_byte.saturating_add(clean.len());
        self.buffer_rev = self.buffer_rev.saturating_add(1);
        true
    }

    /// Deletes one Unicode scalar before the cursor when editable and not composing.
    pub fn backspace(&mut self) -> bool {
        if self.disabled || self.read_only || !self.preedit.is_empty() || self.cursor_byte == 0 {
            return false;
        }
        self.cursor_byte = floor_char_boundary(&self.text, self.cursor_byte);
        if self.cursor_byte == 0 {
            return false;
        }
        let prev = floor_char_boundary(&self.text, self.cursor_byte - 1);
        self.text.drain(prev..self.cursor_byte);
        self.cursor_byte = prev;
        self.buffer_rev = self.buffer_rev.saturating_add(1);
        true
    }

    /// Updates IME preedit composition without advancing `buffer_rev`.
    pub fn set_preedit(&mut self, raw: &str, clauses: &[PreeditClause]) -> bool {
        if self.disabled || self.read_only {
            return false;
        }
        let remaining = self.max_bytes.saturating_sub(self.text.len());
        self.preedit.set(raw, remaining, clauses)
    }

    /// Cancels active IME preedit without advancing `buffer_rev`.
    pub fn cancel_preedit(&mut self) -> bool {
        if self.preedit.is_empty() {
            return false;
        }
        self.preedit.clear();
        true
    }

    /// Commits sanitized IME preedit text and advances `buffer_rev` once.
    pub fn commit_preedit(&mut self, raw: &str) -> bool {
        if self.disabled || self.read_only {
            return false;
        }
        self.preedit.clear();
        self.insert_str(raw)
    }

    /// Runs a caller-supplied validator hook and stores its sanitized result.
    pub fn validate_with<F: FnOnce(&str) -> TextFieldValidation>(&mut self, f: F) -> bool {
        self.validation = match f(&self.text) {
            TextFieldValidation::Valid => TextFieldValidation::Valid,
            TextFieldValidation::Invalid { message } => TextFieldValidation::Invalid {
                message: crate::controls::sanitize_scrubbed_bounded(
                    &message,
                    MAX_TEXT_FIELD_META_BYTES,
                ),
            },
        };
        self.validation.is_valid()
    }

    /// Builds a fail-closed [`LocalEditGuard`] for this field.
    #[must_use]
    pub fn local_edit_guard(
        &self,
        safety_modal_active: bool,
        expected_rev: u64,
        expected_mount_gen: u64,
        actual_mount_gen: u64,
    ) -> LocalEditGuard {
        LocalEditGuard {
            text_bytes: self.text.len(),
            ime_preedit_active: !self.preedit.is_empty(),
            is_focused: self.focused,
            is_enabled: !self.disabled,
            is_readonly: self.read_only,
            safety_modal_active,
            expected_rev,
            actual_rev: self.buffer_rev,
            expected_mount_gen,
            actual_mount_gen,
        }
    }
}
