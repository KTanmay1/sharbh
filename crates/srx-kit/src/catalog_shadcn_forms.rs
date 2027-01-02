//! Code-level Prangri shadcn kit form control models (`b1326e80` Wave 1).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use crate::controls::sanitize_scrubbed_bounded;

/// Hard upper bound on UTF-8 bytes retained for kit form text.
pub const MAX_KIT_FORM_BYTES: usize = 512;

/// Hard upper bound on options retained in a [`NativeSelectModel`].
pub const MAX_NATIVE_SELECT_OPTIONS: usize = 32;

/// Labeled form field model with optional validation error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormFieldModel {
    widget_id: u64,
    label: String,
    value: String,
    error: Option<String>,
    focused: bool,
    disabled: bool,
}

impl FormFieldModel {
    /// Creates a sanitized [`FormFieldModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_FORM_BYTES),
            value: sanitize_scrubbed_bounded(&value.into(), MAX_KIT_FORM_BYTES),
            error: None,
            focused: false,
            disabled: false,
        }
    }

    /// Attaches sanitized error text.
    #[must_use]
    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(sanitize_scrubbed_bounded(&error.into(), MAX_KIT_FORM_BYTES));
        self
    }

    /// Marks the field disabled.
    #[must_use]
    pub const fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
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
    pub fn value(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    #[must_use]
    pub const fn is_disabled(&self) -> bool {
        self.disabled
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Replaces the field value when enabled, sanitizing and bounding it.
    pub fn set_value(&mut self, value: impl Into<String>) -> bool {
        if self.disabled {
            return false;
        }
        self.value = sanitize_scrubbed_bounded(&value.into(), MAX_KIT_FORM_BYTES);
        true
    }

    /// Appends one non-control character when enabled and within [`MAX_KIT_FORM_BYTES`].
    pub fn push_char(&mut self, ch: char) -> bool {
        if self.disabled || ch.is_control() || self.value.len() >= MAX_KIT_FORM_BYTES {
            return false;
        }
        self.value.push(ch);
        self.value = sanitize_scrubbed_bounded(&self.value, MAX_KIT_FORM_BYTES);
        true
    }

    /// Removes the last character when enabled and non-empty.
    pub fn backspace(&mut self) -> bool {
        if self.disabled || self.value.is_empty() {
            return false;
        }
        let _ = self.value.pop();
        true
    }

    /// Formats the field label, value, and optional error tag.
    #[must_use]
    pub fn format_summary(&self) -> String {
        match &self.error {
            Some(err) => format!("{}: {} [{err}]", self.label, self.value),
            None => format!("{}: {}", self.label, self.value),
        }
    }
}

/// Input field wrapped with sanitized prefix and suffix addons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputGroupModel {
    widget_id: u64,
    prefix: String,
    value: String,
    suffix: String,
    focused: bool,
}

impl InputGroupModel {
    /// Creates a sanitized [`InputGroupModel`].
    #[must_use]
    pub fn new(
        widget_id: u64,
        prefix: impl Into<String>,
        value: impl Into<String>,
        suffix: impl Into<String>,
    ) -> Self {
        Self {
            widget_id,
            prefix: sanitize_scrubbed_bounded(&prefix.into(), MAX_KIT_FORM_BYTES),
            value: sanitize_scrubbed_bounded(&value.into(), MAX_KIT_FORM_BYTES),
            suffix: sanitize_scrubbed_bounded(&suffix.into(), MAX_KIT_FORM_BYTES),
            focused: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Replaces the value with a sanitized bounded string.
    pub fn set_value(&mut self, value: impl Into<String>) {
        self.value = sanitize_scrubbed_bounded(&value.into(), MAX_KIT_FORM_BYTES);
    }

    /// Appends one non-control character within [`MAX_KIT_FORM_BYTES`].
    pub fn push_char(&mut self, ch: char) -> bool {
        if ch.is_control() || self.value.len() >= MAX_KIT_FORM_BYTES {
            return false;
        }
        self.value.push(ch);
        self.value = sanitize_scrubbed_bounded(&self.value, MAX_KIT_FORM_BYTES);
        true
    }

    /// Removes the last character when non-empty.
    pub fn backspace(&mut self) -> bool {
        if self.value.is_empty() {
            return false;
        }
        let _ = self.value.pop();
        true
    }

    /// Formats prefix, value, and suffix together.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{}{}{}", self.prefix, self.value, self.suffix)
    }
}

/// Compact closed-list select model capped at [`MAX_NATIVE_SELECT_OPTIONS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSelectModel {
    widget_id: u64,
    label: String,
    options: Vec<String>,
    selected: usize,
    focused: bool,
}

impl NativeSelectModel {
    /// Creates a sanitized select model. Empty option lists retain one blank entry.
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, options: Vec<String>) -> Self {
        let mut clean: Vec<String> = options
            .into_iter()
            .take(MAX_NATIVE_SELECT_OPTIONS)
            .map(|opt| sanitize_scrubbed_bounded(&opt, MAX_KIT_FORM_BYTES))
            .collect();
        if clean.is_empty() {
            clean.push(String::new());
        }
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_FORM_BYTES),
            options: clean,
            selected: 0,
            focused: false,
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
    pub fn options(&self) -> &[String] {
        &self.options
    }

    #[must_use]
    pub const fn selected_index(&self) -> usize {
        self.selected
    }

    #[must_use]
    pub fn selected_value(&self) -> &str {
        self.options.get(self.selected).map_or("", String::as_str)
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Selects `index` when in range.
    pub fn select(&mut self, index: usize) -> bool {
        if index >= self.options.len() {
            return false;
        }
        self.selected = index;
        true
    }

    /// Steps selection by `delta` with cyclic wrapping.
    pub fn step(&mut self, delta: i32) -> usize {
        let len = self.options.len();
        if len == 0 {
            return 0;
        }
        let len_i64 = len as i64;
        let next = (self.selected as i64 + i64::from(delta)).rem_euclid(len_i64) as usize;
        self.selected = next;
        next
    }

    /// Formats the select label and active option value.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{}: {}", self.label, self.selected_value())
    }
}
