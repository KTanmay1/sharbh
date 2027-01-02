//! Code-level Prangri shadcn kit atom control models (`b1326e80` Wave 1).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use crate::controls::sanitize_scrubbed_bounded;

/// Hard upper bound on UTF-8 bytes retained for kit atom labels.
pub const MAX_KIT_ATOM_BYTES: usize = 256;

/// Semantic tone for [`StatusBadgeModel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BadgeTone {
    #[default]
    Neutral,
    Info,
    Pass,
    Warn,
    Fail,
}

impl BadgeTone {
    /// Returns the non-color ASCII marker for this tone.
    #[must_use]
    pub const fn marker(self) -> &'static str {
        match self {
            Self::Neutral => "[.]",
            Self::Info => "[i]",
            Self::Pass => "[v]",
            Self::Warn => "[!]",
            Self::Fail => "[X]",
        }
    }
}

/// Compact semantic status badge model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusBadgeModel {
    widget_id: u64,
    label: String,
    tone: BadgeTone,
}

impl StatusBadgeModel {
    /// Creates a sanitized [`StatusBadgeModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, tone: BadgeTone) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_ATOM_BYTES),
            tone,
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
    pub const fn tone(&self) -> BadgeTone {
        self.tone
    }

    /// Formats the badge with its non-color tone marker.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{} {}", self.tone.marker(), self.label)
    }
}

/// Form field label bound to a control identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldLabelModel {
    widget_id: u64,
    text: String,
    required: bool,
}

impl FieldLabelModel {
    /// Creates a sanitized [`FieldLabelModel`].
    #[must_use]
    pub fn new(widget_id: u64, text: impl Into<String>) -> Self {
        Self {
            widget_id,
            text: sanitize_scrubbed_bounded(&text.into(), MAX_KIT_ATOM_BYTES),
            required: false,
        }
    }

    /// Marks the related control as required.
    #[must_use]
    pub const fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub const fn is_required(&self) -> bool {
        self.required
    }

    /// Formats the label with an ASCII required indicator when set.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if self.required {
            format!("{} *", self.text)
        } else {
            self.text.clone()
        }
    }
}

/// Host-driven spinner indicator model with `0 Hz` idle behavior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpinnerIndicatorModel {
    widget_id: u64,
    label: String,
    phase: u8,
    active: bool,
}

impl SpinnerIndicatorModel {
    /// Creates a sanitized active [`SpinnerIndicatorModel`] at phase `0`.
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_ATOM_BYTES),
            phase: 0,
            active: true,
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
    pub const fn phase(&self) -> u8 {
        self.phase
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Sets the host-driven phase modulo `4`.
    pub fn set_phase(&mut self, phase: u8) {
        self.phase = phase % 4;
    }

    /// Advances the host-driven phase modulo `4` and returns the new phase.
    pub fn advance_phase(&mut self) -> u8 {
        self.phase = (self.phase + 1) % 4;
        self.phase
    }

    /// Shows or hides the active spinner state.
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    /// Returns the non-color ASCII spinner frame marker for `phase`.
    #[must_use]
    pub const fn marker(phase: u8) -> &'static str {
        match phase % 4 {
            0 => "[|]",
            1 => "[/]",
            2 => "[-]",
            _ => "[\\]",
        }
    }

    /// Formats the current spinner status summary.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if !self.active {
            "[IDLE]".to_owned()
        } else {
            format!("{} {}", Self::marker(self.phase), self.label)
        }
    }
}

/// Keyboard chord display model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KbdChordModel {
    widget_id: u64,
    chord: String,
}

impl KbdChordModel {
    /// Creates a sanitized [`KbdChordModel`].
    #[must_use]
    pub fn new(widget_id: u64, chord: impl Into<String>) -> Self {
        Self {
            widget_id,
            chord: sanitize_scrubbed_bounded(&chord.into(), MAX_KIT_ATOM_BYTES),
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn chord(&self) -> &str {
        &self.chord
    }

    /// Formats the chord in brackets.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("[{}]", self.chord)
    }
}

/// Visual horizontal or vertical separator rule model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeparatorRuleModel {
    widget_id: u64,
    label: String,
    vertical: bool,
}

impl SeparatorRuleModel {
    /// Creates a sanitized [`SeparatorRuleModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, vertical: bool) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_ATOM_BYTES),
            vertical,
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
    pub const fn is_vertical(&self) -> bool {
        self.vertical
    }

    /// Returns the non-color ASCII divider marker.
    #[must_use]
    pub const fn marker(&self) -> &'static str {
        if self.vertical { "|" } else { "---" }
    }
}

/// Aspect-ratio container model clamping zero ratios to `1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspectRatioBoxModel {
    widget_id: u64,
    label: String,
    width_ratio: u16,
    height_ratio: u16,
}

impl AspectRatioBoxModel {
    /// Creates a sanitized [`AspectRatioBoxModel`]. Zero ratios clamp to `1`.
    #[must_use]
    pub fn new(
        widget_id: u64,
        label: impl Into<String>,
        width_ratio: u16,
        height_ratio: u16,
    ) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_ATOM_BYTES),
            width_ratio: width_ratio.max(1),
            height_ratio: height_ratio.max(1),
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
    pub const fn width_ratio(&self) -> u16 {
        self.width_ratio
    }

    #[must_use]
    pub const fn height_ratio(&self) -> u16 {
        self.height_ratio
    }

    /// Computes a clamped height that preserves the stored ratio inside `width`.
    #[must_use]
    pub const fn height_for_width(&self, width: u32) -> u32 {
        let scaled = width.saturating_mul(self.height_ratio as u32);
        let h = scaled / (self.width_ratio as u32);
        if h == 0 { 1 } else { h }
    }

    /// Formats the ratio and label summary.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{}:{} {}", self.width_ratio, self.height_ratio, self.label)
    }
}

/// Typography role for [`TypeBlockModel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TypeRole {
    #[default]
    Body,
    Heading,
    Muted,
    Code,
}

/// Typography block model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeBlockModel {
    widget_id: u64,
    text: String,
    role: TypeRole,
}

impl TypeBlockModel {
    /// Creates a sanitized [`TypeBlockModel`].
    #[must_use]
    pub fn new(widget_id: u64, text: impl Into<String>, role: TypeRole) -> Self {
        Self {
            widget_id,
            text: sanitize_scrubbed_bounded(&text.into(), MAX_KIT_ATOM_BYTES),
            role,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub const fn role(&self) -> TypeRole {
        self.role
    }

    /// Formats the text with its role prefix marker.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let prefix = match self.role {
            TypeRole::Heading => "# ",
            TypeRole::Muted => "~ ",
            TypeRole::Code => "`",
            TypeRole::Body => "",
        };
        format!("{prefix}{}", self.text)
    }
}

/// Text reading direction for [`DirectionScopeModel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TextDirection {
    #[default]
    Ltr,
    Rtl,
}

impl TextDirection {
    /// Returns the short uppercase direction tag.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Ltr => "LTR",
            Self::Rtl => "RTL",
        }
    }
}

/// Direction scope toggle model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectionScopeModel {
    widget_id: u64,
    label: String,
    direction: TextDirection,
    focused: bool,
}

impl DirectionScopeModel {
    /// Creates a sanitized [`DirectionScopeModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, direction: TextDirection) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_ATOM_BYTES),
            direction,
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
    pub const fn direction(&self) -> TextDirection {
        self.direction
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Toggles between `Ltr` and `Rtl` and returns the new direction.
    pub fn toggle(&mut self) -> TextDirection {
        self.direction = match self.direction {
            TextDirection::Ltr => TextDirection::Rtl,
            TextDirection::Rtl => TextDirection::Ltr,
        };
        self.direction
    }

    /// Formats the direction tag and label.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{} {}", self.direction.tag(), self.label)
    }
}
