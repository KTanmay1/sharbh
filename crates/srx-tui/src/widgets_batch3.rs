//! Ratatui presenters for M3b Batch 3 `srx-kit` Prangri widget models.

use crate::widgets::TuiWidgetTheme;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use srx_kit::{
    ChipGroupModel, ContextMenuModel, LogLevel, LogStreamViewerModel, MenuItemKind,
    NumericStepperModel, ShortcutHelpSheetModel,
};

const MAX_CHIPS: usize = 64;
const MAX_MENU_ITEMS: usize = 64;
const MAX_LOG_ROWS: usize = 256;
const MAX_SHORTCUT_ROWS: usize = 64;

fn sanitize_tui_text(input: &str) -> String {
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

/// Renders a [`NumericStepperModel`] as one non-color-safe ASCII line.
#[must_use]
pub fn render_numeric_stepper_line(
    model: &NumericStepperModel,
    theme: &TuiWidgetTheme,
) -> Line<'static> {
    let style = if model.is_disabled() || model.is_read_only() {
        theme.muted
    } else if model.is_focused() {
        theme.accent.add_modifier(Modifier::BOLD)
    } else {
        theme.fg
    };
    Line::from(vec![
        Span::styled(
            format!("{}: ", sanitize_tui_text(model.label())),
            theme.muted,
        ),
        Span::styled(
            format!("[-] {} [+]", sanitize_tui_text(&model.format_display())),
            style,
        ),
    ])
}

/// Renders a [`ChipGroupModel`] with ASCII markers (`[*]` / `[ ]` / `[-]`).
#[must_use]
pub fn render_chip_group_line(model: &ChipGroupModel, theme: &TuiWidgetTheme) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{}: ", sanitize_tui_text(model.label())),
        theme.muted,
    )];
    let active = model.active_index();
    for (idx, chip) in model.chips().iter().take(MAX_CHIPS).enumerate() {
        let style = if chip.disabled {
            theme.muted
        } else if chip.selected || active == Some(idx) {
            theme.accent
        } else {
            theme.fg
        };
        if idx > 0 {
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled(
            sanitize_tui_text(&chip.format_marker()),
            style,
        ));
    }
    Line::from(spans)
}

/// Renders a [`ContextMenuModel`], returning empty when closed or while `safety_sealed` is true.
#[must_use]
pub fn render_context_menu_lines(
    model: &ContextMenuModel,
    safety_sealed: bool,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_open() || safety_sealed {
        return Vec::new();
    }
    let mut lines = vec![Line::from(Span::styled(
        sanitize_tui_text(model.label()),
        theme.accent.add_modifier(Modifier::BOLD),
    ))];
    let active = model.active_index();
    for (idx, item) in model.items().iter().take(MAX_MENU_ITEMS).enumerate() {
        match item.kind {
            MenuItemKind::Separator => {
                lines.push(Line::from(Span::styled("---", theme.muted)));
            }
            MenuItemKind::Action => {
                let is_active = active == Some(idx);
                let marker = if item.disabled {
                    "[-] "
                } else if is_active {
                    "[>] "
                } else {
                    "    "
                };
                let style = if item.disabled {
                    theme.muted
                } else if is_active {
                    theme.accent
                } else {
                    theme.fg
                };
                let shortcut = item
                    .shortcut
                    .as_deref()
                    .map(|s| format!(" ({})", sanitize_tui_text(s)))
                    .unwrap_or_default();
                lines.push(Line::from(Span::styled(
                    format!("{marker}{}{shortcut}", sanitize_tui_text(&item.label)),
                    style,
                )));
            }
        }
    }
    lines
}

/// Renders a ring-bounded [`LogStreamViewerModel`] honoring `min_level` and filter query.
#[must_use]
pub fn render_log_stream_lines(
    model: &LogStreamViewerModel,
    max_rows: usize,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let follow = if model.follow_tail() { " [TAIL]" } else { "" };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "{} [min:{}]{follow}",
            sanitize_tui_text(model.label()),
            model.min_level().marker()
        ),
        theme.accent.add_modifier(Modifier::BOLD),
    ))];
    for entry in model.visible_entries(max_rows.min(MAX_LOG_ROWS)) {
        let style = match entry.level {
            LogLevel::Error => theme.fail,
            LogLevel::Warn => theme.warn,
            LogLevel::Info => theme.fg,
            LogLevel::Trace => theme.muted,
        };
        lines.push(Line::from(Span::styled(
            format!(
                "{} [{}] {}",
                entry.level.marker(),
                sanitize_tui_text(&entry.source),
                sanitize_tui_text(&entry.message)
            ),
            style,
        )));
    }
    lines
}

/// Renders a [`ShortcutHelpSheetModel`], returning empty when closed or while `safety_sealed` is true.
#[must_use]
pub fn render_shortcut_help_lines(
    model: &ShortcutHelpSheetModel,
    safety_sealed: bool,
    max_rows: usize,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_open() || safety_sealed {
        return Vec::new();
    }
    let mut lines = vec![Line::from(Span::styled(
        sanitize_tui_text(model.title()),
        theme.accent.add_modifier(Modifier::BOLD),
    ))];
    for idx in model
        .filtered_indices()
        .into_iter()
        .take(max_rows.min(MAX_SHORTCUT_ROWS))
    {
        let Some(entry) = model.entries().get(idx) else {
            continue;
        };
        lines.push(Line::from(Span::styled(
            format!(
                "[{}] {} - {}",
                sanitize_tui_text(&entry.category),
                sanitize_tui_text(&entry.chord),
                sanitize_tui_text(&entry.description)
            ),
            theme.fg,
        )));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::{OutputCapability, ThemeId};
    use srx_kit::{ChipItem, LogEntry, MenuItem, ShortcutEntry};
    use srx_proto::FidelityProfile;

    fn nocolor_theme() -> TuiWidgetTheme {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        TuiWidgetTheme::from_palette(&palette, OutputCapability::NoColor, FidelityProfile::Plain)
    }

    #[test]
    fn batch3_presenters_emit_ascii_markers_and_enforce_safety_seal() {
        let theme = nocolor_theme();

        let stepper = NumericStepperModel::new(1, "Timeout", 10, 500, 10, 120).with_unit("ms");
        let stepper_text = render_numeric_stepper_line(&stepper, &theme).to_string();
        assert!(stepper_text.contains("Timeout:"));
        assert!(stepper_text.contains("[-]"));
        assert!(stepper_text.contains("[+]"));
        assert!(stepper_text.contains("120"));

        let chips = ChipGroupModel::new(
            2,
            "Provider",
            vec![
                ChipItem::new(1, "all").with_selected(true),
                ChipItem::new(2, "claude"),
            ],
            false,
        );
        let chips_text = render_chip_group_line(&chips, &theme).to_string();
        assert!(chips_text.contains("Provider:"));
        assert!(chips_text.contains("all"));
        assert!(chips_text.contains("claude"));

        let menu = ContextMenuModel::new(
            3,
            "Actions",
            vec![
                MenuItem::action(1, "Run").with_shortcut("Enter"),
                MenuItem::separator(2),
                MenuItem::action(3, "Disabled").with_disabled(true),
            ],
            0,
            0,
            true,
        );
        assert!(render_context_menu_lines(&menu, true, &theme).is_empty());
        let menu_text: String = render_context_menu_lines(&menu, false, &theme)
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(menu_text.contains("[>] Run (Enter)"));
        assert!(menu_text.contains("---"));
        assert!(menu_text.contains("[-] Disabled"));

        let mut logs = LogStreamViewerModel::new(4, "Logs");
        logs.push_entry(LogEntry::new(1, 1, LogLevel::Trace, "sys", "hidden"));
        logs.push_entry(LogEntry::new(2, 2, LogLevel::Warn, "net", "retrying"));
        logs.set_min_level(LogLevel::Warn);
        let log_text: String = render_log_stream_lines(&logs, 10, &theme)
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!log_text.contains("hidden"));
        assert!(log_text.contains("[WRN] [net] retrying"));

        let mut sheet = ShortcutHelpSheetModel::new(
            5,
            "Shortcuts",
            vec![
                ShortcutEntry::new(1, "Nav", "j/k", "Move focus"),
                ShortcutEntry::new(2, "Edit", "Ctrl+S", "Save buffer"),
            ],
            true,
        );
        assert!(render_shortcut_help_lines(&sheet, true, 10, &theme).is_empty());
        sheet.set_filter_query("save");
        let sheet_text: String = render_shortcut_help_lines(&sheet, false, 10, &theme)
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!sheet_text.contains("Move focus"));
        assert!(sheet_text.contains("[Edit] Ctrl+S - Save buffer"));
    }

    #[test]
    fn batch3_tui_presenters_strip_ansi_bidi_and_cap_rows() {
        let theme = nocolor_theme();
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";

        let stepper = NumericStepperModel::new(1, hostile, 0, 100, 1, 10).with_unit(hostile);
        let stepper_s = render_numeric_stepper_line(&stepper, &theme).to_string();
        assert!(!stepper_s.contains('\x1b'));
        assert!(!stepper_s.contains("spoof"));
        assert!(!stepper_s.chars().any(srx_kit::is_unsafe_ui_char));
        assert!(stepper_s.contains("okclean"));

        let chips = ChipGroupModel::new(2, hostile, vec![ChipItem::new(1, hostile)], false);
        let chips_s = render_chip_group_line(&chips, &theme).to_string();
        assert!(!chips_s.contains('\x1b'));
        assert!(!chips_s.contains("spoof"));
        assert!(!chips_s.chars().any(srx_kit::is_unsafe_ui_char));
        assert!(chips_s.contains("okclean"));

        let menu = ContextMenuModel::new(
            3,
            hostile,
            vec![MenuItem::action(1, hostile).with_shortcut(hostile)],
            0,
            0,
            true,
        );
        assert!(render_context_menu_lines(&menu, true, &theme).is_empty());
        for line in render_context_menu_lines(&menu, false, &theme) {
            let s = line.to_string();
            assert!(!s.contains('\x1b'));
            assert!(!s.contains("spoof"));
            assert!(!s.chars().any(srx_kit::is_unsafe_ui_char));
            assert!(s.contains("okclean"));
        }

        let mut logs = LogStreamViewerModel::new(4, hostile);
        for i in 0..400_u64 {
            logs.push_entry(LogEntry::new(i, i, LogLevel::Info, hostile, hostile));
        }
        let log_lines = render_log_stream_lines(&logs, 500, &theme);
        assert_eq!(log_lines.len(), MAX_LOG_ROWS + 1);
        for line in log_lines {
            let s = line.to_string();
            assert!(!s.contains('\x1b'));
            assert!(!s.contains("spoof"));
            assert!(!s.chars().any(srx_kit::is_unsafe_ui_char));
        }

        let entries: Vec<ShortcutEntry> = (0..100_u64)
            .map(|i| ShortcutEntry::new(i, hostile, hostile, format!("{hostile}-{i}")))
            .collect();
        let sheet = ShortcutHelpSheetModel::new(5, hostile, entries, true);
        assert!(render_shortcut_help_lines(&sheet, true, 500, &theme).is_empty());
        let sheet_lines = render_shortcut_help_lines(&sheet, false, 500, &theme);
        assert_eq!(sheet_lines.len(), MAX_SHORTCUT_ROWS + 1);
        for line in sheet_lines {
            let s = line.to_string();
            assert!(!s.contains('\x1b'));
            assert!(!s.contains("spoof"));
            assert!(!s.chars().any(srx_kit::is_unsafe_ui_char));
        }
    }
}
