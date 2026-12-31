//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 3 `srx-kit` widget models.

use crate::widgets::escape_html;
use srx_kit::{
    ChipGroupModel, ContextMenuModel, LogLevel, LogStreamViewerModel, MenuItemKind,
    NumericStepperModel, ShortcutHelpSheetModel,
};

const MAX_CHIPS: usize = 64;
const MAX_MENU_ITEMS: usize = 64;
const MAX_LOG_ROWS: usize = 256;
const MAX_SHORTCUT_ROWS: usize = 64;

fn escape_clean_html(input: &str) -> String {
    let mut cleaned = String::with_capacity(input.len());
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
        cleaned.push(ch);
    }
    escape_html(&cleaned)
}

const fn log_level_class(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "srx-widget-fail",
        LogLevel::Warn => "srx-widget-warn",
        LogLevel::Info => "srx-widget-info",
        LogLevel::Trace => "srx-widget-muted",
    }
}

/// Renders a [`NumericStepperModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_numeric_stepper_html(id: &str, model: &NumericStepperModel) -> String {
    let state_cls = if model.is_disabled() || model.is_read_only() {
        " srx-widget-muted"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-stepper{state_cls}\" data-widget-id=\"{id}\">\
<span class=\"srx-widget-muted\">{label}:</span> \
<span class=\"srx-widget-marker\">[-]</span> {display} <span class=\"srx-widget-marker\">[+]</span>\
</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        display = escape_clean_html(&model.format_display()),
    )
}

/// Renders a [`ChipGroupModel`] as zero-JS semantic HTML with non-color markers.
#[must_use]
pub fn render_chip_group_html(id: &str, model: &ChipGroupModel) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-chips\" data-widget-id=\"{id}\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    let active = model.active_index();
    for (idx, chip) in model.chips().iter().take(MAX_CHIPS).enumerate() {
        let cls = if chip.disabled {
            "srx-widget-muted"
        } else if chip.selected || active == Some(idx) {
            "srx-widget-accent"
        } else {
            ""
        };
        out.push_str(&format!(
            "<span class=\"badge {cls}\">{}</span>",
            escape_clean_html(&chip.format_marker()),
        ));
    }
    out.push_str("</div>");
    out
}

/// Renders a [`ContextMenuModel`], returning empty when closed or while `safety_sealed` is true.
#[must_use]
pub fn render_context_menu_html(id: &str, model: &ContextMenuModel, safety_sealed: bool) -> String {
    if !model.is_open() || safety_sealed {
        return String::new();
    }
    let mut out = format!(
        "<ul class=\"srx-widget srx-widget-menu\" data-widget-id=\"{id}\" role=\"menu\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    let active = model.active_index();
    for (idx, item) in model.items().iter().take(MAX_MENU_ITEMS).enumerate() {
        match item.kind {
            MenuItemKind::Separator => {
                out.push_str("<li role=\"separator\">---</li>");
            }
            MenuItemKind::Action => {
                let marker = if item.disabled {
                    "[-]"
                } else if active == Some(idx) {
                    "[>]"
                } else {
                    "[ ]"
                };
                let cls = if item.disabled {
                    "srx-widget-muted"
                } else if active == Some(idx) {
                    "srx-widget-accent"
                } else {
                    ""
                };
                let shortcut = item
                    .shortcut
                    .as_deref()
                    .map(|s| format!(" ({})", escape_clean_html(s)))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "<li role=\"menuitem\" class=\"{cls}\"><span class=\"srx-widget-marker\">{marker}</span> {}{shortcut}</li>",
                    escape_clean_html(&item.label),
                ));
            }
        }
    }
    out.push_str("</ul>");
    out
}

/// Renders a ring-bounded [`LogStreamViewerModel`] as zero-JS escaped HTML.
#[must_use]
pub fn render_log_stream_html(id: &str, model: &LogStreamViewerModel, max_rows: usize) -> String {
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-log-stream\" data-widget-id=\"{id}\" aria-label=\"{label}\">",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for entry in model.visible_entries(max_rows.min(MAX_LOG_ROWS)) {
        let cls = log_level_class(entry.level);
        out.push_str(&format!(
            "<div class=\"{cls}\"><span class=\"srx-widget-marker\">{}</span> <code>{}</code> {}</div>",
            escape_clean_html(entry.level.marker()),
            escape_clean_html(&entry.source),
            escape_clean_html(&entry.message),
        ));
    }
    out.push_str("</div>");
    out
}

/// Renders a [`ShortcutHelpSheetModel`], returning empty when closed or while `safety_sealed` is true.
#[must_use]
pub fn render_shortcut_help_html(
    id: &str,
    model: &ShortcutHelpSheetModel,
    safety_sealed: bool,
    max_rows: usize,
) -> String {
    if !model.is_open() || safety_sealed {
        return String::new();
    }
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-shortcuts\" data-widget-id=\"{id}\" aria-label=\"{title}\"><ul>",
        id = escape_clean_html(id),
        title = escape_clean_html(model.title()),
    );
    for idx in model
        .filtered_indices()
        .into_iter()
        .take(max_rows.min(MAX_SHORTCUT_ROWS))
    {
        let Some(entry) = model.entries().get(idx) else {
            continue;
        };
        out.push_str(&format!(
            "<li><span class=\"badge\">{}</span> <code>{}</code> {}</li>",
            escape_clean_html(&entry.category),
            escape_clean_html(&entry.chord),
            escape_clean_html(&entry.description),
        ));
    }
    out.push_str("</ul></div>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{ChipItem, LogEntry, MenuItem, ShortcutEntry};

    #[test]
    fn batch3_html_presenters_escape_xss_emit_zero_js_and_respect_safety_seal() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let stepper = NumericStepperModel::new(1, xss, 0, 100, 1, 10).with_unit("px");
        let chips = ChipGroupModel::new(
            2,
            xss,
            vec![ChipItem::new(1, xss).with_selected(true)],
            false,
        );
        let menu = ContextMenuModel::new(
            3,
            xss,
            vec![MenuItem::action(1, xss).with_shortcut(xss)],
            0,
            0,
            true,
        );
        let mut logs = LogStreamViewerModel::new(4, xss);
        logs.push_entry(LogEntry::new(1, 1, LogLevel::Error, xss, xss));
        let sheet =
            ShortcutHelpSheetModel::new(5, xss, vec![ShortcutEntry::new(1, xss, xss, xss)], true);

        assert!(render_context_menu_html("m", &menu, true).is_empty());
        assert!(render_shortcut_help_html("s", &sheet, true, 10).is_empty());

        for html in [
            render_numeric_stepper_html(xss, &stepper),
            render_chip_group_html(xss, &chips),
            render_context_menu_html(xss, &menu, false),
            render_log_stream_html(xss, &logs, 10),
            render_shortcut_help_html(xss, &sheet, false, 10),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;script&gt;"));
        }
    }

    #[test]
    fn batch3_html_presenters_strip_ansi_bidi_and_cap_rows() {
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";
        let stepper = NumericStepperModel::new(1, hostile, 0, 100, 1, 10).with_unit(hostile);
        let chips = ChipGroupModel::new(2, hostile, vec![ChipItem::new(1, hostile)], false);
        let menu = ContextMenuModel::new(
            3,
            hostile,
            vec![MenuItem::action(1, hostile).with_shortcut(hostile)],
            0,
            0,
            true,
        );
        let mut logs = LogStreamViewerModel::new(4, hostile);
        for i in 0..400_u64 {
            logs.push_entry(LogEntry::new(i, i, LogLevel::Info, hostile, hostile));
        }
        let entries: Vec<ShortcutEntry> = (0..100_u64)
            .map(|i| ShortcutEntry::new(i, hostile, hostile, format!("{hostile}-{i}")))
            .collect();
        let sheet = ShortcutHelpSheetModel::new(5, hostile, entries, true);

        assert!(render_context_menu_html(hostile, &menu, true).is_empty());
        assert!(render_shortcut_help_html(hostile, &sheet, true, 500).is_empty());

        let log_html = render_log_stream_html(hostile, &logs, 500);
        assert_eq!(log_html.matches("<code>").count(), MAX_LOG_ROWS);

        let sheet_html = render_shortcut_help_html(hostile, &sheet, false, 500);
        assert_eq!(sheet_html.matches("<li>").count(), MAX_SHORTCUT_ROWS);

        for html in [
            render_numeric_stepper_html(hostile, &stepper),
            render_chip_group_html(hostile, &chips),
            render_context_menu_html(hostile, &menu, false),
            log_html,
            sheet_html,
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains("spoof"));
            assert!(!html.chars().any(srx_kit::is_unsafe_ui_char));
            assert!(html.contains("okclean"));
        }
    }
}
