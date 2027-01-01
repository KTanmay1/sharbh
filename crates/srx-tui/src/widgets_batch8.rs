//! Ratatui presenters for M3b Batch 8 `srx-kit` Prangri widget models.

use crate::widgets::{TuiWidgetTheme, sanitize_tui_text};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use srx_kit::{
    HotkeyRecorderModel, MetricBarChartModel, NotificationCenterModel, RatingControlModel,
    TimeInputModel, ToastSeverity,
};

const MAX_CHART_BARS: usize = 64;
const MAX_NOTIFICATION_ROWS: usize = 128;

fn ratio_bar_ascii(ratio_bps: u16) -> String {
    const CELLS: usize = 10;
    let filled = (usize::from(ratio_bps.min(10_000)) * CELLS) / 10_000;
    let mut out = String::with_capacity(CELLS);
    for i in 0..CELLS {
        out.push(if i < filled { '#' } else { '-' });
    }
    out
}

/// Renders a [`HotkeyRecorderModel`] as one non-color-safe ASCII line.
#[must_use]
pub fn render_hotkey_recorder_line(
    model: &HotkeyRecorderModel,
    theme: &TuiWidgetTheme,
) -> Line<'static> {
    let mut tags = String::new();
    if model.is_recording() {
        tags.push_str(" [REC]");
    }
    if model.is_disabled() {
        tags.push_str(" [disabled]");
    }
    let style = if model.is_disabled() {
        theme.muted
    } else if model.is_recording() || model.is_focused() {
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
            format!("{}{tags}", sanitize_tui_text(&model.display_chord())),
            style,
        ),
    ])
}

/// Renders a [`RatingControlModel`] with non-color ASCII star markers.
#[must_use]
pub fn render_rating_control_line(
    model: &RatingControlModel,
    theme: &TuiWidgetTheme,
) -> Line<'static> {
    let ro = if model.is_read_only() { " [RO]" } else { "" };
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
            format!(
                "{} ({}/{}){ro}",
                sanitize_tui_text(&model.format_stars()),
                model.value(),
                model.max_stars()
            ),
            style,
        ),
    ])
}

/// Renders a [`TimeInputModel`] with active segment tag.
#[must_use]
pub fn render_time_input_line(model: &TimeInputModel, theme: &TuiWidgetTheme) -> Line<'static> {
    let disabled_tag = if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    let style = if model.is_disabled() {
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
            format!(
                "{} [{}]{disabled_tag}",
                sanitize_tui_text(&model.format_display()),
                sanitize_tui_text(model.active_segment().tag())
            ),
            style,
        ),
    ])
}

/// Renders a horizontal [`MetricBarChartModel`] using ASCII bars.
#[must_use]
pub fn render_metric_bar_chart_lines(
    model: &MetricBarChartModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        format!("{}:", sanitize_tui_text(model.label())),
        theme.muted,
    ))];
    let active = model.active_index();
    let unit = sanitize_tui_text(model.unit());
    for (idx, bar) in model.bars().iter().take(MAX_CHART_BARS).enumerate() {
        let ratio = model.bar_ratio_bps(bar.value);
        let style = match bar.severity {
            ToastSeverity::Pass => theme.pass,
            ToastSeverity::Warn => theme.warn,
            ToastSeverity::Fail => theme.fail,
            ToastSeverity::Info => theme.accent,
        };
        let style = if model.is_focused() && idx == active {
            style.add_modifier(Modifier::BOLD)
        } else {
            style
        };
        lines.push(Line::from(Span::styled(
            format!(
                "{} {}: [{}] {}{unit}",
                sanitize_tui_text(bar.severity_marker()),
                sanitize_tui_text(&bar.label),
                ratio_bar_ascii(ratio),
                bar.value,
            ),
            style,
        )));
    }
    lines
}

/// Renders a [`NotificationCenterModel`] inbox bounded to `max_rows`.
#[must_use]
pub fn render_notification_center_lines(
    model: &NotificationCenterModel,
    max_rows: usize,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let filter_tag = if model.unread_only() { " [unread]" } else { "" };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "{} (unread={}){filter_tag}",
            sanitize_tui_text(model.label()),
            model.unread_count()
        ),
        if model.is_focused() {
            theme.accent.add_modifier(Modifier::BOLD)
        } else {
            theme.muted
        },
    ))];
    for entry in model.visible_entries(max_rows.min(MAX_NOTIFICATION_ROWS)) {
        let style = match entry.severity {
            ToastSeverity::Pass => theme.pass,
            ToastSeverity::Warn => theme.warn,
            ToastSeverity::Fail => theme.fail,
            ToastSeverity::Info => theme.fg,
        };
        lines.push(Line::from(Span::styled(
            sanitize_tui_text(&entry.format_row()),
            style,
        )));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::{OutputCapability, ThemeId};
    use srx_kit::{ChartBar, KeyBinding, NotificationEntry, TimeValue};
    use srx_proto::FidelityProfile;

    fn nocolor_theme() -> TuiWidgetTheme {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        TuiWidgetTheme::from_palette(&palette, OutputCapability::NoColor, FidelityProfile::Plain)
    }

    #[test]
    fn batch8_presenters_emit_ascii_markers_and_handle_unread_filter() {
        let theme = nocolor_theme();

        let mut hotkey = HotkeyRecorderModel::new(
            1,
            "Palette",
            Some(KeyBinding::new(true, false, true, false, "P")),
        );
        assert!(
            render_hotkey_recorder_line(&hotkey, &theme)
                .to_string()
                .contains("Ctrl+Shift+P")
        );
        assert!(hotkey.begin_recording());
        assert!(
            render_hotkey_recorder_line(&hotkey, &theme)
                .to_string()
                .contains("[REC]")
        );

        let rating = RatingControlModel::new(2, "Quality", 5, 4).with_read_only(true);
        let rating_text = render_rating_control_line(&rating, &theme).to_string();
        assert!(rating_text.contains("(4/5) [RO]"));

        let time = TimeInputModel::new(3, "Run At", TimeValue::new(9, 30, 0));
        let time_text = render_time_input_line(&time, &theme).to_string();
        assert!(time_text.contains("Run At: 09:30"));

        let chart = MetricBarChartModel::new(
            4,
            "Metrics",
            vec![
                ChartBar::new(1, "Pass", 80, ToastSeverity::Pass),
                ChartBar::new(2, "Fail", 20, ToastSeverity::Fail),
            ],
        )
        .with_unit("%")
        .with_max_value(100);
        let chart_text = render_metric_bar_chart_lines(&chart, &theme)
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(chart_text.contains("Pass: [########--] 80%"));
        assert!(chart_text.contains("Fail: [##--------] 20%"));

        let mut inbox = NotificationCenterModel::new(5, "Alerts");
        inbox
            .push(NotificationEntry::new(1, ToastSeverity::Warn, "Old", "Read", 1).with_read(true));
        inbox.push(NotificationEntry::new(
            2,
            ToastSeverity::Fail,
            "New",
            "Unread",
            2,
        ));
        assert_eq!(render_notification_center_lines(&inbox, 4, &theme).len(), 3);
        inbox.set_unread_only(true);
        let filtered = render_notification_center_lines(&inbox, 4, &theme);
        assert_eq!(filtered.len(), 2);
        assert!(filtered[0].to_string().contains("[unread]"));
        assert!(filtered[1].to_string().contains("New"));
    }

    #[test]
    fn batch8_tui_presenters_strip_ansi_bidi_and_cap_rows() {
        let theme = nocolor_theme();
        let hostile = "\x1b[31m\x1b]0;t\x07\u{202E}\u{200B}Val";
        assert_eq!(sanitize_tui_text(hostile), "Val");

        let hk = HotkeyRecorderModel::new(
            10,
            hostile,
            Some(KeyBinding::new(true, false, false, false, hostile)),
        );
        let rating = RatingControlModel::new(11, hostile, 5, 3);
        let time = TimeInputModel::new(12, hostile, TimeValue::new(8, 0, 0));
        let chart = MetricBarChartModel::new(
            13,
            hostile,
            (0..80u64)
                .map(|i| ChartBar::new(i + 1, hostile, i + 1, ToastSeverity::Info))
                .collect(),
        )
        .with_unit(hostile);
        let chart_lines = render_metric_bar_chart_lines(&chart, &theme);
        assert!(chart_lines.len() <= 1 + MAX_CHART_BARS);

        let mut inbox = NotificationCenterModel::new(14, hostile);
        for i in 0..160u64 {
            inbox.push(NotificationEntry::new(
                i + 1,
                ToastSeverity::Warn,
                hostile,
                hostile,
                i,
            ));
        }
        let inbox_lines = render_notification_center_lines(&inbox, 500, &theme);
        assert!(inbox_lines.len() <= 1 + MAX_NOTIFICATION_ROWS);

        for line in [
            render_hotkey_recorder_line(&hk, &theme),
            render_rating_control_line(&rating, &theme),
            render_time_input_line(&time, &theme),
        ]
        .into_iter()
        .chain(chart_lines)
        .chain(inbox_lines)
        {
            let s = line.to_string();
            assert!(!s.contains('\x1b'));
            assert!(!s.contains('\u{202E}'));
            assert!(!s.contains('\u{200B}'));
        }
    }
}
