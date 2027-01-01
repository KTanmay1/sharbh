//! Ratatui presenters for M3b Batch 9 `srx-kit` Prangri widget models.

use crate::widgets::{TuiWidgetTheme, sanitize_tui_text};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use srx_kit::{
    AvatarBadgeModel, FileDropZoneModel, MarkdownBlockKind, MarkdownViewerModel, PinCodeInputModel,
    PresenceStatus, SkeletonPlaceholderModel, format_size_bytes,
};

const MAX_SKELETON_ROWS: usize = 32;
const MAX_DROP_FILES: usize = 64;
const MAX_MARKDOWN_ROWS: usize = 128;

fn width_bar_ascii(width_bps: u16) -> String {
    const CELLS: usize = 12;
    let filled = (usize::from(width_bps.min(10_000)) * CELLS) / 10_000;
    let mut out = String::with_capacity(CELLS);
    for i in 0..CELLS {
        out.push(if i < filled { '=' } else { ' ' });
    }
    out
}

/// Renders an [`AvatarBadgeModel`] as one non-color-safe ASCII line.
#[must_use]
pub fn render_avatar_badge_line(model: &AvatarBadgeModel, theme: &TuiWidgetTheme) -> Line<'static> {
    let status_style = match model.status() {
        PresenceStatus::Online => theme.pass,
        PresenceStatus::Busy => theme.fail,
        PresenceStatus::Away => theme.warn,
        PresenceStatus::Offline => theme.muted,
    };
    let name_style = if model.is_disabled() {
        theme.muted
    } else if model.is_focused() {
        theme.accent.add_modifier(Modifier::BOLD)
    } else {
        theme.fg
    };
    let mut spans = vec![
        Span::styled(
            format!("[{}] ", sanitize_tui_text(model.initials())),
            status_style,
        ),
        Span::styled(sanitize_tui_text(model.display_name()), name_style),
        Span::styled(
            format!(" {}", sanitize_tui_text(model.status().tag())),
            status_style,
        ),
    ];
    if !model.subtitle().is_empty() {
        spans.push(Span::styled(
            format!(" ({})", sanitize_tui_text(model.subtitle())),
            theme.muted,
        ));
    }
    if model.is_disabled() {
        spans.push(Span::styled(" [disabled]", theme.muted));
    }
    Line::from(spans)
}

/// Renders a [`PinCodeInputModel`] using `format_cells()` only (never exposes plaintext digits).
#[must_use]
pub fn render_pin_code_input_line(
    model: &PinCodeInputModel,
    theme: &TuiWidgetTheme,
) -> Line<'static> {
    let mut tags = String::new();
    if model.is_invalid() {
        tags.push_str(" [invalid]");
    }
    if model.is_disabled() {
        tags.push_str(" [disabled]");
    }
    let style = if model.is_disabled() {
        theme.muted
    } else if model.is_invalid() {
        theme.fail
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
            format!("{}{tags}", sanitize_tui_text(&model.format_cells())),
            style,
        ),
    ])
}

/// Renders a deterministic non-animated [`SkeletonPlaceholderModel`], or empty lines when inactive.
#[must_use]
pub fn render_skeleton_placeholder_lines(
    model: &SkeletonPlaceholderModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    if !model.is_active() {
        return Vec::new();
    }
    let mut lines = vec![Line::from(Span::styled(
        format!("{} [loading]", sanitize_tui_text(model.label())),
        theme.muted,
    ))];
    for idx in 0..model.rows().min(MAX_SKELETON_ROWS) {
        let bps = SkeletonPlaceholderModel::row_width_bps(idx);
        lines.push(Line::from(Span::styled(
            format!("  [{}]", width_bar_ascii(bps)),
            theme.muted,
        )));
    }
    lines
}

/// Renders a [`FileDropZoneModel`] with sanitized file entries and binary byte sizes.
#[must_use]
pub fn render_file_drop_zone_lines(
    model: &FileDropZoneModel,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let disabled_tag = if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    let header_style = if model.is_disabled() {
        theme.muted
    } else if model.is_focused() {
        theme.accent.add_modifier(Modifier::BOLD)
    } else {
        theme.muted
    };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "{} ({} files){disabled_tag}",
            sanitize_tui_text(model.label()),
            model.files().len()
        ),
        header_style,
    ))];
    if model.files().is_empty() {
        lines.push(Line::from(Span::styled("  (no files)", theme.muted)));
        return lines;
    }
    let active = model.active_index();
    for (idx, file) in model.files().iter().take(MAX_DROP_FILES).enumerate() {
        let marker = if model.is_focused() && idx == active && !model.is_disabled() {
            "[>]"
        } else {
            "[-]"
        };
        let style = if model.is_disabled() {
            theme.muted
        } else if model.is_focused() && idx == active {
            theme.accent.add_modifier(Modifier::BOLD)
        } else {
            theme.fg
        };
        lines.push(Line::from(Span::styled(
            format!(
                "  {marker} {} ({})",
                sanitize_tui_text(&file.name),
                sanitize_tui_text(&format_size_bytes(file.size_bytes))
            ),
            style,
        )));
    }
    lines
}

/// Renders a bounded slice of [`MarkdownViewerModel`] rows with ASCII block prefixes.
#[must_use]
pub fn render_markdown_viewer_lines(
    model: &MarkdownViewerModel,
    max_rows: usize,
    theme: &TuiWidgetTheme,
) -> Vec<Line<'static>> {
    let header_style = if model.is_focused() {
        theme.accent.add_modifier(Modifier::BOLD)
    } else {
        theme.muted
    };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "{} ({} lines)",
            sanitize_tui_text(model.title()),
            model.lines().len()
        ),
        header_style,
    ))];
    for row in model.visible_lines(max_rows.min(MAX_MARKDOWN_ROWS)) {
        let style = match row.kind {
            MarkdownBlockKind::Heading1
            | MarkdownBlockKind::Heading2
            | MarkdownBlockKind::Heading3 => theme.accent.add_modifier(Modifier::BOLD),
            MarkdownBlockKind::Code | MarkdownBlockKind::Rule => theme.muted,
            MarkdownBlockKind::Quote => theme.warn,
            MarkdownBlockKind::Bullet | MarkdownBlockKind::Paragraph => theme.fg,
        };
        lines.push(Line::from(Span::styled(
            sanitize_tui_text(&row.format_row()),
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
    use srx_kit::SkeletonVariant;
    use srx_proto::FidelityProfile;

    fn nocolor_theme() -> TuiWidgetTheme {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        TuiWidgetTheme::from_palette(&palette, OutputCapability::NoColor, FidelityProfile::Plain)
    }

    #[test]
    fn batch9_presenters_emit_ascii_markers_mask_pin_and_respect_inactive_skeleton() {
        let theme = nocolor_theme();

        let avatar = AvatarBadgeModel::new(1, "Ada Lovelace", PresenceStatus::Online)
            .with_subtitle("Operator");
        let avatar_text = render_avatar_badge_line(&avatar, &theme).to_string();
        assert!(avatar_text.contains("[AL]"));
        assert!(avatar_text.contains("Ada Lovelace"));
        assert!(avatar_text.contains("[ON]"));
        assert!(avatar_text.contains("(Operator)"));

        let mut pin = PinCodeInputModel::new(2, "Pairing PIN", 6).with_masked(true);
        assert!(pin.push_char('4'));
        assert!(pin.push_char('9'));
        assert!(pin.push_char('7'));
        let pin_text = render_pin_code_input_line(&pin, &theme).to_string();
        assert!(pin_text.contains("[*] [*] [*]"));
        assert!(!pin_text.contains('4'));
        assert!(!pin_text.contains('9'));
        assert!(!pin_text.contains('7'));

        let mut skel = SkeletonPlaceholderModel::new(3, "Catalog", SkeletonVariant::Lines, 2);
        assert_eq!(render_skeleton_placeholder_lines(&skel, &theme).len(), 3);
        skel.set_active(false);
        assert!(render_skeleton_placeholder_lines(&skel, &theme).is_empty());

        let mut drop_zone =
            FileDropZoneModel::new(4, "Attachments").with_allowed_extensions(["md", "txt"]);
        assert!(drop_zone.try_add_file(1, "notes.md", 2048).is_ok());
        assert!(drop_zone.try_add_file(2, "../secret.md", 64).is_err());
        let drop_text = render_file_drop_zone_lines(&drop_zone, &theme)
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(drop_text.contains("notes.md (2 KB)"));
        assert!(!drop_text.contains("secret.md"));

        let md = MarkdownViewerModel::new(
            5,
            "Summary",
            "# Heading\n- item\n> quote\n```rs\nfn a(){}\n```",
        );
        let md_lines = render_markdown_viewer_lines(&md, 3, &theme);
        assert_eq!(md_lines.len(), 4);
        assert!(md_lines[1].to_string().contains("# Heading"));
        assert!(md_lines[2].to_string().contains("* item"));
        assert!(md_lines[3].to_string().contains("> quote"));
    }

    #[test]
    fn batch9_presenters_strip_ansi_bidi_mask_pin_and_cap_rows() {
        let theme = nocolor_theme();
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}safe";

        let avatar = AvatarBadgeModel::new(10, hostile, PresenceStatus::Online)
            .with_initials(hostile)
            .with_subtitle(hostile);
        let mut pin = PinCodeInputModel::new(11, hostile, 4).with_masked(true);
        assert!(pin.push_char('6'));
        assert!(pin.push_char('3'));
        let skel = SkeletonPlaceholderModel::new(12, hostile, SkeletonVariant::Lines, 64);
        let mut drop_zone = FileDropZoneModel::new(13, hostile);
        for i in 0..80 {
            let _ = drop_zone.try_add_file(i + 1, &format!("f{i}.txt"), 1024);
        }
        let md_src = (0..200)
            .map(|i| format!("{hostile}-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let md = MarkdownViewerModel::new(14, hostile, &md_src);

        let pin_text = render_pin_code_input_line(&pin, &theme).to_string();
        assert!(pin_text.contains("[*] [*]"));
        assert!(!pin_text.contains('6'));
        assert!(!pin_text.contains('3'));

        let skel_lines = render_skeleton_placeholder_lines(&skel, &theme);
        assert!(skel_lines.len() <= MAX_SKELETON_ROWS + 1);
        let drop_lines = render_file_drop_zone_lines(&drop_zone, &theme);
        assert!(drop_lines.len() <= MAX_DROP_FILES + 1);
        let md_lines = render_markdown_viewer_lines(&md, 500, &theme);
        assert_eq!(md_lines.len(), MAX_MARKDOWN_ROWS + 1);

        let mut all_text = vec![
            render_avatar_badge_line(&avatar, &theme).to_string(),
            pin_text,
        ];
        all_text.extend(skel_lines.into_iter().map(|l| l.to_string()));
        all_text.extend(drop_lines.into_iter().map(|l| l.to_string()));
        all_text.extend(md_lines.into_iter().map(|l| l.to_string()));
        for text in all_text {
            assert!(!text.contains('\x1b'));
            assert!(!text.contains('\u{202E}'));
            assert!(!text.contains('\u{200B}'));
        }
    }
}
