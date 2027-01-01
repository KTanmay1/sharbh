//! Zero-JS, zero-inline-style HTML presenters for M3b Batch 9 `srx-kit` widget models.

use crate::widgets::escape_clean_html;
use srx_kit::{
    AvatarBadgeModel, FileDropZoneModel, MarkdownBlockKind, MarkdownViewerModel, PinCodeInputModel,
    PresenceStatus, SkeletonPlaceholderModel, format_size_bytes,
};

const MAX_SKELETON_ROWS: usize = 32;
const MAX_DROP_FILES: usize = 64;
const MAX_MARKDOWN_ROWS: usize = 128;

const fn presence_class(status: PresenceStatus) -> &'static str {
    match status {
        PresenceStatus::Online => "srx-widget-pass",
        PresenceStatus::Busy => "srx-widget-fail",
        PresenceStatus::Away => "srx-widget-warn",
        PresenceStatus::Offline => "srx-widget-muted",
    }
}

/// Renders an [`AvatarBadgeModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_avatar_badge_html(id: &str, model: &AvatarBadgeModel) -> String {
    let status_cls = presence_class(model.status());
    let subtitle = if model.subtitle().is_empty() {
        String::new()
    } else {
        format!(
            " <span class=\"srx-widget-muted\">({})</span>",
            escape_clean_html(model.subtitle())
        )
    };
    let disabled_tag = if model.is_disabled() {
        " [disabled]"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-avatar\" data-widget-id=\"{id}\">\
<span class=\"badge {status_cls}\">[{initials}]</span> <strong>{name}</strong> \
<span class=\"badge {status_cls}\">{tag}</span>{subtitle}{disabled_tag}</div>",
        id = escape_clean_html(id),
        initials = escape_clean_html(model.initials()),
        name = escape_clean_html(model.display_name()),
        tag = escape_clean_html(model.status().tag()),
    )
}

/// Renders a [`PinCodeInputModel`] using `format_cells()` only (never exposes plaintext digits).
#[must_use]
pub fn render_pin_code_input_html(id: &str, model: &PinCodeInputModel) -> String {
    let mut tags = String::new();
    if model.is_invalid() {
        tags.push_str(" [invalid]");
    }
    if model.is_disabled() {
        tags.push_str(" [disabled]");
    }
    let cls = if model.is_disabled() {
        " srx-widget-muted"
    } else if model.is_invalid() {
        " srx-widget-fail"
    } else {
        ""
    };
    format!(
        "<div class=\"srx-widget srx-widget-pin{cls}\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label}:</span> <code>{cells}</code>{tags}</div>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        cells = escape_clean_html(&model.format_cells()),
    )
}

/// Renders a deterministic non-animated [`SkeletonPlaceholderModel`] with `data-width-bps`.
///
/// Returns an empty string when inactive. Emits zero inline styles.
#[must_use]
pub fn render_skeleton_placeholder_html(id: &str, model: &SkeletonPlaceholderModel) -> String {
    if !model.is_active() {
        return String::new();
    }
    let mut out = format!(
        "<div class=\"srx-widget srx-widget-skeleton\" data-widget-id=\"{id}\" aria-busy=\"true\" aria-label=\"{label}\">\
<span class=\"srx-widget-muted\">{label} [loading]</span><ul>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
    );
    for idx in 0..model.rows().min(MAX_SKELETON_ROWS) {
        let bps = SkeletonPlaceholderModel::row_width_bps(idx);
        out.push_str(&format!(
            "<li class=\"srx-widget-skeleton-row\" data-width-bps=\"{bps}\"></li>"
        ));
    }
    out.push_str("</ul></div>");
    out
}

/// Renders a [`FileDropZoneModel`] as zero-JS semantic HTML.
#[must_use]
pub fn render_file_drop_zone_html(id: &str, model: &FileDropZoneModel) -> String {
    let cls = if model.is_disabled() {
        " srx-widget-muted"
    } else {
        ""
    };
    let mut out = format!(
        "<section class=\"srx-widget srx-widget-drop-zone{cls}\" data-widget-id=\"{id}\" aria-label=\"{label}\">\
<div><span class=\"srx-widget-muted\">{label}</span> <span class=\"badge\">{count} files</span></div><ul>",
        id = escape_clean_html(id),
        label = escape_clean_html(model.label()),
        count = model.files().len(),
    );
    if model.files().is_empty() {
        out.push_str("<li class=\"srx-widget-muted\">(no files)</li>");
    } else {
        for file in model.files().iter().take(MAX_DROP_FILES) {
            out.push_str(&format!(
                "<li>{} <span class=\"srx-widget-muted\">({})</span></li>",
                escape_clean_html(&file.name),
                escape_clean_html(&format_size_bytes(file.size_bytes)),
            ));
        }
    }
    out.push_str("</ul></section>");
    out
}

/// Renders a bounded slice of [`MarkdownViewerModel`] rows as zero-JS semantic HTML.
#[must_use]
pub fn render_markdown_viewer_html(
    id: &str,
    model: &MarkdownViewerModel,
    max_rows: usize,
) -> String {
    let mut out = format!(
        "<article class=\"srx-widget srx-widget-markdown\" data-widget-id=\"{id}\" aria-label=\"{title}\">\
<div class=\"srx-widget-muted\">{title} ({total} lines)</div><ul>",
        id = escape_clean_html(id),
        title = escape_clean_html(model.title()),
        total = model.lines().len(),
    );
    for row in model.visible_lines(max_rows.min(MAX_MARKDOWN_ROWS)) {
        let cls = match row.kind {
            MarkdownBlockKind::Heading1
            | MarkdownBlockKind::Heading2
            | MarkdownBlockKind::Heading3 => "srx-widget-accent",
            MarkdownBlockKind::Code | MarkdownBlockKind::Rule => "srx-widget-muted",
            MarkdownBlockKind::Quote => "srx-widget-warn",
            MarkdownBlockKind::Bullet | MarkdownBlockKind::Paragraph => "",
        };
        out.push_str(&format!(
            "<li class=\"{cls}\">{}</li>",
            escape_clean_html(&row.format_row()),
        ));
    }
    out.push_str("</ul></article>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::SkeletonVariant;

    #[test]
    fn batch9_html_presenters_escape_xss_mask_pin_and_emit_zero_js() {
        let xss = "<script>alert(1)</script>\" onclick=\"x";
        let avatar = AvatarBadgeModel::new(1, xss, PresenceStatus::Online).with_subtitle(xss);
        let mut pin = PinCodeInputModel::new(2, xss, 4).with_masked(true);
        assert!(pin.push_char('8'));
        assert!(pin.push_char('3'));
        let mut skel = SkeletonPlaceholderModel::new(3, xss, SkeletonVariant::Lines, 2);
        let mut drop_zone = FileDropZoneModel::new(4, xss);
        assert!(drop_zone.try_add_file(1, "note<tag>.txt", 128).is_ok());
        let md = MarkdownViewerModel::new(5, xss, xss);

        let pin_html = render_pin_code_input_html(xss, &pin);
        assert!(pin_html.contains("[*] [*]"));
        assert!(!pin_html.contains(">8<"));
        assert!(!pin_html.contains(">3<"));

        for html in [
            render_avatar_badge_html(xss, &avatar),
            pin_html,
            render_skeleton_placeholder_html(xss, &skel),
            render_file_drop_zone_html(xss, &drop_zone),
            render_markdown_viewer_html(xss, &md, 3),
        ] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(html.contains("&lt;script&gt;") || html.contains("note&lt;tag&gt;.txt"));
            assert!(!html.contains("onclick=\"x\""));
        }

        skel.set_active(false);
        assert!(render_skeleton_placeholder_html("skel", &skel).is_empty());
    }

    #[test]
    fn batch9_html_presenters_strip_ansi_bidi_mask_pin_and_cap_rows() {
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}<script>alert(1)</script>";
        let avatar = AvatarBadgeModel::new(10, hostile, PresenceStatus::Online)
            .with_initials(hostile)
            .with_subtitle(hostile);
        let mut pin = PinCodeInputModel::new(11, hostile, 4).with_masked(true);
        assert!(pin.push_char('7'));
        assert!(pin.push_char('2'));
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

        let pin_html = render_pin_code_input_html(hostile, &pin);
        assert!(pin_html.contains("[*] [*]"));
        assert!(!pin_html.contains(">7<"));
        assert!(!pin_html.contains(">2<"));

        let skel_html = render_skeleton_placeholder_html(hostile, &skel);
        assert!(skel_html.matches("<li ").count() <= MAX_SKELETON_ROWS);
        let drop_html = render_file_drop_zone_html(hostile, &drop_zone);
        assert!(drop_html.matches("<li>").count() <= MAX_DROP_FILES);
        let md_html = render_markdown_viewer_html(hostile, &md, 500);
        assert_eq!(md_html.matches("<li ").count(), MAX_MARKDOWN_ROWS);

        for html in [
            render_avatar_badge_html(hostile, &avatar),
            pin_html,
            skel_html,
            drop_html,
            md_html,
        ] {
            assert!(!html.contains('\x1b'));
            assert!(!html.contains('\u{202E}'));
            assert!(!html.contains('\u{200B}'));
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(!html.contains("javascript:"));
        }
    }
}
