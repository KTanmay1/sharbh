//! GPUI presenters for code-level Prangri M3B Batch 9 models (`63`-widget catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    AvatarBadgeModel, FileDropZoneModel, MarkdownViewerModel, PinCodeInputModel,
    SkeletonPlaceholderModel, SkeletonVariant, format_size_bytes, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_SKELETON_ROWS: usize = 32;
const MAX_ALLOWED_EXTS: usize = 16;
const MAX_DROP_FILES: usize = 128;
const MAX_MARKDOWN_ROWS: usize = 256;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders an [`AvatarBadgeModel`] with initials badge and non-color presence tag.
pub fn render_avatar_badge_div(
    id: impl Into<String>,
    model: &AvatarBadgeModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("avatar-badge", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let status_tag = sanitize_ui_text(model.status().tag());
    let status_label = sanitize_ui_text(model.status().label());
    let status_text = if model.is_disabled() {
        format!("{status_tag} [-]")
    } else {
        format!("{status_tag} {status_label}")
    };
    let display_name = sanitize_ui_text(model.display_name());
    let subtitle = sanitize_ui_text(model.subtitle());
    let name_line = if subtitle.is_empty() {
        display_name
    } else {
        format!("{display_name} · {subtitle}")
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(8.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .min_w_0()
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(3.0))
                        .rounded(px(style.radius_px.max(0.0)))
                        .border_1()
                        .border_color(style.border)
                        .text_color(fg)
                        .child(sanitize_ui_text(model.initials())),
                )
                .child(div().min_w_0().truncate().text_color(fg).child(name_line)),
        )
        .child(div().text_color(style.muted).child(status_text))
}

/// Renders an [`AvatarBadgeModel`] element.
pub fn render_avatar_badge(
    id: &'static str,
    model: &AvatarBadgeModel,
    style: &ControlStyle,
) -> AnyElement {
    render_avatar_badge_div(id, model, style).into_any_element()
}

/// Renders a [`PinCodeInputModel`] with masked or visible ASCII cells.
pub fn render_pin_code_input_div(
    id: impl Into<String>,
    model: &PinCodeInputModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("pin-code-input", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let tag = if model.is_disabled() {
        " [-]"
    } else if model.is_invalid() {
        " [!]"
    } else if model.is_complete() {
        " [OK]"
    } else {
        ""
    };
    let border_c = if ring || model.is_invalid() {
        style.accent
    } else {
        style.border
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(6.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(border_c)
        .text_xs()
        .child(
            div()
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(format!(
                    "{} ({}/{}){}",
                    sanitize_ui_text(model.label()),
                    model.filled_count(),
                    model.length(),
                    tag
                )),
        )
        .child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(style.border)
                .text_color(if model.is_disabled() {
                    style.muted
                } else {
                    style.fg
                })
                .child(sanitize_ui_text(&model.format_cells())),
        )
}

/// Renders a [`PinCodeInputModel`] element.
pub fn render_pin_code_input(
    id: &'static str,
    model: &PinCodeInputModel,
    style: &ControlStyle,
) -> AnyElement {
    render_pin_code_input_div(id, model, style).into_any_element()
}

/// Renders a static `0 Hz` [`SkeletonPlaceholderModel`], collapsing when inactive.
pub fn render_skeleton_placeholder_div(
    id: impl Into<String>,
    model: &SkeletonPlaceholderModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("skeleton-placeholder", &id.into());
    if !model.is_active() {
        return div()
            .debug_selector(move || selector.clone())
            .w_full()
            .h(px(0.0))
            .overflow_hidden();
    }

    let label = sanitize_ui_text(model.label());
    let heading = if label.is_empty() {
        "[LOADING]".to_owned()
    } else {
        format!("[LOADING] {label}")
    };
    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(style.border)
        .text_xs()
        .child(div().text_color(style.muted).child(heading));

    if matches!(model.variant(), SkeletonVariant::Card) {
        root = root.child(div().w_full().h(px(14.0)).rounded(px(2.0)).bg(style.border));
    }

    for idx in 0..model.rows().min(MAX_SKELETON_ROWS) {
        let pct = f32::from(SkeletonPlaceholderModel::row_width_bps(idx).min(10_000)) / 10_000.0;
        let width_px = (pct * 220.0).max(40.0);
        let row = if matches!(model.variant(), SkeletonVariant::MediaRow) {
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .w(px(14.0))
                        .h(px(14.0))
                        .rounded(px(2.0))
                        .bg(style.border),
                )
                .child(
                    div()
                        .w(px(width_px))
                        .h(px(8.0))
                        .rounded(px(2.0))
                        .bg(style.border),
                )
        } else {
            div()
                .w(px(width_px))
                .h(px(8.0))
                .rounded(px(2.0))
                .bg(style.border)
        };
        root = root.child(row);
    }
    root
}

/// Renders a [`SkeletonPlaceholderModel`] element.
pub fn render_skeleton_placeholder(
    id: &'static str,
    model: &SkeletonPlaceholderModel,
    style: &ControlStyle,
) -> AnyElement {
    render_skeleton_placeholder_div(id, model, style).into_any_element()
}

/// Renders a [`FileDropZoneModel`] with extension allowlist summary and bounded file rows.
pub fn render_file_drop_zone_div(
    id: impl Into<String>,
    model: &FileDropZoneModel,
    max_visible: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("file-drop-zone", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let allow = if model.allowed_extensions().is_empty() {
        "any".to_owned()
    } else {
        model
            .allowed_extensions()
            .iter()
            .take(MAX_ALLOWED_EXTS)
            .map(|e| sanitize_ui_text(e))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tag = if model.is_disabled() { " [-]" } else { "" };

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(if model.is_disabled() {
                            style.muted
                        } else {
                            style.fg
                        })
                        .child(format!(
                            "{}{} ({} files)",
                            sanitize_ui_text(model.label()),
                            tag,
                            model.files().len()
                        )),
                )
                .child(
                    div()
                        .text_color(style.muted)
                        .child(format!("allow: {allow}")),
                ),
        );

    if model.files().is_empty() {
        root = root.child(div().text_color(style.muted).child("[No files queued]"));
    } else {
        for (idx, file) in model
            .files()
            .iter()
            .take(max_visible.clamp(1, MAX_DROP_FILES))
            .enumerate()
        {
            let marker = if idx == model.active_index() {
                ">"
            } else {
                " "
            };
            root = root.child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .gap(px(6.0))
                    .text_color(if model.is_disabled() {
                        style.muted
                    } else {
                        style.fg
                    })
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .child(format!("{marker} {}", sanitize_ui_text(&file.name))),
                    )
                    .child(
                        div()
                            .text_color(style.muted)
                            .child(format_size_bytes(file.size_bytes)),
                    ),
            );
        }
    }
    root
}

/// Renders a [`FileDropZoneModel`] element.
pub fn render_file_drop_zone(
    id: &'static str,
    model: &FileDropZoneModel,
    max_visible: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_file_drop_zone_div(id, model, max_visible, style).into_any_element()
}

/// Renders a read-only [`MarkdownViewerModel`] with bounded visible rows.
pub fn render_markdown_viewer_div(
    id: impl Into<String>,
    model: &MarkdownViewerModel,
    visible_rows: usize,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("markdown-viewer", &id.into());
    let ring = model.is_focused() && show_ring(style);

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(3.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(model.title())),
                )
                .child(div().text_color(style.muted).child(format!(
                    "row {}/{}",
                    model.scroll_row(),
                    model.lines().len()
                ))),
        );

    for line in model.visible_lines(visible_rows.clamp(1, MAX_MARKDOWN_ROWS)) {
        root = root.child(
            div()
                .min_w_0()
                .truncate()
                .text_color(style.muted)
                .child(sanitize_ui_text(&line.format_row())),
        );
    }
    root
}

/// Renders a [`MarkdownViewerModel`] element.
pub fn render_markdown_viewer(
    id: &'static str,
    model: &MarkdownViewerModel,
    visible_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_markdown_viewer_div(id, model, visible_rows, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::PresenceStatus;

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch9_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let avatar = AvatarBadgeModel::new(1, dirty, PresenceStatus::Online)
            .with_initials(dirty)
            .with_subtitle(dirty);
        let mut pin = PinCodeInputModel::new(2, dirty, 4).with_masked(true);
        assert!(pin.push_char('6'));
        let skel = SkeletonPlaceholderModel::new(3, dirty, SkeletonVariant::Lines, 64);
        let mut drop_zone = FileDropZoneModel::new(4, dirty);
        for i in 0..160 {
            let _ = drop_zone.try_add_file(i + 1, &format!("f{i}.txt"), 1024);
        }
        let md_src = (0..300)
            .map(|i| format!("{dirty}-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let md = MarkdownViewerModel::new(5, dirty, &md_src);

        let _ = render_avatar_badge_div(dirty, &avatar, &style);
        let _ = render_pin_code_input_div(dirty, &pin, &style);
        let _ = render_skeleton_placeholder_div(dirty, &skel, &style);
        let _ = render_file_drop_zone_div(dirty, &drop_zone, usize::MAX, &style);
        let _ = render_markdown_viewer_div(dirty, &md, usize::MAX, &style);
    }
}
