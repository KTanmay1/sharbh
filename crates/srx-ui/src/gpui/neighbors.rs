//! 1–2 hop File Graph neighbor explorer strip (`design/outliner.md` Wave 2B).

use crate::gpui::tokens::{morph_card_radius_px, morph_chip_radius_px, rgba8, surface_divider_ref};
use crate::gpui::widgets::{ControlStyle, render_empty_state_card_div};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use srx_kit::{EmptyStateCardModel, ToastSeverity, sanitize_presenter_text};

const MAX_NEIGHBOR_NODES: usize = 24;

pub(crate) fn build_neighbors_dormant_card() -> EmptyStateCardModel {
    EmptyStateCardModel::new(
        1,
        ToastSeverity::Info,
        "Neighbors",
        "Dormant — open a marked vault page to inspect 1-2 hops.",
    )
}

pub(crate) fn sanitize_neighbor_text(raw: &str, fallback: &str) -> String {
    let clean = sanitize_presenter_text(raw);
    if clean.is_empty() {
        fallback.to_owned()
    } else {
        clean
    }
}

/// Renders the compact 1–2 hop neighbor explorer tree below the active Outliner document.
pub fn render_neighbors_strip(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = surface_divider_ref(theme_id, chrome);

    let mut box_el = div()
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border));

    let Some(model) = &view.outliner.neighbors else {
        let widget_style = ControlStyle::from_chrome(
            chrome,
            card_r,
            theme_id.is_high_contrast(),
            view.shell.is_kiosk_tv(),
        );
        return box_el.child(render_empty_state_card_div(
            "neighbors-dormant",
            &build_neighbors_dormant_card(),
            &widget_style,
        ));
    };

    let center_slug = sanitize_neighbor_text(&model.center_slug, "page");
    box_el =
        box_el.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!(
                            "Neighbors: {center_slug} ({} hop max, {} nodes)",
                            model.max_depth,
                            model.nodes.len()
                        )),
                )
                .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                    if model.truncated {
                        "truncated"
                    } else {
                        "complete"
                    },
                )),
        );

    let mut row = div().flex().flex_row().flex_wrap().gap_1();
    for (idx, node) in model.nodes.iter().take(MAX_NEIGHBOR_NODES).enumerate() {
        let slug = node.slug.clone();
        let clean_slug = sanitize_neighbor_text(&node.slug, "page");
        let clean_title = sanitize_neighbor_text(&node.title, "untitled");
        row = row.child(
            div()
                .id(SharedString::from(format!("neighbor-node-{idx}")))
                .px_2()
                .py_0p5()
                .rounded(px(chip_r))
                .bg(rgba8(if node.hop == 0 {
                    chrome.bg_selection
                } else {
                    chrome.bg_canvas
                }))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(if node.hop == 0 {
                    chrome.accent_primary
                } else {
                    chrome.fg_primary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.open_outliner_slug(&slug, None);
                    this.status_message = format!("Opened neighbor page: {clean_slug}");
                    cx.notify();
                }))
                .child(format!("h{} {clean_title}", node.hop)),
        );
    }
    box_el.child(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn neighbors_sanitizes_hostile_fields_and_builds_dormant_card() {
        let dirty = "\x1b[31mNote\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let clean = sanitize_neighbor_text(dirty, "fallback");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\n'));
        assert!(clean.contains("Note"));
        assert_eq!(sanitize_neighbor_text("\x1b[0m\u{202E}", "page"), "page");

        let card = build_neighbors_dormant_card();
        assert_eq!(card.title(), "Neighbors");
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let style = ControlStyle::from_chrome(palette.chrome(), 6.0, false, false);
        let _ = render_empty_state_card_div("neighbors-dormant", &card, &style);
    }
}
