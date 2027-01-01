//! Viewport-clamped modal container backed by `srx_kit::ModalLayoutModel`.

use gpui::{
    AnyElement, InteractiveElement, IntoElement, ParentElement, Rgba, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_kit::ModalLayoutModel;

use super::{sanitize_ui_text, sanitized_selector};

fn non_negative_finite(v: f32) -> f32 {
    if v.is_finite() { v.max(0.0) } else { 0.0 }
}

/// Visual styling and dismissal options for [`render_clamped_modal`].
pub struct ModalConfig<'a> {
    pub id: &'static str,
    pub card_selector: Option<&'a str>,
    pub layout: ModalLayoutModel,
    pub viewport_w: u32,
    pub viewport_h: u32,
    pub bg: Rgba,
    pub border: Rgba,
    pub border_px: f32,
    pub radius_px: f32,
    pub shadow: bool,
    pub top_padding_px: Option<f32>,
    pub fixed_height: bool,
    pub body_scrollable: bool,
    pub on_dismiss: Option<&'a str>,
}

/// Renders a centered modal clamped inside `(viewport_w, viewport_h)` with internal scrolling.
pub fn render_clamped_modal(
    cfg: ModalConfig<'_>,
    header: AnyElement,
    body: AnyElement,
    on_scrim_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let rect = cfg.layout.clamp_to_viewport(cfg.viewport_w, cfg.viewport_h);
    let clean_id = sanitize_ui_text(cfg.id);
    let scrim_id = SharedString::from(format!("{clean_id}-scrim"));
    let card_name = cfg
        .card_selector
        .map_or_else(|| sanitized_selector("modal", cfg.id), sanitize_ui_text);
    let card_id = SharedString::from(card_name.clone());
    let body_id = SharedString::from(format!("{clean_id}-body-scroll"));
    let selector = card_name;
    let border_px = non_negative_finite(cfg.border_px);
    let radius_px = non_negative_finite(cfg.radius_px);

    div()
        .id(scrim_id)
        .absolute()
        .inset_0()
        .p(px(cfg.layout.margin_px as f32))
        .flex()
        .when_some(cfg.top_padding_px.map(non_negative_finite), |el, pt| {
            el.flex_col().items_center().pt(px(pt))
        })
        .when(cfg.top_padding_px.is_none(), |el| {
            el.items_center().justify_center()
        })
        .bg(Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.55,
        })
        .on_click(move |ev, win, app| {
            if cfg.layout.dismissible_by_scrim {
                on_scrim_click(ev, win, app);
            }
        })
        .child(
            div()
                .id(card_id)
                .debug_selector(move || selector.clone())
                .flex()
                .flex_col()
                .w(px(rect.width as f32))
                .when(cfg.fixed_height, |el| el.h(px(rect.height as f32)))
                .max_w_full()
                .max_h(px(rect.height as f32))
                .rounded(px(radius_px))
                .bg(cfg.bg)
                .border(px(border_px))
                .border_color(cfg.border)
                .when(cfg.shadow, |el| el.shadow_lg())
                .overflow_hidden()
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                .child(header)
                .child(
                    div()
                        .id(body_id)
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .when(cfg.body_scrollable, |el| el.overflow_y_scroll())
                        .when(!cfg.body_scrollable, |el| el.overflow_hidden())
                        .child(body),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpui::tokens::rgba8;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn modal_sanitizes_selectors_and_clamps_non_finite_metrics() {
        let dirty = "\x1b[31mmodal\x1b[0m\u{202E}id\n";
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let c = palette.chrome();
        let cfg = ModalConfig {
            id: dirty,
            card_selector: Some(dirty),
            layout: ModalLayoutModel {
                desired_w: 640,
                desired_h: 480,
                margin_px: 16,
                dismissible_by_scrim: true,
            },
            viewport_w: 0,
            viewport_h: 0,
            bg: rgba8(c.bg_elevated),
            border: rgba8(c.border_default),
            border_px: f32::NAN,
            radius_px: f32::NAN,
            shadow: true,
            top_padding_px: Some(f32::NAN),
            fixed_height: true,
            body_scrollable: true,
            on_dismiss: None,
        };
        let _ = render_clamped_modal(
            cfg,
            div().into_any_element(),
            div().into_any_element(),
            |_, _, _| {},
        );
    }
}
