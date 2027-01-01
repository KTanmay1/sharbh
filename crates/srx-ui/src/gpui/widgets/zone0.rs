//! Dedicated non-dismissible Zone 0 SafetyCapsule overlay slot (`ADR-0021`).

use crate::gpui::tokens::rgba8;
use gpui::{
    AnyElement, InteractiveElement, IntoElement, ParentElement, Rgba, StatefulInteractiveElement,
    Styled, div, prelude::FluentBuilder, px,
};
use srx_icons::theme::SafetyCapsuleStyle;

fn non_negative_finite(v: f32) -> f32 {
    if v.is_finite() { v.max(0.0) } else { 0.0 }
}

/// Layout geometry metrics for [`render_zone0_overlay_slot`].
#[derive(Debug, Clone, Copy)]
pub struct Zone0SlotMetrics {
    pub max_w_px: f32,
    pub pad_px: f32,
    pub gap_px: f32,
    pub card_radius_px: f32,
}

/// Renders the opaque, unblurred, non-dismissible Zone 0 SafetyCapsule overlay slot.
#[allow(clippy::too_many_arguments)]
pub fn render_zone0_overlay_slot(
    cap: &SafetyCapsuleStyle,
    high_contrast: bool,
    shadows_allowed: bool,
    metrics: Zone0SlotMetrics,
    card_body: AnyElement,
) -> AnyElement {
    let scrim_alpha = (f32::from(cap.scrim_min_alpha()) / 255.0).clamp(0.55, 1.0);
    let max_w_px = if metrics.max_w_px.is_finite() {
        metrics.max_w_px.max(1.0)
    } else {
        1.0
    };
    let pad_px = non_negative_finite(metrics.pad_px);
    let gap_px = non_negative_finite(metrics.gap_px);
    let card_radius_px = non_negative_finite(metrics.card_radius_px);
    div()
        .id("safety-capsule-scrim")
        .debug_selector(|| "safety-capsule-scrim".to_owned())
        .absolute()
        .inset_0()
        .p_4()
        .flex()
        .items_center()
        .justify_center()
        .bg(Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: scrim_alpha,
        })
        // Swallow backdrop clicks so approvals never auto-dismiss or auto-deny.
        .on_click(|_, _, _| {})
        .child(
            div()
                .id("safety-capsule-card")
                .debug_selector(|| "safety-capsule-card".to_owned())
                .flex()
                .flex_col()
                .w(px(max_w_px))
                .max_w_full()
                .max_h_full()
                .overflow_hidden()
                .gap(px(gap_px))
                .p(px(pad_px))
                .rounded(px(card_radius_px))
                .bg(rgba8(cap.bg()))
                .when(high_contrast, |el| el.border_2())
                .when(!high_contrast, |el| el.border_1())
                .border_color(rgba8(cap.border()))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_click(|_, _, _| {})
                .child(card_body),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpui::tokens::cedar_capsule_palette;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn zone0_clamps_scrim_and_non_finite_metrics() {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let cap = cedar_capsule_palette(&palette);
        let metrics = Zone0SlotMetrics {
            max_w_px: f32::NAN,
            pad_px: -10.0,
            gap_px: f32::INFINITY,
            card_radius_px: f32::NAN,
        };
        let _ = render_zone0_overlay_slot(&cap, true, true, metrics, div().into_any_element());
    }
}
