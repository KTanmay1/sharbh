//! GPUI presenters for `ActionListModel`, `ButtonBarModel`, and `SplitTabStripModel`.

use crate::gpui::tokens::rgba8;
use gpui::{
    AnyElement, InteractiveElement, IntoElement, ParentElement, Rgba, Styled, div,
    prelude::FluentBuilder, px,
};
use srx_icons::theme::ChromeTokens;
use srx_kit::{
    ActionListModel, ActionListOrientation, ButtonBarModel, FocusModality, PillPaddingMetrics,
    SplitTabOrientation, SplitTabStripModel, UiDensity, pill_padding_metrics,
    should_show_focus_ring,
};

/// Shared visual tokens for code-level Prangri GPUI control presenters.
#[derive(Clone, Copy, Debug)]
pub struct ControlStyle {
    pub bg: Rgba,
    pub fg: Rgba,
    pub muted: Rgba,
    pub accent: Rgba,
    pub border: Rgba,
    pub danger: Rgba,
    pub radius_px: f32,
    pub high_contrast: bool,
    pub tv_10ft: bool,
    pub touch: bool,
    pub focus_modality: FocusModality,
}

impl ControlStyle {
    /// Builds a [`ControlStyle`] directly from active [`ChromeTokens`].
    #[must_use]
    pub fn from_chrome(
        chrome: &ChromeTokens,
        radius_px: f32,
        high_contrast: bool,
        tv_10ft: bool,
    ) -> Self {
        Self {
            bg: rgba8(chrome.bg_elevated),
            fg: rgba8(chrome.fg_primary),
            muted: rgba8(chrome.fg_muted),
            accent: rgba8(chrome.accent_primary),
            border: if high_contrast {
                rgba8(chrome.border_default)
            } else {
                rgba8(crate::gpui::tokens::TRANSPARENT_RGBA8)
            },
            danger: rgba8(chrome.status_fail),
            radius_px,
            high_contrast,
            tv_10ft,
            touch: false,
            focus_modality: FocusModality::Pointer,
        }
    }

    /// Overrides the active [`FocusModality`] for modality-aware focus rings.
    #[must_use]
    pub const fn with_focus_modality(mut self, focus_modality: FocusModality) -> Self {
        self.focus_modality = focus_modality;
        self
    }
}

/// Renders an [`ActionListModel`] honoring orientation, disabled items, filtering, and targets.
pub fn render_action_list(
    id: &'static str,
    model: &ActionListModel,
    style: &ControlStyle,
) -> AnyElement {
    render_action_list_with_density(
        id,
        model,
        style,
        srx_kit::CANONICAL_SURFACE_DEFAULTS.density,
    )
}

/// Renders an [`ActionListModel`] using Antigravity pill/button padding for `density`.
pub fn render_action_list_with_density(
    id: &'static str,
    model: &ActionListModel,
    style: &ControlStyle,
    density: UiDensity,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let pill_pad: PillPaddingMetrics = pill_padding_metrics(density);
    let show_ring = should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    );
    let selector = format!("action-list:{id}");
    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .min_w_0()
        .gap(px(f32::from(pill_pad.btn_gap_px)))
        .bg(style.bg)
        .rounded(px(style.radius_px))
        .when(
            model.orientation() == ActionListOrientation::Vertical,
            |el| el.flex_col(),
        )
        .when(
            model.orientation() == ActionListOrientation::Horizontal,
            |el| el.flex_row().items_center(),
        );

    for idx in model.filtered_indices() {
        let Some(item) = model.items().get(idx) else {
            continue;
        };
        let is_focused = model.focused_index() == Some(idx);
        let is_selected = model.selection().contains(idx);
        let item_sel = format!("action-item:{id}:{}", item.id);
        let fg = if item.disabled {
            style.muted
        } else if is_selected {
            style.bg
        } else {
            style.fg
        };
        let bg = if is_selected && !item.disabled {
            style.accent
        } else {
            style.bg
        };
        let border_color = if is_focused && show_ring && !item.disabled {
            style.accent
        } else {
            style.border
        };

        let mut row = div()
            .debug_selector(move || item_sel.clone())
            .flex()
            .flex_row()
            .items_center()
            .min_h(px(min_target))
            .min_w(px(min_target))
            .px(px(f32::from(pill_pad.btn_px)))
            .py(px(f32::from(pill_pad.btn_py)))
            .gap(px(f32::from(pill_pad.tab_gap_px)))
            .rounded(px((style.radius_px - 2.0).max(0.0)))
            .bg(bg)
            .text_color(fg)
            .border_1()
            .border_color(border_color)
            .child(item.label.clone());

        if !item.detail.is_empty() {
            row = row.child(div().text_color(style.muted).child(item.detail.clone()));
        }
        root = root.child(row);
    }

    root.into_any_element()
}

/// Renders a horizontal [`ButtonBarModel`] using [`render_action_list`].
pub fn render_button_bar(
    id: &'static str,
    model: &ButtonBarModel,
    style: &ControlStyle,
) -> AnyElement {
    render_action_list(id, model, style)
}

/// Renders a [`SplitTabStripModel`], collapsing to a single column below `640 px`.
pub fn render_split_tab_strip(
    id: &'static str,
    model: &SplitTabStripModel,
    viewport_w: u32,
    style: &ControlStyle,
    primary: AnyElement,
    secondary: AnyElement,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let show_ring = should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    );
    let collapsed = model.is_collapsed_for_width(viewport_w);
    let selector = format!("split-tab-strip:{id}");
    let mut strip = div()
        .debug_selector(move || format!("tab-bar:{id}"))
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.0))
        .min_w_0()
        .overflow_hidden()
        .bg(style.bg);

    for (idx, tab) in model.tabs().iter().enumerate() {
        let active = idx == model.active_tab();
        let tab_sel = format!("tab:{id}:{}", tab.id);
        let border_color = if active && show_ring {
            style.accent
        } else {
            style.border
        };
        let fg = if tab.disabled {
            style.muted
        } else if active {
            style.accent
        } else {
            style.fg
        };
        strip = strip.child(
            div()
                .debug_selector(move || tab_sel.clone())
                .flex()
                .items_center()
                .min_h(px(min_target))
                .px(px(10.0))
                .rounded(px((style.radius_px - 2.0).max(0.0)))
                .border_1()
                .border_color(border_color)
                .text_color(fg)
                .child(tab.label.clone()),
        );
    }

    let is_row = !collapsed && model.orientation() == SplitTabOrientation::Row;
    let body = if collapsed {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(4.0))
            .child(div().flex_1().min_w_0().min_h_0().child(primary))
            .child(div().flex_1().min_w_0().min_h_0().child(secondary))
    } else if is_row {
        let ratio = f32::from(model.effective_ratio_bp()) / 10_000.0;
        let primary_w = (viewport_w as f32 * ratio).max(1.0);
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(div().w(px(primary_w)).min_w_0().min_h_0().child(primary))
            .child(div().w(px(1.0)).flex_shrink_0().bg(style.border))
            .child(div().flex_1().min_w_0().min_h_0().child(secondary))
    } else {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(div().flex_1().min_w_0().min_h_0().child(primary))
            .child(div().h(px(1.0)).flex_shrink_0().bg(style.border))
            .child(div().flex_1().min_w_0().min_h_0().child(secondary))
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .gap(px(4.0))
        .child(strip)
        .child(body)
        .into_any_element()
}
