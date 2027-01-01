//! Scrollable host wrapper (`SrxSubviewShell`) for secondary tabs and `aux_pane` (`#1283`).

use crate::gpui::tokens::rgba8;
use gpui::{
    AnyElement, FontWeight, InteractiveElement, IntoElement, ParentElement, Rgba, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder,
};
use srx_icons::theme::ChromeTokens;

/// Renders a single vertically scrollable container with caller-supplied header slots.
pub fn render_subview_shell_with_header(
    id: &'static str,
    border_color: Rgba,
    header_left: AnyElement,
    header_right: Option<AnyElement>,
    body: AnyElement,
) -> impl IntoElement {
    let selector = format!("subview:{id}");
    div()
        .id(id)
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .p_3()
        .gap_2()
        .overflow_hidden()
        .child(
            div()
                .id(SharedString::from(format!("{id}-header")))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_shrink_0()
                .gap_2()
                .pb_2()
                .border_b_1()
                .border_color(border_color)
                .child(header_left)
                .when_some(header_right, |el, right| el.child(right)),
        )
        .child(
            div()
                .id(SharedString::from(format!("{id}-scroll")))
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .child(body),
        )
}

/// Renders a single vertically scrollable container with a non-scrolling header.
pub fn render_subview_shell(
    id: &'static str,
    title: &str,
    chrome: &ChromeTokens,
    body: AnyElement,
) -> impl IntoElement {
    let header_left = div()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgba8(chrome.fg_secondary))
        .child(title.to_owned());
    render_subview_shell_with_header(
        id,
        rgba8(crate::gpui::tokens::TRANSPARENT_RGBA8),
        header_left.into_any_element(),
        None,
        body,
    )
}
