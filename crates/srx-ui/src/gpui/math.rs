//! Pure-Rust GPUI presenters for sanitized inline and block LaTeX math ASTs.

use crate::gpui::tokens::rgba8;
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, FontWeight, InteractiveElement, IntoElement, ParentElement, Styled, div, px,
};
use srx_editor::{InlineMarkdownSegment, MathNode, parse_latex_math, split_inline_markdown_math};
use srx_icons::theme::ChromeTokens;

/// Renders a slice of sanitized [`MathNode`] items into native GPUI layout elements.
#[must_use]
pub(crate) fn render_math_nodes(
    nodes: &[MathNode],
    chrome: &ChromeTokens,
    display_mode: bool,
) -> AnyElement {
    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(if display_mode { 2.0 } else { 1.0 }));
    for node in nodes {
        row = row.child(render_math_node(node, chrome, display_mode));
    }
    row.into_any_element()
}

fn render_math_node(node: &MathNode, chrome: &ChromeTokens, display_mode: bool) -> AnyElement {
    match node {
        MathNode::Text(text) => div()
            .when(display_mode, |el| el.text_sm())
            .when(!display_mode, |el| el.text_xs())
            .text_color(rgba8(chrome.fg_primary))
            .child(text.clone())
            .into_any_element(),
        MathNode::Symbol(sym) => div()
            .when(display_mode, |el| el.text_sm())
            .when(!display_mode, |el| el.text_xs())
            .text_color(rgba8(chrome.accent_primary))
            .child(sym.clone())
            .into_any_element(),
        MathNode::Frac { num, den } => {
            if display_mode {
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .px_1()
                    .child(render_math_nodes(num, chrome, false))
                    .child(
                        div()
                            .w_full()
                            .h(px(1.0))
                            .my(px(1.0))
                            .bg(rgba8(chrome.fg_secondary)),
                    )
                    .child(render_math_nodes(den, chrome, false))
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(1.0))
                    .child(render_math_nodes(num, chrome, false))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("/"),
                    )
                    .child(render_math_nodes(den, chrome, false))
                    .into_any_element()
            }
        }
        MathNode::Sqrt { index, body } => {
            let mut wrap = div().flex().flex_row().items_end();
            if let Some(idx_nodes) = index {
                wrap = wrap.child(
                    div()
                        .pb(px(5.0))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(render_math_nodes(idx_nodes, chrome, false)),
                );
            }
            wrap.child(
                div()
                    .text_sm()
                    .text_color(rgba8(chrome.accent_primary))
                    .child("√"),
            )
            .child(
                div()
                    .px(px(2.0))
                    .border_t_1()
                    .border_color(rgba8(chrome.fg_secondary))
                    .child(render_math_nodes(body, chrome, false)),
            )
            .into_any_element()
        }
        MathNode::Script { base, sub, sup } => {
            let mut scripts = div().flex().flex_col().justify_between().pl(px(1.0));
            if let Some(sup_nodes) = sup {
                scripts = scripts.child(
                    div()
                        .text_xs()
                        .line_height(px(10.0))
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(render_math_nodes(sup_nodes, chrome, false)),
                );
            }
            if let Some(sub_nodes) = sub {
                scripts = scripts.child(
                    div()
                        .text_xs()
                        .line_height(px(10.0))
                        .text_color(rgba8(chrome.fg_muted))
                        .child(render_math_nodes(sub_nodes, chrome, false)),
                );
            }
            div()
                .flex()
                .flex_row()
                .items_center()
                .child(render_math_nodes(base, chrome, display_mode))
                .child(scripts)
                .into_any_element()
        }
        MathNode::Matrix {
            rows,
            left_delim,
            right_delim,
        } => {
            let mut grid = div().flex().flex_col().gap(px(2.0)).px_1();
            for row_cells in rows {
                let mut row_el = div().flex().flex_row().items_center().gap_2();
                for cell in row_cells {
                    row_el = row_el.child(render_math_nodes(cell, chrome, false));
                }
                grid = grid.child(row_el);
            }
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(2.0))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(left_delim.clone()),
                )
                .child(grid)
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(right_delim.clone()),
                )
                .into_any_element()
        }
    }
}

/// Renders inline Markdown text with embedded `$...$` and `\(...\)` math spans.
pub(crate) fn render_inline_math_text(
    text: &str,
    chrome: &ChromeTokens,
    chip_r: f32,
    selector_prefix: &str,
    inline_counter: &mut usize,
) -> AnyElement {
    let segments = split_inline_markdown_math(text);
    let has_math = segments
        .iter()
        .any(|s| !matches!(s, InlineMarkdownSegment::Text(_)));
    if !has_math {
        return div()
            .text_xs()
            .text_color(rgba8(chrome.fg_primary))
            .child(text.to_owned())
            .into_any_element();
    }
    let mut row = div().flex().flex_row().flex_wrap().items_center().gap_1();
    for seg in segments {
        match seg {
            InlineMarkdownSegment::Text(plain) => {
                if !plain.is_empty() {
                    row = row.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(plain),
                    );
                }
            }
            InlineMarkdownSegment::InlineMath(rendered) => {
                let idx = *inline_counter;
                *inline_counter = inline_counter.saturating_add(1);
                let sel = format!("{selector_prefix}-inline-math-{idx}");
                row = row.child(
                    div()
                        .debug_selector(move || sel.clone())
                        .px_1()
                        .py(px(1.0))
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(chrome.border_subtle))
                        .child(render_math_nodes(&rendered.nodes, chrome, false)),
                );
            }
            InlineMarkdownSegment::BlockedMath(reason) => {
                row = row.child(
                    div()
                        .px_1()
                        .py(px(1.0))
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(chrome.status_warn))
                        .text_xs()
                        .text_color(rgba8(chrome.status_warn))
                        .child(format!("[blocked-math: {reason}]")),
                );
            }
        }
    }
    row.into_any_element()
}

/// Renders a block-level display LaTeX expression card (`$$...$$` or `\[...\]`).
pub(crate) fn render_display_math_block(
    expr: &str,
    chrome: &ChromeTokens,
    card_r: f32,
    selector: String,
) -> AnyElement {
    match parse_latex_math(expr) {
        Ok(rendered) => div()
            .debug_selector(move || selector.clone())
            .flex()
            .flex_col()
            .items_center()
            .gap_1()
            .p_2()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_elevated))
            .border_1()
            .border_color(rgba8(chrome.accent_primary))
            .child(render_math_nodes(&rendered.nodes, chrome, true))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::NORMAL)
                    .text_color(rgba8(chrome.fg_muted))
                    .child(rendered.unicode),
            )
            .into_any_element(),
        Err(err) => div()
            .debug_selector(move || selector.clone())
            .flex()
            .flex_row()
            .p_2()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_elevated))
            .border_1()
            .border_color(rgba8(chrome.status_warn))
            .text_xs()
            .text_color(rgba8(chrome.status_warn))
            .child(format!("[blocked-math: {err}]"))
            .into_any_element(),
    }
}
