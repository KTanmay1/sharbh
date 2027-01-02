//! Pure-Rust GPUI presenters for sanitized inline and block LaTeX math ASTs.

use crate::gpui::tokens::rgba8;
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, FontWeight, InteractiveElement, IntoElement, ParentElement, Styled, div, px,
};
use srx_editor::{InlineMarkdownSegment, MathNode, parse_latex_math, split_inline_markdown_math};
use srx_icons::theme::ChromeTokens;
use srx_kit::sanitize_presenter_text;

const MAX_MATH_NODES: usize = 256;
const MAX_MATH_MATRIX_DIM: usize = 32;
const MAX_MATH_RECURSION_DEPTH: usize = 16;
const MAX_INLINE_MATH_SEGMENTS: usize = 256;
const MAX_MATH_TEXT_CHARS: usize = 512;

pub(crate) fn sanitize_math_text(raw: &str) -> String {
    let clean = sanitize_presenter_text(raw);
    if clean.chars().count() > MAX_MATH_TEXT_CHARS {
        let prefix: String = clean
            .chars()
            .take(MAX_MATH_TEXT_CHARS.saturating_sub(1))
            .collect();
        format!("{prefix}…")
    } else {
        clean
    }
}

/// Renders a slice of sanitized [`MathNode`] items into native GPUI layout elements.
#[must_use]
pub(crate) fn render_math_nodes(
    nodes: &[MathNode],
    chrome: &ChromeTokens,
    display_mode: bool,
) -> AnyElement {
    render_math_nodes_depth(nodes, chrome, display_mode, 0)
}

fn render_math_nodes_depth(
    nodes: &[MathNode],
    chrome: &ChromeTokens,
    display_mode: bool,
    depth: usize,
) -> AnyElement {
    if depth >= MAX_MATH_RECURSION_DEPTH {
        return div()
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child("…")
            .into_any_element();
    }
    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(if display_mode { 2.0 } else { 1.0 }));
    for node in nodes.iter().take(MAX_MATH_NODES) {
        row = row.child(render_math_node_depth(node, chrome, display_mode, depth));
    }
    row.into_any_element()
}

fn render_math_node_depth(
    node: &MathNode,
    chrome: &ChromeTokens,
    display_mode: bool,
    depth: usize,
) -> AnyElement {
    let next_depth = depth.saturating_add(1);
    match node {
        MathNode::Text(text) => div()
            .when(display_mode, |el| el.text_sm())
            .when(!display_mode, |el| el.text_xs())
            .text_color(rgba8(chrome.fg_primary))
            .child(sanitize_math_text(text))
            .into_any_element(),
        MathNode::Symbol(sym) => div()
            .when(display_mode, |el| el.text_sm())
            .when(!display_mode, |el| el.text_xs())
            .text_color(rgba8(chrome.accent_primary))
            .child(sanitize_math_text(sym))
            .into_any_element(),
        MathNode::Frac { num, den } => {
            if display_mode {
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .px_1()
                    .child(render_math_nodes_depth(num, chrome, false, next_depth))
                    .child(
                        div()
                            .w_full()
                            .h(px(1.0))
                            .my(px(1.0))
                            .bg(rgba8(chrome.fg_secondary)),
                    )
                    .child(render_math_nodes_depth(den, chrome, false, next_depth))
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(1.0))
                    .child(render_math_nodes_depth(num, chrome, false, next_depth))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("/"),
                    )
                    .child(render_math_nodes_depth(den, chrome, false, next_depth))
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
                        .child(render_math_nodes_depth(
                            idx_nodes, chrome, false, next_depth,
                        )),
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
                    .child(render_math_nodes_depth(body, chrome, false, next_depth)),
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
                        .child(render_math_nodes_depth(
                            sup_nodes, chrome, false, next_depth,
                        )),
                );
            }
            if let Some(sub_nodes) = sub {
                scripts = scripts.child(
                    div()
                        .text_xs()
                        .line_height(px(10.0))
                        .text_color(rgba8(chrome.fg_muted))
                        .child(render_math_nodes_depth(
                            sub_nodes, chrome, false, next_depth,
                        )),
                );
            }
            div()
                .flex()
                .flex_row()
                .items_center()
                .child(render_math_nodes_depth(
                    base,
                    chrome,
                    display_mode,
                    next_depth,
                ))
                .child(scripts)
                .into_any_element()
        }
        MathNode::Matrix {
            rows,
            left_delim,
            right_delim,
        } => {
            let mut grid = div().flex().flex_col().gap(px(2.0)).px_1();
            for row_cells in rows.iter().take(MAX_MATH_MATRIX_DIM) {
                let mut row_el = div().flex().flex_row().items_center().gap_2();
                for cell in row_cells.iter().take(MAX_MATH_MATRIX_DIM) {
                    row_el = row_el.child(render_math_nodes_depth(cell, chrome, false, next_depth));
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
                        .child(sanitize_math_text(left_delim)),
                )
                .child(grid)
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(sanitize_math_text(right_delim)),
                )
                .into_any_element()
        }
    }
}

/// Renders inline Markdown text with embedded `$...$` and `\(...\)` math spans.
pub(crate) fn render_inline_math_text(
    text: &str,
    chrome: &ChromeTokens,
    border: gpui::Rgba,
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
            .child(sanitize_math_text(text))
            .into_any_element();
    }
    let mut row = div().flex().flex_row().flex_wrap().items_center().gap_1();
    for seg in segments.into_iter().take(MAX_INLINE_MATH_SEGMENTS) {
        match seg {
            InlineMarkdownSegment::Text(plain) => {
                let clean = sanitize_math_text(&plain);
                if !clean.is_empty() {
                    row = row.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(clean),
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
                        .border_color(border)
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
                        .child(format!("[blocked-math: {}]", sanitize_math_text(&reason))),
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
                    .child(sanitize_math_text(&rendered.unicode)),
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
            .child(format!(
                "[blocked-math: {}]",
                sanitize_math_text(&err.to_string())
            ))
            .into_any_element(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn math_presenter_sanitizes_hostile_text_and_bounds_depth_and_matrix() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let clean = sanitize_math_text(dirty);
        assert_eq!(clean, "Redtxt");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));

        let long = "x".repeat(MAX_MATH_TEXT_CHARS + 32);
        let bounded = sanitize_math_text(&long);
        assert_eq!(bounded.chars().count(), MAX_MATH_TEXT_CHARS);
        assert!(bounded.ends_with('…'));

        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let chrome = palette.chrome();

        // Deeply nested fraction exceeding MAX_MATH_RECURSION_DEPTH renders without panic.
        let mut node = MathNode::Text(dirty.to_owned());
        for _ in 0..(MAX_MATH_RECURSION_DEPTH + 4) {
            node = MathNode::Frac {
                num: vec![node],
                den: vec![MathNode::Symbol(dirty.to_owned())],
            };
        }
        let _ = render_math_nodes(&[node], chrome, true);

        // Oversized matrix renders cleanly with dimension caps.
        let matrix = MathNode::Matrix {
            rows: vec![
                vec![vec![MathNode::Text("1".to_owned())]; MAX_MATH_MATRIX_DIM + 8];
                MAX_MATH_MATRIX_DIM + 8
            ],
            left_delim: dirty.to_owned(),
            right_delim: dirty.to_owned(),
        };
        let _ = render_math_nodes(&[matrix], chrome, false);

        let mut counter = 0usize;
        let _ = render_inline_math_text(
            dirty,
            chrome,
            rgba8(chrome.border_subtle),
            4.0,
            "preview",
            &mut counter,
        );
        let _ = render_inline_math_text(
            &format!("{dirty} $x+1$"),
            chrome,
            rgba8(chrome.border_subtle),
            4.0,
            "preview",
            &mut counter,
        );
        let _ = render_display_math_block(dirty, chrome, 6.0, "preview-math-0".to_owned());
        let _ = render_display_math_block("\\frac{1}{2}", chrome, 6.0, "preview-math-1".to_owned());
    }
}
