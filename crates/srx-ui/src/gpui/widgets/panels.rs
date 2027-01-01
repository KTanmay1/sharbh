//! Focus-stable panel wrapper that avoids border-width layout shifts (`#1286`).

use gpui::{AnyElement, Div, InteractiveElement, ParentElement, Rgba, Styled, div, px};

use super::sanitized_selector;

/// Renders a panel whose border width stays constant across focus transitions.
pub fn render_focus_stable_panel(
    id: &'static str,
    focused: bool,
    border_px: f32,
    unfocused_border: Rgba,
    focused_border: Rgba,
    body: AnyElement,
) -> Div {
    let selector = sanitized_selector("focus-stable", id);
    let border = if border_px.is_finite() {
        border_px.max(1.0)
    } else {
        1.0
    };
    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .flex_1()
        .border(px(border))
        .border_color(if focused {
            focused_border
        } else {
            unfocused_border
        })
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .child(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpui::tokens::rgba8;
    use gpui::IntoElement;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn panels_sanitizes_selector_and_clamps_border() {
        let dirty = "\x1b[31mpanel\x1b[0m\u{202E}id\n";
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let c = palette.chrome();
        let _ = render_focus_stable_panel(
            dirty,
            true,
            f32::NAN,
            rgba8(c.border_default),
            rgba8(c.accent_primary),
            div().into_any_element(),
        );
        let _ = render_focus_stable_panel(
            dirty,
            false,
            -4.0,
            rgba8(c.border_default),
            rgba8(c.accent_primary),
            div().into_any_element(),
        );
    }
}
