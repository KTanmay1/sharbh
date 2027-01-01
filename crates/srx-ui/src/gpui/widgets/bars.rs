//! Priority-based overflow bar presenter backed by `srx_kit::pack_overflow_bar`.

use gpui::{AnyElement, Div, InteractiveElement, ParentElement, Styled, div, px};
use srx_kit::{OverflowBarItem, pack_overflow_bar};

use super::sanitized_selector;

const MAX_OVERFLOW_BAR_ENTRIES: usize = 64;

/// One item supplied to [`render_overflow_bar`].
pub struct OverflowBarEntry {
    pub id: &'static str,
    pub min_width_px: u32,
    pub priority: u8,
    pub element: AnyElement,
}

/// Renders visible items that fit inside `budget_px`, clipping overflow cleanly.
pub fn render_overflow_bar(
    bar_id: &'static str,
    budget_px: u32,
    gap_px: u32,
    entries: Vec<OverflowBarEntry>,
) -> Div {
    let mut entries = entries;
    entries.truncate(MAX_OVERFLOW_BAR_ENTRIES);
    let specs: Vec<OverflowBarItem> = entries
        .iter()
        .map(|e| OverflowBarItem {
            id: e.id,
            min_width_px: e.min_width_px,
            priority: e.priority,
        })
        .collect();
    let packed = pack_overflow_bar(budget_px, gap_px, &specs);
    let mut vis = vec![false; entries.len()];
    for idx in packed.visible_indices {
        if let Some(slot) = vis.get_mut(idx) {
            *slot = true;
        }
    }
    let selector = sanitized_selector("bar", bar_id);
    let mut row = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_row()
        .items_center()
        .min_w_0()
        .overflow_hidden()
        .gap(px(gap_px as f32));
    for (idx, entry) in entries.into_iter().enumerate() {
        if vis.get(idx).copied().unwrap_or(false) {
            let item_sel = sanitized_selector("bar-item", entry.id);
            row = row.child(
                div()
                    .debug_selector(move || item_sel.clone())
                    .flex_shrink_0()
                    .child(entry.element),
            );
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::IntoElement;

    #[test]
    fn bars_sanitizes_and_bounds_hostile_entries() {
        let dirty = "\x1b[31mbar\x1b[0m\u{202E}id\n";
        let entries = (0..100)
            .map(|_| OverflowBarEntry {
                id: dirty,
                min_width_px: 10,
                priority: 1,
                element: div().into_any_element(),
            })
            .collect();
        let _ = render_overflow_bar(dirty, 500, 4, entries);
    }
}
