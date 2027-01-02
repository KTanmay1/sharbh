//! ASCII text measure for the Html class (`ADR-0057`).
//!
//! `parley` stays off this slice. Glyphs use the existing 5×7 fallback cell.

use crate::font::ascii_5x7_rows;

/// Advance width of one ASCII cell at `font_size_px`.
pub fn cell_width(font_size_px: f32) -> f32 {
    (font_size_px * 0.6).max(4.0)
}

/// Line height at `font_size_px`.
pub fn cell_height(font_size_px: f32) -> f32 {
    (font_size_px * 1.2).max(8.0)
}

/// Measures one text run as a single unwrapped line.
pub fn measure_text(text: &str, font_size_px: f32) -> (f32, f32) {
    let cols = text.chars().filter(|c| *c != '\n' && *c != '\r').count() as f32;
    let width = cols * cell_width(font_size_px);
    let height = cell_height(font_size_px);
    (width.max(cell_width(font_size_px)), height)
}

/// Returns `true` when `ch` has a 5×7 glyph or is space.
pub fn has_glyph(ch: char) -> bool {
    ch == ' ' || ascii_5x7_rows(ch).is_some()
}
