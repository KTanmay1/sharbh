//! Html scene paint to PNG through the existing `image` encoder (`ADR-0057`).

use crate::font::ascii_5x7_rows;
use crate::layout::{HtmlLayout, MAX_HTML_RGBA_BYTES};
use crate::text::{cell_height, cell_width};
use crate::types::WebviewError;
use image::ImageEncoder;
use image::codecs::png::PngEncoder;

/// PNG screenshot of one laid-out Html page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlScreenshot {
    pub width: u32,
    pub height: u32,
    pub png: Vec<u8>,
}

struct Canvas<'a> {
    buf: &'a mut [u8],
    width: u32,
    height: u32,
}

impl Canvas<'_> {
    fn put_pixel(&mut self, x: i32, y: i32, color: [u8; 4]) {
        if x < 0 || y < 0 {
            return;
        }
        let x = x as u32;
        let y = y as u32;
        if x >= self.width || y >= self.height {
            return;
        }
        let idx = ((y * self.width + x) * 4) as usize;
        if idx + 3 < self.buf.len() {
            self.buf[idx] = color[0];
            self.buf[idx + 1] = color[1];
            self.buf[idx + 2] = color[2];
            self.buf[idx + 3] = color[3];
        }
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: [u8; 4]) {
        if color[3] == 0 {
            return;
        }
        let x0 = x.floor() as i32;
        let y0 = y.floor() as i32;
        let x1 = (x + w).ceil() as i32;
        let y1 = (y + h).ceil() as i32;
        for py in y0..y1 {
            for px in x0..x1 {
                self.put_pixel(px, py, color);
            }
        }
    }

    fn blit_text(&mut self, x: f32, y: f32, text: &str, font_size_px: f32, color: [u8; 4]) {
        let scale = (font_size_px / 8.0).max(1.0);
        let advance = cell_width(font_size_px);
        let mut cursor = x;
        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                continue;
            }
            if let Some(rows) = ascii_5x7_rows(ch) {
                for (row_i, bits) in rows.iter().enumerate() {
                    for col in 0..5 {
                        if bits & (0x10 >> col) != 0 {
                            let px = cursor + (col as f32) * scale;
                            let py = y + (row_i as f32) * scale;
                            self.fill_rect(px, py, scale, scale, color);
                        }
                    }
                }
            }
            cursor += advance;
            if cursor > self.width as f32 {
                break;
            }
        }
        let _ = cell_height(font_size_px);
    }
}

/// Paints `layout` and encodes a PNG screenshot.
pub fn screenshot_html_layout(layout: &HtmlLayout) -> Result<HtmlScreenshot, WebviewError> {
    let rgba_len = (layout.width as usize)
        .saturating_mul(layout.height as usize)
        .saturating_mul(4);
    if rgba_len == 0 || rgba_len > MAX_HTML_RGBA_BYTES {
        return Err(WebviewError::HtmlRejected(
            "screenshot RGBA buffer is outside bounds".to_owned(),
        ));
    }
    let mut rgba = vec![255u8; rgba_len];
    for px in rgba.as_chunks_mut::<4>().0 {
        px[3] = 255;
    }
    {
        let mut canvas = Canvas {
            buf: &mut rgba,
            width: layout.width,
            height: layout.height,
        };
        for item in &layout.boxes {
            canvas.fill_rect(item.x, item.y, item.width, item.height, item.background);
            if let Some(text) = &item.text {
                canvas.blit_text(item.x, item.y, text, item.font_size_px.max(8.0), item.color);
            }
        }
    }
    let mut png = Vec::new();
    PngEncoder::new(&mut png)
        .write_image(
            &rgba,
            layout.width,
            layout.height,
            image::ExtendedColorType::Rgba8,
        )
        .map_err(|e| WebviewError::HtmlRejected(format!("PNG encode failed: {e}")))?;
    if png.is_empty() {
        return Err(WebviewError::HtmlRejected(
            "PNG encoder produced an empty frame".to_owned(),
        ));
    }
    Ok(HtmlScreenshot {
        width: layout.width,
        height: layout.height,
        png,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse_html_document;
    use crate::layout::layout_html_document;

    #[test]
    fn screenshot_emits_png_magic() {
        let doc = parse_html_document(b"<html><body><p>Hi</p></body></html>")
            .unwrap_or_else(|e| panic!("parse: {e}"));
        let layout = layout_html_document(&doc, 160, 80).unwrap_or_else(|e| panic!("layout: {e}"));
        let shot = screenshot_html_layout(&layout).unwrap_or_else(|e| panic!("paint: {e}"));
        assert!(shot.png.starts_with(&[0x89, b'P', b'N', b'G']));
        assert_eq!(shot.width, 160);
        assert_eq!(shot.height, 80);
    }
}
