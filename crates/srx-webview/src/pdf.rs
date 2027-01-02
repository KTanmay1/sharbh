//! Sandboxed PDF inspection re-exported from `netrh::pdf` with `worker`-only `hayro` rasterizer.

pub use netrh::pdf::{
    MAX_PDF_BYTES, MAX_PDF_EXCERPT_BYTES, MAX_PDF_PAGES, MAX_PDF_RENDER_DIM, PdfPageVisual,
    PdfPreviewOutput, render_pdf_visual_preview_with_redactor,
};

#[cfg(not(feature = "worker"))]
pub use netrh::pdf::render_pdf_visual_preview;

#[cfg(feature = "worker")]
mod worker_adapter {
    use super::{
        MAX_PDF_PAGES, MAX_PDF_RENDER_DIM, PdfPageVisual, PdfPreviewOutput,
        render_pdf_visual_preview_with_redactor,
    };
    use crate::hooks::default_redactor;
    use crate::types::WebviewError;

    /// Validates a PDF payload with `netrh::pdf` and rasterizes the requested page with `hayro`.
    pub fn render_pdf_visual_preview(
        pdf_bytes: &[u8],
        page_index: usize,
        width: u32,
        height: u32,
    ) -> Result<PdfPreviewOutput, WebviewError> {
        let mut out = render_pdf_visual_preview_with_redactor(
            pdf_bytes,
            page_index,
            width,
            height,
            default_redactor(),
        )?;
        if let Some((real_pages, pix_w, pix_h, rgba)) =
            rasterize_pdf_page_hayro(pdf_bytes, page_index, width, height)
        {
            out.page_count = real_pages.max(out.page_count);
            out.external_handoff_required = false;
            out.rendered_page = PdfPageVisual {
                page_index,
                width: pix_w,
                height: pix_h,
                rgba_pixels: rgba,
                text_excerpt: out.rendered_page.text_excerpt,
            };
        }
        Ok(out)
    }

    fn unpremultiply_rgba_bytes(premul: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(premul.len());
        for px in premul.as_chunks::<4>().0 {
            let a = px[3];
            if a == 0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else if a == 255 {
                out.extend_from_slice(px);
            } else {
                let a_u16 = u16::from(a);
                let r = ((u16::from(px[0]) * 255 + (a_u16 / 2)) / a_u16).min(255) as u8;
                let g = ((u16::from(px[1]) * 255 + (a_u16 / 2)) / a_u16).min(255) as u8;
                let b = ((u16::from(px[2]) * 255 + (a_u16 / 2)) / a_u16).min(255) as u8;
                out.extend_from_slice(&[r, g, b, a]);
            }
        }
        out
    }

    fn rasterize_pdf_page_hayro(
        pdf_bytes: &[u8],
        page_index: usize,
        max_width: u32,
        max_height: u32,
    ) -> Option<(usize, u32, u32, Vec<u8>)> {
        const MAX_RGBA_BYTES: usize = 16 * 1024 * 1024;
        const MAX_PDF_PAGE_POINTS: f32 = 100_000.0;
        if max_width == 0 || max_height == 0 {
            return None;
        }
        let eff_w = max_width.min(MAX_PDF_RENDER_DIM);
        let eff_h = max_height.min(MAX_PDF_RENDER_DIM);
        let pdf = hayro::hayro_syntax::Pdf::new(std::sync::Arc::new(pdf_bytes.to_vec())).ok()?;
        let pages = pdf.pages();
        let total_pages = pages.len();
        if total_pages == 0 || total_pages > MAX_PDF_PAGES || page_index >= total_pages {
            return None;
        }
        let page = pages.get(page_index)?;
        let (pw, ph) = page.render_dimensions();
        if !pw.is_finite()
            || !ph.is_finite()
            || pw <= 0.0
            || ph <= 0.0
            || pw > MAX_PDF_PAGE_POINTS
            || ph > MAX_PDF_PAGE_POINTS
        {
            return None;
        }
        let scale = (eff_w as f32 / pw.max(1.0))
            .min(eff_h as f32 / ph.max(1.0))
            .min(4.0);
        if !scale.is_finite() || scale <= 0.0 {
            return None;
        }
        let est_w = (pw * scale).ceil();
        let est_h = (ph * scale).ceil();
        if !est_w.is_finite()
            || !est_h.is_finite()
            || est_w < 1.0
            || est_h < 1.0
            || est_w > MAX_PDF_RENDER_DIM as f32
            || est_h > MAX_PDF_RENDER_DIM as f32
        {
            return None;
        }
        let est_bytes = (est_w as usize)
            .checked_mul(est_h as usize)?
            .checked_mul(4)?;
        if est_bytes == 0 || est_bytes > MAX_RGBA_BYTES {
            return None;
        }
        let cache = hayro::RenderCache::new();
        let interp = hayro::hayro_interpret::InterpreterSettings::default();
        let render_settings = hayro::RenderSettings::default();
        let pixmap_settings = hayro::PixmapSettings {
            x_scale: scale,
            y_scale: scale,
            bg_color: hayro::vello_cpu::color::palette::css::WHITE,
        };
        let pixmap = hayro::render(page, &cache, &interp, &render_settings, &pixmap_settings);
        let pix_w = u32::from(pixmap.width());
        let pix_h = u32::from(pixmap.height());
        if pix_w == 0 || pix_h == 0 || pix_w > MAX_PDF_RENDER_DIM || pix_h > MAX_PDF_RENDER_DIM {
            return None;
        }
        let expected = (pix_w as usize)
            .checked_mul(pix_h as usize)?
            .checked_mul(4)?;
        if expected == 0 || expected > MAX_RGBA_BYTES {
            return None;
        }
        let raw = pixmap.data_as_u8_slice();
        if raw.len() != expected {
            return None;
        }
        let rgba = unpremultiply_rgba_bytes(raw);
        Some((total_pages, pix_w, pix_h, rgba))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn build_minimal_valid_pdf_bytes() -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"%PDF-1.4\n");
            let mut offsets = vec![0usize];
            let content = b"0 0 1 rg 10 10 80 80 re f\n";
            let objs = [
                "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_owned(),
                "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_owned(),
                "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n".to_owned(),
                format!(
                    "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                    content.len(),
                    String::from_utf8_lossy(content)
                ),
            ];
            for obj in &objs {
                offsets.push(out.len());
                out.extend_from_slice(obj.as_bytes());
            }
            let xref_pos = out.len();
            out.extend_from_slice(
                format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes(),
            );
            for &off in &offsets[1..] {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            out.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                    offsets.len()
                )
                .as_bytes(),
            );
            out
        }

        #[test]
        fn hayro_rasterizes_valid_pdf_page_to_nonempty_rgba() -> Result<(), WebviewError> {
            let pdf = build_minimal_valid_pdf_bytes();
            let out = render_pdf_visual_preview(&pdf, 0, 128, 128)?;
            assert!(!out.external_handoff_required);
            assert_eq!(out.page_count, 1);
            assert!(out.rendered_page.width > 0 && out.rendered_page.height > 0);
            let expected =
                (out.rendered_page.width as usize) * (out.rendered_page.height as usize) * 4;
            assert_eq!(out.rendered_page.rgba_pixels.len(), expected);
            assert!(
                out.rendered_page
                    .rgba_pixels
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|px| px[0] < 250 || px[1] < 250)
            );
            Ok(())
        }
    }
}

#[cfg(feature = "worker")]
pub use worker_adapter::render_pdf_visual_preview;
