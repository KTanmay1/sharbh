//! Lossless subject plate compositing, optical QA checks, and social recipe verification.

pub use crate::codec::{
    FAVICON_HARD_CAP, MAX_IMAGE_PIXELS, MAX_MASTER_BYTES, SOCIAL_PREVIEW_MAX_BYTES,
    check_gif_no_comments, check_jpeg_markers, check_png_chunks, check_raster_chunks_by_ext,
    decode_rgba8_png, encode_clean_rgba8_png, encode_favicon_png_capped, encode_jpeg_bytes,
    encode_rgb8_png_bytes, encode_social_preview_capped, read_ico_dimensions, wrap_png_as_ico,
};
use crate::fs_safe::write_external_atomic;
use crate::sha256_hex;
use crate::spec::{BrandSpec, MAX_IMAGE_DIM, ThemePalette};
use image::imageops::{FilterType, crop_imm, resize};
use image::{Rgb, RgbImage, RgbaImage};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocialRecipe {
    pub rel_path: String,
    pub width: u32,
    pub height: u32,
    pub format: &'static str,
    pub safe_band: Option<(u32, u32)>,
    pub committed: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct CardLayout {
    pub w: u32,
    pub h: u32,
    pub bg: (u8, u8, u8),
    pub rim: (u8, u8, u8),
    pub hairlines: bool,
}

fn cosine_vignette_lut() -> [u16; 256] {
    let mut lut = [0_u16; 256];
    let peak = 184.0_f64;
    for (i, slot) in lut.iter_mut().enumerate() {
        let t = i as f64 / 255.0;
        let falloff = 0.5 * (1.0 + (t * std::f64::consts::PI).cos());
        *slot = (peak * falloff).round().clamp(0.0, 184.0) as u16;
    }
    lut
}

/// Builds a deterministic dark vignette canvas using pure integer arithmetic and cosine LUT.
pub fn render_vignette_canvas(w: u32, h: u32, bg: (u8, u8, u8), rim: (u8, u8, u8)) -> RgbImage {
    let lut = cosine_vignette_lut();
    let mut img = RgbImage::new(w, h);
    let cx = i64::from(w) / 2;
    let cy = i64::from(h) / 2;
    let max_d2 = (cx * cx + cy * cy).max(1) as u64;
    for y in 0..h {
        let dy = i64::from(y) - cy;
        let dy2 = (dy * dy) as u64;
        for x in 0..w {
            let dx = i64::from(x) - cx;
            let d2 = ((dx * dx) as u64).saturating_add(dy2);
            let idx = ((d2.saturating_mul(255)) / max_d2).min(255) as usize;
            let a = u32::from(lut[idx]);
            let inv = 1024_u32 - a;
            let r = ((u32::from(rim.0) * a + u32::from(bg.0) * inv + 512) / 1024) as u8;
            let g = ((u32::from(rim.1) * a + u32::from(bg.1) * inv + 512) / 1024) as u8;
            let b = ((u32::from(rim.2) * a + u32::from(bg.2) * inv + 512) / 1024) as u8;
            img.put_pixel(x, y, Rgb([r, g, b]));
        }
    }
    img
}

/// Straight-alpha integer blend of an RGBA8 overlay onto an RGB8 canvas.
pub fn composite_rgba_over(canvas: &mut RgbImage, plate: &RgbaImage, dst_x: i32, dst_y: i32) {
    let (cw, ch) = canvas.dimensions();
    let (pw, ph) = plate.dimensions();
    for py in 0..ph {
        let cy = dst_y + py as i32;
        if cy < 0 || cy >= ch as i32 {
            continue;
        }
        for px in 0..pw {
            let cx = dst_x + px as i32;
            if cx < 0 || cx >= cw as i32 {
                continue;
            }
            let sp = plate.get_pixel(px, py);
            let a = u32::from(sp[3]);
            if a == 0 {
                continue;
            }
            let inv = 255_u32 - a;
            let dp = canvas.get_pixel(cx as u32, cy as u32);
            let r = ((u32::from(sp[0]) * a + u32::from(dp[0]) * inv + 127) / 255) as u8;
            let g = ((u32::from(sp[1]) * a + u32::from(dp[1]) * inv + 127) / 255) as u8;
            let b = ((u32::from(sp[2]) * a + u32::from(dp[2]) * inv + 127) / 255) as u8;
            canvas.put_pixel(cx as u32, cy as u32, Rgb([r, g, b]));
        }
    }
}

fn crop_focal_rgba(plate: &RgbaImage, focal_rect: [f32; 4]) -> RgbaImage {
    let (pw, ph) = plate.dimensions();
    let x = (focal_rect[0] * pw as f32).round().clamp(0.0, pw.saturating_sub(1) as f32) as u32;
    let y = (focal_rect[1] * ph as f32).round().clamp(0.0, ph.saturating_sub(1) as f32) as u32;
    let w = (focal_rect[2] * pw as f32).round().clamp(1.0, pw.saturating_sub(x) as f32) as u32;
    let h = (focal_rect[3] * ph as f32).round().clamp(1.0, ph.saturating_sub(y) as f32) as u32;
    crop_imm(plate, x, y, w, h).to_image()
}

/// Composites `focal_rect` centered onto a dark vignette canvas at the requested fill fraction.
pub fn composite_plate_onto_canvas(
    plate: &RgbaImage,
    focal_rect: [f32; 4],
    w: u32,
    h: u32,
    bg: (u8, u8, u8),
    rim: (u8, u8, u8),
    target_fill: f32,
) -> RgbImage {
    let mut canvas = render_vignette_canvas(w, h, bg, rim);
    let focal = crop_focal_rgba(plate, focal_rect);
    let (fw, fh) = focal.dimensions();
    let scale = ((w as f32 * target_fill).max(1.0) / fw as f32)
        .min((h as f32 * target_fill).max(1.0) / fh as f32);
    let sw = ((fw as f32 * scale).round().max(1.0) as u32).min(w);
    let sh = ((fh as f32 * scale).round().max(1.0) as u32).min(h);
    let scaled = resize(&focal, sw, sh, FilterType::Lanczos3);
    composite_rgba_over(&mut canvas, &scaled, ((w - sw) / 2) as i32, ((h - sh) / 2) as i32);
    canvas
}

fn luma_709(r: u8, g: u8, b: u8) -> i32 {
    ((54_u32 * u32::from(r) + 183_u32 * u32::from(g) + 19_u32 * u32::from(b)) >> 8) as i32
}

/// Runs optical QA checks 1, 2, and 4 on the source RGBA8 subject plate.
pub fn qa_check_master_plate(plate: &RgbaImage, raw_bytes: &[u8], spec: &BrandSpec) -> Result<(), String> {
    if raw_bytes.len() as u64 > MAX_MASTER_BYTES {
        return Err(format!("[BRAND_CAP_EXCEEDED] Master plate '{}' exceeds {MAX_MASTER_BYTES} B.", spec.master.path));
    }
    check_png_chunks(raw_bytes, &spec.master.path)?;
    let (w, h) = plate.dimensions();
    if w < spec.master.min_width || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
        return Err(format!("[BRAND_MASTER_QA] Master dimensions {w}x{h} outside [{}, {MAX_IMAGE_DIM}].", spec.master.min_width));
    }
    if u64::from(w) * u64::from(h) > MAX_IMAGE_PIXELS {
        return Err(format!("[BRAND_CAP_EXCEEDED] Master pixel count exceeds {MAX_IMAGE_PIXELS}."));
    }
    let bx = (w as f32 * 0.04).ceil() as u32;
    let by = (h as f32 * 0.04).ceil() as u32;
    for y in 0..h {
        let on_y_edge = y < by || y >= h.saturating_sub(by);
        for x in 0..w {
            if (on_y_edge || x < bx || x >= w.saturating_sub(bx)) && plate.get_pixel(x, y)[3] > 15 {
                return Err(format!("[BRAND_MASTER_QA] Outer 4% border pixel ({x},{y}) has alpha {} > 15.", plate.get_pixel(x, y)[3]));
            }
        }
    }
    check_inset_bezel_lines(plate, w, h, bx, by)?;
    let (mut min_x, mut min_y, mut max_x, mut max_y, mut found) = (w, h, 0_u32, 0_u32, false);
    for y in 0..h {
        for x in 0..w {
            if plate.get_pixel(x, y)[3] >= 16 {
                found = true;
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    if !found {
        return Err("[BRAND_MASTER_QA] Master plate contains no foreground pixels (alpha >= 16).".to_owned());
    }
    let bw = max_x - min_x + 1;
    let bh = max_y - min_y + 1;
    let fill = (bw as f32 / w as f32).max(bh as f32 / h as f32);
    let [lo, hi] = spec.master.target_fill_ratio;
    if fill < lo || fill > hi {
        return Err(format!("[BRAND_MASTER_QA] Master fill ratio {fill:.3} outside [{lo:.2}, {hi:.2}]."));
    }
    let cx = min_x as f32 + bw as f32 * 0.5;
    let cy = min_y as f32 + bh as f32 * 0.5;
    let offset = (cx - w as f32 * 0.5).abs().max((cy - h as f32 * 0.5).abs()) / w.max(h) as f32;
    if offset > spec.master.max_centroid_offset {
        return Err(format!("[BRAND_MASTER_QA] Master centroid offset {offset:.4} exceeds {:.3}.", spec.master.max_centroid_offset));
    }
    Ok(())
}

fn check_inset_bezel_lines(plate: &RgbaImage, w: u32, h: u32, bx: u32, by: u32) -> Result<(), String> {
    let inner_y = ((h as f32 * 0.12).ceil() as u32).min(h / 2);
    let inner_x = ((w as f32 * 0.12).ceil() as u32).min(w / 2);
    let min_span_w = (w as f32 * 0.85).ceil() as u32;
    let min_span_h = (h as f32 * 0.85).ceil() as u32;

    let check_row = |y_in: u32, y_out: u32| -> Result<(), String> {
        let (mut run, mut sum) = (0_u32, 0_i64);
        for x in 0..w {
            let (pi, po) = (plate.get_pixel(x, y_in), plate.get_pixel(x, y_out));
            let d = (luma_709(pi[0], pi[1], pi[2]) - luma_709(po[0], po[1], po[2])).abs();
            if d >= 18 && pi[3] >= 16 {
                run += 1;
                sum += i64::from(d);
            } else {
                if run >= min_span_w && (sum as f64 / run as f64) >= 18.0 {
                    return Err(format!("[BRAND_MASTER_QA] Detected inset horizontal bezel line at y={y_in}."));
                }
                run = 0;
                sum = 0;
            }
        }
        if run >= min_span_w && (sum as f64 / run as f64) >= 18.0 {
            return Err(format!("[BRAND_MASTER_QA] Detected inset horizontal bezel line at y={y_in}."));
        }
        Ok(())
    };
    for y in by.max(1)..inner_y {
        check_row(y, y - 1)?;
    }
    for y in h.saturating_sub(inner_y)..h.saturating_sub(by).saturating_sub(1) {
        check_row(y, y + 1)?;
    }
    let check_col = |x_in: u32, x_out: u32| -> Result<(), String> {
        let (mut run, mut sum) = (0_u32, 0_i64);
        for y in 0..h {
            let (pi, po) = (plate.get_pixel(x_in, y), plate.get_pixel(x_out, y));
            let d = (luma_709(pi[0], pi[1], pi[2]) - luma_709(po[0], po[1], po[2])).abs();
            if d >= 18 && pi[3] >= 16 {
                run += 1;
                sum += i64::from(d);
            } else {
                if run >= min_span_h && (sum as f64 / run as f64) >= 18.0 {
                    return Err(format!("[BRAND_MASTER_QA] Detected inset vertical bezel line at x={x_in}."));
                }
                run = 0;
                sum = 0;
            }
        }
        if run >= min_span_h && (sum as f64 / run as f64) >= 18.0 {
            return Err(format!("[BRAND_MASTER_QA] Detected inset vertical bezel line at x={x_in}."));
        }
        Ok(())
    };
    for x in bx.max(1)..inner_x {
        check_col(x, x - 1)?;
    }
    for x in w.saturating_sub(inner_x)..w.saturating_sub(bx).saturating_sub(1) {
        check_col(x, x + 1)?;
    }
    Ok(())
}

/// Optical QA Check 3: compares outer 4% perimeter against expected procedural vignette canvas.
pub fn qa_check_derived_perimeter(
    img: &RgbImage,
    bg: (u8, u8, u8),
    rim: (u8, u8, u8),
    label: &str,
) -> Result<(), String> {
    let (w, h) = img.dimensions();
    let expected = render_vignette_canvas(w, h, bg, rim);
    let bx = (w as f32 * 0.04).ceil() as u32;
    let by = (h as f32 * 0.04).ceil() as u32;
    let (mut sum, mut sum_sq, mut max_abs, mut count) = (0.0_f64, 0.0_f64, 0_i32, 0_u64);
    for y in 0..h {
        let on_y = y < by || y >= h.saturating_sub(by);
        for x in 0..w {
            if !on_y && x >= bx && x < w.saturating_sub(bx) {
                continue;
            }
            let (a, e) = (img.get_pixel(x, y), expected.get_pixel(x, y));
            let diff = luma_709(a[0], a[1], a[2]) - luma_709(e[0], e[1], e[2]);
            max_abs = max_abs.max(diff.abs());
            let df = f64::from(diff);
            sum += df;
            sum_sq += df * df;
            count += 1;
        }
    }
    let n = count.max(1) as f64;
    let mean = sum / n;
    let std_dev = (sum_sq / n - mean * mean).max(0.0).sqrt();
    if max_abs > 12 || std_dev > 3.0 {
        return Err(format!(
            "[BRAND_MASTER_QA] '{label}' perimeter failed delta check (max={max_abs} > 12 or std_dev={std_dev:.2} > 3.0)."
        ));
    }
    Ok(())
}

/// Optical QA Check 4 for opaque `icon.jpg`.
pub fn qa_check_icon_framing(icon: &RgbImage, bg: (u8, u8, u8), spec: &BrandSpec) -> Result<(), String> {
    let (w, h) = icon.dimensions();
    let (mut min_x, mut min_y, mut max_x, mut max_y, mut found) = (w, h, 0_u32, 0_u32, false);
    for y in 0..h {
        for x in 0..w {
            let p = icon.get_pixel(x, y);
            let d = (i32::from(p[0]) - i32::from(bg.0))
                .abs()
                .max((i32::from(p[1]) - i32::from(bg.1)).abs())
                .max((i32::from(p[2]) - i32::from(bg.2)).abs());
            if d > 36 {
                found = true;
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    if !found {
        return Err("[BRAND_MASTER_QA] icon.jpg contains no foreground pixels.".to_owned());
    }
    let bw = max_x - min_x + 1;
    let bh = max_y - min_y + 1;
    let fill = (bw as f32 / w as f32).max(bh as f32 / h as f32);
    let [lo, hi] = spec.master.icon_fill_ratio;
    if fill < lo || fill > hi {
        return Err(format!("[BRAND_MASTER_QA] icon.jpg fill ratio {fill:.3} outside [{lo:.2}, {hi:.2}]."));
    }
    let cx = min_x as f32 + bw as f32 * 0.5;
    let cy = min_y as f32 + bh as f32 * 0.5;
    let offset = (cx - w as f32 * 0.5).abs().max((cy - h as f32 * 0.5).abs()) / w.max(h) as f32;
    if offset > spec.master.max_centroid_offset {
        return Err(format!("[BRAND_MASTER_QA] icon.jpg centroid offset {offset:.4} exceeds {:.3}.", spec.master.max_centroid_offset));
    }
    Ok(())
}

pub fn composite_squircle_icon(
    canvas: &mut RgbImage,
    icon_512: &RgbImage,
    ox: u32,
    oy: u32,
    size: u32,
    radius: f32,
    rim: (u8, u8, u8),
) {
    let tile = resize(icon_512, size, size, FilterType::Lanczos3);
    let half = size as f32 / 2.0;
    let inner = half - radius;
    for y in 0..size {
        for x in 0..size {
            let dx = ((x as f32 + 0.5) - half).abs() - inner;
            let dy = ((y as f32 + 0.5) - half).abs() - inner;
            let outside = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - radius;
            if outside > 1.0 {
                continue;
            }
            let edge_alpha = (0.5 - outside).clamp(0.0, 1.0);
            let p = tile.get_pixel(x, y);
            let rf = if outside > -1.5 && outside <= 0.6 { 0.85 } else { 0.0 };
            let r_src = f32::from(p[0]) * (1.0 - rf) + f32::from(rim.0) * rf;
            let g_src = f32::from(p[1]) * (1.0 - rf) + f32::from(rim.1) * rf;
            let b_src = f32::from(p[2]) * (1.0 - rf) + f32::from(rim.2) * rf;
            let dst = canvas.get_pixel(ox + x, oy + y);
            let inv = 1.0 - edge_alpha;
            canvas.put_pixel(
                ox + x,
                oy + y,
                Rgb([
                    (r_src * edge_alpha + f32::from(dst[0]) * inv).round().clamp(0.0, 255.0) as u8,
                    (g_src * edge_alpha + f32::from(dst[1]) * inv).round().clamp(0.0, 255.0) as u8,
                    (b_src * edge_alpha + f32::from(dst[2]) * inv).round().clamp(0.0, 255.0) as u8,
                ]),
            );
        }
    }
}

pub fn build_card_with_overlay(
    plate: &RgbaImage,
    overlay: &RgbaImage,
    focal_rect: [f32; 4],
    layout: CardLayout,
) -> RgbImage {
    let mut canvas = render_vignette_canvas(layout.w, layout.h, layout.bg, layout.rim);
    if layout.hairlines {
        for x in 0..layout.w {
            canvas.put_pixel(x, 0, Rgb([layout.rim.0, layout.rim.1, layout.rim.2]));
            canvas.put_pixel(x, layout.h - 1, Rgb([layout.rim.0, layout.rim.1, layout.rim.2]));
        }
    }
    let focal = crop_focal_rgba(plate, focal_rect);
    let overlay_aspect = overlay.width().max(1) as f32 / overlay.height().max(1) as f32;
    let margin_x = (layout.w as f32 * 0.065).round();
    let gap = (layout.w as f32 * 0.035).round();
    let (max_pw, max_ph, max_oh) = if overlay_aspect >= 4.2 {
        (layout.w as f32 * 0.18, layout.h as f32 * 0.72, layout.h as f32 * 0.44)
    } else {
        (layout.w as f32 * 0.29, layout.h as f32 * 0.78, layout.h as f32 * 0.46)
    };
    let p_scale = (max_pw / focal.width().max(1) as f32).min(max_ph / focal.height().max(1) as f32);
    let pw = ((focal.width() as f32 * p_scale).round().max(1.0) as u32).min(layout.w);
    let ph = ((focal.height() as f32 * p_scale).round().max(1.0) as u32).min(layout.h);
    let p_scaled = resize(&focal, pw, ph, FilterType::Lanczos3);
    let px = margin_x.round() as i32 + ((max_pw as i32 - pw as i32).max(0) / 2);
    let py = ((layout.h - ph) / 2) as i32;
    composite_rgba_over(&mut canvas, &p_scaled, px, py);

    let ox = (margin_x + max_pw + gap).round() as i32;
    let max_ow = (layout.w as f32 - ox as f32 - margin_x).max(1.0);
    let o_scale = (max_ow / overlay.width().max(1) as f32).min(max_oh / overlay.height().max(1) as f32);
    let ow = ((overlay.width() as f32 * o_scale).round().max(1.0) as u32).min(layout.w);
    let oh = ((overlay.height() as f32 * o_scale).round().max(1.0) as u32).min(layout.h);
    let o_scaled = resize(overlay, ow, oh, FilterType::Lanczos3);
    composite_rgba_over(&mut canvas, &o_scaled, ox, ((layout.h - oh) / 2) as i32);
    canvas
}

pub fn build_ultrawide_from_plate(plate: &RgbaImage, focal_rect: [f32; 4], bg: (u8, u8, u8), rim: (u8, u8, u8)) -> RgbImage {
    composite_plate_onto_canvas(plate, focal_rect, 3440, 1440, bg, rim, 0.72)
}

pub fn build_mobile_from_plate(plate: &RgbaImage, focal_rect: [f32; 4], bg: (u8, u8, u8), rim: (u8, u8, u8)) -> RgbImage {
    composite_plate_onto_canvas(plate, focal_rect, 1290, 2796, bg, rim, 0.72)
}

pub fn active_raster_recipes(spec: &BrandSpec) -> Vec<SocialRecipe> {
    let slug = spec.pillar.spec().slug;
    let mut out = vec![
        SocialRecipe { rel_path: "brand/assets/foundry-hero.jpg".to_owned(), width: 1344, height: 756, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/assets/icon.jpg".to_owned(), width: 512, height: 512, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/assets/favicon-32x32.png".to_owned(), width: 32, height: 32, format: "png", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/assets/apple-touch-icon.png".to_owned(), width: 180, height: 180, format: "png", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/assets/favicon.ico".to_owned(), width: 32, height: 32, format: "ico", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/assets/social-preview.png".to_owned(), width: 1280, height: 640, format: "png", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/assets/social-banner.jpg".to_owned(), width: 1200, height: 630, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/social/avatar-mark-512.png".to_owned(), width: 512, height: 512, format: "png", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/social/x-header-foundry.jpg".to_owned(), width: 1500, height: 500, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/social/linkedin-banner-foundry.jpg".to_owned(), width: 1584, height: 396, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: "brand/social/youtube-banner-foundry.jpg".to_owned(), width: 2560, height: 1440, format: "jpeg", safe_band: Some((1546, 423)), committed: true },
        SocialRecipe { rel_path: "brand/social/og-foundry-1200x630.jpg".to_owned(), width: 1200, height: 630, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: format!("brand/wallpapers/desktop-{slug}-foundry-2560x1440.jpg"), width: 2560, height: 1440, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: format!("brand/wallpapers/ultrawide-{slug}-foundry-3440x1440.jpg"), width: 3440, height: 1440, format: "jpeg", safe_band: None, committed: true },
        SocialRecipe { rel_path: format!("brand/wallpapers/mobile-{slug}-foundry-1290x2796.jpg"), width: 1290, height: 2796, format: "jpeg", safe_band: None, committed: true },
    ];
    if spec.plates.trinity_overlay_png.is_some() {
        out.push(SocialRecipe { rel_path: "brand/social/x-header-trinity-lockup.jpg".to_owned(), width: 1500, height: 500, format: "jpeg", safe_band: None, committed: true });
    }
    out
}

pub fn deferred_social_recipes() -> Vec<SocialRecipe> {
    vec![
        SocialRecipe { rel_path: "instagram-post-1080x1080.jpg".to_owned(), width: 1080, height: 1080, format: "jpeg", safe_band: None, committed: false },
        SocialRecipe { rel_path: "threads-post-1200x675.jpg".to_owned(), width: 1200, height: 675, format: "jpeg", safe_band: None, committed: false },
        SocialRecipe { rel_path: "youtube-thumb-1280x720.jpg".to_owned(), width: 1280, height: 720, format: "jpeg", safe_band: None, committed: false },
        SocialRecipe { rel_path: "linkedin-company-1128x191.jpg".to_owned(), width: 1128, height: 191, format: "jpeg", safe_band: None, committed: false },
    ]
}

/// Fast math-only verification (`< 10 ms`) of all active and deferred recipe dimensions.
pub fn verify_social_recipes_math_only(spec: &BrandSpec) -> Result<usize, String> {
    let all: Vec<SocialRecipe> = active_raster_recipes(spec).into_iter().chain(deferred_social_recipes()).collect();
    for r in &all {
        if r.width == 0 || r.height == 0 || r.width > MAX_IMAGE_DIM || r.height > MAX_IMAGE_DIM {
            return Err(format!("[BRAND_CAP_EXCEEDED] Recipe '{}' invalid size {}x{}.", r.rel_path, r.width, r.height));
        }
        if let Some((sw, sh)) = r.safe_band && (sw > r.width || sh > r.height) {
            return Err(format!("[BRAND_MASTER_QA] Recipe '{}' safe band {sw}x{sh} exceeds {}x{}.", r.rel_path, r.width, r.height));
        }
    }
    Ok(all.len())
}

/// Encodes on-demand social kit files into `out_dir`, dropping each image buffer after write.
pub fn generate_social_kit(
    plate: &RgbaImage,
    overlay: &RgbaImage,
    spec: &BrandSpec,
    palette: &ThemePalette,
    out_dir: &Path,
) -> Result<Vec<(String, u64, String)>, String> {
    let rim = (spec.rim_rgb[0], spec.rim_rgb[1], spec.rim_rgb[2]);
    let mut results = Vec::new();
    for r in deferred_social_recipes() {
        let layout = CardLayout { w: r.width, h: r.height, bg: palette.bg_recessed, rim, hairlines: false };
        let img = build_card_with_overlay(plate, overlay, spec.master.focal_rect, layout);
        let bytes = encode_jpeg_bytes(&img, 86)?;
        check_jpeg_markers(&bytes, &r.rel_path)?;
        drop(img);
        let sha = sha256_hex(&bytes);
        write_external_atomic(&out_dir.join(&r.rel_path), &bytes)?;
        results.push((r.rel_path, bytes.len() as u64, sha));
    }
    Ok(results)
}

pub fn build_icon_512_from_plate(plate: &RgbaImage, spec: &BrandSpec, palette: &ThemePalette) -> RgbImage {
    let rim = (spec.rim_rgb[0], spec.rim_rgb[1], spec.rim_rgb[2]);
    let fill = 0.5 * (spec.master.icon_fill_ratio[0] + spec.master.icon_fill_ratio[1]);
    composite_plate_onto_canvas(plate, spec.master.focal_rect, 512, 512, palette.bg_recessed, rim, fill)
}

pub fn build_hero_from_plate(plate: &RgbaImage, spec: &BrandSpec, palette: &ThemePalette) -> RgbImage {
    let rim = (spec.rim_rgb[0], spec.rim_rgb[1], spec.rim_rgb[2]);
    let fill = 0.5 * (spec.master.target_fill_ratio[0] + spec.master.target_fill_ratio[1]);
    composite_plate_onto_canvas(plate, spec.master.focal_rect, 1344, 756, palette.bg_recessed, rim, fill)
}

pub fn build_social_preview_from_plate(
    _plate: &RgbaImage,
    icon_512: &RgbImage,
    overlay: &RgbaImage,
    spec: &BrandSpec,
    palette: &ThemePalette,
) -> RgbImage {
    let rim = (spec.rim_rgb[0], spec.rim_rgb[1], spec.rim_rgb[2]);
    let mut canvas = render_vignette_canvas(1280, 640, palette.bg_recessed, rim);
    composite_squircle_icon(&mut canvas, icon_512, 108, 168, 304, 66.0, rim);
    let scale = (712.0_f32 / overlay.width().max(1) as f32).min(240.0_f32 / overlay.height().max(1) as f32);
    let ow = ((overlay.width() as f32 * scale).round().max(1.0) as u32).min(716);
    let oh = ((overlay.height() as f32 * scale).round().max(1.0) as u32).min(256);
    let scaled = resize(overlay, ow, oh, FilterType::Lanczos3);
    composite_rgba_over(&mut canvas, &scaled, 468, ((640 - oh) / 2) as i32);
    canvas
}

pub fn build_youtube_banner_from_plate(
    plate: &RgbaImage,
    overlay: &RgbaImage,
    spec: &BrandSpec,
    palette: &ThemePalette,
) -> RgbImage {
    let rim = (spec.rim_rgb[0], spec.rim_rgb[1], spec.rim_rgb[2]);
    let mut canvas = render_vignette_canvas(2560, 1440, palette.bg_recessed, rim);
    let focal = crop_focal_rgba(plate, spec.master.focal_rect);
    let p_scale = (340.0_f32 / focal.width().max(1) as f32).min(340.0_f32 / focal.height().max(1) as f32);
    let pw = ((focal.width() as f32 * p_scale).round().max(1.0) as u32).min(340);
    let ph = ((focal.height() as f32 * p_scale).round().max(1.0) as u32).min(340);
    let p_scaled = resize(&focal, pw, ph, FilterType::Lanczos3);
    composite_rgba_over(&mut canvas, &p_scaled, 540 + ((340 - pw as i32) / 2), ((1440 - ph) / 2) as i32);
    let o_scale = (1060.0_f32 / overlay.width().max(1) as f32).min(280.0_f32 / overlay.height().max(1) as f32);
    let ow = ((overlay.width() as f32 * o_scale).round().max(1.0) as u32).min(1060);
    let oh = ((overlay.height() as f32 * o_scale).round().max(1.0) as u32).min(280);
    let o_scaled = resize(overlay, ow, oh, FilterType::Lanczos3);
    composite_rgba_over(&mut canvas, &o_scaled, 940, ((1440 - oh) / 2) as i32);
    canvas
}

pub fn encode_avatar_png(icon_512: &RgbImage, spec: &BrandSpec, palette: &ThemePalette) -> Result<Vec<u8>, String> {
    let rim = (spec.rim_rgb[0], spec.rim_rgb[1], spec.rim_rgb[2]);
    let mut avatar = RgbImage::from_pixel(512, 512, Rgb([palette.bg_recessed.0, palette.bg_recessed.1, palette.bg_recessed.2]));
    composite_squircle_icon(&mut avatar, icon_512, 24, 24, 464, 108.0, rim);
    encode_rgb8_png_bytes(&avatar)
}
