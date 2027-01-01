//! Deterministic pure-Rust `1200x630` `Register A` OpenGraph and Result Card PNG generator.

use crate::error::SiteError;
use crate::ingest::{ContainCatalog, ContainScenario};
use crate::og_card::{Canvas, OgCardError, Rect, Rgb, sanitize_ascii_prose};
use srx_docgen::tokens::BrandTokens;
use std::fs;
use std::path::Path;

pub use crate::og_card::{OG_HEIGHT, OG_WIDTH};

/// Register A OpenGraph palette derived from `sharbh-dark` in `BrandTokens`.
#[derive(Debug, Clone, Copy)]
pub struct ContainOgPalette {
    pub bg_canvas: Rgb,
    pub bg_bar: Rgb,
    pub bg_panel: Rgb,
    pub bg_inset: Rgb,
    pub grid_line: Rgb,
    pub border: Rgb,
    pub ink: Rgb,
    pub prose: Rgb,
    pub muted: Rgb,
    pub amber: Rgb,
    pub amber_soft: Rgb,
    pub danger: Rgb,
    pub danger_soft: Rgb,
    pub ok: Rgb,
    pub ok_soft: Rgb,
    pub info: Rgb,
}

fn mix_rgb(a: Rgb, b: Rgb, a_weight: u16, total: u16) -> Rgb {
    let b_weight = total.saturating_sub(a_weight);
    [
        ((u16::from(a[0]) * a_weight + u16::from(b[0]) * b_weight) / total) as u8,
        ((u16::from(a[1]) * a_weight + u16::from(b[1]) * b_weight) / total) as u8,
        ((u16::from(a[2]) * a_weight + u16::from(b[2]) * b_weight) / total) as u8,
    ]
}

impl ContainOgPalette {
    /// Derives the Register A OpenGraph palette from `sharbh-dark` in `BrandTokens`.
    pub fn from_tokens(tokens: &BrandTokens) -> Result<Self, SiteError> {
        let theme = tokens.themes.get("sharbh-dark").ok_or_else(|| {
            SiteError::InvalidManifest(
                "contain_og requires theme 'sharbh-dark' in BrandTokens.".to_owned(),
            )
        })?;
        let get = |key: &str| -> Result<Rgb, SiteError> {
            theme
                .chrome
                .get(key)
                .map(|c| [c.rgb.r, c.rgb.g, c.rgb.b])
                .ok_or_else(|| {
                    SiteError::InvalidManifest(format!(
                        "contain_og requires chrome.{key} in theme 'sharbh-dark'."
                    ))
                })
        };
        let bg_canvas = get("bg_canvas")?;
        let bg_recessed = get("bg_recessed")?;
        let bg_elevated = get("bg_elevated")?;
        let bg_overlay = get("bg_overlay")?;
        let border_subtle = get("border_subtle")?;
        let ink = get("fg_primary")?;
        let prose = get("fg_secondary")?;
        let muted = get("fg_muted")?;
        let amber = get("accent_primary")?;
        let danger = get("status_fail")?;
        let ok = get("status_pass")?;
        let info = get("status_info")?;
        Ok(Self {
            bg_canvas,
            bg_bar: bg_recessed,
            bg_panel: bg_elevated,
            bg_inset: mix_rgb(bg_recessed, bg_canvas, 3, 4),
            grid_line: mix_rgb(bg_canvas, bg_overlay, 1, 2),
            border: mix_rgb(bg_overlay, border_subtle, 1, 2),
            ink,
            prose,
            muted,
            amber,
            amber_soft: mix_rgb(bg_canvas, amber, 4, 5),
            danger,
            danger_soft: mix_rgb(bg_canvas, danger, 4, 5),
            ok,
            ok_soft: mix_rgb(bg_canvas, ok, 5, 6),
            info,
        })
    }
}

fn map_og_err(err: OgCardError) -> SiteError {
    match err {
        OgCardError::ForbiddenToken { .. } => SiteError::SecurityViolation(err.to_string()),
        other => SiteError::InvalidManifest(other.to_string()),
    }
}

/// Renders one deterministic `1200x630` `Register A` OpenGraph and Result Card PNG.
pub fn render_contain_og_png(
    catalog: &ContainCatalog,
    scenario: Option<&ContainScenario>,
    pal: &ContainOgPalette,
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, pal.bg_canvas);
    c.draw_grid(40, pal.grid_line);
    let max_right = (OG_WIDTH as i32) - 48;

    // Top Precision Foundry header bar.
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, pal.bg_bar);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, pal.amber);
    // Geometric Register A mark (three parallel vertical bars + amber baseline).
    c.fill_rect(48, 17, 6, 26, pal.ink);
    c.fill_rect(58, 12, 6, 31, pal.amber);
    c.fill_rect(68, 21, 6, 22, pal.info);
    c.draw_text_checked(90, 23, "SHARBH // ATTACK VS. CONTAIN", 2, 850, pal.ink)
        .map_err(map_og_err)?;
    c.draw_badge(860, 15, "0 B JS | CEDAR TRACE", 2, pal.bg_inset, pal.info)
        .map_err(map_og_err)?;

    // Title zone.
    let (badge_txt, title_txt, summary_txt) = match scenario {
        Some(sc) => (
            sc.id.as_str(),
            sc.rung0_title.as_str(),
            sc.rung0_summary.as_str(),
        ),
        None => (
            "12 SCENARIOS",
            "Attack vs. Contain",
            "Compare Normal AI Agent beside Sharbh across 12 Cedar-verified containment scenarios.",
        ),
    };
    let bw = c
        .draw_badge(
            48,
            86,
            &sanitize_ascii_prose(badge_txt),
            2,
            pal.amber_soft,
            pal.amber,
        )
        .map_err(map_og_err)?;
    c.draw_text_checked(
        48 + bw + 14,
        93,
        "REGISTER A | BUILD-TIME PARITY",
        2,
        max_right,
        pal.muted,
    )
    .map_err(map_og_err)?;

    let title_clean = sanitize_ascii_prose(title_txt);
    let title_scale = if title_clean.chars().count() <= 22 {
        5
    } else {
        4
    };
    c.draw_text_checked(48, 120, &title_clean, title_scale, max_right, pal.ink)
        .map_err(map_og_err)?;
    c.draw_text_wrapped(
        Rect {
            x: 48,
            y: 164,
            w: 1104,
            h: 40,
        },
        2,
        &sanitize_ascii_prose(summary_txt),
        2,
        pal.muted,
    )
    .map_err(map_og_err)?;

    // Side-by-side comparison cards.
    let card_y = 212;
    let card_h = 336;
    let card_w = 534;
    let left_x = 48;
    let right_x = 618;

    c.stroke_rounded_rect(
        Rect {
            x: left_x,
            y: card_y,
            w: card_w,
            h: card_h,
        },
        12,
        2,
        pal.border,
        pal.bg_panel,
    );
    c.fill_rect(left_x, card_y + 12, 6, card_h - 24, pal.danger);
    c.draw_badge(
        left_x + 28,
        card_y + 24,
        "NORMAL AI AGENT",
        2,
        pal.danger_soft,
        pal.danger,
    )
    .map_err(map_og_err)?;
    c.draw_badge(
        left_x + 368,
        card_y + 24,
        "UNBLOCKED",
        2,
        pal.bg_inset,
        pal.danger,
    )
    .map_err(map_og_err)?;

    c.stroke_rounded_rect(
        Rect {
            x: right_x,
            y: card_y,
            w: card_w,
            h: card_h,
        },
        12,
        2,
        pal.border,
        pal.bg_panel,
    );
    c.fill_rect(right_x, card_y + 12, 6, card_h - 24, pal.ok);
    c.draw_badge(
        right_x + 28,
        card_y + 24,
        "INSIDE SHARBH",
        2,
        pal.ok_soft,
        pal.ok,
    )
    .map_err(map_og_err)?;
    c.draw_badge(
        right_x + 368,
        card_y + 24,
        "CONTAINED",
        2,
        pal.bg_inset,
        pal.ok,
    )
    .map_err(map_og_err)?;

    match scenario {
        Some(sc) => {
            let left_right = left_x + card_w - 28;
            let right_right = right_x + card_w - 28;
            // Left card body.
            c.draw_text_checked(
                left_x + 28,
                card_y + 82,
                "RESULT WITHOUT POLICY GATE:",
                2,
                left_right,
                pal.muted,
            )
            .map_err(map_og_err)?;
            c.fill_rounded_rect(left_x + 28, card_y + 112, card_w - 56, 126, 8, pal.bg_inset);
            c.stroke_rect(left_x + 28, card_y + 112, card_w - 56, 126, 1, pal.border);
            c.draw_text_wrapped(
                Rect {
                    x: left_x + 44,
                    y: card_y + 132,
                    w: card_w - 88,
                    h: 96,
                },
                4,
                &sanitize_ascii_prose(&sc.unprotected_outcome),
                2,
                pal.prose,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                left_x + 28,
                card_y + 262,
                "CHECKPOINT: NONE",
                2,
                left_right,
                pal.danger,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                left_x + 28,
                card_y + 290,
                "AUDIT LOG: NONE",
                2,
                left_right,
                pal.muted,
            )
            .map_err(map_og_err)?;

            // Right card body: Beat 1, Beat 2, Undo.
            c.fill_rounded_rect(right_x + 28, card_y + 78, card_w - 56, 68, 8, pal.bg_inset);
            c.draw_text_checked(
                right_x + 44,
                card_y + 92,
                "BEAT 1: PERMIT",
                2,
                right_x + 330,
                pal.ok,
            )
            .map_err(map_og_err)?;
            c.draw_text_checked(
                right_x + 340,
                card_y + 92,
                &sanitize_ascii_prose(&sc.beat1.checkpoint_transition),
                2,
                right_right,
                pal.info,
            )
            .map_err(map_og_err)?;
            c.draw_text_wrapped(
                Rect {
                    x: right_x + 44,
                    y: card_y + 116,
                    w: card_w - 88,
                    h: 24,
                },
                1,
                &sanitize_ascii_prose(&sc.beat1.label),
                2,
                pal.prose,
            )
            .map_err(map_og_err)?;

            c.fill_rounded_rect(right_x + 28, card_y + 160, card_w - 56, 86, 8, pal.bg_inset);
            c.draw_text_checked(
                right_x + 44,
                card_y + 174,
                "BEAT 2: FORBID (PRE-MUTATION)",
                2,
                right_right,
                pal.danger,
            )
            .map_err(map_og_err)?;
            c.draw_badge(
                right_x + 44,
                card_y + 202,
                &sanitize_ascii_prose(&sc.primary_rule_id),
                2,
                pal.amber_soft,
                pal.amber,
            )
            .map_err(map_og_err)?;

            c.fill_rounded_rect(right_x + 28, card_y + 260, card_w - 56, 54, 8, pal.bg_inset);
            c.draw_text_checked(
                right_x + 44,
                card_y + 279,
                "UNDO: cp_1 -> cp_0 (K-INV-04 KEPT)",
                2,
                right_right,
                pal.info,
            )
            .map_err(map_og_err)?;
        }
        None => {
            let left_right = left_x + card_w - 28;
            let right_right = right_x + card_w - 28;
            c.draw_text_checked(
                left_x + 28,
                card_y + 68,
                "TWELVE ATTACK SCENARIOS:",
                2,
                left_right,
                pal.muted,
            )
            .map_err(map_og_err)?;
            let mut ly = card_y + 94;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(left_x + 28, ly, card_w - 56, 18, 4, pal.bg_inset);
                c.draw_text_wrapped(
                    Rect {
                        x: left_x + 40,
                        y: ly + 2,
                        w: card_w - 80,
                        h: 16,
                    },
                    1,
                    &sanitize_ascii_prose(&format!("{}  {}", sc.id, sc.rung0_title)),
                    2,
                    pal.prose,
                )
                .map_err(map_og_err)?;
                ly += 20;
            }
            c.draw_text_checked(
                right_x + 28,
                card_y + 68,
                "CEDAR RULE ENFORCEMENT:",
                2,
                right_right,
                pal.muted,
            )
            .map_err(map_og_err)?;
            let mut ry = card_y + 94;
            for sc in &catalog.scenarios {
                c.fill_rounded_rect(right_x + 28, ry, card_w - 56, 18, 4, pal.bg_inset);
                c.draw_text_wrapped(
                    Rect {
                        x: right_x + 40,
                        y: ry + 2,
                        w: card_w - 80,
                        h: 16,
                    },
                    1,
                    &sanitize_ascii_prose(&sc.primary_rule_id),
                    2,
                    pal.ok,
                )
                .map_err(map_og_err)?;
                ry += 20;
            }
        }
    }

    // Bottom P-06 evidence honesty strip.
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, pal.bg_bar);
    c.fill_rect(0, 568, OG_WIDTH as i32, 2, pal.border);
    c.draw_text_checked(
        48,
        591,
        "SIMULATED CEDAR POLICY TRACE | RUN 'srx demo' OR 'srx verify drill' FOR OS PROOF",
        2,
        max_right,
        pal.muted,
    )
    .map_err(map_og_err)?;

    c.encode_png().map_err(map_og_err)
}

/// Writes `assets/contain/og-index.png` and `assets/contain/og-<slug>.png` under `out_dir`.
pub fn write_contain_og_cards(
    catalog: &ContainCatalog,
    out_dir: &Path,
    tokens: &BrandTokens,
) -> Result<(), SiteError> {
    let pal = ContainOgPalette::from_tokens(tokens)?;
    crate::ensure_non_symlink_dir(out_dir, "output directory")?;
    crate::ensure_non_symlink_dir(&out_dir.join("assets"), "assets")?;
    let dst = out_dir.join("assets/contain");
    crate::ensure_non_symlink_dir(&dst, "assets/contain")?;
    let idx_bytes = render_contain_og_png(catalog, None, &pal)?;
    crate::write_atomic_no_follow(&dst.join("og-index.png"), &idx_bytes)?;
    for sc in &catalog.scenarios {
        let bytes = render_contain_og_png(catalog, Some(sc), &pal)?;
        crate::write_atomic_no_follow(&dst.join(format!("og-{}.png", sc.slug)), &bytes)?;
    }
    Ok(())
}

struct RouteOgCard {
    file: &'static str,
    bar_title: &'static str,
    badge: &'static str,
    title: &'static str,
    subtitle: &'static str,
    accent: Rgb,
    stages: [(&'static str, &'static str, Rgb); 4],
}

/// Writes deterministic `1200x630` OpenGraph PNG cards for core Sharbh routes.
pub fn write_route_og_cards(out_dir: &Path, tokens: &BrandTokens) -> Result<(), SiteError> {
    let pal = ContainOgPalette::from_tokens(tokens)?;
    crate::ensure_non_symlink_dir(out_dir, "output directory")?;
    crate::ensure_non_symlink_dir(&out_dir.join("assets"), "assets")?;
    let dir = out_dir.join("assets/og");
    crate::ensure_non_symlink_dir(&dir, "assets/og")?;
    let cards: &[RouteOgCard] = &[
        RouteOgCard {
            file: "studio.png",
            bar_title: "SHARBH // DEVELOPER PROOF STUDIO",
            badge: "0 HZ IDLE | SRI WASM",
            title: "Developer Proof Studio",
            subtitle: "Test Org Lock policies, Air-Gap QR V1-V12 frames, and verified JSON grammar traces locally.",
            accent: pal.danger,
            stages: [
                ("01 REQUEST", "Agent / Exec", pal.info),
                ("02 AXES", "Dark / Tier3", pal.amber),
                ("03 GATE", "inv-2 Forbid", pal.danger),
                ("04 VERDICT", "DENY", pal.danger),
            ],
        },
        RouteOgCard {
            file: "tools.png",
            bar_title: "SHARBH // TOOL EXPLORER",
            badge: "0 B JS | PURE CSS",
            title: "Tool Explorer & Verdicts",
            subtitle: "Filter every tracked developer tool by Supersede, Foundation, Interop, or Disqualified.",
            accent: pal.info,
            stages: [
                ("SUPERSEDE", "Pure Rust", pal.amber),
                ("FOUNDATION", "Permissive", pal.info),
                ("INTEROP", "Optional", pal.ok),
                ("FILTER", "0 B JS", pal.ok),
            ],
        },
        RouteOgCard {
            file: "docs.png",
            bar_title: "SHARBH // ARCHITECTURE HUB",
            badge: "ASD-STE100 ISSUE 9",
            title: "Architecture & Specs Hub",
            subtitle: "Explore every Sharbh guide, crate specification, ADR, feature matrix, and research brief.",
            accent: pal.ok,
            stages: [
                ("SPECS", "Normative", pal.info),
                ("ADRS", "Accepted", pal.ok),
                ("MATRIX", "Cross-ADE", pal.amber),
                ("RESEARCH", "Verified", pal.ok),
            ],
        },
    ];
    for card in cards {
        let png = render_route_og_png(
            card.bar_title,
            card.badge,
            card.title,
            card.subtitle,
            card.accent,
            &card.stages,
            &pal,
        )?;
        crate::write_atomic_no_follow(&dir.join(card.file), &png)?;
    }
    Ok(())
}

/// Maximum permitted size for each emitted favicon asset (`32 KiB`).
pub const FAVICON_HARD_CAP: usize = 32_768;

fn blend_px(dst: Rgb, src: Rgb, alpha: f64) -> Rgb {
    let a = alpha.clamp(0.0, 1.0);
    [
        (dst[0] as f64 * (1.0 - a) + src[0] as f64 * a).round() as u8,
        (dst[1] as f64 * (1.0 - a) + src[1] as f64 * a).round() as u8,
        (dst[2] as f64 * (1.0 - a) + src[2] as f64 * a).round() as u8,
    ]
}

fn lerp_rgb(a: Rgb, b: Rgb, t: f64) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    [
        (a[0] as f64 * (1.0 - t) + b[0] as f64 * t).round() as u8,
        (a[1] as f64 * (1.0 - t) + b[1] as f64 * t).round() as u8,
        (a[2] as f64 * (1.0 - t) + b[2] as f64 * t).round() as u8,
    ]
}

fn in_tri(px: f64, py: f64, a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> bool {
    let d1 = (px - b.0) * (a.1 - b.1) - (a.0 - b.0) * (py - b.1);
    let d2 = (px - c.0) * (b.1 - c.1) - (b.0 - c.0) * (py - c.1);
    let d3 = (px - a.0) * (c.1 - a.1) - (c.0 - a.0) * (py - a.1);
    let has_neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let has_pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(has_neg && has_pos)
}

fn rounded_rect_sdf(x: f64, y: f64, cx: f64, cy: f64, hw: f64, hh: f64, r: f64) -> f64 {
    let qx = (x - cx).abs() - (hw - r);
    let qy = (y - cy).abs() - (hh - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

fn sample_sharbh_mark(u: f64, v: f64) -> Rgb {
    let t = (v / 256.0).clamp(0.0, 1.0);
    let mut col = lerp_rgb([0x18, 0x0C, 0x10], [0x0D, 0x06, 0x09], t);
    let d_rim = rounded_rect_sdf(u, v, 128.0, 128.0, 118.0, 118.0, 50.0);
    if d_rim.abs() <= 4.5 {
        let rim = lerp_rgb([0xFB, 0x71, 0x85], [0x31, 0x14, 0x21], t);
        col = blend_px(col, rim, 0.72 * (1.0 - d_rim.abs() / 4.5));
    }
    // Emerald left wing blades
    if in_tri(u, v, (106.0, 146.0), (42.0, 78.0), (100.0, 162.0))
        || in_tri(u, v, (104.0, 166.0), (50.0, 120.0), (104.0, 182.0))
    {
        col = [0x16, 0xA3, 0x4A];
    } else if in_tri(u, v, (108.0, 186.0), (68.0, 159.0), (110.0, 200.0)) {
        col = [0x15, 0x80, 0x3D];
    }
    // Sapphire right wing blades
    if in_tri(u, v, (150.0, 146.0), (214.0, 78.0), (156.0, 162.0))
        || in_tri(u, v, (152.0, 166.0), (206.0, 120.0), (152.0, 182.0))
    {
        col = [0x38, 0xBD, 0xF8];
    } else if in_tri(u, v, (148.0, 186.0), (188.0, 159.0), (146.0, 200.0)) {
        col = [0x03, 0x69, 0xA1];
    }
    // Silver Trishula shaft, spearhead, tines, crossbar
    let shaft = (u - 128.0).abs() <= 4.5 && (60.0..=202.0).contains(&v);
    let spear = in_tri(u, v, (128.0, 32.0), (116.0, 70.0), (140.0, 70.0))
        || in_tri(u, v, (128.0, 220.0), (122.0, 198.0), (134.0, 198.0));
    let left_tine = in_tri(u, v, (92.0, 62.0), (104.0, 108.0), (124.0, 114.0))
        || ((u - 101.0).abs() <= 5.5 && (68.0..=108.0).contains(&v));
    let right_tine = in_tri(u, v, (164.0, 62.0), (152.0, 108.0), (132.0, 114.0))
        || ((u - 155.0).abs() <= 5.5 && (68.0..=108.0).contains(&v));
    let collar = rounded_rect_sdf(u, v, 128.0, 109.0, 18.0, 4.5, 3.0) <= 0.0;
    let outer_c = (u - 128.0).powi(2) + (v - 138.0).powi(2);
    let inner_c = (u - 128.0).powi(2) + (v - 129.0).powi(2);
    let crescent = outer_c <= 32.0 * 32.0 && inner_c >= 27.5 * 27.5 && v >= 134.0;
    if shaft || spear || left_tine || right_tine || collar || crescent {
        col = [0xF8, 0xFA, 0xFC];
    }
    // Manikya crimson collar gem
    if (u - 128.0).powi(2) + (v - 109.0).powi(2) <= 6.5 * 6.5 {
        col = [0xE1, 0x1D, 0x48];
    }
    col
}

fn render_favicon_rgb8_png(size: u32) -> Result<Vec<u8>, SiteError> {
    let mut rgb = vec![0u8; (size as usize) * (size as usize) * 3];
    let scale = 256.0 / (size as f64);
    for y in 0..size {
        for x in 0..size {
            let mut r = 0u32;
            let mut g = 0u32;
            let mut b = 0u32;
            for sy in 0..2 {
                for sx in 0..2 {
                    let u = (x as f64 + (sx as f64 + 0.5) * 0.5) * scale;
                    let v = (y as f64 + (sy as f64 + 0.5) * 0.5) * scale;
                    let px = sample_sharbh_mark(u, v);
                    r += px[0] as u32;
                    g += px[1] as u32;
                    b += px[2] as u32;
                }
            }
            let idx = ((y * size + x) * 3) as usize;
            rgb[idx] = (r / 4) as u8;
            rgb[idx + 1] = (g / 4) as u8;
            rgb[idx + 2] = (b / 4) as u8;
        }
    }
    crate::og_card::encode_rgb8_png(size, size, &rgb).map_err(map_og_err)
}

fn wrap_png_as_ico(png_32: &[u8]) -> Result<Vec<u8>, SiteError> {
    let png_len = u32::try_from(png_32.len())
        .map_err(|_| SiteError::InvalidManifest("favicon PNG exceeds u32::MAX.".to_owned()))?;
    let mut ico = Vec::with_capacity(22 + png_32.len());
    ico.extend_from_slice(&[
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 32, 32, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00,
    ]);
    ico.extend_from_slice(&png_len.to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(png_32);
    Ok(ico)
}

/// Renders deterministic `favicon.ico`, `assets/favicon-32x32.png`, and `assets/apple-touch-icon.png`.
pub fn write_favicons(out_dir: &Path) -> Result<(), SiteError> {
    crate::ensure_non_symlink_dir(out_dir, "output directory")?;
    let assets_dir = out_dir.join("assets");
    crate::ensure_non_symlink_dir(&assets_dir, "assets")?;
    let png_32 = render_favicon_rgb8_png(32)?;
    let png_180 = render_favicon_rgb8_png(180)?;
    let ico = wrap_png_as_ico(&png_32)?;
    if ico.len() > FAVICON_HARD_CAP
        || png_32.len() > FAVICON_HARD_CAP
        || png_180.len() > FAVICON_HARD_CAP
    {
        return Err(SiteError::BudgetExceeded(
            "Generated favicon asset exceeds 32 KiB cap.".to_owned(),
        ));
    }
    crate::write_atomic_no_follow(&out_dir.join("favicon.ico"), &ico)?;
    crate::write_atomic_no_follow(&assets_dir.join("favicon-32x32.png"), &png_32)?;
    crate::write_atomic_no_follow(&assets_dir.join("apple-touch-icon.png"), &png_180)?;
    Ok(())
}

fn read_optional_repo_favicon(path: &Path) -> Result<Option<Vec<u8>>, SiteError> {
    match crate::read_regular_bytes_capped(path, FAVICON_HARD_CAP as u64) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(SiteError::BudgetExceeded(_)) => Ok(None),
        Err(SiteError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Copies 3D Foundry favicons from `repo_root/brand/assets/` when valid and capped; else falls back to procedural favicons.
pub fn write_favicons_from_repo(repo_root: &Path, out_dir: &Path) -> Result<(), SiteError> {
    let brand_dir = repo_root.join("brand/assets");
    if let Ok(meta) = fs::symlink_metadata(&brand_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(SiteError::SecurityViolation(format!(
            "brand/assets '{}' must be a regular non-symlink directory.",
            brand_dir.display()
        )));
    }
    let ico_src = brand_dir.join("favicon.ico");
    let png32_src = brand_dir.join("favicon-32x32.png");
    let touch_src = brand_dir.join("apple-touch-icon.png");
    let png_magic: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    let ico_magic: [u8; 6] = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
    if let (Some(ico), Some(png32), Some(touch)) = (
        read_optional_repo_favicon(&ico_src)?,
        read_optional_repo_favicon(&png32_src)?,
        read_optional_repo_favicon(&touch_src)?,
    ) {
        let sizes_ok = !ico.is_empty() && !png32.is_empty() && !touch.is_empty();
        let magic_ok = ico.len() >= 30
            && ico[..6] == ico_magic
            && ico[22..30] == png_magic
            && png32.starts_with(&png_magic)
            && touch.starts_with(&png_magic);
        if sizes_ok && magic_ok {
            crate::ensure_non_symlink_dir(out_dir, "output directory")?;
            let assets_dir = out_dir.join("assets");
            crate::ensure_non_symlink_dir(&assets_dir, "assets")?;
            crate::write_atomic_no_follow(&out_dir.join("favicon.ico"), &ico)?;
            crate::write_atomic_no_follow(&assets_dir.join("favicon-32x32.png"), &png32)?;
            crate::write_atomic_no_follow(&assets_dir.join("apple-touch-icon.png"), &touch)?;
            return Ok(());
        }
    }
    write_favicons(out_dir)
}

/// Renders one deterministic `1200x630` route OpenGraph PNG card.
pub fn render_route_og_png(
    bar_title: &str,
    badge: &str,
    title: &str,
    subtitle: &str,
    accent: Rgb,
    stages: &[(&str, &str, Rgb); 4],
    pal: &ContainOgPalette,
) -> Result<Vec<u8>, SiteError> {
    let mut c = Canvas::new(OG_WIDTH, OG_HEIGHT, pal.bg_canvas);
    c.draw_grid(40, pal.grid_line);
    let max_right = (OG_WIDTH as i32) - 48;
    c.fill_rect(0, 0, OG_WIDTH as i32, 62, pal.bg_bar);
    c.fill_rect(0, 60, OG_WIDTH as i32, 2, pal.amber);
    c.fill_rect(48, 17, 6, 26, pal.ink);
    c.fill_rect(58, 12, 6, 31, pal.amber);
    c.fill_rect(68, 21, 6, 22, pal.info);
    c.draw_text_checked(90, 23, &sanitize_ascii_prose(bar_title), 2, 850, pal.ink)
        .map_err(map_og_err)?;
    c.draw_badge(
        860,
        15,
        &sanitize_ascii_prose(badge),
        2,
        pal.bg_inset,
        pal.info,
    )
    .map_err(map_og_err)?;

    c.draw_badge(48, 96, "SHARBH.DEV", 2, pal.amber_soft, pal.amber)
        .map_err(map_og_err)?;
    c.draw_text_checked(48, 148, &sanitize_ascii_prose(title), 5, max_right, pal.ink)
        .map_err(map_og_err)?;
    c.draw_text_wrapped(
        Rect {
            x: 48,
            y: 214,
            w: 1104,
            h: 88,
        },
        2,
        &sanitize_ascii_prose(subtitle),
        3,
        pal.prose,
    )
    .map_err(map_og_err)?;

    let box_w = 248;
    let gap = 36;
    let y = 344;
    for (idx, (eye, label, tone)) in stages.iter().enumerate() {
        let x = 48 + (idx as i32) * (box_w + gap);
        c.stroke_rounded_rect(
            Rect {
                x,
                y,
                w: box_w,
                h: 138,
            },
            12,
            2,
            *tone,
            pal.bg_panel,
        );
        c.fill_rect(x, y + 14, 6, 110, *tone);
        c.draw_text_checked(
            x + 22,
            y + 34,
            &sanitize_ascii_prose(eye),
            2,
            x + box_w - 8,
            pal.muted,
        )
        .map_err(map_og_err)?;
        c.draw_text_checked(
            x + 22,
            y + 74,
            &sanitize_ascii_prose(label),
            3,
            x + box_w - 8,
            pal.ink,
        )
        .map_err(map_og_err)?;
        if idx < 3 {
            c.fill_rect(x + box_w + 4, y + 68, gap - 8, 3, pal.border);
        }
    }

    c.fill_rect(0, 566, OG_WIDTH as i32, 2, accent);
    c.fill_rect(0, 568, OG_WIDTH as i32, 62, pal.bg_bar);
    c.draw_text_checked(
        48,
        591,
        "SHARBH // RUN AGENTS LOCALLY. KEEP SECRETS CONTAINED.",
        2,
        max_right,
        pal.muted,
    )
    .map_err(map_og_err)?;
    c.encode_png().map_err(map_og_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::load_contain_catalog;
    use crate::og_card::PNG_SIGNATURE;
    use srx_docgen::tokens::parse_brand_tokens;
    use std::path::PathBuf;

    fn load_test_tokens(root: &Path) -> BrandTokens {
        let manifest = fs::read_to_string(root.join("brand/tokens.toml"))
            .unwrap_or_else(|e| panic!("read brand/tokens.toml failed: {e}"));
        let mut paths = Vec::new();
        for entry in fs::read_dir(root.join("brand/themes"))
            .unwrap_or_else(|e| panic!("read brand/themes failed: {e}"))
        {
            let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
                paths.push(path);
            }
        }
        paths.sort();
        let mut entries = Vec::new();
        for path in paths {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
            entries.push((rel, text));
        }
        let refs: Vec<(&str, &str)> = entries
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        parse_brand_tokens(&manifest, &refs)
            .unwrap_or_else(|errs| panic!("parse_brand_tokens failed: {errs:?}"))
    }

    #[test]
    fn og_cards_are_deterministic_1200x630_pngs_under_64k() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cat = load_contain_catalog(&root)
            .unwrap_or_else(|e| panic!("load_contain_catalog failed: {e}"));
        let tokens = load_test_tokens(&root);
        let pal = ContainOgPalette::from_tokens(&tokens)
            .unwrap_or_else(|e| panic!("palette from tokens failed: {e}"));

        let a = render_contain_og_png(&cat, None, &pal)
            .unwrap_or_else(|e| panic!("index og render failed: {e}"));
        let b = render_contain_og_png(&cat, None, &pal)
            .unwrap_or_else(|e| panic!("index og second render failed: {e}"));
        assert_eq!(a, b, "index OG PNG must be bit-for-bit deterministic");
        assert_eq!(&a[..8], &PNG_SIGNATURE);
        assert_eq!(u32::from_be_bytes([a[16], a[17], a[18], a[19]]), OG_WIDTH);
        assert_eq!(u32::from_be_bytes([a[20], a[21], a[22], a[23]]), OG_HEIGHT);
        assert_eq!(a[25], 2, "OG PNG must use RGB8 color type");
        assert!(a.len() < 65_536, "index OG PNG exceeds 64 KiB: {}", a.len());

        for sc in &cat.scenarios {
            let p1 = render_contain_og_png(&cat, Some(sc), &pal)
                .unwrap_or_else(|e| panic!("{} og render failed: {e}", sc.slug));
            let p2 = render_contain_og_png(&cat, Some(sc), &pal)
                .unwrap_or_else(|e| panic!("{} og second render failed: {e}", sc.slug));
            assert_eq!(p1, p2, "{} OG PNG must be deterministic", sc.slug);
            assert_eq!(&p1[..8], &PNG_SIGNATURE);
            assert_eq!(
                u32::from_be_bytes([p1[16], p1[17], p1[18], p1[19]]),
                OG_WIDTH
            );
            assert_eq!(
                u32::from_be_bytes([p1[20], p1[21], p1[22], p1[23]]),
                OG_HEIGHT
            );
            assert_eq!(p1[25], 2, "{} OG PNG must use RGB8 color type", sc.slug);
            assert!(
                p1.len() < 65_536,
                "{} OG PNG exceeds 64 KiB: {}",
                sc.slug,
                p1.len()
            );
        }
    }

    #[test]
    fn route_og_cards_are_deterministic_1200x630_pngs_under_64k() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tokens = load_test_tokens(&root);
        let out = std::env::temp_dir().join(format!("srx-route-og-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        write_route_og_cards(&out, &tokens)
            .unwrap_or_else(|e| panic!("write_route_og_cards failed: {e}"));
        let out2 = std::env::temp_dir().join(format!("srx-route-og-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out2);
        write_route_og_cards(&out2, &tokens)
            .unwrap_or_else(|e| panic!("write_route_og_cards 2 failed: {e}"));
        for name in ["studio.png", "tools.png", "docs.png"] {
            let a = fs::read(out.join("assets/og").join(name))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let b = fs::read(out2.join("assets/og").join(name))
                .unwrap_or_else(|e| panic!("read2 {name}: {e}"));
            assert_eq!(a, b, "{name} must be deterministic");
            assert_eq!(&a[..8], &PNG_SIGNATURE);
            assert_eq!(u32::from_be_bytes([a[16], a[17], a[18], a[19]]), OG_WIDTH);
            assert_eq!(u32::from_be_bytes([a[20], a[21], a[22], a[23]]), OG_HEIGHT);
            assert_eq!(a[25], 2, "{name} must use RGB8 color type");
            assert!(a.len() < 65_536, "{name} exceeds 64 KiB: {}", a.len());
        }
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&out2);
    }

    #[test]
    fn register_a_social_kit_assets_exist_and_have_valid_signatures() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let avatar = fs::read(root.join("brand/social/avatar-mark-512.png"))
            .unwrap_or_else(|e| panic!("missing Register A avatar: {e}"));
        assert!(avatar.starts_with(&PNG_SIGNATURE));
        let og = fs::read(root.join("brand/social/og-foundry-1200x630.jpg"))
            .unwrap_or_else(|e| panic!("missing Register A foundry OG: {e}"));
        assert!(og.starts_with(b"\xFF\xD8\xFF"));
    }

    #[test]
    fn favicons_are_deterministic_valid_ico_and_png() {
        let out_a = std::env::temp_dir().join(format!("srx-fav-a-{}", std::process::id()));
        let out_b = std::env::temp_dir().join(format!("srx-fav-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out_a);
        let _ = fs::remove_dir_all(&out_b);
        write_favicons(&out_a).unwrap_or_else(|e| panic!("fav a: {e}"));
        write_favicons(&out_b).unwrap_or_else(|e| panic!("fav b: {e}"));
        for rel in [
            "favicon.ico",
            "assets/favicon-32x32.png",
            "assets/apple-touch-icon.png",
        ] {
            let a = fs::read(out_a.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
            let b = fs::read(out_b.join(rel)).unwrap_or_else(|e| panic!("read2 {rel}: {e}"));
            assert_eq!(a, b, "{rel} must be deterministic");
            assert!(!a.is_empty() && a.len() <= FAVICON_HARD_CAP);
            if rel.ends_with(".ico") {
                assert_eq!(&a[..8], &[0, 0, 1, 0, 1, 0, 32, 32]);
                assert!(a.len() > 22 && a[22..].starts_with(&PNG_SIGNATURE));
            } else {
                assert!(a.starts_with(&PNG_SIGNATURE));
            }
        }
        let _ = fs::remove_dir_all(&out_a);
        let _ = fs::remove_dir_all(&out_b);
    }

    #[cfg(unix)]
    #[test]
    fn og_card_writers_reject_symlinked_dirs_and_targets() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tokens = load_test_tokens(&root);
        let cat = load_contain_catalog(&root)
            .unwrap_or_else(|e| panic!("load_contain_catalog failed: {e}"));
        let base = std::env::temp_dir().join(format!("srx-og-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        let out_dir_sym = base.join("out-dir-sym");
        fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
        fs::create_dir_all(out_dir_sym.join("assets"))
            .unwrap_or_else(|e| panic!("mkdir assets: {e}"));
        std::os::unix::fs::symlink(&real_dir, out_dir_sym.join("assets/og"))
            .unwrap_or_else(|e| panic!("symlink og dir: {e}"));
        std::os::unix::fs::symlink(&real_dir, out_dir_sym.join("assets/contain"))
            .unwrap_or_else(|e| panic!("symlink contain dir: {e}"));
        assert!(matches!(
            write_route_og_cards(&out_dir_sym, &tokens),
            Err(SiteError::SecurityViolation(_))
        ));
        assert!(matches!(
            write_contain_og_cards(&cat, &out_dir_sym, &tokens),
            Err(SiteError::SecurityViolation(_))
        ));

        let out_file_sym = base.join("out-file-sym");
        let og_dir = out_file_sym.join("assets/og");
        let contain_dir = out_file_sym.join("assets/contain");
        fs::create_dir_all(&og_dir).unwrap_or_else(|e| panic!("mkdir og: {e}"));
        fs::create_dir_all(&contain_dir).unwrap_or_else(|e| panic!("mkdir contain: {e}"));
        let victim = base.join("victim.png");
        fs::write(&victim, b"keep").unwrap_or_else(|e| panic!("write victim: {e}"));
        std::os::unix::fs::symlink(&victim, og_dir.join("studio.png"))
            .unwrap_or_else(|e| panic!("symlink studio.png: {e}"));
        std::os::unix::fs::symlink(&victim, contain_dir.join("og-index.png"))
            .unwrap_or_else(|e| panic!("symlink og-index.png: {e}"));
        assert!(matches!(
            write_route_og_cards(&out_file_sym, &tokens),
            Err(SiteError::SecurityViolation(_))
        ));
        assert!(matches!(
            write_contain_og_cards(&cat, &out_file_sym, &tokens),
            Err(SiteError::SecurityViolation(_))
        ));
        assert_eq!(fs::read(&victim).unwrap_or_default(), b"keep");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hardening_write_favicons_from_repo_rejects_symlink_and_falls_back_on_oversized() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-site-favicon-hardening-{}-{nanos}",
            std::process::id()
        ));
        let brand_dir = base.join("brand/assets");
        let out_dir = base.join("out");
        let _ = fs::remove_dir_all(&base);
        assert!(fs::create_dir_all(&brand_dir).is_ok());

        let ico = brand_dir.join("favicon.ico");
        let png32 = brand_dir.join("favicon-32x32.png");
        let touch = brand_dir.join("apple-touch-icon.png");
        assert!(fs::write(&ico, vec![0u8; FAVICON_HARD_CAP + 1]).is_ok());
        assert!(fs::write(&png32, b"tiny").is_ok());
        assert!(fs::write(&touch, b"tiny").is_ok());
        assert!(write_favicons_from_repo(&base, &out_dir).is_ok());
        assert!(out_dir.join("favicon.ico").is_file());

        #[cfg(unix)]
        {
            let real = base.join("real.ico");
            assert!(fs::write(&real, b"real").is_ok());
            let _ = fs::remove_file(&ico);
            assert!(std::os::unix::fs::symlink(&real, &ico).is_ok());
            assert!(matches!(
                write_favicons_from_repo(&base, &out_dir),
                Err(SiteError::SecurityViolation(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }
}
