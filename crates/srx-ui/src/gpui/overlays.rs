//! Main-stage overlay and preview panel renderers for [`SharbhDesktopView`]
//! (`design/reliability.md` Phase 3 Slice 2).

use crate::gpui::tokens::{morph_card_radius_px, morph_chip_radius_px, morph_control_radius_px};
use crate::gpui::widgets::{ControlStyle, render_alert_banner_div, render_empty_state_card_div};
use crate::gpui_app::{SharbhDesktopView, native_backend_label, rgba8_to_gpui};
use crate::security::PreviewRenderOutput;
use crate::workspace::FilePreviewKind;
use gpui::{Context, FontWeight, SharedString, div, img, prelude::*, px};
use srx_kit::{
    AlertBannerModel, EmptyStateCardModel, PlanProposalReviewModel, ToastSeverity,
    sanitize_presenter_text,
};
use srx_proto::{ActionRisk, McpCallReq, McpGrantReq, McpRevokeReq, WorktreeCardState};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const MAX_BOARD_CARDS_PER_COL: usize = 64;
const MAX_EVAL_OVERLAY_CASES: usize = 128;
const MAX_ROADMAP_LAYERS: usize = 32;
const MAX_ROADMAP_NODES_PER_LAYER: usize = 64;
const MAX_ROADMAP_EDGES: usize = 64;
const MAX_ROADMAP_DEP_BUTTONS: usize = 64;
const MAX_PROTOCOL_PANEL_LINES: usize = 64;
const MAX_OVERLAY_INLINE_CHARS: usize = 512;
const MAX_OVERLAY_BODY_CHARS: usize = 4_096;
const MAX_PREVIEW_MARKDOWN_BLOCKS: usize = 200;
const MAX_PREVIEW_TEXT_LINES: usize = 60;
const MAX_PREVIEW_MERMAID_BLOCKS: usize = 32;
const MAX_PREVIEW_VERSION_CHARS: usize = 64;

pub(crate) fn format_media_worker_summary(
    format: &str,
    width: u32,
    height: u32,
    png_bytes: u32,
    blake3_hex: &str,
    cache_hit: bool,
    zoom_pct: u32,
) -> String {
    let clean_fmt = sanitize_overlay_inline(format, MAX_PREVIEW_VERSION_CHARS);
    let clean_fmt = if clean_fmt.is_empty() {
        "media".to_owned()
    } else {
        clean_fmt
    };
    let short_hash: String = sanitize_presenter_text(blake3_hex)
        .chars()
        .take(12)
        .collect();
    let short_hash = if short_hash.is_empty() {
        "unknown".to_owned()
    } else {
        short_hash
    };
    format!(
        "Worker: {clean_fmt} {width}x{height} | {png_bytes} B | blake3:{short_hash} | cache:{} | zoom:{zoom_pct}%",
        if cache_hit { "hit" } else { "miss" },
    )
}

pub(crate) fn build_preview_fallback_banner(reason: &str, bytes_len: usize) -> AlertBannerModel {
    let clean_reason = sanitize_overlay_inline(reason, MAX_OVERLAY_INLINE_CHARS);
    let clean_reason = if clean_reason.is_empty() {
        "Unsupported preview format".to_owned()
    } else {
        clean_reason
    };
    AlertBannerModel::new(
        11,
        ToastSeverity::Warn,
        format!("Raw Fallback: {clean_reason}"),
        format!("Payload size: {bytes_len} B"),
    )
}

pub(crate) fn sanitize_tabular_cell(display: &str) -> String {
    crate::workspace::tabular_cell_text(&sanitize_presenter_text(display))
}

pub(crate) fn overlay_empty_card(id: u64, title: &str, body: &str) -> EmptyStateCardModel {
    EmptyStateCardModel::new(id, ToastSeverity::Info, title, body)
}

pub(crate) fn sanitize_overlay_inline(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_presenter_text(raw);
    if clean.chars().count() > max_chars {
        let prefix: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    } else {
        clean
    }
}

pub(crate) fn sanitize_overlay_multiline(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let joined = raw
        .lines()
        .map(sanitize_presenter_text)
        .collect::<Vec<_>>()
        .join("\n");
    if joined.chars().count() > max_chars {
        let prefix: String = joined.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    } else {
        joined
    }
}

pub(crate) fn sanitize_board_card_fields(
    id: &str,
    slug: &str,
    branch: &str,
) -> (String, String, String) {
    let clean_id = sanitize_presenter_text(id);
    let clean_slug = sanitize_presenter_text(slug);
    let clean_branch = sanitize_presenter_text(branch);
    (
        if clean_id.is_empty() {
            "wt".to_owned()
        } else {
            clean_id
        },
        if clean_slug.is_empty() {
            "worktree".to_owned()
        } else {
            clean_slug
        },
        if clean_branch.is_empty() {
            "detached".to_owned()
        } else {
            clean_branch
        },
    )
}

pub(crate) fn build_eval_overlay_models(
    gate: &srx_kit::EvalGateView,
) -> (String, EmptyStateCardModel, AlertBannerModel) {
    let header_text = format!(
        "Grammar: {} | Digest: {} | Status: {}",
        sanitize_presenter_text(&gate.grammar_id),
        sanitize_presenter_text(&gate.schema_digest_hex),
        gate.status.label()
    );
    let empty_model = EmptyStateCardModel::new(
        1,
        ToastSeverity::Warn,
        "No eval cases recorded",
        "Fail-closed: GATE BLOCKED until a passing case is recorded.",
    );
    let can_promote = gate.can_promote();
    let verdict = if can_promote {
        "PROMOTE READY"
    } else {
        "GATE BLOCKED"
    };
    let verdict_severity = if can_promote {
        ToastSeverity::Pass
    } else {
        ToastSeverity::Fail
    };
    let verdict_model = AlertBannerModel::new(
        2,
        verdict_severity,
        verdict,
        sanitize_presenter_text(&gate.summary_badge()),
    );
    (header_text, empty_model, verdict_model)
}

/// Converts an RGBA8 [`crate::media::DecodedRasterImage`] into a BGRA8 [`gpui::RenderImage`].
pub(crate) fn decoded_raster_to_render_image(
    decoded: &crate::media::DecodedRasterImage,
) -> Option<std::sync::Arc<gpui::RenderImage>> {
    if decoded.width == 0 || decoded.height == 0 {
        return None;
    }
    let expected = (decoded.width as usize)
        .checked_mul(decoded.height as usize)?
        .checked_mul(4)?;
    if decoded.rgba8.len() != expected {
        return None;
    }
    let mut bgra = Vec::with_capacity(expected);
    for px in decoded.rgba8.as_chunks::<4>().0 {
        bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    let buf = image::RgbaImage::from_raw(decoded.width, decoded.height, bgra)?;
    let frame = image::Frame::new(buf);
    Some(std::sync::Arc::new(gpui::RenderImage::new(vec![frame])))
}

impl SharbhDesktopView {
    pub(crate) fn render_preview_panel(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let intent = self.shell.active_effect_intent();
        let card_r = morph_card_radius_px(intent);
        let ctrl_r = morph_control_radius_px(intent);
        let chip_r = morph_chip_radius_px(intent);
        let kiosk = self.shell.is_kiosk_tv();
        let hc = self.shell.theme_ref().is_high_contrast();
        let widget_style = ControlStyle::from_chrome(chrome, card_r, hc, kiosk);
        let Some(payload) = &self.workspace.active_preview else {
            let empty_card = overlay_empty_card(
                10,
                "No active preview",
                "Select a Markdown, table, image, PDF, or code file.",
            );
            return div()
                .flex()
                .flex_col()
                .flex_1()
                .child(render_empty_state_card_div(
                    "preview-empty",
                    &empty_card,
                    &widget_style,
                ));
        };

        let can_open_editor = matches!(
            payload.kind,
            FilePreviewKind::Code | FilePreviewKind::Markdown
        ) || (payload.kind == FilePreviewKind::Tabular
            && payload.size_bytes <= crate::workspace::MAX_EDITOR_FILE_BYTES);
        let open_rel = payload.rel_path.clone();
        let reveal_rel = payload.rel_path.clone();
        let clean_rel_path = sanitize_overlay_inline(&payload.rel_path, MAX_OVERLAY_INLINE_CHARS);
        let header = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .child(format!(
                        "{clean_rel_path} | {} | {} B",
                        payload.kind.label(),
                        payload.size_bytes
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .when(can_open_editor, |el| {
                        el.child(
                            div()
                                .id("btn-preview-open-editor")
                                .px_2()
                                .py_1()
                                .rounded(px(ctrl_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_file(&open_rel);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Open in Editor"),
                        )
                    })
                    .when(!self.shell.is_kiosk_tv(), |el| {
                        el.child(
                            div()
                                .id("btn-preview-reveal-os")
                                .px_2()
                                .py_1()
                                .rounded(px(ctrl_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    match this.build_reveal_external_command(&reveal_rel) {
                                        Ok((bin, args)) => {
                                            let clean_reveal = sanitize_overlay_inline(
                                                &reveal_rel,
                                                MAX_OVERLAY_INLINE_CHARS,
                                            );
                                            let clean_bin = sanitize_overlay_inline(
                                                &bin,
                                                MAX_OVERLAY_INLINE_CHARS,
                                            );
                                            #[cfg(all(feature = "gpui-native", not(test)))]
                                            {
                                                let spawned = srx_sys::desktop::ExternalLauncher::spawn_detached(&bin, &args);
                                                this.status_message = match spawned {
                                                    Ok(_) => {
                                                        format!("Revealed {clean_reveal} via {clean_bin}.")
                                                    }
                                                    Err(err) => {
                                                        let clean_err = sanitize_overlay_inline(
                                                            &err.to_string(),
                                                            MAX_OVERLAY_INLINE_CHARS,
                                                        );
                                                        format!("OS reveal failed: {clean_err}")
                                                    }
                                                };
                                            }
                                            #[cfg(not(all(feature = "gpui-native", not(test))))]
                                            {
                                                let _ = args;
                                                this.status_message = format!(
                                                    "Prepared OS reveal: {clean_bin} {clean_reveal}"
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            let clean_err = sanitize_overlay_inline(
                                                &err.to_string(),
                                                MAX_OVERLAY_INLINE_CHARS,
                                            );
                                            this.status_message =
                                                format!("OS reveal blocked: {clean_err}");
                                        }
                                    }
                                    cx.notify();
                                }))
                                .child("Reveal in OS"),
                        )
                    })
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.status_pass))
                            .child("Zero WebViews"),
                    ),
            );

        let content = match &payload.output {
            PreviewRenderOutput::Markdown {
                safe_text,
                mermaid_blocks,
                blocks,
            } => {
                let divider = rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                    self.shell.theme_ref(),
                    chrome,
                ));
                let mut text_panel = div()
                    .debug_selector(|| "preview-markdown-panel".to_owned())
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(divider);
                let mut wrap = div().flex().flex_col().flex_1().gap_2();
                if !blocks.is_empty() {
                    let mut inline_math_idx = 0usize;
                    let mut math_block_idx = 0usize;
                    let mut mermaid_idx = 0usize;
                    for block in blocks.iter().take(MAX_PREVIEW_MARKDOWN_BLOCKS) {
                        match block {
                            srx_editor::MarkdownBlock::Heading { level, text } => {
                                let el = crate::gpui::math::render_inline_math_text(
                                    text,
                                    chrome,
                                    divider,
                                    chip_r,
                                    "preview",
                                    &mut inline_math_idx,
                                );
                                text_panel = text_panel.child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .when(*level <= 2, |d| d.text_sm())
                                        .when(*level > 2, |d| d.text_xs())
                                        .pt_1()
                                        .child(el),
                                );
                            }
                            srx_editor::MarkdownBlock::Paragraph(text) => {
                                text_panel =
                                    text_panel.child(crate::gpui::math::render_inline_math_text(
                                        text,
                                        chrome,
                                        divider,
                                        chip_r,
                                        "preview",
                                        &mut inline_math_idx,
                                    ));
                            }
                            srx_editor::MarkdownBlock::ListItem(text) => {
                                text_panel = text_panel.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .pl_2()
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                                .child("•"),
                                        )
                                        .child(crate::gpui::math::render_inline_math_text(
                                            text,
                                            chrome,
                                            divider,
                                            chip_r,
                                            "preview",
                                            &mut inline_math_idx,
                                        )),
                                );
                            }
                            srx_editor::MarkdownBlock::MathBlock(expr) => {
                                let sel = format!("preview-math-block-{math_block_idx}");
                                math_block_idx = math_block_idx.saturating_add(1);
                                text_panel =
                                    text_panel.child(crate::gpui::math::render_display_math_block(
                                        expr, chrome, card_r, sel,
                                    ));
                            }
                            srx_editor::MarkdownBlock::CodeFence { lang, body } => {
                                let clean_lang =
                                    sanitize_overlay_inline(lang, MAX_OVERLAY_INLINE_CHARS);
                                let clean_body =
                                    sanitize_overlay_multiline(body, MAX_OVERLAY_BODY_CHARS);
                                text_panel = text_panel.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .p_2()
                                        .rounded(px(chip_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(divider)
                                        .when(!clean_lang.is_empty(), |d| {
                                            d.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                                    .child(clean_lang),
                                            )
                                        })
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                                .child(clean_body),
                                        ),
                                );
                            }
                            srx_editor::MarkdownBlock::MermaidFence(body) => {
                                mermaid_idx = mermaid_idx.saturating_add(1);
                                let clean_body =
                                    sanitize_overlay_multiline(body, MAX_OVERLAY_BODY_CHARS);
                                text_panel = text_panel.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .p_3()
                                        .rounded(px(card_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(divider)
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                                .child(format!("Mermaid Diagram #{mermaid_idx}")),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                                .child(clean_body),
                                        ),
                                );
                            }
                            srx_editor::MarkdownBlock::RawFallback { reason, .. } => {
                                let clean_reason =
                                    sanitize_overlay_inline(reason, MAX_OVERLAY_INLINE_CHARS);
                                text_panel = text_panel.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .child(clean_reason),
                                );
                            }
                        }
                    }
                    wrap = wrap.child(text_panel);
                } else {
                    for line in safe_text.lines().take(MAX_PREVIEW_TEXT_LINES) {
                        text_panel = text_panel.child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(sanitize_overlay_inline(line, MAX_OVERLAY_INLINE_CHARS)),
                        );
                    }
                    wrap = wrap.child(text_panel);
                    for (idx, block) in mermaid_blocks
                        .iter()
                        .take(MAX_PREVIEW_MERMAID_BLOCKS)
                        .enumerate()
                    {
                        let clean_block = sanitize_overlay_multiline(block, MAX_OVERLAY_BODY_CHARS);
                        wrap = wrap.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .p_3()
                                .rounded(px(card_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(divider)
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                                        .child(format!("Mermaid Diagram #{}", idx + 1)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                        .child(clean_block),
                                ),
                        );
                    }
                }
                wrap
            }
            PreviewRenderOutput::ImageMeta {
                width,
                height,
                format,
            } => {
                let render_rel = payload.rel_path.clone();
                let zoom_pct = (self.media_preview_zoom * 100.0).round() as u32;
                let cached_key = Self::media_preview_cache_key("", &payload.rel_path, 0);
                let cache_hit = self.raster_cache.peek(&cached_key).is_some();
                let clean_format = sanitize_overlay_inline(format, MAX_PREVIEW_VERSION_CHARS);
                let worker_summary = self
                    .last_media_preview
                    .as_ref()
                    .filter(|p| p.rel_path == payload.rel_path)
                    .map(|p| {
                        format_media_worker_summary(
                            &p.format,
                            p.width,
                            p.height,
                            p.png_bytes,
                            &p.blake3_hex,
                            cache_hit,
                            zoom_pct,
                        )
                    });
                let mut panel = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("Image Preview ({clean_format})")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                            .child(format!(
                                "Dimensions: {width}x{height} | Size: {} B | Zoom: {zoom_pct}%",
                                payload.size_bytes
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("btn-media-render-worker-img")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.render_workspace_media_async(
                                            "",
                                            render_rel.clone(),
                                            512,
                                            512,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Render via Worker"),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-out-img")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(
                                        crate::gpui::tokens::surface_divider_ref(
                                            self.shell.theme_ref(),
                                            chrome,
                                        ),
                                    ))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.zoom_media_preview(0.8);
                                        cx.notify();
                                    }))
                                    .child("-"),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-reset-img")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(
                                        crate::gpui::tokens::surface_divider_ref(
                                            self.shell.theme_ref(),
                                            chrome,
                                        ),
                                    ))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.reset_media_preview_zoom();
                                        cx.notify();
                                    }))
                                    .child(format!("{zoom_pct}%")),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-in-img")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(
                                        crate::gpui::tokens::surface_divider_ref(
                                            self.shell.theme_ref(),
                                            chrome,
                                        ),
                                    ))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.zoom_media_preview(1.25);
                                        cx.notify();
                                    }))
                                    .child("+"),
                            ),
                    );
                if let Some(decoded) = self.raster_cache.peek(&cached_key)
                    && let Some(render_img) = decoded_raster_to_render_image(decoded)
                {
                    let display_w =
                        (decoded.width as f32 * self.media_preview_zoom).clamp(16.0, 1024.0);
                    let aspect = decoded.height as f32 / (decoded.width.max(1) as f32);
                    let display_h = (display_w * aspect).clamp(16.0, 1024.0);
                    panel = panel.child(
                        div()
                            .p_2()
                            .rounded(px(ctrl_r))
                            .bg(rgba8_to_gpui(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                                self.shell.theme_ref(),
                                chrome,
                            )))
                            .child(img(render_img).w(px(display_w)).h(px(display_h))),
                    );
                }
                if let Some(summary) = worker_summary {
                    panel = panel.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                                self.shell.theme_ref(),
                                chrome,
                            )))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.status_pass))
                            .child(summary),
                    );
                }
                panel
            }
            PreviewRenderOutput::PdfHeader { version, bytes_len } => {
                let render_rel = payload.rel_path.clone();
                let prev_rel = payload.rel_path.clone();
                let next_rel = payload.rel_path.clone();
                let page_idx = self.media_pdf_page;
                let zoom_pct = (self.media_preview_zoom * 100.0).round() as u32;
                let cached_key = Self::media_preview_cache_key("", &payload.rel_path, page_idx);
                let cache_hit = self.raster_cache.peek(&cached_key).is_some();
                let clean_version = sanitize_overlay_inline(version, MAX_PREVIEW_VERSION_CHARS);
                let worker_summary = self
                    .last_media_preview
                    .as_ref()
                    .filter(|p| p.rel_path == payload.rel_path)
                    .map(|p| {
                        format_media_worker_summary(
                            &p.format,
                            p.width,
                            p.height,
                            p.png_bytes,
                            &p.blake3_hex,
                            cache_hit,
                            zoom_pct,
                        )
                    });
                let mut panel = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("PDF Metadata (%PDF-{clean_version})")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                            .child(format!(
                                "Size: {bytes_len} B | Pure-Rust header inspection (no mupdf). Zoom: {zoom_pct}%"
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("btn-media-render-worker-pdf")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.render_workspace_media_page_async(
                                            "",
                                            render_rel.clone(),
                                            512,
                                            512,
                                            page_idx,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Render via Worker"),
                            )
                            .child(
                                div()
                                    .id("btn-media-pdf-prev")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let next = this.step_media_pdf_page(-1);
                                        let _ = this.render_workspace_media_page_async(
                                            "",
                                            prev_rel.clone(),
                                            512,
                                            512,
                                            next,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Prev"),
                            )
                            .child(
                                div()
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                    .child(format!("Page {}", page_idx + 1)),
                            )
                            .child(
                                div()
                                    .id("btn-media-pdf-next")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let next = this.step_media_pdf_page(1);
                                        let _ = this.render_workspace_media_page_async(
                                            "",
                                            next_rel.clone(),
                                            512,
                                            512,
                                            next,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Next"),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-out-pdf")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.zoom_media_preview(0.8);
                                        cx.notify();
                                    }))
                                    .child("-"),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-reset-pdf")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.reset_media_preview_zoom();
                                        cx.notify();
                                    }))
                                    .child(format!("{zoom_pct}%")),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-in-pdf")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.zoom_media_preview(1.25);
                                        cx.notify();
                                    }))
                                    .child("+"),
                            ),
                    );
                if let Some(decoded) = self.raster_cache.peek(&cached_key)
                    && let Some(render_img) = decoded_raster_to_render_image(decoded)
                {
                    let display_w =
                        (decoded.width as f32 * self.media_preview_zoom).clamp(16.0, 1024.0);
                    let aspect = decoded.height as f32 / (decoded.width.max(1) as f32);
                    let display_h = (display_w * aspect).clamp(16.0, 1024.0);
                    panel = panel.child(
                        div()
                            .p_2()
                            .rounded(px(ctrl_r))
                            .bg(rgba8_to_gpui(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                                self.shell.theme_ref(),
                                chrome,
                            )))
                            .child(img(render_img).w(px(display_w)).h(px(display_h))),
                    );
                }
                if let Some(summary) = worker_summary {
                    panel = panel.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                                self.shell.theme_ref(),
                                chrome,
                            )))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.status_pass))
                            .child(summary),
                    );
                }
                panel
            }
            PreviewRenderOutput::RawFallback { reason, bytes_len } => {
                let lower_rel = payload.rel_path.to_ascii_lowercase();
                let is_svg = lower_rel.ends_with(".svg");
                let fallback_banner = build_preview_fallback_banner(reason, *bytes_len);
                let mut panel = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .child(render_alert_banner_div(
                        "preview-raw-fallback",
                        &fallback_banner,
                        &widget_style,
                    ));
                if is_svg {
                    let render_rel = payload.rel_path.clone();
                    let zoom_pct = (self.media_preview_zoom * 100.0).round() as u32;
                    let cached_key = Self::media_preview_cache_key("", &payload.rel_path, 0);
                    let cache_hit = self.raster_cache.peek(&cached_key).is_some();
                    let worker_summary = self
                        .last_media_preview
                        .as_ref()
                        .filter(|p| p.rel_path == payload.rel_path)
                        .map(|p| {
                            format_media_worker_summary(
                                &p.format,
                                p.width,
                                p.height,
                                p.png_bytes,
                                &p.blake3_hex,
                                cache_hit,
                                zoom_pct,
                            )
                        });
                    panel = panel.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("btn-media-render-worker-svg")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.render_workspace_media_async(
                                            "",
                                            render_rel.clone(),
                                            512,
                                            512,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Render via Worker"),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-out-svg")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(
                                        crate::gpui::tokens::surface_divider_ref(
                                            self.shell.theme_ref(),
                                            chrome,
                                        ),
                                    ))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.zoom_media_preview(0.8);
                                        cx.notify();
                                    }))
                                    .child("-"),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-reset-svg")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(
                                        crate::gpui::tokens::surface_divider_ref(
                                            self.shell.theme_ref(),
                                            chrome,
                                        ),
                                    ))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.reset_media_preview_zoom();
                                        cx.notify();
                                    }))
                                    .child(format!("{zoom_pct}%")),
                            )
                            .child(
                                div()
                                    .id("btn-media-zoom-in-svg")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8_to_gpui(
                                        crate::gpui::tokens::surface_divider_ref(
                                            self.shell.theme_ref(),
                                            chrome,
                                        ),
                                    ))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.zoom_media_preview(1.25);
                                        cx.notify();
                                    }))
                                    .child("+"),
                            ),
                    );
                    if let Some(decoded) = self.raster_cache.peek(&cached_key)
                        && let Some(render_img) = decoded_raster_to_render_image(decoded)
                    {
                        let display_w =
                            (decoded.width as f32 * self.media_preview_zoom).clamp(16.0, 1024.0);
                        let aspect = decoded.height as f32 / (decoded.width.max(1) as f32);
                        let display_h = (display_w * aspect).clamp(16.0, 1024.0);
                        panel = panel.child(
                            div()
                                .p_2()
                                .rounded(px(ctrl_r))
                                .bg(rgba8_to_gpui(chrome.bg_canvas))
                                .border_1()
                                .border_color(rgba8_to_gpui(
                                    crate::gpui::tokens::surface_divider_ref(
                                        self.shell.theme_ref(),
                                        chrome,
                                    ),
                                ))
                                .child(img(render_img).w(px(display_w)).h(px(display_h))),
                        );
                    }
                    if let Some(summary) = worker_summary {
                        panel = panel.child(
                            div()
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(
                                    crate::gpui::tokens::surface_divider_ref(
                                        self.shell.theme_ref(),
                                        chrome,
                                    ),
                                ))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.status_pass))
                                .child(summary),
                        );
                    }
                }
                panel
            }
            PreviewRenderOutput::Tabular {
                delimiter,
                window,
                file_truncated,
            } => {
                let delim_label = match delimiter {
                    srx_editor::TabularDelimiter::Csv => "CSV",
                    srx_editor::TabularDelimiter::Tsv => "TSV",
                };
                let columns = window
                    .rows
                    .iter()
                    .map(Vec::len)
                    .chain([window.headers.len()])
                    .max()
                    .unwrap_or(0);
                let note = crate::workspace::tabular_view_note(
                    window.rows.len(),
                    columns,
                    *file_truncated || window.truncated_file,
                );
                let read_only = payload.size_bytes > crate::workspace::MAX_EDITOR_FILE_BYTES;
                let mut panel = div()
                    .debug_selector(|| "preview-tabular-panel".to_owned())
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .child(format!("{delim_label} table | {columns} columns")),
                    );
                if let Some(note) = note {
                    panel = panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(note),
                    );
                }
                if read_only {
                    let ro_banner = AlertBannerModel::new(
                        12,
                        ToastSeverity::Warn,
                        "Read-only preview",
                        format!(
                            "File exceeds the {} KiB editor limit.",
                            crate::workspace::MAX_EDITOR_FILE_BYTES / 1024
                        ),
                    );
                    panel = panel.child(render_alert_banner_div(
                        "preview-tabular-readonly",
                        &ro_banner,
                        &widget_style,
                    ));
                }
                if !window.headers.is_empty() {
                    let mut header_row = div().flex().flex_row().gap_2();
                    for cell in window
                        .headers
                        .iter()
                        .take(crate::workspace::MAX_TABULAR_VIEW_COLUMNS)
                    {
                        header_row = header_row.child(
                            div()
                                .flex_1()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(sanitize_tabular_cell(&cell.display)),
                        );
                    }
                    panel = panel.child(header_row);
                }
                for row in window
                    .rows
                    .iter()
                    .take(crate::workspace::MAX_TABULAR_VIEW_ROWS)
                {
                    let mut data_row = div().flex().flex_row().gap_2();
                    for cell in row.iter().take(crate::workspace::MAX_TABULAR_VIEW_COLUMNS) {
                        let color = if cell.formula_neutralized {
                            chrome.status_warn
                        } else {
                            chrome.fg_secondary
                        };
                        data_row = data_row.child(
                            div()
                                .flex_1()
                                .text_xs()
                                .text_color(rgba8_to_gpui(color))
                                .child(sanitize_tabular_cell(&cell.display)),
                        );
                    }
                    panel = panel.child(data_row);
                }
                panel
            }
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(header)
            .child(content)
    }

    pub(crate) fn render_board_overlay(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let intent = self.shell.active_effect_intent();
        let card_r = morph_card_radius_px(intent);
        let ctrl_r = morph_control_radius_px(intent);
        let inner_r = crate::gpui::tokens::morph_inner_radius_px(intent);
        let worktrees = &self.shell.live_state().worktrees;
        let kiosk = self.shell.is_kiosk_tv();
        let hc = self.shell.theme_ref().is_high_contrast();
        let widget_style = ControlStyle::from_chrome(chrome, card_r, hc, kiosk);
        let selected_wt = self.selected_worktree.clone();
        let columns = [
            ("Todo", WorktreeCardState::Todo),
            ("In Progress", WorktreeCardState::InProgress),
            ("In Review", WorktreeCardState::InReview),
            ("Done", WorktreeCardState::Completed),
        ];

        let mut row = div().flex().flex_row().flex_1().gap_3();
        for (col_idx, (title, state)) in columns.into_iter().enumerate() {
            let matching: Vec<_> = worktrees.iter().filter(|w| w.card_state == state).collect();
            let mut col = div()
                .flex()
                .flex_col()
                .flex_1()
                .gap_2()
                .p_3()
                .rounded(px(card_r))
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                    self.shell.theme_ref(),
                    chrome,
                )))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!("{title} ({})", matching.len())),
                );

            if matching.is_empty() {
                let empty_model = EmptyStateCardModel::new(
                    (col_idx + 1) as u64,
                    ToastSeverity::Info,
                    title,
                    "No worktrees in this column.",
                );
                col = col.child(render_empty_state_card_div(
                    format!("board-empty-{col_idx}"),
                    &empty_model,
                    &widget_style,
                ));
            }

            for wt in matching.into_iter().take(MAX_BOARD_CARDS_PER_COL) {
                let (clean_id, clean_slug, clean_branch) =
                    sanitize_board_card_fields(&wt.id, &wt.slug, &wt.branch);
                let wt_id_sel = wt.id.clone();
                let wt_id_move = wt.id.clone();
                let is_sel = selected_wt.as_deref() == Some(wt.id.as_str());
                let bg = if is_sel {
                    rgba8_to_gpui(chrome.bg_selection)
                } else {
                    rgba8_to_gpui(chrome.bg_elevated)
                };
                let (next_label, next_state) = match wt.card_state {
                    WorktreeCardState::Todo => ("Start", WorktreeCardState::InProgress),
                    WorktreeCardState::InProgress => ("Review", WorktreeCardState::InReview),
                    WorktreeCardState::InReview => ("Done", WorktreeCardState::Completed),
                    WorktreeCardState::Completed => ("Reopen", WorktreeCardState::InProgress),
                };
                col = col.child(
                    div()
                        .id(SharedString::from(format!("board-wt-{clean_id}")))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .p_2()
                        .rounded(px(ctrl_r))
                        .bg(bg)
                        .border_1()
                        .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        )))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_worktree(wt_id_sel.clone());
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(clean_slug),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .child(clean_branch),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "btn-move-wt-{clean_id}"
                                            )))
                                            .px_2()
                                            .py_1()
                                            .rounded(px(inner_r))
                                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                                            .border_1()
                                            .border_color(rgba8_to_gpui(
                                                crate::gpui::tokens::surface_divider_ref(
                                                    self.shell.theme_ref(),
                                                    chrome,
                                                ),
                                            ))
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.update_worktree_card_state(
                                                    wt_id_move.clone(),
                                                    next_state,
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(next_label),
                                    )
                                }),
                        ),
                );
            }
            row = row.child(col);
        }
        row
    }

    pub(crate) fn render_eval_overlay(&self, _cx: &mut Context<'_, Self>) -> impl IntoElement {
        let pal = self.shell.active_palette();
        let chrome = pal.chrome();
        let intent = self.shell.active_effect_intent();
        let card_r = morph_card_radius_px(intent);
        let ctrl_r = morph_control_radius_px(intent);
        let hc = self.shell.theme_ref().is_high_contrast();
        let kiosk = self.shell.is_kiosk_tv();
        let widget_style = ControlStyle::from_chrome(chrome, card_r, hc, kiosk);
        let (header_text, empty_model, verdict_model) = build_eval_overlay_models(&self.eval_gate);
        let mut rows = div().flex().flex_col().gap_1();
        if self.eval_gate.cases.is_empty() {
            rows = rows.child(render_empty_state_card_div(
                "eval-empty",
                &empty_model,
                &widget_style,
            ));
        } else {
            for case in self.eval_gate.cases.iter().take(MAX_EVAL_OVERLAY_CASES) {
                let tag = if case.passed { "PASS" } else { "FAIL" };
                rows = rows.child(
                    div()
                        .p_2()
                        .rounded(px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        )))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "[{tag}] {} ({}) — {}",
                            sanitize_presenter_text(&case.id),
                            sanitize_presenter_text(&case.schema_name),
                            sanitize_presenter_text(&case.detail)
                        )),
                );
            }
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_1()
            .debug_selector(|| "eval-gate-panel".to_owned())
            .child(
                div()
                    .p_2()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .debug_selector(|| "eval-grammar-header".to_owned())
                    .child(header_text),
            )
            .child(rows)
            .child(
                div()
                    .debug_selector(|| "eval-gate-verdict".to_owned())
                    .child(render_alert_banner_div(
                        "eval-verdict",
                        &verdict_model,
                        &widget_style,
                    )),
            )
    }

    pub(crate) fn render_roadmap_overlay(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let intent = self.shell.active_effect_intent();
        let card_r = morph_card_radius_px(intent);
        let ctrl_r = morph_control_radius_px(intent);
        let chip_r = morph_chip_radius_px(intent);
        let kiosk = self.shell.is_kiosk_tv();
        let widget_style = ControlStyle::from_chrome(
            chrome,
            card_r,
            self.shell.theme_ref().is_high_contrast(),
            kiosk,
        );
        let node_count = self.shell.plan_board.nodes.len();
        let edge_count = self.shell.plan_board.edges.len();
        let cycle_count = self.plan_layout.as_ref().map_or(0, |l| l.cycle_edges);
        let dir_label = if self.plan_direction_lr {
            "Flow: LR"
        } else {
            "Flow: TD"
        };

        let mut toolbar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("roadmap-refresh")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Err(err) = this.load_plan_graph() {
                            this.status_message = format!("Roadmap load failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("Refresh Roadmap"),
            )
            .child(
                div()
                    .id("roadmap-direction")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let _ = this.toggle_plan_direction();
                        cx.notify();
                    }))
                    .child(dir_label),
            )
            .child(
                div()
                    .id("roadmap-sync-events")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Err(err) = this.poll_swarm_events(16) {
                            this.status_message = format!("Event sync failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("Sync Events"),
            );
        if !kiosk {
            toolbar = toolbar.child(
                div()
                    .id("roadmap-new-task")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Err(err) = this.create_quick_plan_task() {
                            this.status_message = format!("Create task failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("+ New Task"),
            );
        }
        toolbar = toolbar.child(
            div()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8_to_gpui(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                    self.shell.theme_ref(),
                    chrome,
                )))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_secondary))
                .child(format!("{node_count} nodes · {edge_count} edges")),
        );
        if cycle_count > 0 {
            toolbar = toolbar.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.status_fail))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.status_fail))
                    .child(format!("{cycle_count} cycle(s)")),
            );
        }

        let mut layers: BTreeMap<usize, Vec<&srx_kit::PlanNode>> = BTreeMap::new();
        if let Some(layout) = &self.plan_layout {
            for placed in &layout.nodes {
                if let Some(node) = self
                    .shell
                    .plan_board
                    .nodes
                    .iter()
                    .find(|n| n.id == placed.id)
                {
                    layers.entry(placed.layer).or_default().push(node);
                }
            }
        } else {
            for node in &self.shell.plan_board.nodes {
                layers.entry(0).or_default().push(node);
            }
        }

        let mut graph_container = if self.plan_direction_lr {
            div().flex().flex_row().gap_3()
        } else {
            div().flex().flex_col().gap_2()
        };
        if layers.is_empty() {
            graph_container = graph_container.child(render_empty_state_card_div(
                "roadmap-empty",
                &overlay_empty_card(
                    10,
                    "No roadmap loaded",
                    "Click Refresh Roadmap to query srxd.",
                ),
                &widget_style,
            ));
        } else {
            for (layer_idx, nodes) in layers.into_iter().take(MAX_ROADMAP_LAYERS) {
                let mut lane = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!("Layer {layer_idx}")),
                    );
                for node in nodes.into_iter().take(MAX_ROADMAP_NODES_PER_LAYER) {
                    let badge_color = match node.status.as_str() {
                        "done" => rgba8_to_gpui(chrome.status_pass),
                        "blocked" | "failed" => rgba8_to_gpui(chrome.status_fail),
                        "in_progress" | "in-progress" | "in_review" | "in-review" | "active" => {
                            rgba8_to_gpui(chrome.status_info)
                        }
                        "backlog" => rgba8_to_gpui(chrome.status_warn),
                        _ => rgba8_to_gpui(chrome.fg_secondary),
                    };
                    let node_key = node.id.clone();
                    let clean_id = sanitize_overlay_inline(&node.id, 128);
                    let clean_status =
                        sanitize_overlay_inline(&node.status, 64).to_ascii_uppercase();
                    let clean_label =
                        sanitize_overlay_inline(&node.label, MAX_OVERLAY_INLINE_CHARS);
                    let is_selected = self.selected_plan_key.as_deref() == Some(node_key.as_str());
                    let border_col = if is_selected {
                        rgba8_to_gpui(chrome.accent_primary)
                    } else {
                        rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        ))
                    };
                    let click_key = node_key.clone();
                    lane = lane.child(
                        div()
                            .id(SharedString::from(format!("roadmap-node-{clean_id}")))
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_2()
                            .rounded(px(ctrl_r))
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .border_1()
                            .border_color(border_col)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.select_plan_item(click_key.clone());
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .child(clean_id),
                                    )
                                    .child(
                                        div().text_xs().text_color(badge_color).child(clean_status),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(clean_label),
                            ),
                    );
                }
                graph_container = graph_container.child(lane);
            }
        }

        let mut edge_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child("Dependencies"),
            );
        if self.shell.plan_board.edges.is_empty() {
            edge_box = edge_box.child(render_empty_state_card_div(
                "roadmap-edges-empty",
                &overlay_empty_card(11, "Dependencies", "No dependency edges."),
                &widget_style,
            ));
        } else {
            for edge in self.shell.plan_board.edges.iter().take(MAX_ROADMAP_EDGES) {
                let color = if edge.cycle_conflict {
                    rgba8_to_gpui(chrome.status_fail)
                } else {
                    rgba8_to_gpui(chrome.fg_primary)
                };
                let from = sanitize_overlay_inline(&edge.from, 128);
                let to = sanitize_overlay_inline(&edge.to, 128);
                let label = if edge.cycle_conflict {
                    format!("{from} --> {to} [CYCLE]")
                } else {
                    format!("{from} --> {to}")
                };
                edge_box = edge_box.child(div().text_xs().text_color(color).child(label));
            }
        }

        let mut events_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child("Live Plan & Swarm Events"),
            );
        if self.shell.swarm_events.is_empty() {
            events_box = events_box.child(render_empty_state_card_div(
                "roadmap-events-empty",
                &overlay_empty_card(
                    12,
                    "Live Plan & Swarm Events",
                    "No live events yet. Plan edits and swarm waves appear here.",
                ),
                &widget_style,
            ));
        } else {
            for ev in self.shell.swarm_events.iter().rev().take(6) {
                let color = if ev.kind.starts_with("plan_") {
                    rgba8_to_gpui(chrome.accent_primary)
                } else {
                    rgba8_to_gpui(chrome.status_info)
                };
                events_box = events_box.child(div().text_xs().text_color(color).child(format!(
                    "#{} [{}] {} ({}) {}",
                    ev.seq,
                    sanitize_overlay_inline(&ev.kind, 64),
                    sanitize_overlay_inline(&ev.task_key, 128),
                    sanitize_overlay_inline(&ev.status, 64),
                    sanitize_overlay_inline(&ev.summary, MAX_OVERLAY_INLINE_CHARS)
                )));
            }
        }

        let mermaid_text = sanitize_overlay_multiline(
            self.plan_mermaid
                .as_deref()
                .unwrap_or("flowchart TD\n    %% Empty roadmap"),
            MAX_OVERLAY_BODY_CHARS,
        );
        let mermaid_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                    .child("Sanitized Mermaid Source"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child(mermaid_text),
            );

        let mut inspector = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )));
        if !kiosk && let Some(sel_key) = self.selected_plan_key.clone() {
            let clean_sel_key = sanitize_overlay_inline(&sel_key, 128);
            let sel_item = self.plan_items.iter().find(|i| i.key == sel_key);
            let mut status_row = div().flex().flex_row().flex_wrap().gap_1();
            for st in ["todo", "in_progress", "in_review", "done", "blocked"] {
                let k = sel_key.clone();
                let st_owned = st.to_owned();
                status_row = status_row.child(
                    div()
                        .id(SharedString::from(format!(
                            "roadmap-st-{clean_sel_key}-{st}"
                        )))
                        .px_2()
                        .py_1()
                        .rounded(px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        )))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Err(err) = this.set_plan_task_status(k.clone(), &st_owned) {
                                this.status_message = format!("Status update failed: {err}");
                            }
                            cx.notify();
                        }))
                        .child(st),
                );
            }
            let mut dep_row = div().flex().flex_row().flex_wrap().gap_1();
            for other in self.plan_items.iter().take(MAX_ROADMAP_DEP_BUTTONS) {
                if other.key == sel_key {
                    continue;
                }
                let has_dep = sel_item.is_some_and(|s| s.depends_on.contains(&other.key));
                let k = sel_key.clone();
                let blocker = other.key.clone();
                let clean_other = sanitize_overlay_inline(&other.key, 128);
                let label = if has_dep {
                    format!("-dep {clean_other}")
                } else {
                    format!("+dep {clean_other}")
                };
                dep_row = dep_row.child(
                    div()
                        .id(SharedString::from(format!(
                            "roadmap-dep-{clean_sel_key}-{clean_other}"
                        )))
                        .px_2()
                        .py_1()
                        .rounded(px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(if has_dep {
                            rgba8_to_gpui(chrome.status_warn)
                        } else {
                            rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                                self.shell.theme_ref(),
                                chrome,
                            ))
                        })
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = if has_dep {
                                this.remove_plan_dependency(k.clone(), blocker.clone())
                            } else {
                                this.add_plan_dependency(k.clone(), blocker.clone())
                            };
                            if let Err(err) = res {
                                this.status_message = format!("Dependency update failed: {err}");
                            }
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            let mut prio_row = div().flex().flex_row().flex_wrap().gap_1();
            for prio in ["p0", "p1", "p2", "p3"] {
                let k = sel_key.clone();
                let p_owned = prio.to_owned();
                prio_row = prio_row.child(
                    div()
                        .id(SharedString::from(format!(
                            "roadmap-prio-{clean_sel_key}-{prio}"
                        )))
                        .px_2()
                        .py_1()
                        .rounded(px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        )))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Err(err) =
                                this.update_plan_task(k.clone(), None, Some(p_owned.clone()), None)
                            {
                                this.status_message = format!("Priority update failed: {err}");
                            }
                            cx.notify();
                        }))
                        .child(prio),
                );
            }
            let del_key = sel_key.clone();
            prio_row = prio_row.child(
                div()
                    .id(SharedString::from(format!(
                        "roadmap-delete-{clean_sel_key}"
                    )))
                    .px_2()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(chrome.status_fail))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.status_fail))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(err) = this.delete_plan_task(del_key.clone()) {
                            this.status_message = format!("Delete failed: {err}");
                        }
                        cx.notify();
                    }))
                    .child("Delete Task"),
            );
            inspector = inspector
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(format!("Selected Task: {clean_sel_key}")),
                )
                .child(status_row)
                .child(prio_row)
                .child(dep_row);
        }

        let mut preview_box = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_secondary))
                    .child("Markdown Body Preview"),
            );
        if let Some(detail) = &self.selected_plan_detail {
            let body = sanitize_overlay_multiline(&detail.body_markdown, MAX_OVERLAY_BODY_CHARS);
            preview_box = preview_box
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .child(format!(
                            "{} [{}] ({}) {}",
                            sanitize_overlay_inline(&detail.item.key, 128),
                            sanitize_overlay_inline(&detail.item.status, 64),
                            sanitize_overlay_inline(&detail.item.priority, 32),
                            sanitize_overlay_inline(&detail.item.title, MAX_OVERLAY_INLINE_CHARS)
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(if body.is_empty() {
                            "No Markdown body content.".to_owned()
                        } else {
                            body
                        }),
                );
        } else {
            preview_box = preview_box.child(render_empty_state_card_div(
                "roadmap-preview-empty",
                &overlay_empty_card(
                    13,
                    "Markdown Body Preview",
                    "Select a task to preview Markdown body.",
                ),
                &widget_style,
            ));
        }

        let mut root = div().flex().flex_col().flex_1().gap_3().child(toolbar);
        if !kiosk && self.selected_plan_key.is_some() {
            root = root.child(inspector);
        }
        root.child(preview_box)
            .child(graph_container)
            .child(edge_box)
            .child(events_box)
            .child(mermaid_box)
    }

    pub(crate) fn render_proposals_overlay(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let intent = self.shell.active_effect_intent();
        let card_r = morph_card_radius_px(intent);
        let ctrl_r = morph_control_radius_px(intent);
        let kiosk = self.shell.is_kiosk_tv();
        let widget_style = ControlStyle::from_chrome(
            chrome,
            card_r,
            self.shell.theme_ref().is_high_contrast(),
            kiosk,
        );
        let has_proposal = self.shell.proposal_review.is_some();

        let mut controls = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("btn-propose-dry-run")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.propose_plan_dry_run("desktop-review".to_owned());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Propose Dry-Run"),
            )
            .child(
                div()
                    .id("btn-propose-council")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this
                            .dispatch_swarm_slash("/hyperplan --dry-run --council desktop-council");
                        this.apply_action_status(res.map(|_| ()));
                        cx.notify();
                    }))
                    .child("Propose --council"),
            )
            .child(
                div()
                    .id("btn-work-dry-run")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res =
                            this.dispatch_swarm_slash("/work --dry-run --epic e-desktop t-work");
                        this.apply_action_status(res.map(|_| ()));
                        cx.notify();
                    }))
                    .child("Work Dry-Run"),
            )
            .child(
                div()
                    .id("btn-loop-dry-run")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this
                            .dispatch_swarm_slash("/loop --dry-run --verify cargo_check t-loop");
                        this.apply_action_status(res.map(|_| ()));
                        cx.notify();
                    }))
                    .child("Loop Dry-Run"),
            )
            .child(
                div()
                    .id("btn-query-map")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.query_workspace_map(String::new());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Query /map"),
            )
            .child(
                div()
                    .id("btn-poll-swarm-events")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.poll_swarm_events(16).map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Poll Swarm Events"),
            );

        if has_proposal {
            controls = controls
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("btn-apply-proposal")
                            .px_3()
                            .py_1()
                            .rounded(px(ctrl_r))
                            .bg(rgba8_to_gpui(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.apply_active_proposal();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Apply Proposal"),
                    )
                })
                .child(
                    div()
                        .id("btn-discard-proposal")
                        .px_3()
                        .py_1()
                        .rounded(px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        )))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.discard_active_proposal();
                            cx.notify();
                        }))
                        .child("Discard"),
                );
        }

        let proposal_panel = match &self.shell.proposal_review {
            Some(review) => {
                let selected_count = review.selected_count();
                let total_count = review.total_count();
                let mut card = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(self.shell.theme_ref(), chrome)))
                    .text_xs()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!(
                                        "Active Proposal: {total_count} entry(s), {selected_count} selected, {} tainted source(s)",
                                        review.batch.tainted_sources.len()
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id("plan-prop-all")
                                            .px_1()
                                            .rounded(px(ctrl_r))
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.select_all_proposal_entries();
                                                cx.notify();
                                            }))
                                            .child("All"),
                                    )
                                    .child(
                                        div()
                                            .id("plan-prop-none")
                                            .px_1()
                                            .rounded(px(ctrl_r))
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .text_color(rgba8_to_gpui(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.clear_all_proposal_entries();
                                                cx.notify();
                                            }))
                                            .child("None"),
                                    )
                                    .child(
                                        div()
                                            .id("plan-prop-discard")
                                            .px_1()
                                            .rounded(px(ctrl_r))
                                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                                            .text_color(rgba8_to_gpui(chrome.status_fail))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.discard_active_proposal();
                                                cx.notify();
                                            }))
                                            .child("Discard"),
                                    ),
                            ),
                    );
                for (idx, entry) in review.batch.entries.iter().take(32).enumerate() {
                    let checked = review.is_selected(idx);
                    let marker = if checked { "[x]" } else { "[ ]" };
                    let label = sanitize_overlay_inline(
                        &PlanProposalReviewModel::entry_label(entry),
                        MAX_OVERLAY_INLINE_CHARS,
                    );
                    card = card.child(
                        div()
                            .id(SharedString::from(format!("plan-prop-row-{idx}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py_1()
                            .rounded(px(ctrl_r))
                            .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_proposal_entry(idx);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .text_color(rgba8_to_gpui(if checked {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .child(marker),
                            )
                            .child(
                                div()
                                    .text_color(rgba8_to_gpui(if checked {
                                        chrome.fg_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .child(label),
                            ),
                    );
                }
                card
            }
            None => render_empty_state_card_div(
                "proposal-empty",
                &overlay_empty_card(
                    20,
                    "No active proposal",
                    "Click Propose Dry-Run to stage a plan batch.",
                ),
                &widget_style,
            ),
        };

        let mut swarm_panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )));
        if self.last_work_dispatch.is_none()
            && self.last_loop_start.is_none()
            && self.shell.swarm_events.is_empty()
        {
            swarm_panel = swarm_panel.child(render_empty_state_card_div(
                "swarm-empty",
                &overlay_empty_card(
                    21,
                    "Swarm Dispatch",
                    "No /work or /loop dispatch yet. Use Work Dry-Run, Loop Dry-Run, or Poll Swarm Events.",
                ),
                &widget_style,
            ));
        } else {
            if let Some(work) = &self.last_work_dispatch {
                swarm_panel = swarm_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Last /work: valid={} waves={} cap={} dry_run={}",
                            work.valid,
                            work.waves.len(),
                            work.concurrency_cap,
                            work.dry_run
                        )),
                );
            }
            if let Some(loop_resp) = &self.last_loop_start {
                swarm_panel = swarm_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Last /loop: task={} accepted={} gen={}/{} dry_run={}",
                            sanitize_overlay_inline(&loop_resp.task_key, 128),
                            loop_resp.accepted,
                            loop_resp.generation,
                            loop_resp.max_generations,
                            loop_resp.dry_run
                        )),
                );
            }
            if !self.shell.swarm_events.is_empty() {
                swarm_panel = swarm_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Swarm Push Events: {} buffered",
                            self.shell.swarm_events.len()
                        )),
                );
                for ev in self.shell.swarm_events.iter().rev().take(8) {
                    swarm_panel = swarm_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!(
                                "#{} [{}] {} ({}) {}",
                                ev.seq,
                                sanitize_overlay_inline(&ev.kind, 64),
                                sanitize_overlay_inline(&ev.task_key, 128),
                                sanitize_overlay_inline(&ev.status, 64),
                                sanitize_overlay_inline(&ev.summary, MAX_OVERLAY_INLINE_CHARS)
                            )),
                    );
                }
            }
        }

        let mut map_panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )));
        match &self.last_map {
            Some(map) => {
                map_panel = map_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Workspace /map: {} | scanned={} | showing {} of {}",
                            sanitize_overlay_inline(&map.completeness, 128),
                            map.total_scanned,
                            map.nodes.len().min(12),
                            map.nodes.len()
                        )),
                );
                for node in map.nodes.iter().take(12) {
                    map_panel = map_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!(
                                "{} {}:{}",
                                sanitize_overlay_inline(&node.kind, 64),
                                sanitize_overlay_inline(&node.file_path, MAX_OVERLAY_INLINE_CHARS),
                                node.line
                            )),
                    );
                }
            }
            None => {
                map_panel = map_panel.child(render_empty_state_card_div(
                    "map-empty",
                    &overlay_empty_card(
                        22,
                        "Workspace /map",
                        "No /map snapshot loaded yet. Click Query /map to inspect files.",
                    ),
                    &widget_style,
                ));
            }
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(controls)
            .child(proposal_panel)
            .child(swarm_panel)
            .child(map_panel)
    }

    pub(crate) fn render_report_overlay(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let chrome = self.shell.active_palette();
        let chrome = chrome.chrome();
        let intent = self.shell.active_effect_intent();
        let card_r = morph_card_radius_px(intent);
        let ctrl_r = morph_control_radius_px(intent);
        let kiosk = self.shell.is_kiosk_tv();
        let widget_style = ControlStyle::from_chrome(
            chrome,
            card_r,
            self.shell.theme_ref().is_high_contrast(),
            kiosk,
        );
        let has_draft = self.active_report_draft.is_some();

        let mut controls = div().flex().flex_row().items_center().gap_2();
        if kiosk {
            controls = controls.child(
                div()
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.status_warn))
                    .child("TV kiosk denies /report submission (INV-SURF-10)."),
            );
        } else {
            controls = controls.child(
                div()
                    .id("btn-draft-report")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.accent_on_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let live = this.shell.live_state();
                        let repo_root = std::env::current_dir()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default();
                        let home_dir = std::env::var("HOME").unwrap_or_default();
                        let title = format!("Desktop diagnostic ({})", native_backend_label());
                        let body = format!(
                            "backend={} theme={} cvd_safe={} wt={} sess={} appr={} repo={} home={}",
                            native_backend_label(),
                            this.shell.theme_ref().slug(),
                            this.shell.is_cvd_safe(),
                            live.worktrees.len(),
                            live.sessions.len(),
                            live.pending_approval_count,
                            repo_root,
                            home_dir
                        );
                        let res = this
                            .draft_sanitized_report(title, body, &repo_root, &home_dir)
                            .map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Draft Diagnostic Report"),
            );
            if has_draft {
                controls = controls.child(
                    div()
                        .id("btn-clear-report")
                        .px_3()
                        .py_1()
                        .rounded(px(ctrl_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                            self.shell.theme_ref(),
                            chrome,
                        )))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_report_draft();
                            cx.notify();
                        }))
                        .child("Clear Draft"),
                );
            }
        }

        let preview = match (&self.active_report_draft, &self.active_report_validation) {
            (Some(draft), Some(validation)) => {
                let mut hex = String::with_capacity(64);
                for b in validation.body_sha256.0 {
                    let _ = write!(&mut hex, "{b:02x}");
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded(px(card_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!(
                                "Title: {}",
                                sanitize_overlay_inline(&draft.title, MAX_OVERLAY_INLINE_CHARS)
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(sanitize_overlay_multiline(
                                &draft.rendered_body,
                                MAX_OVERLAY_BODY_CHARS,
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.status_pass))
                            .child(format!("body_sha256: {hex}")),
                    )
            }
            _ => render_empty_state_card_div(
                "report-draft-empty",
                &overlay_empty_card(
                    30,
                    "No active report draft",
                    "Click Draft Diagnostic Report to preview scrubbed metadata.",
                ),
                &widget_style,
            ),
        };

        let worker_controls = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("btn-worker-diag")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.refresh_worker_diagnostics();
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Refresh Workers"),
            )
            .child(
                div()
                    .id("btn-verify-self-test")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.run_verify_self_test().map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Verify Self-Test"),
            )
            .child(
                div()
                    .id("btn-relay-probe")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.run_relay_probe().map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Probe Relay"),
            )
            .child(
                div()
                    .id("btn-mcp-probe")
                    .px_3()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                        self.shell.theme_ref(),
                        chrome,
                    )))
                    .text_xs()
                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.run_mcp_probe(None).map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Probe MCP"),
            );

        let mut workers_panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8_to_gpui(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8_to_gpui(crate::gpui::tokens::surface_divider_ref(
                self.shell.theme_ref(),
                chrome,
            )));
        let has_protocols = !self.protocol_surface.a2a_tasks.is_empty()
            || !self.protocol_surface.ag_ui_events.is_empty()
            || !self.protocol_surface.lsp_diags.is_empty();
        let any_worker = self.last_index_status.is_some()
            || self.last_verify_status.is_some()
            || self.last_verify_self_test.is_some()
            || self.last_relay_status.is_some()
            || self.last_relay_probe.is_some()
            || self.last_mcp_status.is_some()
            || self.last_mcp_probe.is_some()
            || !self.last_mcp_grants.is_empty()
            || self.last_mcp_call.is_some()
            || has_protocols;
        if !any_worker {
            workers_panel = workers_panel.child(render_empty_state_card_div(
                "report-workers-empty",
                &overlay_empty_card(
                    31,
                    "Worker Diagnostics",
                    "No worker diagnostics loaded yet. Click Refresh Workers.",
                ),
                &widget_style,
            ));
        } else {
            if let Some(idx) = &self.last_index_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-index: found={} db={} chunks={} vecs={} ({})",
                            idx.worker_found,
                            idx.db_present,
                            idx.chunks,
                            idx.vecs,
                            sanitize_overlay_inline(&idx.status_line, MAX_OVERLAY_INLINE_CHARS)
                        )),
                );
            }
            if let Some(ver) = &self.last_verify_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-verify: found={} cache_db={} advisory_db={}",
                            ver.worker_found, ver.cache_db_present, ver.advisory_db_present
                        )),
                );
            }
            if let Some(st) = &self.last_verify_self_test {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "verify self-test: ok={} ({} ms) {}",
                            st.ok,
                            st.elapsed_ms,
                            sanitize_overlay_inline(&st.summary, MAX_OVERLAY_INLINE_CHARS)
                        )),
                );
            }
            if let Some(rel) = &self.last_relay_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-relay: found={} tier={:?} allowed={} paired={}",
                            rel.worker_found,
                            rel.egress_tier,
                            rel.relay_allowed,
                            rel.paired_devices
                        )),
                );
            }
            if let Some(probe) = &self.last_relay_probe {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "relay probe: ok={} tier={:?} {}",
                            probe.ok,
                            probe.egress_tier,
                            sanitize_overlay_inline(&probe.summary, MAX_OVERLAY_INLINE_CHARS)
                        )),
                );
            }
            if let Some(mcp) = &self.last_mcp_status {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "srx-mcp ({}): healthy={}/{} tools={}",
                            sanitize_overlay_inline(&mcp.protocol_version, 64),
                            mcp.healthy_count,
                            mcp.server_count,
                            mcp.total_tools
                        )),
                );
                for srv in mcp.servers.iter().take(6) {
                    let err_part = srv
                        .last_error
                        .as_deref()
                        .map(|e| {
                            format!(
                                " err={}",
                                sanitize_overlay_inline(e, MAX_OVERLAY_INLINE_CHARS)
                            )
                        })
                        .unwrap_or_default();
                    let stderr_part = srv
                        .stderr_tail
                        .as_deref()
                        .map(|s| {
                            format!(
                                " stderr={}",
                                sanitize_overlay_inline(s, MAX_OVERLAY_INLINE_CHARS)
                            )
                        })
                        .unwrap_or_default();
                    workers_panel = workers_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!(
                                "  - {} [{}] pinned={} tools={}{}{}",
                                sanitize_overlay_inline(&srv.server_id, 128),
                                sanitize_overlay_inline(&srv.lifecycle, 64),
                                srv.pinned,
                                srv.tool_count,
                                err_part,
                                stderr_part
                            )),
                    );
                }
                let readonly_kiosk = self.shell.is_kiosk_tv();
                for (idx, tool) in mcp.tools.iter().take(6).enumerate() {
                    let srv_id = tool.server_id.clone();
                    let tool_name = tool.name.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                .child(format!(
                                    "    tool {}/{}: {}",
                                    sanitize_overlay_inline(&tool.server_id, 128),
                                    sanitize_overlay_inline(&tool.name, 128),
                                    sanitize_overlay_inline(
                                        &tool.description,
                                        MAX_OVERLAY_INLINE_CHARS
                                    )
                                )),
                        );
                    if !readonly_kiosk {
                        row = row.child(
                            div()
                                .id(gpui::SharedString::from(format!("btn-mcp-grant-{idx}")))
                                .px_2()
                                .py_0()
                                .rounded(px(ctrl_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8_to_gpui(
                                    crate::gpui::tokens::surface_divider_ref(
                                        self.shell.theme_ref(),
                                        chrome,
                                    ),
                                ))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this
                                        .grant_mcp_tool(McpGrantReq {
                                            session_id: "desktop-session".to_owned(),
                                            server_id: srv_id.clone(),
                                            tool_name: tool_name.clone(),
                                            max_risk: Some(ActionRisk::ReadOnly),
                                            ttl_secs: Some(3_600),
                                        })
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Grant"),
                        );
                    }
                    workers_panel = workers_panel.child(row);
                }
            }
            if has_protocols {
                for line in crate::ide::format_protocol_panel_lines(&self.protocol_surface)
                    .into_iter()
                    .take(MAX_PROTOCOL_PANEL_LINES)
                {
                    workers_panel = workers_panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(sanitize_overlay_inline(&line, MAX_OVERLAY_INLINE_CHARS)),
                    );
                }
            }
            if !self.last_mcp_grants.is_empty() {
                let readonly_kiosk = self.shell.is_kiosk_tv();
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!("MCP grants ({}):", self.last_mcp_grants.len())),
                );
                for (idx, grant) in self.last_mcp_grants.iter().take(6).enumerate() {
                    let sess_call = grant.session_id.clone();
                    let srv_call = grant.server_id.clone();
                    let tool_call = grant.tool_name.clone();
                    let sess_rev = grant.session_id.clone();
                    let srv_rev = grant.server_id.clone();
                    let tool_rev = grant.tool_name.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                .child(format!(
                                    "  - {} {}/{} ({:?})",
                                    sanitize_overlay_inline(&grant.session_id, 128),
                                    sanitize_overlay_inline(&grant.server_id, 128),
                                    sanitize_overlay_inline(&grant.tool_name, 128),
                                    grant.max_risk
                                )),
                        );
                    if !readonly_kiosk {
                        row = row.child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id(gpui::SharedString::from(format!("btn-mcp-call-{idx}")))
                                        .px_2()
                                        .py_0()
                                        .rounded(px(ctrl_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(rgba8_to_gpui(
                                            crate::gpui::tokens::surface_divider_ref(
                                                self.shell.theme_ref(),
                                                chrome,
                                            ),
                                        ))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .call_mcp_tool(McpCallReq {
                                                    session_id: sess_call.clone(),
                                                    server_id: srv_call.clone(),
                                                    tool_name: tool_call.clone(),
                                                    arguments_json: Some("{}".to_owned()),
                                                    agent_mode: Some("build".to_owned()),
                                                    action_risk: None,
                                                    tainted_by_untrusted_read: false,
                                                    action_consumes_tainted_input: false,
                                                    human_approved: false,
                                                    expected_schema_digest_hex: None,
                                                })
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Call"),
                                )
                                .child(
                                    div()
                                        .id(gpui::SharedString::from(format!(
                                            "btn-mcp-revoke-{idx}"
                                        )))
                                        .px_2()
                                        .py_0()
                                        .rounded(px(ctrl_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .border_1()
                                        .border_color(rgba8_to_gpui(
                                            crate::gpui::tokens::surface_divider_ref(
                                                self.shell.theme_ref(),
                                                chrome,
                                            ),
                                        ))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .revoke_mcp_tool(McpRevokeReq {
                                                    session_id: sess_rev.clone(),
                                                    server_id: Some(srv_rev.clone()),
                                                    tool_name: Some(tool_rev.clone()),
                                                })
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Revoke"),
                                ),
                        );
                    }
                    workers_panel = workers_panel.child(row);
                }
            }
            if let Some(call) = &self.last_mcp_call {
                workers_panel = workers_panel.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "last mcp call: ok={} {}/{} verdict={} redacted={} ({} ms) {}",
                            call.ok,
                            sanitize_overlay_inline(&call.server_id, 128),
                            sanitize_overlay_inline(&call.tool_name, 128),
                            sanitize_overlay_inline(&call.policy_verdict, 64),
                            call.redacted_secrets,
                            call.elapsed_ms,
                            sanitize_overlay_inline(&call.result_json, MAX_OVERLAY_INLINE_CHARS)
                        )),
                );
            }
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap_3()
            .child(controls)
            .child(preview)
            .child(worker_controls)
            .child(workers_panel)
    }

    pub(crate) fn ime_and_overlay_elements(
        &mut self,
        viewport_w_u32: u32,
        viewport_h_u32: u32,
        cx: &mut Context<'_, Self>,
    ) -> Vec<gpui::AnyElement> {
        let mut out = Vec::new();
        if let Some(handle) = self.focus_handle.clone() {
            let entity = cx.entity();
            let bounds_cell = self.ime_state.bounds_cell();
            let term_bounds = if self.active_input == crate::gpui_app::InputTarget::TerminalLive {
                self.last_term_bounds_cell.get()
            } else {
                None
            };
            out.push(
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .w_0()
                    .h_0()
                    .child(gpui::canvas(
                        |_, _, _| {},
                        move |bounds, (), window, cx| {
                            let effective_bounds = term_bounds.unwrap_or_else(|| {
                                bounds_cell
                                    .get()
                                    .filter(|b| b.size.width > px(1.0) && b.size.height > px(1.0))
                                    .unwrap_or(bounds)
                            });
                            bounds_cell.set(Some(effective_bounds));
                            window.handle_input(
                                &handle,
                                gpui::ElementInputHandler::new(effective_bounds, entity.clone()),
                                cx,
                            );
                        },
                    ))
                    .into_any_element(),
            );
        }

        match self.shell.overlays.top() {
            Some(srx_kit::OverlayKind::ApprovalCard) => {
                out.push(
                    crate::gpui::capsule::render_approval_capsule(self, cx).into_any_element(),
                );
            }
            Some(srx_kit::OverlayKind::Palette) => {
                out.push(
                    crate::gpui::palette::render_palette(self, viewport_w_u32, viewport_h_u32, cx)
                        .into_any_element(),
                );
            }
            Some(srx_kit::OverlayKind::Modal) => {
                out.push(
                    crate::gpui::palette::render_settings(self, viewport_w_u32, viewport_h_u32, cx)
                        .into_any_element(),
                );
            }
            Some(srx_kit::OverlayKind::MorphPopover) => {
                out.push(crate::gpui::palette::render_morph_popover(self, cx).into_any_element());
            }
            None if self.quota_panel.popover_open && !self.approval_capsule_open => {
                out.push(crate::gpui::palette::render_quota_popover(self, cx).into_any_element());
            }
            None if self.identity_popover_open && !self.approval_capsule_open => {
                out.push(
                    crate::gpui::palette::render_identity_popover(self, cx).into_any_element(),
                );
            }
            None if self.active_input == crate::gpui_app::InputTarget::QuickOpen => {
                out.push(
                    crate::gpui::palette::render_goto_anything(
                        self,
                        viewport_w_u32,
                        viewport_h_u32,
                        cx,
                    )
                    .into_any_element(),
                );
            }
            _ => {}
        }
        if self
            .pending_thread_join
            .as_ref()
            .is_some_and(|p| !p.minimized)
            && self.shell.overlays.top() != Some(srx_kit::OverlayKind::ApprovalCard)
        {
            out.push(crate::gpui::capsule::render_thread_join_capsule(self, cx).into_any_element());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;

    #[test]
    fn board_and_eval_overlay_helpers_sanitize_hostile_inputs_and_render_widgets() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let (clean_id, clean_slug, clean_branch) = sanitize_board_card_fields(dirty, dirty, dirty);
        assert_eq!(clean_id, "Redtxt");
        assert_eq!(clean_slug, "Redtxt");
        assert_eq!(clean_branch, "Redtxt");

        let (fallback_id, fallback_slug, fallback_branch) =
            sanitize_board_card_fields("\x1b[0m", "\u{202E}", "\n");
        assert_eq!(fallback_id, "wt");
        assert_eq!(fallback_slug, "worktree");
        assert_eq!(fallback_branch, "detached");

        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let style = ControlStyle::from_chrome(palette.chrome(), 6.0, false, false);

        let empty_gate = srx_kit::EvalGateView::new(dirty, dirty, 64);
        let (header, empty_model, blocked_verdict) = build_eval_overlay_models(&empty_gate);
        assert!(!header.contains('\x1b'));
        assert!(!header.contains('\u{202E}'));
        assert_eq!(blocked_verdict.severity(), ToastSeverity::Fail);
        let _ = render_empty_state_card_div("eval-empty", &empty_model, &style);
        let _ = render_alert_banner_div("eval-verdict", &blocked_verdict, &style);

        let mut fail_gate = srx_kit::EvalGateView::new(dirty, dirty, 64);
        fail_gate.record_case(dirty, dirty, false, dirty);
        let (_, _, fail_verdict) = build_eval_overlay_models(&fail_gate);
        assert_eq!(fail_verdict.severity(), ToastSeverity::Fail);

        let mut pass_gate = srx_kit::EvalGateView::new("schema/v1", "cafebabe", 64);
        pass_gate.record_case("c1", "OutputV1", true, "ok");
        let (_, _, pass_verdict) = build_eval_overlay_models(&pass_gate);
        assert_eq!(pass_verdict.severity(), ToastSeverity::Pass);
        let _ = render_alert_banner_div("eval-verdict-pass", &pass_verdict, &style);
    }

    #[test]
    fn roadmap_proposals_and_report_helpers_sanitize_and_bound_hostile_text() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        assert_eq!(sanitize_overlay_inline(dirty, 0), "");
        assert_eq!(sanitize_overlay_inline(dirty, 5), "Redt…");
        let long = "a".repeat(MAX_OVERLAY_INLINE_CHARS + 50);
        let bounded = sanitize_overlay_inline(&long, MAX_OVERLAY_INLINE_CHARS);
        assert_eq!(bounded.chars().count(), MAX_OVERLAY_INLINE_CHARS);
        assert!(bounded.ends_with('…'));

        let multi = format!("{dirty}line2\x1b[32m!\x1b[0m\u{202E}");
        let clean_multi = sanitize_overlay_multiline(&multi, MAX_OVERLAY_BODY_CHARS);
        assert_eq!(clean_multi, "Redtxt\nline2!");
        assert!(!clean_multi.contains('\x1b'));
        assert!(!clean_multi.contains('\u{202E}'));

        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let style = ControlStyle::from_chrome(palette.chrome(), 6.0, false, false);
        let card = overlay_empty_card(10, dirty, dirty);
        let _ = render_empty_state_card_div("roadmap-empty-test", &card, &style);
    }

    #[test]
    fn preview_panel_helpers_sanitize_hostile_inputs_and_render_widgets() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let summary =
            format_media_worker_summary(dirty, 320, 240, 4096, "abcdef1234567890", true, 125);
        assert!(summary.contains(
            "Worker: Redtxt 320x240 | 4096 B | blake3:abcdef123456 | cache:hit | zoom:125%"
        ));
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\u{202E}'));

        let empty_summary =
            format_media_worker_summary("\x1b[0m", 10, 20, 30, "\u{202E}\n", false, 100);
        assert!(
            empty_summary
                .contains("Worker: media 10x20 | 30 B | blake3:unknown | cache:miss | zoom:100%")
        );

        let fallback = build_preview_fallback_banner(dirty, 42);
        assert_eq!(fallback.severity(), ToastSeverity::Warn);
        assert!(!fallback.title().contains('\x1b'));
        assert!(!fallback.title().contains('\u{202E}'));
        assert!(fallback.title().contains("Raw Fallback: Redtxt"));
        assert_eq!(fallback.message(), "Payload size: 42 B");

        let empty_fallback = build_preview_fallback_banner("\x1b[0m\u{202E}", 7);
        assert_eq!(
            empty_fallback.title(),
            "Raw Fallback: Unsupported preview format"
        );

        let cell_input = format!(
            "\x1b[31m{}\u{202E}",
            "a".repeat(crate::workspace::MAX_TABULAR_VIEW_CELL_CHARS + 5)
        );
        let clean_cell = sanitize_tabular_cell(&cell_input);
        assert!(!clean_cell.contains('\x1b'));
        assert!(!clean_cell.contains('\u{202E}'));
        assert!(clean_cell.starts_with(&"a".repeat(crate::workspace::MAX_TABULAR_VIEW_CELL_CHARS)));
        assert!(clean_cell.ends_with("..."));

        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let style = ControlStyle::from_chrome(palette.chrome(), 6.0, false, false);
        let _ = render_alert_banner_div("preview-raw-fallback-test", &fallback, &style);
        let empty_preview = overlay_empty_card(
            10,
            "No active preview",
            "Select a Markdown, table, image, PDF, or code file.",
        );
        let _ = render_empty_state_card_div("preview-empty-test", &empty_preview, &style);
    }
}
