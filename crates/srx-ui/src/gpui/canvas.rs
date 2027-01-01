//! Interactive SRS flip/review, 2D spatial Force Graph, 2D Whiteboard, and PDF split-view panels.

use crate::gpui::tokens::{morph_card_radius_px, morph_chip_radius_px, rgba8, surface_divider_ref};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_proto::DatalogResultPreset;

const GRAPH_CANVAS_W: f32 = 720.0;
const GRAPH_CANVAS_H: f32 = 300.0;
const BOARD_CANVAS_W: f32 = 720.0;
const BOARD_CANVAS_H: f32 = 280.0;

fn bp_to_px(bp: u16, span: f32) -> f32 {
    (f32::from(bp.min(10_000)) / 10_000.0) * span
}

fn discover_pdf_stems(vault_root: Option<&std::path::Path>) -> Vec<String> {
    let Some(root) = vault_root else {
        return Vec::new();
    };
    let assets_dir = root.join("assets");
    let Ok(rd) = std::fs::read_dir(&assets_dir) else {
        return Vec::new();
    };
    let mut stems = Vec::new();
    for entry in rd.flatten().take(32) {
        let Ok(meta) = entry.file_type() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(".pdf")
            && !stem.is_empty()
        {
            stems.push(stem.to_owned());
        }
    }
    stems.sort();
    stems
}

/// Renders the interactive SRS card review queue with flip-before-rate flow (`Space`, `1`–`4`).
pub fn render_srs_panel(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = surface_divider_ref(theme_id, chrome);
    let state = &view.outliner;
    let kiosk = view.shell.is_kiosk_tv();

    let mut panel = div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!(
                                    "SRS Review Queue — {} due ({} loaded)",
                                    state.srs_due_total,
                                    state.srs_due_cards.len()
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child("Space: Flip | 1-4: Rate"),
                        ),
                )
                .child(
                    div()
                        .id("srs-refresh-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.request_outliner_srs_due();
                            cx.notify();
                        }))
                        .child("Refresh"),
                ),
        );

    if let Some(note) = &state.srs_last_rating_note {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .child(note.clone()),
        );
    }

    if let Some(card) = state.srs_due_cards.get(state.selected_srs_idx) {
        let block_id = card.block_id;
        let slug_jump = card.slug.clone();
        panel =
            panel.child(
                div()
                    .p_3()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .border_1()
                    .border_color(rgba8(border))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(card.prompt_redacted.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                                format!(
                                    "{} | ease {} bp | interval {} d | reps {} | lapses {}",
                                    card.slug,
                                    card.ease_bp,
                                    card.interval_days,
                                    card.repetitions,
                                    card.lapses
                                ),
                            ))
                            .child(
                                div()
                                    .id("srs-open-source-page")
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.open_outliner_slug(&slug_jump, None);
                                        cx.notify();
                                    }))
                                    .child("Open Source"),
                            ),
                    ),
            );

        if !state.srs_answer_revealed {
            panel = panel.child(
                div()
                    .id("srs-flip-btn")
                    .px_3()
                    .py_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_selection))
                    .border_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.outliner.toggle_srs_answer();
                        cx.notify();
                    }))
                    .child("Show Answer (Space)"),
            );
        } else {
            let answer_text = if card.answer_redacted.trim().is_empty() {
                "No child answer or cloze found.".to_owned()
            } else {
                card.answer_redacted.clone()
            };
            panel = panel
                .child(
                    div()
                        .p_3()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(chrome.accent_primary))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.accent_primary))
                                .child("Answer"),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(answer_text),
                        ),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(rating_btn(
                                "srs-rate-again",
                                "1 Again",
                                chip_r,
                                chrome,
                                border,
                                block_id,
                                srx_proto::SrsRating::Again,
                                cx,
                            ))
                            .child(rating_btn(
                                "srs-rate-hard",
                                "2 Hard",
                                chip_r,
                                chrome,
                                border,
                                block_id,
                                srx_proto::SrsRating::Hard,
                                cx,
                            ))
                            .child(rating_btn(
                                "srs-rate-good",
                                "3 Good",
                                chip_r,
                                chrome,
                                border,
                                block_id,
                                srx_proto::SrsRating::Good,
                                cx,
                            ))
                            .child(rating_btn(
                                "srs-rate-easy",
                                "4 Easy",
                                chip_r,
                                chrome,
                                border,
                                block_id,
                                srx_proto::SrsRating::Easy,
                                cx,
                            )),
                    )
                });
        }
    } else {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No #card items due."),
        );
    }

    panel
}

#[allow(clippy::too_many_arguments)]
fn rating_btn(
    id: &'static str,
    label: &'static str,
    chip_r: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    block_id: i64,
    rating: srx_proto::SrsRating,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(border))
        .text_xs()
        .text_color(rgba8(chrome.fg_primary))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.outliner.record_local_srs_rating(rating);
            this.request_outliner_srs_review(block_id, rating);
            cx.notify();
        }))
        .child(label)
}

/// Renders the Datalog query builder, clickable result table, and 2D spatial Force Graph canvas.
pub fn render_graph_panel(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = surface_divider_ref(theme_id, chrome);
    let state = &view.outliner;
    let datalog_focused = view.active_input == crate::gpui::state::InputTarget::OutlinerDatalog;

    let mut panel = div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(if let Some(layout) = &state.force_layout {
                            format!(
                                "Force Graph — {} nodes, {} edges, {} iters (rev {})",
                                layout.nodes.len(),
                                layout.edges.len(),
                                layout.iterations_run,
                                layout.graph_rev
                            )
                        } else {
                            "Force Graph — dormant".to_owned()
                        }),
                )
                .child(
                    div()
                        .id("graph-refresh-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.request_outliner_graph_layout();
                            cx.notify();
                        }))
                        .child("Refresh"),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .id("outliner-datalog-input")
                        .flex_1()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(if datalog_focused {
                            chrome.accent_primary
                        } else {
                            border
                        }))
                        .text_xs()
                        .text_color(rgba8(if state.datalog_query_input.is_empty() {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_input = crate::gpui::state::InputTarget::OutlinerDatalog;
                            cx.notify();
                        }))
                        .child(if state.datalog_query_input.is_empty() {
                            "Datalog query (click to type, Enter to run)".to_owned()
                        } else {
                            state.datalog_query_input.clone()
                        }),
                )
                .child(
                    div()
                        .id("outliner-datalog-run")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.request_outliner_datalog_query();
                            cx.notify();
                        }))
                        .child("Run Datalog"),
                ),
        );

    let mut presets = div().flex().flex_row().items_center().gap_1();
    for (idx, (preset, label)) in [
        (DatalogResultPreset::Table, "Table"),
        (DatalogResultPreset::List, "List"),
        (DatalogResultPreset::Compact, "Compact"),
        (DatalogResultPreset::Count, "Count"),
    ]
    .into_iter()
    .enumerate()
    {
        let active = state.datalog_preset == preset;
        presets = presets.child(
            div()
                .id(SharedString::from(format!("datalog-preset-{idx}")))
                .px_2()
                .py_0p5()
                .rounded(px(chip_r))
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_canvas
                }))
                .border_1()
                .border_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    border
                }))
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.outliner.datalog_preset = preset;
                    if !this.outliner.datalog_query_input.trim().is_empty() {
                        this.request_outliner_datalog_query();
                    }
                    cx.notify();
                }))
                .child(label),
        );
    }
    panel = panel.child(presets);

    if let Some(diag) = &state.datalog_last_diagnostic {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .child(format!("[{}] {}", diag.code, diag.message)),
        );
    }
    if let Some(summary) = &state.datalog_last_summary {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .child(format!("Datalog: {summary}")),
        );
    }

    if !state.datalog_last_rows.is_empty() {
        let mut table = div()
            .flex()
            .flex_col()
            .rounded(px(chip_r))
            .bg(rgba8(chrome.bg_canvas))
            .border_1()
            .border_color(rgba8(border))
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .bg(rgba8(chrome.bg_recessed))
                    .border_b_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_muted))
                    .child(div().w(px(120.0)).child("Page"))
                    .child(div().w(px(56.0)).child("State"))
                    .child(div().w(px(48.0)).child("Priority"))
                    .child(div().flex_1().child("Block")),
            );
        for (idx, row) in state.datalog_last_rows.iter().take(24).enumerate() {
            let slug = row.slug.clone();
            let state_label = row.task_state.as_deref().unwrap_or("NOTE").to_owned();
            let prio_label = row
                .priority
                .map(|p| format!("P{p}"))
                .unwrap_or_else(|| "-".to_owned());
            table = table.child(
                div()
                    .id(SharedString::from(format!("datalog-row-{idx}")))
                    .flex()
                    .flex_row()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .border_b_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_slug(&slug, None);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(120.0))
                            .text_color(rgba8(chrome.accent_primary))
                            .child(row.slug.clone()),
                    )
                    .child(div().w(px(56.0)).child(state_label))
                    .child(div().w(px(48.0)).child(prio_label))
                    .child(div().flex_1().child(row.body_redacted.clone())),
            );
        }
        panel = panel.child(table);
    }

    if let Some(layout) = &state.force_layout {
        let mut canvas = div()
            .id("graph-spatial-canvas")
            .relative()
            .w_full()
            .h(px(GRAPH_CANVAS_H))
            .rounded(px(chip_r))
            .bg(rgba8(chrome.bg_canvas))
            .border_1()
            .border_color(rgba8(border))
            .overflow_hidden();
        for (idx, node) in layout.nodes.iter().take(48).enumerate() {
            let slug = node.slug.clone();
            let selected = state.selected_graph_node.as_deref() == Some(node.slug.as_str());
            let left = bp_to_px(node.x_bp, GRAPH_CANVAS_W - 110.0).max(8.0);
            let top = bp_to_px(node.y_bp, GRAPH_CANVAS_H - 36.0).max(8.0);
            canvas = canvas.child(
                div()
                    .id(SharedString::from(format!("graph-node-{idx}")))
                    .absolute()
                    .left(px(left))
                    .top(px(top))
                    .px_2()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(if selected {
                        chrome.bg_selection
                    } else {
                        chrome.bg_recessed
                    }))
                    .border_1()
                    .border_color(rgba8(if selected {
                        chrome.accent_primary
                    } else {
                        border
                    }))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.outliner.selected_graph_node = Some(slug.clone());
                        cx.notify();
                    }))
                    .child(format!("{} ({})", node.title, node.degree)),
            );
        }
        panel = panel.child(canvas);

        if let Some(sel_slug) = state.selected_graph_node.clone() {
            let connected: Vec<String> = layout
                .edges
                .iter()
                .filter_map(|e| {
                    let s = layout.nodes.get(usize::from(e.src_idx))?;
                    let d = layout.nodes.get(usize::from(e.dst_idx))?;
                    if s.slug == sel_slug {
                        Some(format!("-> {} ({})", d.slug, e.kind))
                    } else if d.slug == sel_slug {
                        Some(format!("<- {} ({})", s.slug, e.kind))
                    } else {
                        None
                    }
                })
                .take(12)
                .collect();
            let open_slug = sel_slug.clone();
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .border_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(format!(
                                        "Selected: {sel_slug} ({} edges)",
                                        connected.len()
                                    )),
                            )
                            .child(
                                div()
                                    .id("graph-open-selected")
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_selection))
                                    .border_1()
                                    .border_color(rgba8(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.open_outliner_slug(&open_slug, None);
                                        cx.notify();
                                    }))
                                    .child("Open Page"),
                            ),
                    )
                    .when(!connected.is_empty(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(connected.join("  |  ")),
                        )
                    }),
            );
        }
    } else {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Graph layout dormant. Trigger CMD_GRAPH_FORCE_LAYOUT to populate."),
        );
    }

    panel
}

/// Renders the 2D spatial Whiteboard canvas and read-only PDF split-view annotation reader.
pub fn render_whiteboard_panel(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = surface_divider_ref(theme_id, chrome);
    let state = &view.outliner;
    let kiosk = view.shell.is_kiosk_tv();
    let board_slug = state
        .active_whiteboard_slug
        .clone()
        .unwrap_or_else(|| "default".to_owned());
    let pdf_stem = state
        .active_pdf_stem
        .clone()
        .unwrap_or_else(|| "notes".to_owned());
    let zoom = f32::from(state.whiteboard_zoom_pct.clamp(50, 200)) / 100.0;

    let mut panel = div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .id("whiteboard-load-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.request_outliner_whiteboard_load(board_slug.clone());
                            cx.notify();
                        }))
                        .child("Load Board"),
                )
                .child(
                    div()
                        .id("whiteboard-save-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.request_outliner_whiteboard_save();
                            cx.notify();
                        }))
                        .child("Save Board"),
                )
                .child(
                    div()
                        .id("whiteboard-zoom-out")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.whiteboard_zoom_pct = this
                                .outliner
                                .whiteboard_zoom_pct
                                .saturating_sub(15)
                                .clamp(50, 200);
                            cx.notify();
                        }))
                        .child("Zoom -"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{}%", state.whiteboard_zoom_pct)),
                )
                .child(
                    div()
                        .id("whiteboard-zoom-in")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.whiteboard_zoom_pct = this
                                .outliner
                                .whiteboard_zoom_pct
                                .saturating_add(15)
                                .clamp(50, 200);
                            cx.notify();
                        }))
                        .child("Zoom +"),
                )
                .child(
                    div()
                        .id("pdf-load-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.request_outliner_pdf_load(pdf_stem.clone());
                            cx.notify();
                        }))
                        .child("Load PDF Notes"),
                )
                .child(
                    div()
                        .id("pdf-save-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.request_outliner_pdf_save();
                            cx.notify();
                        }))
                        .child("Save PDF Notes"),
                ),
        )
        .when(!kiosk, |el| {
            el.child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(add_shape_btn(
                        "whiteboard-add-rect",
                        "+ Rect",
                        srx_kit::WhiteboardShapeKind::Rect,
                        "Node",
                        chip_r,
                        chrome,
                        border,
                        cx,
                    ))
                    .child(add_shape_btn(
                        "whiteboard-add-text",
                        "+ Text",
                        srx_kit::WhiteboardShapeKind::Text,
                        "Note",
                        chip_r,
                        chrome,
                        border,
                        cx,
                    ))
                    .child(
                        div()
                            .id("whiteboard-add-embed")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let target = if this.outliner.active_slug.is_empty() {
                                    "index".to_owned()
                                } else {
                                    this.outliner.active_slug.clone()
                                };
                                let _ = this.outliner.add_whiteboard_shape(
                                    srx_kit::WhiteboardShapeKind::PageEmbed,
                                    target.clone(),
                                    target,
                                );
                                cx.notify();
                            }))
                            .child("+ Page Embed"),
                    )
                    .child(
                        div()
                            .id("whiteboard-add-block-embed")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let target = this
                                    .outliner
                                    .block_tree
                                    .blocks
                                    .get(this.outliner.focused_block_idx)
                                    .and_then(|b| b.explicit_uuid.clone())
                                    .unwrap_or_else(|| "block-ref".to_owned());
                                let _ = this.outliner.add_whiteboard_shape(
                                    srx_kit::WhiteboardShapeKind::BlockEmbed,
                                    target.clone(),
                                    target,
                                );
                                cx.notify();
                            }))
                            .child("+ Block Embed"),
                    )
                    .child(
                        div()
                            .id("pdf-add-highlight")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let page = this.outliner.pdf_page;
                                let _ = this.outliner.add_pdf_annotation(
                                    page,
                                    srx_kit::PdfAnnotKind::Highlight,
                                    "Highlight",
                                );
                                cx.notify();
                            }))
                            .child("+ Highlight"),
                    )
                    .child(
                        div()
                            .id("pdf-add-sticky")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let page = this.outliner.pdf_page;
                                let _ = this.outliner.add_pdf_annotation(
                                    page,
                                    srx_kit::PdfAnnotKind::StickyNote,
                                    "Sticky note",
                                );
                                cx.notify();
                            }))
                            .child("+ Sticky Note"),
                    ),
            )
        });

    if let Some(reason) = &state.auto_save_paused_reason {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .child(format!("AUTO-SAVE PAUSED: {reason}")),
        );
    }
    if let Some(conflict) = &state.conflict_banner {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .child(format!("CONFLICT: {conflict}")),
        );
    }

    if let Some(doc) = &state.active_whiteboard {
        panel = panel.child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_primary))
                .child(format!(
                    "Whiteboard: {} ({} shapes)",
                    doc.title,
                    doc.shapes.len()
                )),
        );
        let mut canvas = div()
            .id("whiteboard-spatial-canvas")
            .relative()
            .w_full()
            .h(px(BOARD_CANVAS_H))
            .rounded(px(chip_r))
            .bg(rgba8(chrome.bg_canvas))
            .border_1()
            .border_color(rgba8(border))
            .overflow_hidden();
        for (idx, shape) in doc.shapes.iter().take(48).enumerate() {
            let sid = shape.id.clone();
            let selected = state.selected_whiteboard_shape_id.as_deref() == Some(shape.id.as_str());
            let left = (bp_to_px(shape.x_bp, BOARD_CANVAS_W) * zoom).max(4.0);
            let top = (bp_to_px(shape.y_bp, BOARD_CANVAS_H) * zoom).max(4.0);
            let w = (bp_to_px(shape.w_bp, BOARD_CANVAS_W) * zoom).clamp(72.0, 260.0);
            let h = (bp_to_px(shape.h_bp, BOARD_CANVAS_H) * zoom).clamp(32.0, 140.0);
            canvas = canvas.child(
                div()
                    .id(SharedString::from(format!("wb-shape-{idx}")))
                    .absolute()
                    .left(px(left))
                    .top(px(top))
                    .w(px(w))
                    .h(px(h))
                    .p_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(if selected {
                        chrome.bg_selection
                    } else {
                        chrome.bg_recessed
                    }))
                    .border_1()
                    .border_color(rgba8(if selected {
                        chrome.accent_primary
                    } else {
                        border
                    }))
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .overflow_hidden()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.outliner.selected_whiteboard_shape_id = Some(sid.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.accent_primary))
                            .child(format!("[{}] {}", shape.kind.as_str(), shape.id)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(shape.label.clone()),
                    ),
            );
        }
        panel = panel.child(canvas);

        if let Some(sel_id) = state.selected_whiteboard_shape_id.clone()
            && let Some(shape) = doc.shapes.iter().find(|s| s.id == sel_id)
        {
            let target_slug = shape.target.clone();
            let is_page_embed = shape.kind == srx_kit::WhiteboardShapeKind::PageEmbed
                && !target_slug.trim().is_empty();
            let id_left = sel_id.clone();
            let id_up = sel_id.clone();
            let id_down = sel_id.clone();
            let id_right = sel_id.clone();
            let id_del = sel_id.clone();
            panel = panel.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .border_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "Selected {} ({}, {})",
                                sel_id, shape.x_bp, shape.y_bp
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_1()
                            .when(!kiosk, |el| {
                                el.child(nudge_btn(
                                    "wb-nudge-left",
                                    "←",
                                    id_left,
                                    -300,
                                    0,
                                    chip_r,
                                    chrome,
                                    border,
                                    cx,
                                ))
                                .child(nudge_btn(
                                    "wb-nudge-up",
                                    "↑",
                                    id_up,
                                    0,
                                    -300,
                                    chip_r,
                                    chrome,
                                    border,
                                    cx,
                                ))
                                .child(nudge_btn(
                                    "wb-nudge-down",
                                    "↓",
                                    id_down,
                                    0,
                                    300,
                                    chip_r,
                                    chrome,
                                    border,
                                    cx,
                                ))
                                .child(nudge_btn(
                                    "wb-nudge-right",
                                    "→",
                                    id_right,
                                    300,
                                    0,
                                    chip_r,
                                    chrome,
                                    border,
                                    cx,
                                ))
                            })
                            .when(is_page_embed, |el| {
                                el.child(
                                    div()
                                        .id("wb-open-page-embed")
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_selection))
                                        .border_1()
                                        .border_color(rgba8(chrome.accent_primary))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.open_outliner_slug(&target_slug, None);
                                            cx.notify();
                                        }))
                                        .child("Open Page"),
                                )
                            })
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("wb-del-selected")
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .border_1()
                                        .border_color(rgba8(border))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if this.outliner.remove_whiteboard_shape(&id_del) {
                                                this.outliner.selected_whiteboard_shape_id = None;
                                            }
                                            cx.notify();
                                        }))
                                        .child("Remove"),
                                )
                            }),
                    ),
            );
        }
    } else {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No whiteboard loaded (whiteboards/<slug>.srx-board.yaml)."),
        );
    }

    let pdf_stems = discover_pdf_stems(state.vault_root.as_deref());
    let mut left_pdf = div()
        .flex_1()
        .flex()
        .flex_col()
        .gap_2()
        .p_2()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!(
                            "PDF Reader (read-only): {}",
                            state.active_pdf_stem.as_deref().unwrap_or("none")
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("pdf-prev-page")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.outliner.pdf_page =
                                        this.outliner.pdf_page.saturating_sub(1).max(1);
                                    cx.notify();
                                }))
                                .child("Prev"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("Page {}", state.pdf_page)),
                        )
                        .child(
                            div()
                                .id("pdf-next-page")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.outliner.pdf_page =
                                        this.outliner.pdf_page.saturating_add(1);
                                    cx.notify();
                                }))
                                .child("Next"),
                        ),
                ),
        )
        .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
            "Source PDF files stay read-only. Highlights persist to assets/<stem>.srx-annot.yaml.",
        ));

    if !pdf_stems.is_empty() {
        let mut stem_row = div().flex().flex_row().flex_wrap().gap_1();
        for (idx, stem) in pdf_stems.into_iter().take(12).enumerate() {
            let load_stem = stem.clone();
            stem_row = stem_row.child(
                div()
                    .id(SharedString::from(format!("pdf-stem-{idx}")))
                    .px_1p5()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .border_1()
                    .border_color(rgba8(border))
                    .text_xs()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.request_outliner_pdf_load(load_stem.clone());
                        cx.notify();
                    }))
                    .child(stem),
            );
        }
        left_pdf = left_pdf.child(stem_row);
    }

    let mut right_annots = div()
        .flex_1()
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(border));
    if let Some(sidecar) = &state.active_pdf_annots {
        right_annots = right_annots.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_primary))
                .child(format!(
                    "Annotations: {} ({} total)",
                    sidecar.pdf_stem,
                    sidecar.annotations.len()
                )),
        );
        for (idx, a) in sidecar.annotations.iter().take(24).enumerate() {
            let id_del = a.id.clone();
            let jump_uuid = a.block_uuid.clone();
            let page_match = a.page == state.pdf_page;
            right_annots = right_annots.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .p_1p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(if page_match {
                        chrome.bg_selection
                    } else {
                        chrome.bg_recessed
                    }))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(div().text_xs().text_color(rgba8(chrome.fg_primary)).child(
                                format!("p{} [{}] {}", a.page, a.kind.as_str(), a.note_redacted),
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_1()
                                    .when_some(jump_uuid, |el, uuid| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!("pdf-jump-{idx}")))
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_canvas))
                                                .text_xs()
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let slug = this.outliner.active_slug.clone();
                                                    if !slug.is_empty() {
                                                        this.open_outliner_slug(
                                                            &slug,
                                                            Some(uuid.clone()),
                                                        );
                                                    }
                                                    cx.notify();
                                                }))
                                                .child("Jump"),
                                        )
                                    })
                                    .when(!kiosk, |el| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!("pdf-del-{idx}")))
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_canvas))
                                                .border_1()
                                                .border_color(rgba8(border))
                                                .text_xs()
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.outliner.remove_pdf_annotation(&id_del);
                                                    cx.notify();
                                                }))
                                                .child("Remove"),
                                        )
                                    }),
                            ),
                    )
                    .when_some(a.quote_redacted.clone(), |el, q| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("\"{q}\"")),
                        )
                    }),
            );
        }
    } else {
        right_annots = right_annots.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No PDF annotation sidecar loaded."),
        );
    }

    panel.child(
        div()
            .flex()
            .flex_row()
            .gap_2()
            .child(left_pdf)
            .child(right_annots),
    )
}

#[allow(clippy::too_many_arguments)]
fn add_shape_btn(
    id: &'static str,
    label: &'static str,
    kind: srx_kit::WhiteboardShapeKind,
    default_label: &'static str,
    chip_r: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(border))
        .text_xs()
        .text_color(rgba8(chrome.fg_primary))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            let _ = this.outliner.add_whiteboard_shape(kind, default_label, "");
            cx.notify();
        }))
        .child(label)
}

#[allow(clippy::too_many_arguments)]
fn nudge_btn(
    id: &'static str,
    label: &'static str,
    shape_id: String,
    dx_bp: i32,
    dy_bp: i32,
    chip_r: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    div()
        .id(id)
        .px_1p5()
        .py_0p5()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .text_xs()
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.outliner
                .nudge_whiteboard_shape(&shape_id, dx_bp, dy_bp);
            cx.notify();
        }))
        .child(label)
}
