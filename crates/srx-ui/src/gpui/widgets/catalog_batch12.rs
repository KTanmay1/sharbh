//! GPUI presenters for code-level Prangri M3B Batch 12 models (`78/78` full catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    BentoGridModel, ComparisonMatrixModel, ComparisonMode, IslandCtaCardModel,
    PipelineFlowDiagramModel, RadialGaugeStripModel, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_GAUGES: usize = 64;
const MAX_CARDS: usize = 64;
const MAX_ROWS: usize = 128;
const MAX_BADGES: usize = 32;
const MAX_STAGES: usize = 64;

fn clamped_gauge_fill_w(pct: u8) -> f32 {
    (f32::from(pct.min(100)) / 100.0) * 96.0
}

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a horizontal [`RadialGaugeStripModel`] with percentage bars and tone tags.
pub fn render_radial_gauge_strip_div(
    id: impl Into<String>,
    model: &RadialGaugeStripModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("radial-gauge-strip", &id.into());
    let mut row = div().flex().flex_row().flex_wrap().gap(px(6.0)).min_w_0();

    for m in model.metrics().iter().take(MAX_GAUGES) {
        let fill_w = clamped_gauge_fill_w(m.pct);
        row = row.child(
            div()
                .flex()
                .flex_col()
                .min_w(px(108.0))
                .p(px(6.0))
                .gap(px(3.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(style.border)
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .gap(px(4.0))
                        .child(div().text_color(style.fg).child(sanitize_ui_text(&m.value)))
                        .child(
                            div()
                                .text_color(style.muted)
                                .child(sanitize_ui_text(m.tone.tag())),
                        ),
                )
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(&m.label)),
                )
                .child(
                    div()
                        .w(px(96.0))
                        .max_w_full()
                        .h(px(4.0))
                        .rounded(px(2.0))
                        .bg(style.border)
                        .overflow_hidden()
                        .child(
                            div()
                                .w(px(fill_w))
                                .h(px(4.0))
                                .rounded(px(2.0))
                                .bg(style.accent),
                        ),
                ),
        );
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(style.border)
        .text_xs()
        .child(
            div()
                .text_color(style.fg)
                .child(sanitize_ui_text(model.label())),
        )
        .child(row)
}

/// Renders a [`RadialGaugeStripModel`] element.
pub fn render_radial_gauge_strip(
    id: &'static str,
    model: &RadialGaugeStripModel,
    style: &ControlStyle,
) -> AnyElement {
    render_radial_gauge_strip_div(id, model, style).into_any_element()
}

/// Renders a 12-column [`BentoGridModel`] card grid with tone tags and safe links.
pub fn render_bento_grid_div(
    id: impl Into<String>,
    model: &BentoGridModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("bento-grid", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let mut grid = div().flex().flex_row().flex_wrap().gap(px(6.0)).min_w_0();

    for (idx, card) in model.cards().iter().take(MAX_CARDS).enumerate() {
        let active = model.is_focused() && idx == model.active_index();
        let mut cell = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(140.0))
            .p(px(6.0))
            .gap(px(2.0))
            .rounded(px(3.0))
            .border_1()
            .border_color(if active { style.accent } else { style.border })
            .child(div().text_color(style.muted).child(format!(
                "{} {} ({}c)",
                sanitize_ui_text(card.tone.tag()),
                sanitize_ui_text(&card.eyebrow),
                card.span
            )))
            .child(
                div()
                    .text_color(style.fg)
                    .child(sanitize_ui_text(&card.title)),
            )
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .text_color(style.muted)
                    .child(sanitize_ui_text(&card.body)),
            );
        if let Some(foot) = &card.foot {
            cell = cell.child(div().text_color(style.muted).child(sanitize_ui_text(foot)));
        }
        grid = grid.child(cell);
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .text_color(style.fg)
                .child(sanitize_ui_text(model.label())),
        )
        .child(grid)
}

/// Renders a [`BentoGridModel`] element.
pub fn render_bento_grid(
    id: &'static str,
    model: &BentoGridModel,
    style: &ControlStyle,
) -> AnyElement {
    render_bento_grid_div(id, model, style).into_any_element()
}

/// Renders a three-mode [`ComparisonMatrixModel`] with optional evidence readout.
pub fn render_comparison_matrix_div(
    id: impl Into<String>,
    model: &ComparisonMatrixModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("comparison-matrix", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let mode_tag = match model.mode() {
        ComparisonMode::Split => "[Split]",
        ComparisonMode::Baseline => "[Baseline]",
        ComparisonMode::Native => "[Native]",
    };

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(3.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(div().text_color(style.muted).child(mode_tag)),
        );

    for row in model.rows().iter().take(MAX_ROWS) {
        let summary = match model.mode() {
            ComparisonMode::Split => format!(
                "{} {} ({}) vs {} ({}) {}",
                sanitize_ui_text(row.tone.tag()),
                sanitize_ui_text(model.baseline_name()),
                sanitize_ui_text(&row.baseline_label),
                sanitize_ui_text(model.native_name()),
                sanitize_ui_text(&row.native_label),
                sanitize_ui_text(&row.delta),
            ),
            ComparisonMode::Baseline => format!(
                "{} {}",
                sanitize_ui_text(row.tone.tag()),
                sanitize_ui_text(&row.baseline_label),
            ),
            ComparisonMode::Native => format!(
                "{} {}",
                sanitize_ui_text(row.tone.tag()),
                sanitize_ui_text(&row.native_label),
            ),
        };
        root = root.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(&row.metric)),
                )
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_color(style.muted)
                        .child(summary),
                ),
        );
    }

    if model.is_evidence_open()
        && let Some(body) = model.evidence_body()
    {
        root = root.child(div().text_color(style.muted).child(sanitize_ui_text(body)));
    }
    root
}

/// Renders a [`ComparisonMatrixModel`] element.
pub fn render_comparison_matrix(
    id: &'static str,
    model: &ComparisonMatrixModel,
    style: &ControlStyle,
) -> AnyElement {
    render_comparison_matrix_div(id, model, style).into_any_element()
}

/// Renders a framed [`IslandCtaCardModel`] with badges and safe action readouts.
pub fn render_island_cta_card_div(
    id: impl Into<String>,
    model: &IslandCtaCardModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("island-cta-card", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let primary_valid = model
        .primary_href()
        .and_then(srx_kit::validate_safe_href)
        .is_some();
    let primary_label = sanitize_ui_text(model.primary_label());

    let mut actions = div().flex().flex_row().flex_wrap().gap(px(6.0)).child(
        div()
            .px(px(6.0))
            .py(px(2.0))
            .rounded(px(3.0))
            .border_1()
            .border_color(if primary_valid && model.active_action() == 0 {
                style.accent
            } else {
                style.border
            })
            .text_color(if primary_valid { style.fg } else { style.muted })
            .child(if primary_valid {
                format!("[{primary_label}]")
            } else {
                format!("[{primary_label}] [BLOCKED]")
            }),
    );

    if let Some(sec) = model.secondary_label() {
        let sec_valid = model
            .secondary_href()
            .and_then(srx_kit::validate_safe_href)
            .is_some();
        let sec_clean = sanitize_ui_text(sec);
        actions = actions.child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if sec_valid && model.active_action() == 1 {
                    style.accent
                } else {
                    style.border
                })
                .text_color(style.muted)
                .child(if sec_valid {
                    format!("[{sec_clean}]")
                } else {
                    format!("[{sec_clean}] [BLOCKED]")
                }),
        );
    }

    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.eyebrow())),
        )
        .child(
            div()
                .text_color(style.fg)
                .child(sanitize_ui_text(model.title())),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.body())),
        );

    if !model.badges().is_empty() {
        let mut badge_row = div().flex().flex_row().flex_wrap().gap(px(4.0));
        for b in model.badges().iter().take(MAX_BADGES) {
            badge_row = badge_row.child(
                div()
                    .px(px(4.0))
                    .py(px(1.0))
                    .rounded(px(3.0))
                    .border_1()
                    .border_color(style.border)
                    .text_color(style.muted)
                    .child(format!(
                        "{} {}",
                        sanitize_ui_text(b.tone.tag()),
                        sanitize_ui_text(&b.label),
                    )),
            );
        }
        root = root.child(badge_row);
    }
    root.child(actions)
}

/// Renders an [`IslandCtaCardModel`] element.
pub fn render_island_cta_card(
    id: &'static str,
    model: &IslandCtaCardModel,
    style: &ControlStyle,
) -> AnyElement {
    render_island_cta_card_div(id, model, style).into_any_element()
}

/// Renders a horizontal [`PipelineFlowDiagramModel`] with stage arrows.
pub fn render_pipeline_flow_diagram_div(
    id: impl Into<String>,
    model: &PipelineFlowDiagramModel,
    style: &ControlStyle,
) -> Div {
    let selector = sanitized_selector("pipeline-flow-diagram", &id.into());
    let ring = model.is_focused() && show_ring(style);
    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(4.0))
        .min_w_0();

    for (idx, stage) in model.stages().iter().take(MAX_STAGES).enumerate() {
        if idx > 0 {
            row = row.child(div().text_color(style.muted).child("->"));
        }
        let active = model.is_focused() && idx == model.active_index();
        row = row.child(
            div()
                .flex()
                .flex_col()
                .p(px(5.0))
                .gap(px(1.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if active { style.accent } else { style.border })
                .child(div().text_color(style.muted).child(format!(
                    "{} {}",
                    sanitize_ui_text(stage.tone.tag()),
                    sanitize_ui_text(&stage.eyebrow),
                )))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(&stage.title)),
                )
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(&stage.subtitle)),
                ),
        );
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .text_xs()
        .child(
            div()
                .text_color(style.fg)
                .child(sanitize_ui_text(model.label())),
        )
        .child(row)
}

/// Renders a [`PipelineFlowDiagramModel`] element.
pub fn render_pipeline_flow_diagram(
    id: &'static str,
    model: &PipelineFlowDiagramModel,
    style: &ControlStyle,
) -> AnyElement {
    render_pipeline_flow_diagram_div(id, model, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{BentoCard, ComparisonRow, CtaBadge, GaugeMetric, GaugeTone, PipelineStage};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch12_clamps_gauges_sanitizes_selectors_and_handles_hostile_models() {
        assert!((clamped_gauge_fill_w(0) - 0.0).abs() < f32::EPSILON);
        assert!((clamped_gauge_fill_w(50) - 48.0).abs() < 0.01);
        assert!((clamped_gauge_fill_w(100) - 96.0).abs() < f32::EPSILON);
        assert!((clamped_gauge_fill_w(250) - 96.0).abs() < f32::EPSILON);

        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let sel = sanitized_selector("bento-grid", dirty);
        assert_eq!(sel, "bento-grid:Redtxt");

        let style = test_style();
        let gauges = RadialGaugeStripModel::new(
            1,
            dirty,
            (0..80)
                .map(|i| GaugeMetric::new(i, dirty, dirty, dirty, 250, GaugeTone::Ok))
                .collect(),
        );
        let grid = BentoGridModel::new(
            2,
            dirty,
            (0..80)
                .map(|i| BentoCard::new(i, 6, dirty, dirty, dirty, GaugeTone::Info))
                .collect(),
        );
        let matrix = ComparisonMatrixModel::new(
            3,
            dirty,
            dirty,
            dirty,
            (0..150)
                .map(|i| ComparisonRow::new(i, dirty, dirty, 50, dirty, 80, dirty, GaugeTone::Ok))
                .collect(),
        );
        let cta = IslandCtaCardModel::new(4, dirty, dirty, dirty, dirty, "javascript:alert(1)")
            .with_secondary(dirty, "https://docs.sharbh.dev")
            .with_badges(
                (0..50)
                    .map(|_| CtaBadge::new(dirty, GaugeTone::Warn))
                    .collect(),
            );
        let flow = PipelineFlowDiagramModel::new(
            5,
            dirty,
            (0..80)
                .map(|i| PipelineStage::new(i, dirty, dirty, dirty, GaugeTone::Accent))
                .collect(),
        );

        let _ = render_radial_gauge_strip_div(dirty, &gauges, &style);
        let _ = render_bento_grid_div(dirty, &grid, &style);
        let _ = render_comparison_matrix_div(dirty, &matrix, &style);
        let _ = render_island_cta_card_div(dirty, &cta, &style);
        let _ = render_pipeline_flow_diagram_div(dirty, &flow, &style);
    }
}
