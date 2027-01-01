//! Serializable companion widget snapshots for M3b Batch 12 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    BentoGridModel, ComparisonMatrixModel, ComparisonMode, GaugeTone, IslandCtaCardModel,
    PipelineFlowDiagramModel, RadialGaugeStripModel,
};

const MAX_GAUGES: usize = 64;
const MAX_CARDS: usize = 64;
const MAX_ROWS: usize = 128;
const MAX_BADGES: usize = 32;
const MAX_STAGES: usize = 64;

const fn tone_name(tone: GaugeTone) -> &'static str {
    match tone {
        GaugeTone::Ok => "ok",
        GaugeTone::Info => "info",
        GaugeTone::Warn => "warn",
        GaugeTone::Danger => "danger",
        GaugeTone::Accent => "accent",
    }
}

const fn mode_name(mode: ComparisonMode) -> &'static str {
    match mode {
        ComparisonMode::Split => "split",
        ComparisonMode::Baseline => "baseline",
        ComparisonMode::Native => "native",
    }
}

/// One metric inside [`MobileRadialGaugeStripView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileGaugeMetricView {
    pub id: u64,
    pub value: String,
    pub label: String,
    pub status: String,
    pub pct: u8,
    pub tone: String,
    pub tone_tag: String,
}

/// Serializable radial gauge strip snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileRadialGaugeStripView {
    pub id: String,
    pub label: String,
    pub metrics: Vec<MobileGaugeMetricView>,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileRadialGaugeStripView {
    /// Projects a [`RadialGaugeStripModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &RadialGaugeStripModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let metrics = model
            .metrics()
            .iter()
            .take(MAX_GAUGES)
            .map(|m| MobileGaugeMetricView {
                id: m.id,
                value: sanitize_mobile_text(&m.value),
                label: sanitize_mobile_text(&m.label),
                status: sanitize_mobile_text(&m.status),
                pct: m.pct.min(100),
                tone: tone_name(m.tone).to_owned(),
                tone_tag: m.tone.tag().to_owned(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            metrics,
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One spotlight card inside [`MobileBentoGridView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileBentoCardView {
    pub id: u64,
    pub span: u8,
    pub eyebrow: String,
    pub title: String,
    pub body: String,
    pub foot: Option<String>,
    pub href: Option<String>,
    pub tone: String,
    pub tone_tag: String,
    pub active: bool,
}

/// Serializable bento card grid snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileBentoGridView {
    pub id: String,
    pub label: String,
    pub cards: Vec<MobileBentoCardView>,
    pub active_index: usize,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileBentoGridView {
    /// Projects a [`BentoGridModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &BentoGridModel,
        max_cards: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let cards = model
            .cards()
            .iter()
            .take(max_cards.clamp(1, MAX_CARDS))
            .enumerate()
            .map(|(idx, c)| MobileBentoCardView {
                id: c.id,
                span: c.span.clamp(1, 12),
                eyebrow: sanitize_mobile_text(&c.eyebrow),
                title: sanitize_mobile_text(&c.title),
                body: sanitize_mobile_text(&c.body),
                foot: c.foot.as_deref().map(sanitize_mobile_text),
                href: c.href.as_deref().and_then(srx_kit::validate_safe_href),
                tone: tone_name(c.tone).to_owned(),
                tone_tag: c.tone.tag().to_owned(),
                active: idx == model.active_index(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            cards,
            active_index: model.active_index(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One metric row inside [`MobileComparisonMatrixView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileComparisonRowView {
    pub id: u64,
    pub metric: String,
    pub baseline_label: String,
    pub baseline_pct: u8,
    pub native_label: String,
    pub native_pct: u8,
    pub delta: String,
    pub tone: String,
    pub tone_tag: String,
}

/// Serializable comparison matrix snapshot (hides `evidence_body` when closed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileComparisonMatrixView {
    pub id: String,
    pub label: String,
    pub baseline_name: String,
    pub native_name: String,
    pub mode: String,
    pub rows: Vec<MobileComparisonRowView>,
    pub evidence_summary: Option<String>,
    pub evidence_body: Option<String>,
    pub evidence_open: bool,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileComparisonMatrixView {
    /// Projects a [`ComparisonMatrixModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &ComparisonMatrixModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let rows = model
            .rows()
            .iter()
            .take(max_rows.clamp(1, MAX_ROWS))
            .map(|r| MobileComparisonRowView {
                id: r.id,
                metric: sanitize_mobile_text(&r.metric),
                baseline_label: sanitize_mobile_text(&r.baseline_label),
                baseline_pct: r.baseline_pct.min(100),
                native_label: sanitize_mobile_text(&r.native_label),
                native_pct: r.native_pct.min(100),
                delta: sanitize_mobile_text(&r.delta),
                tone: tone_name(r.tone).to_owned(),
                tone_tag: r.tone.tag().to_owned(),
            })
            .collect();
        let evidence_open = model.is_evidence_open();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            baseline_name: sanitize_mobile_text(model.baseline_name()),
            native_name: sanitize_mobile_text(model.native_name()),
            mode: mode_name(model.mode()).to_owned(),
            rows,
            evidence_summary: model.evidence_summary().map(sanitize_mobile_text),
            evidence_body: if evidence_open {
                model.evidence_body().map(sanitize_mobile_text)
            } else {
                None
            },
            evidence_open,
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One badge inside [`MobileIslandCtaCardView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCtaBadgeView {
    pub label: String,
    pub tone: String,
    pub tone_tag: String,
}

/// Serializable island CTA card snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileIslandCtaCardView {
    pub id: String,
    pub eyebrow: String,
    pub title: String,
    pub body: String,
    pub primary_label: String,
    pub primary_href: Option<String>,
    pub secondary_label: Option<String>,
    pub secondary_href: Option<String>,
    pub badges: Vec<MobileCtaBadgeView>,
    pub active_action: usize,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileIslandCtaCardView {
    /// Projects an [`IslandCtaCardModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &IslandCtaCardModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let badges = model
            .badges()
            .iter()
            .take(MAX_BADGES)
            .map(|b| MobileCtaBadgeView {
                label: sanitize_mobile_text(&b.label),
                tone: tone_name(b.tone).to_owned(),
                tone_tag: b.tone.tag().to_owned(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            eyebrow: sanitize_mobile_text(model.eyebrow()),
            title: sanitize_mobile_text(model.title()),
            body: sanitize_mobile_text(model.body()),
            primary_label: sanitize_mobile_text(model.primary_label()),
            primary_href: model.primary_href().and_then(srx_kit::validate_safe_href),
            secondary_label: model.secondary_label().map(sanitize_mobile_text),
            secondary_href: model.secondary_href().and_then(srx_kit::validate_safe_href),
            badges,
            active_action: model.active_action(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One stage inside [`MobilePipelineFlowDiagramView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePipelineStageView {
    pub id: u64,
    pub eyebrow: String,
    pub title: String,
    pub subtitle: String,
    pub tone: String,
    pub tone_tag: String,
    pub active: bool,
}

/// Serializable pipeline flow diagram snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePipelineFlowDiagramView {
    pub id: String,
    pub label: String,
    pub stages: Vec<MobilePipelineStageView>,
    pub active_index: usize,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobilePipelineFlowDiagramView {
    /// Projects a [`PipelineFlowDiagramModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &PipelineFlowDiagramModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let stages = model
            .stages()
            .iter()
            .take(MAX_STAGES)
            .enumerate()
            .map(|(idx, s)| MobilePipelineStageView {
                id: s.id,
                eyebrow: sanitize_mobile_text(&s.eyebrow),
                title: sanitize_mobile_text(&s.title),
                subtitle: sanitize_mobile_text(&s.subtitle),
                tone: tone_name(s.tone).to_owned(),
                tone_tag: s.tone.tag().to_owned(),
                active: idx == model.active_index(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            stages,
            active_index: model.active_index(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{BentoCard, ComparisonRow, CtaBadge, GaugeMetric, PipelineStage};

    #[test]
    fn batch12_snapshots_enforce_evidence_privacy_href_validation_and_targets() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let strip = RadialGaugeStripModel::new(
            1,
            "Gauges",
            vec![GaugeMetric::new(
                1,
                "4 ms",
                "Frame",
                "OK",
                50,
                GaugeTone::Ok,
            )],
        );
        let strip_view = MobileRadialGaugeStripView::from_model("g", &strip, tv);
        assert!(strip_view.read_only);
        assert_eq!(strip_view.min_target_pt, 64);

        let grid = BentoGridModel::new(
            2,
            "Bento",
            vec![
                BentoCard::new(1, 6, "Core", "Safe", "Body", GaugeTone::Accent)
                    .with_href("javascript:alert(1)"),
            ],
        );
        let grid_view = MobileBentoGridView::from_model("b", &grid, 2, phone);
        assert!(grid_view.cards[0].href.is_none());
        assert_eq!(grid_view.min_target_pt, 44);
        assert!(!grid_view.read_only);

        let mut matrix = ComparisonMatrixModel::new(
            3,
            "Compare",
            "Old",
            "New",
            vec![ComparisonRow::new(
                1,
                "Size",
                "10",
                80,
                "2",
                20,
                "-80%",
                GaugeTone::Ok,
            )],
        )
        .with_evidence("Summary", "SECRET-EVIDENCE");
        let closed_view = MobileComparisonMatrixView::from_model("m", &matrix, 2, phone);
        assert!(closed_view.evidence_body.is_none());
        matrix.toggle_evidence();
        let open_view = MobileComparisonMatrixView::from_model("m", &matrix, 2, tv);
        assert_eq!(open_view.evidence_body.as_deref(), Some("SECRET-EVIDENCE"));

        let cta = IslandCtaCardModel::new(4, "E", "T", "B", "P", "https://docs.sharbh.dev")
            .with_secondary("Bad", "javascript:alert(1)")
            .with_badges(vec![CtaBadge::new("Apache-2.0", GaugeTone::Ok)]);
        let cta_view = MobileIslandCtaCardView::from_model("c", &cta, phone);
        let cta_json = serde_json::to_string(&cta_view).unwrap_or_default();
        assert!(cta_json.contains("\"secondary_href\":null"));
        let roundtrip: MobileIslandCtaCardView =
            serde_json::from_str(&cta_json).unwrap_or_else(|e| panic!("roundtrip failed: {e}"));
        assert_eq!(roundtrip, cta_view);

        let pipe = PipelineFlowDiagramModel::new(
            5,
            "Pipe",
            vec![PipelineStage::new(1, "01", "Plan", "DAG", GaugeTone::Info)],
        );
        let pipe_view = MobilePipelineFlowDiagramView::from_model("p", &pipe, tv);
        assert!(pipe_view.stages[0].active);
        assert!(pipe_view.read_only);
    }

    #[test]
    fn batch12_snapshots_strip_controls_bidi_validate_hrefs_and_cap_items() {
        let phone = MobileSurfaceForm::Phone;
        let hostile_id = "id\x1b[31m-\u{202E}\u{200B}\u{E0041}\nok";

        let metrics = (0..100)
            .map(|i| GaugeMetric::new(i, "v", "l", "s", 200, GaugeTone::Ok))
            .collect();
        let strip = RadialGaugeStripModel::new(1, "G", metrics);
        let strip_view = MobileRadialGaugeStripView::from_model(hostile_id, &strip, phone);
        assert_eq!(strip_view.id, "id-ok");
        assert!(strip_view.metrics.len() <= MAX_GAUGES);
        assert!(strip_view.metrics.iter().all(|m| m.pct <= 100));

        let cards = (0..100)
            .map(|i| {
                BentoCard::new(i, 99, "e", "t", "b", GaugeTone::Info).with_href("data:text/html,x")
            })
            .collect();
        let grid = BentoGridModel::new(2, "B", cards);
        let grid_zero = MobileBentoGridView::from_model(hostile_id, &grid, 0, phone);
        assert_eq!(grid_zero.id, "id-ok");
        assert_eq!(grid_zero.cards.len(), 1);
        assert!(grid_zero.cards[0].span >= 1 && grid_zero.cards[0].span <= 12);
        assert!(grid_zero.cards[0].href.is_none());
        let grid_huge = MobileBentoGridView::from_model(hostile_id, &grid, 10_000, phone);
        assert!(grid_huge.cards.len() <= MAX_CARDS);

        let rows = (0..200)
            .map(|i| ComparisonRow::new(i, "m", "b", 150, "n", 150, "d", GaugeTone::Ok))
            .collect();
        let matrix = ComparisonMatrixModel::new(3, "C", "Old", "New", rows);
        let matrix_zero = MobileComparisonMatrixView::from_model(hostile_id, &matrix, 0, phone);
        assert_eq!(matrix_zero.id, "id-ok");
        assert_eq!(matrix_zero.rows.len(), 1);
        assert!(matrix_zero.rows[0].baseline_pct <= 100);
        let matrix_huge =
            MobileComparisonMatrixView::from_model(hostile_id, &matrix, 10_000, phone);
        assert!(matrix_huge.rows.len() <= MAX_ROWS);

        let badges = (0..64)
            .map(|i| CtaBadge::new(format!("b{i}"), GaugeTone::Info))
            .collect();
        let cta = IslandCtaCardModel::new(4, "E", "T", "B", "P", "javascript:alert(1)")
            .with_secondary("S", "data:text/plain,x")
            .with_badges(badges);
        let cta_view = MobileIslandCtaCardView::from_model(hostile_id, &cta, phone);
        assert_eq!(cta_view.id, "id-ok");
        assert!(cta_view.primary_href.is_none());
        assert!(cta_view.secondary_href.is_none());
        assert!(cta_view.badges.len() <= MAX_BADGES);

        let stages = (0..100)
            .map(|i| PipelineStage::new(i, "e", "t", "s", GaugeTone::Ok))
            .collect();
        let pipe = PipelineFlowDiagramModel::new(5, "P", stages);
        let pipe_view = MobilePipelineFlowDiagramView::from_model(hostile_id, &pipe, phone);
        assert_eq!(pipe_view.id, "id-ok");
        assert!(pipe_view.stages.len() <= MAX_STAGES);
    }
}
