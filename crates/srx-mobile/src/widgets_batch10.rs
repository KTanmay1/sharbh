//! Serializable companion widget snapshots for M3b Batch 10 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    CollapsibleSectionModel, CommandBarItemKind, CommandBarModel, GaugeZone, MeterGaugeModel,
    TagInputModel, TimelineFeedModel, ToastSeverity,
};

const MAX_COLLAPSIBLE_ROWS: usize = 128;
const MAX_TAGS: usize = 64;
const MAX_COMMAND_ITEMS: usize = 64;
const MAX_TIMELINE_ROWS: usize = 128;

const fn zone_name(zone: GaugeZone) -> &'static str {
    match zone {
        GaugeZone::Optimum => "optimum",
        GaugeZone::Suboptimal => "suboptimal",
        GaugeZone::Critical => "critical",
    }
}

const fn item_kind_name(kind: CommandBarItemKind) -> &'static str {
    match kind {
        CommandBarItemKind::Button => "button",
        CommandBarItemKind::Toggle => "toggle",
        CommandBarItemKind::Separator => "separator",
    }
}

const fn severity_name(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "pass",
        ToastSeverity::Warn => "warn",
        ToastSeverity::Fail => "fail",
        ToastSeverity::Info => "info",
    }
}

/// Serializable expandable disclosure snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCollapsibleSectionView {
    pub id: String,
    pub summary: String,
    pub lines: Vec<String>,
    pub expanded: bool,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileCollapsibleSectionView {
    /// Projects a [`CollapsibleSectionModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &CollapsibleSectionModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let lines = if model.is_expanded() {
            model
                .lines()
                .iter()
                .take(max_rows.min(MAX_COLLAPSIBLE_ROWS))
                .map(|l| sanitize_mobile_text(l))
                .collect()
        } else {
            Vec::new()
        };
        Self {
            id: sanitize_mobile_text(&id.into()),
            summary: sanitize_mobile_text(model.summary()),
            lines,
            expanded: model.is_expanded(),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable read-only meter gauge snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMeterGaugeView {
    pub id: String,
    pub label: String,
    pub unit: String,
    pub min: i64,
    pub max: i64,
    pub value: i64,
    pub ratio_bps: u16,
    pub zone: String,
    pub zone_tag: String,
    pub read_only: bool,
}

impl MobileMeterGaugeView {
    /// Projects a [`MeterGaugeModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &MeterGaugeModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let zone = model.zone();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            unit: sanitize_mobile_text(model.unit()),
            min: model.min(),
            max: model.max(),
            value: model.value(),
            ratio_bps: model.ratio_bps(),
            zone: zone_name(zone).to_owned(),
            zone_tag: sanitize_mobile_text(zone.tag()),
            read_only: form.is_read_only(),
        }
    }
}

/// Serializable tag input snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTagInputView {
    pub id: String,
    pub label: String,
    pub tags: Vec<String>,
    pub draft: String,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileTagInputView {
    /// Projects a [`TagInputModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TagInputModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            tags: model
                .tags()
                .iter()
                .take(MAX_TAGS)
                .map(|t| sanitize_mobile_text(t))
                .collect(),
            draft: sanitize_mobile_text(model.draft()),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One toolbar item inside [`MobileCommandBarView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCommandBarItemView {
    pub id: u64,
    pub kind: String,
    pub label: String,
    pub shortcut: String,
    pub pressed: bool,
    pub disabled: bool,
    pub chip_text: String,
}

/// Serializable command bar snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCommandBarView {
    pub id: String,
    pub label: String,
    pub items: Vec<MobileCommandBarItemView>,
    pub active_index: usize,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileCommandBarView {
    /// Projects a [`CommandBarModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &CommandBarModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let items = model
            .items()
            .iter()
            .take(MAX_COMMAND_ITEMS)
            .map(|item| MobileCommandBarItemView {
                id: item.id,
                kind: item_kind_name(item.kind).to_owned(),
                label: sanitize_mobile_text(&item.label),
                shortcut: sanitize_mobile_text(&item.shortcut),
                pressed: item.pressed,
                disabled: item.disabled || form.is_read_only(),
                chip_text: sanitize_mobile_text(&item.format_chip()),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            items,
            active_index: model.active_index(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One chronological event inside [`MobileTimelineFeedView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTimelineEventView {
    pub id: u64,
    pub severity: String,
    pub timestamp: String,
    pub actor: String,
    pub summary: String,
    pub row_text: String,
}

/// Serializable bounded timeline feed snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTimelineFeedView {
    pub id: String,
    pub label: String,
    pub total_events: usize,
    pub events: Vec<MobileTimelineEventView>,
    pub read_only: bool,
}

impl MobileTimelineFeedView {
    /// Projects a [`TimelineFeedModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TimelineFeedModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let events = model
            .visible_events(max_rows.min(MAX_TIMELINE_ROWS))
            .into_iter()
            .map(|ev| MobileTimelineEventView {
                id: ev.id,
                severity: severity_name(ev.severity).to_owned(),
                timestamp: sanitize_mobile_text(&ev.timestamp),
                actor: sanitize_mobile_text(&ev.actor),
                summary: sanitize_mobile_text(&ev.summary),
                row_text: sanitize_mobile_text(&ev.format_row()),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            total_events: model.events().len(),
            events,
            read_only: form.is_read_only(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{CommandBarItem, TimelineEvent};

    #[test]
    fn batch10_snapshots_serialize_respect_collapse_and_enforce_targets() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let mut section = CollapsibleSectionModel::new(
            1,
            "Details",
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            false,
        );
        let s_closed = MobileCollapsibleSectionView::from_model("s", &section, 2, phone);
        assert!(s_closed.lines.is_empty());
        assert_eq!(s_closed.min_target_pt, 44);
        section.set_expanded(true);
        let s_open = MobileCollapsibleSectionView::from_model("s", &section, 2, tv);
        assert_eq!(s_open.lines.len(), 2);
        assert!(s_open.disabled);
        assert_eq!(s_open.min_target_pt, 64);

        let meter = MeterGaugeModel::new(2, "Budget", 0, 100, 75)
            .with_unit("%")
            .with_thresholds(50, 85, 0);
        let m_view = MobileMeterGaugeView::from_model("m", &meter, tv);
        assert_eq!(m_view.ratio_bps, 7_500);
        assert_eq!(m_view.zone, "suboptimal");
        assert!(m_view.read_only);

        let mut tags = TagInputModel::new(3, "Tags", vec!["alpha".to_owned()]);
        tags.set_draft("beta");
        let t_view = MobileTagInputView::from_model("t", &tags, tv);
        assert!(t_view.disabled);
        assert_eq!(t_view.draft, "beta");

        let bar = CommandBarModel::new(
            4,
            "Toolbar",
            vec![
                CommandBarItem::button(1, "Open"),
                CommandBarItem::toggle(2, "Pin", true),
            ],
        );
        let b_view = MobileCommandBarView::from_model("b", &bar, phone);
        assert_eq!(b_view.items.len(), 2);
        assert!(b_view.items[1].pressed);

        let feed = TimelineFeedModel::new(
            5,
            "Events",
            vec![
                TimelineEvent::new(1, ToastSeverity::Pass, "10:00", "sys", "ok"),
                TimelineEvent::new(2, ToastSeverity::Info, "10:01", "sys", "sync"),
            ],
        );
        let f_view = MobileTimelineFeedView::from_model("f", &feed, 1, phone);
        assert_eq!(f_view.total_events, 2);
        assert_eq!(f_view.events.len(), 1);

        for res in [
            serde_json::to_string(&s_open),
            serde_json::to_string(&m_view),
            serde_json::to_string(&t_view),
            serde_json::to_string(&b_view),
            serde_json::to_string(&f_view),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }

    #[test]
    fn batch10_mobile_snapshots_strip_ansi_bidi_and_cap_items() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}Clean";
        assert_eq!(sanitize_mobile_text(hostile), "Clean");

        let section = CollapsibleSectionModel::new(
            10,
            hostile,
            (0..150).map(|_| hostile.to_owned()).collect(),
            true,
        );
        let s_view = MobileCollapsibleSectionView::from_model(hostile, &section, 500, phone);
        assert_eq!(s_view.id, "Clean");
        assert_eq!(s_view.summary, "Clean");
        assert!(s_view.lines.len() <= MAX_COLLAPSIBLE_ROWS);
        assert_eq!(s_view.lines[0], "Clean");

        let meter = MeterGaugeModel::new(11, hostile, 0, 100, 40).with_unit(hostile);
        let m_view = MobileMeterGaugeView::from_model(hostile, &meter, phone);
        assert_eq!(m_view.id, "Clean");
        assert_eq!(m_view.label, "Clean");
        assert_eq!(m_view.unit, "Clean");

        let mut tags =
            TagInputModel::new(12, hostile, (0..80).map(|_| hostile.to_owned()).collect());
        tags.set_draft(hostile);
        let t_view = MobileTagInputView::from_model(hostile, &tags, phone);
        assert_eq!(t_view.id, "Clean");
        assert_eq!(t_view.draft, "Clean");
        assert!(t_view.tags.len() <= MAX_TAGS);
        assert_eq!(t_view.tags[0], "Clean");

        let bar = CommandBarModel::new(
            13,
            hostile,
            (0..80)
                .map(|i| CommandBarItem::button(i + 1, hostile).with_shortcut(hostile))
                .collect(),
        );
        let b_view = MobileCommandBarView::from_model(hostile, &bar, phone);
        assert_eq!(b_view.id, "Clean");
        assert!(b_view.items.len() <= MAX_COMMAND_ITEMS);
        assert_eq!(b_view.items[0].label, "Clean");
        assert_eq!(b_view.items[0].shortcut, "Clean");
        assert!(!b_view.items[0].chip_text.contains('\u{202E}'));

        let feed = TimelineFeedModel::new(
            14,
            hostile,
            (0..180u64)
                .map(|i| TimelineEvent::new(i + 1, ToastSeverity::Info, hostile, hostile, hostile))
                .collect(),
        );
        let f_view = MobileTimelineFeedView::from_model(hostile, &feed, 500, phone);
        assert_eq!(f_view.id, "Clean");
        assert_eq!(f_view.events.len(), MAX_TIMELINE_ROWS);
        assert_eq!(f_view.events[0].actor, "Clean");
        assert!(!f_view.events[0].row_text.contains('\x1b'));
    }
}
