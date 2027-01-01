//! Serializable companion widget snapshots for M3b Batch 8 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    HotkeyRecorderModel, MetricBarChartModel, NotificationCenterModel, RatingControlModel,
    TimeInputModel, ToastSeverity,
};

const MAX_CHART_BARS: usize = 64;
const MAX_NOTIFICATION_ROWS: usize = 128;

const fn severity_name(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "pass",
        ToastSeverity::Warn => "warn",
        ToastSeverity::Fail => "fail",
        ToastSeverity::Info => "info",
    }
}

/// Serializable hotkey recorder snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileHotkeyRecorderView {
    pub id: String,
    pub label: String,
    pub display_chord: String,
    pub recording: bool,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileHotkeyRecorderView {
    /// Projects a [`HotkeyRecorderModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &HotkeyRecorderModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            display_chord: sanitize_mobile_text(&model.display_chord()),
            recording: model.is_recording() && !form.is_read_only(),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable star rating snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileRatingControlView {
    pub id: String,
    pub label: String,
    pub value: u8,
    pub max_stars: u8,
    pub formatted_stars: String,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileRatingControlView {
    /// Projects a [`RatingControlModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &RatingControlModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            value: model.value(),
            max_stars: model.max_stars(),
            formatted_stars: sanitize_mobile_text(&model.format_stars()),
            disabled: model.is_disabled(),
            read_only: model.is_read_only() || form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable time input snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTimeInputView {
    pub id: String,
    pub label: String,
    pub display: String,
    pub active_segment: String,
    pub total_seconds: u32,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileTimeInputView {
    /// Projects a [`TimeInputModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TimeInputModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            display: sanitize_mobile_text(&model.format_display()),
            active_segment: sanitize_mobile_text(model.active_segment().tag()),
            total_seconds: model.value().total_seconds(),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One bar entry inside [`MobileMetricBarChartView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileChartBarView {
    pub id: u64,
    pub label: String,
    pub value: u64,
    pub ratio_bps: u16,
    pub severity: String,
}

/// Serializable horizontal metric bar chart snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMetricBarChartView {
    pub id: String,
    pub label: String,
    pub unit: String,
    pub max_value: u64,
    pub bars: Vec<MobileChartBarView>,
    pub read_only: bool,
}

impl MobileMetricBarChartView {
    /// Projects a [`MetricBarChartModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &MetricBarChartModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let bars = model
            .bars()
            .iter()
            .take(MAX_CHART_BARS)
            .map(|bar| MobileChartBarView {
                id: bar.id,
                label: sanitize_mobile_text(&bar.label),
                value: bar.value,
                ratio_bps: model.bar_ratio_bps(bar.value),
                severity: severity_name(bar.severity).to_owned(),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            unit: sanitize_mobile_text(model.unit()),
            max_value: model.effective_max_value(),
            bars,
            read_only: form.is_read_only(),
        }
    }
}

/// One notification row inside [`MobileNotificationCenterView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileNotificationEntryView {
    pub id: u64,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub read: bool,
    pub row_text: String,
}

/// Serializable notification center snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileNotificationCenterView {
    pub id: String,
    pub label: String,
    pub unread_count: usize,
    pub unread_only: bool,
    pub entries: Vec<MobileNotificationEntryView>,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileNotificationCenterView {
    /// Projects a [`NotificationCenterModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &NotificationCenterModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let entries = model
            .visible_entries(max_rows.min(MAX_NOTIFICATION_ROWS))
            .into_iter()
            .map(|entry| MobileNotificationEntryView {
                id: entry.id,
                severity: severity_name(entry.severity).to_owned(),
                title: sanitize_mobile_text(&entry.title),
                body: sanitize_mobile_text(&entry.body),
                read: entry.read,
                row_text: sanitize_mobile_text(&entry.format_row()),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            unread_count: model.unread_count(),
            unread_only: model.unread_only(),
            entries,
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{ChartBar, KeyBinding, NotificationEntry, TimeValue};

    #[test]
    fn batch8_snapshots_serialize_and_enforce_targets_and_unread_filter() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let hotkey = HotkeyRecorderModel::new(
            1,
            "Palette",
            Some(KeyBinding::new(true, false, false, false, "P")),
        );
        let hk_phone = MobileHotkeyRecorderView::from_model("hk", &hotkey, phone);
        let hk_tv = MobileHotkeyRecorderView::from_model("hk", &hotkey, tv);
        assert_eq!(hk_phone.min_target_pt, 44);
        assert!(hk_tv.disabled);
        assert_eq!(hk_tv.min_target_pt, 64);

        let rating = RatingControlModel::new(2, "Quality", 5, 4);
        let r_phone = MobileRatingControlView::from_model("r", &rating, phone);
        let r_tv = MobileRatingControlView::from_model("r", &rating, tv);
        assert!(!r_phone.read_only);
        assert!(r_tv.read_only);

        let time = TimeInputModel::new(3, "Schedule", TimeValue::new(9, 15, 0));
        let t_view = MobileTimeInputView::from_model("t", &time, phone);
        assert_eq!(t_view.display, "09:15:00");

        let chart = MetricBarChartModel::new(
            4,
            "Usage",
            vec![ChartBar::new(1, "Spent", 50, ToastSeverity::Warn)],
        )
        .with_max_value(100);
        let c_view = MobileMetricBarChartView::from_model("c", &chart, tv);
        assert_eq!(c_view.bars[0].ratio_bps, 5_000);
        assert!(c_view.read_only);

        let mut inbox = NotificationCenterModel::new(5, "Alerts");
        inbox
            .push(NotificationEntry::new(1, ToastSeverity::Info, "Old", "Done", 1).with_read(true));
        inbox.push(NotificationEntry::new(
            2,
            ToastSeverity::Fail,
            "New",
            "Fail",
            2,
        ));
        assert_eq!(
            MobileNotificationCenterView::from_model("n", &inbox, 4, phone)
                .entries
                .len(),
            2
        );
        inbox.set_unread_only(true);
        let n_view = MobileNotificationCenterView::from_model("n", &inbox, 4, phone);
        assert_eq!(n_view.entries.len(), 1);
        assert_eq!(n_view.unread_count, 1);

        for res in [
            serde_json::to_string(&hk_phone),
            serde_json::to_string(&r_phone),
            serde_json::to_string(&t_view),
            serde_json::to_string(&c_view),
            serde_json::to_string(&n_view),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }

    #[test]
    fn batch8_mobile_snapshots_strip_ansi_bidi_and_cap_rows() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}Clean";
        assert_eq!(sanitize_mobile_text(hostile), "Clean");

        let hk = HotkeyRecorderModel::new(10, hostile, None);
        assert_eq!(
            MobileHotkeyRecorderView::from_model(hostile, &hk, phone).id,
            "Clean"
        );
        let rating = RatingControlModel::new(11, hostile, 5, 3);
        assert_eq!(
            MobileRatingControlView::from_model(hostile, &rating, phone).label,
            "Clean"
        );
        let time = TimeInputModel::new(12, hostile, TimeValue::new(7, 30, 0));
        assert_eq!(
            MobileTimeInputView::from_model(hostile, &time, phone).label,
            "Clean"
        );
        let chart = MetricBarChartModel::new(
            13,
            hostile,
            (0..80u64)
                .map(|i| ChartBar::new(i + 1, hostile, i + 1, ToastSeverity::Info))
                .collect(),
        )
        .with_unit(hostile);
        let c_view = MobileMetricBarChartView::from_model(hostile, &chart, phone);
        assert_eq!(c_view.id, "Clean");
        assert!(c_view.bars.len() <= MAX_CHART_BARS);
        assert_eq!(c_view.bars[0].label, "Clean");

        let mut inbox = NotificationCenterModel::new(14, hostile);
        for i in 0..160u64 {
            inbox.push(NotificationEntry::new(
                i + 1,
                ToastSeverity::Warn,
                hostile,
                hostile,
                i,
            ));
        }
        let n_view = MobileNotificationCenterView::from_model(hostile, &inbox, 500, phone);
        assert_eq!(n_view.id, "Clean");
        assert!(n_view.entries.len() <= MAX_NOTIFICATION_ROWS);
        assert_eq!(n_view.entries[0].title, "Clean");
    }
}
