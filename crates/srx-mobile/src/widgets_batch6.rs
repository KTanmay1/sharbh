//! Serializable companion widget snapshots for M3b Batch 6 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    EmptyStateCardModel, SearchFilterBarModel, SplitDividerModel, SplitTabOrientation,
    StepperWizardModel, TabPanelContainerModel, ToastSeverity, WizardOrientation,
};

const MAX_TAB_PAGES: usize = 16;
const MAX_TAB_ROWS: usize = 128;
const MAX_WIZARD_STEPS: usize = 16;

const fn severity_name(severity: ToastSeverity) -> &'static str {
    match severity {
        ToastSeverity::Pass => "pass",
        ToastSeverity::Warn => "warn",
        ToastSeverity::Fail => "fail",
        ToastSeverity::Info => "info",
    }
}

/// Serializable split divider snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSplitDividerView {
    pub id: String,
    pub label: String,
    pub orientation: String,
    pub ratio_bp: u16,
    pub gap_px: u32,
    pub step_bp: u16,
    pub dragging: bool,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileSplitDividerView {
    /// Projects a [`SplitDividerModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &SplitDividerModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let orientation = match model.orientation() {
            SplitTabOrientation::Row => "row",
            SplitTabOrientation::Column => "column",
        };
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            orientation: orientation.to_owned(),
            ratio_bp: model.effective_ratio_bp(),
            gap_px: model.gap_px(),
            step_bp: model.step_bp(),
            dragging: model.is_dragging(),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable search/filter bar snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSearchFilterBarView {
    pub id: String,
    pub label: String,
    pub placeholder: String,
    pub query: String,
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub match_index: u32,
    pub match_count: u32,
    pub visible: bool,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileSearchFilterBarView {
    /// Projects a [`SearchFilterBarModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &SearchFilterBarModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            placeholder: sanitize_mobile_text(model.placeholder()),
            query: sanitize_mobile_text(model.query()),
            case_sensitive: model.case_sensitive(),
            whole_word: model.whole_word(),
            match_index: model.match_index(),
            match_count: model.match_count(),
            visible: !model.is_dismissed(),
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable empty-state card snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileEmptyStateCardView {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub action_label: Option<String>,
    pub action_disabled: bool,
    pub can_activate: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileEmptyStateCardView {
    /// Projects an [`EmptyStateCardModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &EmptyStateCardModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            severity: severity_name(model.severity()).to_owned(),
            title: sanitize_mobile_text(model.title()),
            body: sanitize_mobile_text(model.body()),
            action_label: model.action_label().map(sanitize_mobile_text),
            action_disabled: model.is_action_disabled() || form.is_read_only(),
            can_activate: model.can_activate() && !form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One tab header inside [`MobileTabPanelContainerView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTabPanelPageView {
    pub id: u64,
    pub label: String,
    pub marker: String,
    pub selected: bool,
    pub disabled: bool,
    pub min_target_pt: u16,
}

/// Serializable tab panel container snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTabPanelContainerView {
    pub id: String,
    pub label: String,
    pub active_index: usize,
    pub pages: Vec<MobileTabPanelPageView>,
    pub visible_lines: Vec<String>,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileTabPanelContainerView {
    /// Projects a [`TabPanelContainerModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TabPanelContainerModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let min_target_pt = form.min_target_pt();
        let active = model.active_index();
        let pages = model
            .pages()
            .iter()
            .take(MAX_TAB_PAGES)
            .enumerate()
            .map(|(idx, page)| {
                let is_sel = idx == active;
                MobileTabPanelPageView {
                    id: page.tab.id,
                    label: sanitize_mobile_text(&page.tab.label),
                    marker: sanitize_mobile_text(&page.format_marker(is_sel)),
                    selected: is_sel,
                    disabled: page.tab.disabled,
                    min_target_pt,
                }
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            active_index: active,
            pages,
            visible_lines: model
                .visible_lines(max_rows.min(MAX_TAB_ROWS))
                .iter()
                .map(|line| sanitize_mobile_text(line))
                .collect(),
            read_only: form.is_read_only(),
            min_target_pt,
        }
    }
}

/// One step inside [`MobileStepperWizardView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileWizardStepView {
    pub id: u64,
    pub label: String,
    pub detail: String,
    pub marker: String,
    pub row_text: String,
    pub active: bool,
    pub disabled: bool,
}

/// Serializable stepper wizard snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileStepperWizardView {
    pub id: String,
    pub label: String,
    pub horizontal: bool,
    pub active_index: usize,
    pub steps: Vec<MobileWizardStepView>,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileStepperWizardView {
    /// Projects a [`StepperWizardModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &StepperWizardModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let active = model.active_index();
        let steps = model
            .steps()
            .iter()
            .take(MAX_WIZARD_STEPS)
            .enumerate()
            .map(|(idx, step)| MobileWizardStepView {
                id: step.id,
                label: sanitize_mobile_text(&step.label),
                detail: sanitize_mobile_text(&step.detail),
                marker: sanitize_mobile_text(step.status.marker()),
                row_text: sanitize_mobile_text(&step.format_row()),
                active: idx == active,
                disabled: step.disabled,
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            horizontal: model.orientation() == WizardOrientation::Horizontal,
            active_index: active,
            steps,
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{TabPanelPage, WizardStep, WizardStepStatus};

    #[test]
    fn batch6_snapshots_serialize_and_enforce_targets_and_dismissal() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let divider = SplitDividerModel::new(1, "Split", SplitTabOrientation::Row, 5_000, 4);
        let phone_div = MobileSplitDividerView::from_model("split", &divider, phone);
        let tv_div = MobileSplitDividerView::from_model("split", &divider, tv);
        assert_eq!(phone_div.min_target_pt, 44);
        assert!(!phone_div.read_only);
        assert_eq!(tv_div.min_target_pt, 64);
        assert!(tv_div.disabled);

        let mut search = SearchFilterBarModel::new(2, "Find", "Query")
            .with_query("abc")
            .with_matches(1, 2);
        let visible_search = MobileSearchFilterBarView::from_model("find", &search, phone);
        assert!(visible_search.visible);
        assert!(search.handle_escape());
        assert!(search.handle_escape());
        let hidden_search = MobileSearchFilterBarView::from_model("find", &search, phone);
        assert!(!hidden_search.visible);

        let empty =
            EmptyStateCardModel::new(3, ToastSeverity::Info, "None", "Empty.").with_action("Reset");
        let phone_empty = MobileEmptyStateCardView::from_model("empty", &empty, phone);
        let tv_empty = MobileEmptyStateCardView::from_model("empty", &empty, tv);
        assert!(phone_empty.can_activate);
        assert!(!tv_empty.can_activate);
        assert!(tv_empty.action_disabled);

        let panel = TabPanelContainerModel::new(
            4,
            "Panels",
            vec![TabPanelPage::new(1, "Main", vec!["row1".to_owned()])],
        );
        let panel_view = MobileTabPanelContainerView::from_model("panels", &panel, 4, phone);
        assert_eq!(panel_view.visible_lines, vec!["row1"]);

        let wizard = StepperWizardModel::new(
            5,
            "Steps",
            vec![WizardStep::new(1, "Plan", "Draft").with_status(WizardStepStatus::Active)],
        );
        let wiz_view = MobileStepperWizardView::from_model("wiz", &wizard, tv);
        assert!(wiz_view.horizontal);
        assert!(wiz_view.read_only);

        for res in [
            serde_json::to_string(&phone_div),
            serde_json::to_string(&visible_search),
            serde_json::to_string(&phone_empty),
            serde_json::to_string(&panel_view),
            serde_json::to_string(&wiz_view),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }

    #[test]
    fn batch6_mobile_presenters_strip_ansi_bidi_and_cap_rows() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "ok\x1b[31m\x1b]0;spoof\x07\u{202E}\u{0600}clean";

        let divider = SplitDividerModel::new(1, hostile, SplitTabOrientation::Row, 5_000, 4);
        let div_view = MobileSplitDividerView::from_model(hostile, &divider, phone);
        assert_eq!(div_view.id, "okclean");
        assert_eq!(div_view.label, "okclean");

        let mut search = SearchFilterBarModel::new(2, hostile, hostile).with_query(hostile);
        let search_view = MobileSearchFilterBarView::from_model(hostile, &search, phone);
        assert_eq!(search_view.id, "okclean");
        assert_eq!(search_view.label, "okclean");
        assert_eq!(search_view.placeholder, "okclean");
        assert_eq!(search_view.query, "okclean");
        assert!(search_view.visible);
        assert!(search.handle_escape());
        assert!(search.handle_escape());
        assert!(!MobileSearchFilterBarView::from_model(hostile, &search, phone).visible);

        let empty =
            EmptyStateCardModel::new(3, ToastSeverity::Info, hostile, hostile).with_action(hostile);
        let empty_view = MobileEmptyStateCardView::from_model(hostile, &empty, phone);
        assert_eq!(empty_view.id, "okclean");
        assert_eq!(empty_view.title, "okclean");
        assert_eq!(empty_view.body, "okclean");
        assert_eq!(empty_view.action_label.as_deref(), Some("okclean"));

        let tab_rows: Vec<String> = (0..256).map(|i| format!("{hostile}-{i}")).collect();
        let panel =
            TabPanelContainerModel::new(4, hostile, vec![TabPanelPage::new(1, hostile, tab_rows)]);
        let panel_view = MobileTabPanelContainerView::from_model(hostile, &panel, 500, phone);
        assert_eq!(panel_view.id, "okclean");
        assert_eq!(panel_view.label, "okclean");
        assert_eq!(panel_view.pages[0].label, "okclean");
        assert_eq!(panel_view.visible_lines.len(), MAX_TAB_ROWS);
        for line in &panel_view.visible_lines {
            assert!(!line.contains('\x1b'));
            assert!(!line.contains("spoof"));
            assert!(!line.chars().any(srx_kit::is_unsafe_ui_char));
        }

        let wizard = StepperWizardModel::new(
            5,
            hostile,
            vec![WizardStep::new(1, hostile, hostile).with_status(WizardStepStatus::Active)],
        );
        let wiz_view = MobileStepperWizardView::from_model(hostile, &wizard, phone);
        assert_eq!(wiz_view.id, "okclean");
        assert_eq!(wiz_view.label, "okclean");
        assert_eq!(wiz_view.steps[0].label, "okclean");
        assert_eq!(wiz_view.steps[0].detail, "okclean");
        assert!(!wiz_view.steps[0].row_text.contains('\x1b'));
        assert!(
            !wiz_view.steps[0]
                .row_text
                .chars()
                .any(srx_kit::is_unsafe_ui_char)
        );
    }
}
