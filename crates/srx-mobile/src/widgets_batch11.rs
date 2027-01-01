//! Serializable companion widget snapshots for M3b Batch 11 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    CopyableCodeChipModel, DualRangeSliderModel, JsonTreeInspectorModel, JsonValueKind,
    LinkButtonModel, LinkTargetKind, RangeThumb, TransferListModel, TransferSide,
};

const MAX_JSON_ROWS: usize = 128;
const MAX_TRANSFER_ITEMS: usize = 128;

const fn thumb_name(thumb: RangeThumb) -> &'static str {
    match thumb {
        RangeThumb::Low => "low",
        RangeThumb::High => "high",
    }
}

const fn link_kind_name(kind: LinkTargetKind) -> &'static str {
    match kind {
        LinkTargetKind::Internal => "internal",
        LinkTargetKind::External => "external",
        LinkTargetKind::Docs => "docs",
    }
}

const fn json_kind_name(kind: JsonValueKind) -> &'static str {
    match kind {
        JsonValueKind::Null => "null",
        JsonValueKind::Bool => "bool",
        JsonValueKind::Number => "number",
        JsonValueKind::String => "string",
        JsonValueKind::Array => "array",
        JsonValueKind::Object => "object",
    }
}

const fn transfer_side_name(side: TransferSide) -> &'static str {
    match side {
        TransferSide::Available => "available",
        TransferSide::Selected => "selected",
    }
}

/// Serializable copyable code chip snapshot (never exposes raw secret while masked).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCopyableCodeChipView {
    pub id: String,
    pub label: String,
    pub display_value: String,
    pub masked: bool,
    pub revealed: bool,
    pub copied: bool,
    pub disabled: bool,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileCopyableCodeChipView {
    /// Projects a [`CopyableCodeChipModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &CopyableCodeChipModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            display_value: sanitize_mobile_text(&model.display_value()),
            masked: model.is_masked(),
            revealed: model.is_revealed(),
            copied: model.is_copied(),
            disabled: model.is_disabled() || form.is_read_only(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable dual-thumb range slider snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDualRangeSliderView {
    pub id: String,
    pub label: String,
    pub unit: String,
    pub min: i64,
    pub max: i64,
    pub low: i64,
    pub high: i64,
    pub low_ratio_bps: u16,
    pub high_ratio_bps: u16,
    pub active_thumb: String,
    pub disabled: bool,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileDualRangeSliderView {
    /// Projects a [`DualRangeSliderModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &DualRangeSliderModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            unit: sanitize_mobile_text(model.unit()),
            min: model.min(),
            max: model.max(),
            low: model.low(),
            high: model.high(),
            low_ratio_bps: model.low_ratio_bps(),
            high_ratio_bps: model.high_ratio_bps(),
            active_thumb: thumb_name(model.active_thumb()).to_owned(),
            disabled: model.is_disabled() || form.is_read_only(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable validated link button snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileLinkButtonView {
    pub id: String,
    pub label: String,
    pub href: Option<String>,
    pub kind: String,
    pub kind_tag: String,
    pub valid: bool,
    pub visited: bool,
    pub disabled: bool,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileLinkButtonView {
    /// Projects a [`LinkButtonModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &LinkButtonModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let safe_href = if model.is_valid() {
            model
                .href()
                .and_then(srx_kit::validate_safe_href)
                .map(|h| sanitize_mobile_text(&h))
        } else {
            None
        };
        let valid = safe_href.is_some();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            href: safe_href,
            kind: link_kind_name(model.kind()).to_owned(),
            kind_tag: sanitize_mobile_text(model.kind().tag()),
            valid,
            visited: model.is_visited(),
            disabled: model.is_disabled() || form.is_read_only(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One visible JSON node inside [`MobileJsonTreeInspectorView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileJsonTreeNodeView {
    pub id: u64,
    pub depth: u8,
    pub key: String,
    pub kind: String,
    pub kind_tag: String,
    pub value: String,
    pub expanded: bool,
    pub formatted_row: String,
    pub active: bool,
}

/// Serializable bounded JSON tree inspector snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileJsonTreeInspectorView {
    pub id: String,
    pub label: String,
    pub rows: Vec<MobileJsonTreeNodeView>,
    pub total_nodes: usize,
    pub active_index: usize,
    pub scroll_row: usize,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileJsonTreeInspectorView {
    /// Projects a [`JsonTreeInspectorModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &JsonTreeInspectorModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let visible = model.visible_nodes(max_rows.clamp(1, MAX_JSON_ROWS));
        let indices = model.visible_indices();
        let start = model.scroll_row().min(indices.len());
        let rows = visible
            .into_iter()
            .enumerate()
            .map(|(offset, node)| MobileJsonTreeNodeView {
                id: node.id,
                depth: node.depth,
                key: sanitize_mobile_text(&node.key),
                kind: json_kind_name(node.kind).to_owned(),
                kind_tag: sanitize_mobile_text(node.kind.tag()),
                value: sanitize_mobile_text(&node.value),
                expanded: node.expanded,
                formatted_row: sanitize_mobile_text(&node.format_row()),
                active: indices.get(start + offset).copied() == Some(model.active_index()),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            rows,
            total_nodes: model.nodes().len(),
            active_index: model.active_index(),
            scroll_row: model.scroll_row(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One selectable item inside [`MobileTransferListView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTransferItemView {
    pub id: u64,
    pub label: String,
}

/// Serializable two-column transfer list snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileTransferListView {
    pub id: String,
    pub label: String,
    pub available: Vec<MobileTransferItemView>,
    pub selected: Vec<MobileTransferItemView>,
    pub active_side: String,
    pub active_index: usize,
    pub disabled: bool,
    pub focused: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileTransferListView {
    /// Projects a [`TransferListModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &TransferListModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            available: model
                .available()
                .iter()
                .take(MAX_TRANSFER_ITEMS)
                .map(|i| MobileTransferItemView {
                    id: i.id,
                    label: sanitize_mobile_text(&i.label),
                })
                .collect(),
            selected: model
                .selected()
                .iter()
                .take(MAX_TRANSFER_ITEMS)
                .map(|i| MobileTransferItemView {
                    id: i.id,
                    label: sanitize_mobile_text(&i.label),
                })
                .collect(),
            active_side: transfer_side_name(model.active_side()).to_owned(),
            active_index: model.active_index(),
            disabled: model.is_disabled() || form.is_read_only(),
            focused: model.is_focused(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_kit::{JsonTreeNode, TransferItem};

    #[test]
    fn batch11_snapshots_enforce_masking_href_validation_and_targets() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let chip = CopyableCodeChipModel::new(1, "Pair", "SECRET-XYZ").with_masked(true);
        let chip_view = MobileCopyableCodeChipView::from_model("c", &chip, phone);
        let chip_json = serde_json::to_string(&chip_view).unwrap_or_default();
        assert!(!chip_json.contains("SECRET-XYZ"));
        assert_eq!(chip_view.display_value, "********");
        assert_eq!(chip_view.min_target_pt, 44);
        assert!(!chip_view.read_only);

        let slider = DualRangeSliderModel::new(2, "Latency", 0, 200, 20, 80, 5).with_unit("ms");
        let slider_tv = MobileDualRangeSliderView::from_model("s", &slider, tv);
        assert!(slider_tv.read_only);
        assert!(slider_tv.disabled);
        assert_eq!(slider_tv.min_target_pt, 64);

        let bad_link =
            LinkButtonModel::new(3, "Bad", "javascript:alert(1)", LinkTargetKind::External);
        let link_view = MobileLinkButtonView::from_model("l", &bad_link, phone);
        let link_json = serde_json::to_string(&link_view).unwrap_or_default();
        assert!(!link_view.valid);
        assert!(link_view.href.is_none());
        assert!(link_json.contains("\"href\":null"));

        let tree = JsonTreeInspectorModel::new(
            4,
            "Meta",
            vec![
                JsonTreeNode::container(1, None, 0, "root", JsonValueKind::Object, true),
                JsonTreeNode::leaf(2, Some(0), 1, "k", JsonValueKind::String, "v"),
            ],
        );
        let tree_view = MobileJsonTreeInspectorView::from_model("j", &tree, 4, tv);
        assert_eq!(tree_view.total_nodes, 2);
        assert!(tree_view.rows[0].active);
        assert!(tree_view.read_only);

        let xfer = TransferListModel::new(
            5,
            "Caps",
            vec![TransferItem::new(1, "net")],
            vec![TransferItem::new(2, "rules")],
        );
        let xfer_view = MobileTransferListView::from_model("x", &xfer, phone);
        assert_eq!(xfer_view.active_side, "available");
        let roundtrip: MobileTransferListView =
            serde_json::from_str(&serde_json::to_string(&xfer_view).unwrap_or_default())
                .unwrap_or_else(|e| panic!("roundtrip failed: {e}"));
        assert_eq!(roundtrip, xfer_view);
    }

    #[test]
    fn batch11_mobile_snapshots_strip_ansi_bidi_validate_href_and_cap_items() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}Item";
        assert_eq!(sanitize_mobile_text(hostile), "Item");

        let chip = CopyableCodeChipModel::new(10, hostile, "RAW-SECRET").with_masked(true);
        let chip_view = MobileCopyableCodeChipView::from_model(hostile, &chip, phone);
        assert_eq!(chip_view.id, "Item");
        assert_eq!(chip_view.label, "Item");
        assert_eq!(chip_view.display_value, "********");

        let slider = DualRangeSliderModel::new(11, hostile, 0, 100, 10, 50, 5).with_unit(hostile);
        let slider_view = MobileDualRangeSliderView::from_model(hostile, &slider, phone);
        assert_eq!(slider_view.id, "Item");
        assert_eq!(slider_view.unit, "Item");

        let bad_link =
            LinkButtonModel::new(12, hostile, "javascript:alert(1)", LinkTargetKind::External);
        let bad_view = MobileLinkButtonView::from_model(hostile, &bad_link, phone);
        assert!(!bad_view.valid);
        assert!(bad_view.href.is_none());
        assert_eq!(bad_view.id, "Item");

        let nodes: Vec<JsonTreeNode> = (0..150u64)
            .map(|i| JsonTreeNode::leaf(i + 1, None, 0, hostile, JsonValueKind::String, hostile))
            .collect();
        let tree = JsonTreeInspectorModel::new(13, hostile, nodes);
        let tree_view = MobileJsonTreeInspectorView::from_model(hostile, &tree, 500, phone);
        assert_eq!(tree_view.rows.len(), MAX_JSON_ROWS);
        assert_eq!(tree_view.id, "Item");
        assert_eq!(tree_view.rows[0].key, "Item");
        assert!(!tree_view.rows[0].formatted_row.contains('\u{202E}'));

        let avail: Vec<TransferItem> = (0..64u64)
            .map(|i| TransferItem::new(i + 1, hostile))
            .collect();
        let xfer = TransferListModel::new(14, hostile, avail, Vec::new());
        let xfer_view = MobileTransferListView::from_model(hostile, &xfer, phone);
        assert_eq!(xfer_view.id, "Item");
        assert!(xfer_view.available.len() <= MAX_TRANSFER_ITEMS);
        assert_eq!(xfer_view.available[0].label, "Item");
    }
}
