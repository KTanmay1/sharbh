//! Serializable companion widget snapshots for M3b Batch 9 `srx-kit` models.

use crate::widgets::{MobileSurfaceForm, sanitize_mobile_text};
use serde::{Deserialize, Serialize};
use srx_kit::{
    AvatarBadgeModel, FileDropZoneModel, MarkdownViewerModel, PinCodeInputModel, PresenceStatus,
    SkeletonPlaceholderModel, SkeletonVariant, format_size_bytes,
};

const MAX_SKELETON_ROWS: usize = 32;
const MAX_DROP_FILES: usize = 64;
const MAX_DROP_EXTENSIONS: usize = 32;
const MAX_MARKDOWN_ROWS: usize = 128;

const fn presence_name(status: PresenceStatus) -> &'static str {
    match status {
        PresenceStatus::Online => "online",
        PresenceStatus::Busy => "busy",
        PresenceStatus::Away => "away",
        PresenceStatus::Offline => "offline",
    }
}

const fn skeleton_variant_name(variant: SkeletonVariant) -> &'static str {
    match variant {
        SkeletonVariant::Lines => "lines",
        SkeletonVariant::Card => "card",
        SkeletonVariant::TableRows => "table_rows",
        SkeletonVariant::MediaRow => "media_row",
    }
}

/// Serializable initials avatar snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileAvatarBadgeView {
    pub id: String,
    pub display_name: String,
    pub initials: String,
    pub subtitle: String,
    pub status: String,
    pub status_tag: String,
    pub interactive: bool,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileAvatarBadgeView {
    /// Projects an [`AvatarBadgeModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &AvatarBadgeModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            display_name: sanitize_mobile_text(model.display_name()),
            initials: sanitize_mobile_text(model.initials()),
            subtitle: sanitize_mobile_text(model.subtitle()),
            status: presence_name(model.status()).to_owned(),
            status_tag: sanitize_mobile_text(model.status().tag()),
            interactive: model.is_interactive() && !form.is_read_only(),
            disabled: model.is_disabled(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable masked PIN/OTP snapshot (never includes raw digits).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePinCodeInputView {
    pub id: String,
    pub label: String,
    pub length: usize,
    pub filled_count: usize,
    pub masked: bool,
    pub formatted_cells: String,
    pub disabled: bool,
    pub invalid: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobilePinCodeInputView {
    /// Projects a [`PinCodeInputModel`] onto a companion snapshot without plaintext digits.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &PinCodeInputModel,
        form: MobileSurfaceForm,
    ) -> Self {
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            length: model.length(),
            filled_count: model.filled_count(),
            masked: model.is_masked(),
            formatted_cells: sanitize_mobile_text(&model.format_cells()),
            disabled: model.is_disabled() || form.is_read_only(),
            invalid: model.is_invalid(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// Serializable non-animated loading skeleton snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSkeletonPlaceholderView {
    pub id: String,
    pub label: String,
    pub variant: String,
    pub rows: usize,
    pub active: bool,
    pub row_widths_bps: Vec<u16>,
    pub read_only: bool,
}

impl MobileSkeletonPlaceholderView {
    /// Projects a [`SkeletonPlaceholderModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &SkeletonPlaceholderModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let capped_rows = model.rows().min(MAX_SKELETON_ROWS);
        let row_widths_bps = if model.is_active() {
            (0..capped_rows)
                .map(SkeletonPlaceholderModel::row_width_bps)
                .collect()
        } else {
            Vec::new()
        };
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            variant: skeleton_variant_name(model.variant()).to_owned(),
            rows: capped_rows,
            active: model.is_active(),
            row_widths_bps,
            read_only: form.is_read_only(),
        }
    }
}

/// One validated file entry inside [`MobileFileDropZoneView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDroppedFileView {
    pub id: u64,
    pub name: String,
    pub size_bytes: u64,
    pub size_display: String,
}

/// Serializable file drop zone snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileFileDropZoneView {
    pub id: String,
    pub label: String,
    pub allowed_extensions: Vec<String>,
    pub files: Vec<MobileDroppedFileView>,
    pub disabled: bool,
    pub read_only: bool,
    pub min_target_pt: u16,
}

impl MobileFileDropZoneView {
    /// Projects a [`FileDropZoneModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &FileDropZoneModel,
        form: MobileSurfaceForm,
    ) -> Self {
        let files = model
            .files()
            .iter()
            .take(MAX_DROP_FILES)
            .map(|f| MobileDroppedFileView {
                id: f.id,
                name: sanitize_mobile_text(&f.name),
                size_bytes: f.size_bytes,
                size_display: sanitize_mobile_text(&format_size_bytes(f.size_bytes)),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            label: sanitize_mobile_text(model.label()),
            allowed_extensions: model
                .allowed_extensions()
                .iter()
                .take(MAX_DROP_EXTENSIONS)
                .map(|ext| sanitize_mobile_text(ext))
                .collect(),
            files,
            disabled: model.is_disabled() || form.is_read_only(),
            read_only: form.is_read_only(),
            min_target_pt: form.min_target_pt(),
        }
    }
}

/// One formatted row inside [`MobileMarkdownViewerView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMarkdownLineView {
    pub kind: String,
    pub text: String,
    pub row_text: String,
}

/// Serializable bounded markdown viewer snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileMarkdownViewerView {
    pub id: String,
    pub title: String,
    pub total_lines: usize,
    pub lines: Vec<MobileMarkdownLineView>,
    pub read_only: bool,
}

impl MobileMarkdownViewerView {
    /// Projects a [`MarkdownViewerModel`] onto a companion snapshot.
    #[must_use]
    pub fn from_model(
        id: impl Into<String>,
        model: &MarkdownViewerModel,
        max_rows: usize,
        form: MobileSurfaceForm,
    ) -> Self {
        let lines = model
            .visible_lines(max_rows.min(MAX_MARKDOWN_ROWS))
            .iter()
            .map(|row| MobileMarkdownLineView {
                kind: format!("{:?}", row.kind),
                text: sanitize_mobile_text(&row.text),
                row_text: sanitize_mobile_text(&row.format_row()),
            })
            .collect();
        Self {
            id: sanitize_mobile_text(&id.into()),
            title: sanitize_mobile_text(model.title()),
            total_lines: model.lines().len(),
            lines,
            read_only: form.is_read_only(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch9_snapshots_serialize_mask_pin_and_enforce_targets() {
        let phone = MobileSurfaceForm::Phone;
        let tv = MobileSurfaceForm::Tv10ft;

        let avatar =
            AvatarBadgeModel::new(1, "Ada Lovelace", PresenceStatus::Online).with_interactive(true);
        let av_phone = MobileAvatarBadgeView::from_model("av", &avatar, phone);
        let av_tv = MobileAvatarBadgeView::from_model("av", &avatar, tv);
        assert_eq!(av_phone.min_target_pt, 44);
        assert!(av_phone.interactive);
        assert!(!av_tv.interactive);
        assert_eq!(av_tv.min_target_pt, 64);

        let mut pin = PinCodeInputModel::new(2, "PIN", 6).with_masked(true);
        assert!(pin.push_char('5'));
        assert!(pin.push_char('2'));
        let pin_view = MobilePinCodeInputView::from_model("pin", &pin, phone);
        assert!(pin_view.formatted_cells.contains("[*] [*]"));
        assert!(!pin_view.formatted_cells.contains('5'));
        assert!(!pin_view.formatted_cells.contains('2'));

        let mut skel = SkeletonPlaceholderModel::new(3, "Loading", SkeletonVariant::Lines, 2);
        let sk_active = MobileSkeletonPlaceholderView::from_model("sk", &skel, phone);
        assert_eq!(sk_active.row_widths_bps.len(), 2);
        skel.set_active(false);
        let sk_idle = MobileSkeletonPlaceholderView::from_model("sk", &skel, phone);
        assert!(sk_idle.row_widths_bps.is_empty());

        let mut drop_zone =
            FileDropZoneModel::new(4, "Attachments").with_allowed_extensions(["md"]);
        assert!(drop_zone.try_add_file(1, "doc.md", 1024).is_ok());
        let dz_view = MobileFileDropZoneView::from_model("dz", &drop_zone, tv);
        assert!(dz_view.disabled);
        assert_eq!(dz_view.files[0].size_display, "1 KB");

        let md = MarkdownViewerModel::new(5, "Notes", "# Title\n- point\n> quote");
        let md_view = MobileMarkdownViewerView::from_model("md", &md, 2, phone);
        assert_eq!(md_view.total_lines, 3);
        assert_eq!(md_view.lines.len(), 2);

        for res in [
            serde_json::to_string(&av_phone),
            serde_json::to_string(&pin_view),
            serde_json::to_string(&sk_active),
            serde_json::to_string(&dz_view),
            serde_json::to_string(&md_view),
        ] {
            match res {
                Ok(json) => {
                    assert!(!json.is_empty());
                    assert!(!json.contains("\"52\""));
                }
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }

    #[test]
    fn batch9_snapshots_strip_ansi_bidi_mask_pin_and_cap_rows() {
        let phone = MobileSurfaceForm::Phone;
        let hostile = "\x1b[31m\x1b]0;osc\x07\u{202E}\u{200B}safe";

        let avatar = AvatarBadgeModel::new(10, hostile, PresenceStatus::Online)
            .with_initials(hostile)
            .with_subtitle(hostile);
        let mut pin = PinCodeInputModel::new(11, hostile, 4).with_masked(true);
        assert!(pin.push_char('9'));
        assert!(pin.push_char('4'));
        let skel = SkeletonPlaceholderModel::new(12, hostile, SkeletonVariant::Lines, 64);
        let mut drop_zone = FileDropZoneModel::new(13, hostile);
        for i in 0..80 {
            let _ = drop_zone.try_add_file(i + 1, &format!("f{i}.txt"), 1024);
        }
        let md_src = (0..200)
            .map(|i| format!("{hostile}-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let md = MarkdownViewerModel::new(14, hostile, &md_src);

        let av_view = MobileAvatarBadgeView::from_model(hostile, &avatar, phone);
        let pin_view = MobilePinCodeInputView::from_model(hostile, &pin, phone);
        let sk_view = MobileSkeletonPlaceholderView::from_model(hostile, &skel, phone);
        let dz_view = MobileFileDropZoneView::from_model(hostile, &drop_zone, phone);
        let md_view = MobileMarkdownViewerView::from_model(hostile, &md, 500, phone);

        assert!(pin_view.formatted_cells.contains("[*] [*]"));
        assert!(!pin_view.formatted_cells.contains('9'));
        assert!(!pin_view.formatted_cells.contains('4'));
        assert!(sk_view.row_widths_bps.len() <= MAX_SKELETON_ROWS);
        assert!(dz_view.files.len() <= MAX_DROP_FILES);
        assert_eq!(md_view.lines.len(), MAX_MARKDOWN_ROWS);

        for res in [
            serde_json::to_string(&av_view),
            serde_json::to_string(&pin_view),
            serde_json::to_string(&sk_view),
            serde_json::to_string(&dz_view),
            serde_json::to_string(&md_view),
        ] {
            match res {
                Ok(json) => {
                    assert!(!json.contains("\\u001b"));
                    assert!(!json.contains('\u{202E}'));
                    assert!(!json.contains('\u{200B}'));
                    assert!(!json.contains("\"94\""));
                }
                Err(e) => panic!("serialize failed: {e}"),
            }
        }
    }
}
