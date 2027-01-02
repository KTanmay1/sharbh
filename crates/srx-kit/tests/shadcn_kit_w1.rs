//! Integration tests for Prangri `b1326e80` shadcn kit Wave 1 models and parity map.

use std::collections::BTreeSet;

use srx_kit::{
    AspectRatioBoxModel, BadgeTone, DirectionScopeModel, FieldLabelModel, FormFieldModel,
    InputGroupModel, KbdChordModel, MAX_KIT_ATOM_BYTES, MAX_KIT_FORM_BYTES,
    MAX_NATIVE_SELECT_OPTIONS, NativeSelectModel, SHADCN_PARITY_MAP, SeparatorRuleModel,
    SpinnerIndicatorModel, StatusBadgeModel, TextDirection, TypeBlockModel, TypeRole,
    catalog_id_for_shadcn, shadcn_names_for_catalog_id,
};

#[test]
fn shadcn_atom_models_cover_markers_state_and_bounds() {
    let badge = StatusBadgeModel::new(1, "Ready", BadgeTone::Pass);
    assert_eq!(badge.widget_id(), 1);
    assert_eq!(badge.tone(), BadgeTone::Pass);
    assert_eq!(badge.format_summary(), "[v] Ready");
    assert_eq!(BadgeTone::Neutral.marker(), "[.]");
    assert_eq!(BadgeTone::Info.marker(), "[i]");
    assert_eq!(BadgeTone::Warn.marker(), "[!]");
    assert_eq!(BadgeTone::Fail.marker(), "[X]");

    let label = FieldLabelModel::new(2, "Email").with_required(true);
    assert!(label.is_required());
    assert_eq!(label.format_summary(), "Email *");
    assert_eq!(FieldLabelModel::new(3, "Note").format_summary(), "Note");

    let mut spinner = SpinnerIndicatorModel::new(4, "Sync");
    assert!(spinner.is_active());
    assert_eq!(spinner.format_summary(), "[|] Sync");
    assert_eq!(spinner.advance_phase(), 1);
    assert_eq!(spinner.format_summary(), "[/] Sync");
    spinner.set_phase(6);
    assert_eq!(spinner.phase(), 2);
    assert_eq!(spinner.format_summary(), "[-] Sync");
    spinner.set_phase(3);
    assert_eq!(spinner.format_summary(), "[\\] Sync");
    spinner.set_active(false);
    assert_eq!(spinner.format_summary(), "[IDLE]");

    let kbd = KbdChordModel::new(5, "Cmd+K");
    assert_eq!(kbd.format_summary(), "[Cmd+K]");

    let h_sep = SeparatorRuleModel::new(6, "Section", false);
    let v_sep = SeparatorRuleModel::new(7, "Rail", true);
    assert!(!h_sep.is_vertical());
    assert_eq!(h_sep.marker(), "---");
    assert!(v_sep.is_vertical());
    assert_eq!(v_sep.marker(), "|");

    let clamped = AspectRatioBoxModel::new(8, "Square", 0, 0);
    assert_eq!(clamped.width_ratio(), 1);
    assert_eq!(clamped.height_ratio(), 1);
    assert_eq!(clamped.height_for_width(0), 1);

    let wide = AspectRatioBoxModel::new(9, "Video", 16, 9);
    assert_eq!(wide.height_for_width(160), 90);
    assert_eq!(wide.format_summary(), "16:9 Video");

    assert_eq!(
        TypeBlockModel::new(10, "Title", TypeRole::Heading).format_summary(),
        "# Title"
    );
    assert_eq!(
        TypeBlockModel::new(11, "Hint", TypeRole::Muted).format_summary(),
        "~ Hint"
    );
    assert_eq!(
        TypeBlockModel::new(12, "fn x()", TypeRole::Code).format_summary(),
        "`fn x()"
    );
    assert_eq!(
        TypeBlockModel::new(13, "Copy", TypeRole::Body).format_summary(),
        "Copy"
    );

    let mut dir = DirectionScopeModel::new(14, "Panel", TextDirection::Ltr);
    assert_eq!(dir.format_summary(), "LTR Panel");
    dir.set_focused(true);
    assert!(dir.is_focused());
    assert_eq!(dir.toggle(), TextDirection::Rtl);
    assert_eq!(dir.format_summary(), "RTL Panel");
    assert_eq!(dir.toggle(), TextDirection::Ltr);
}

#[test]
fn shadcn_form_models_enforce_disabled_guards_caps_and_wrapping() {
    let mut field = FormFieldModel::new(20, "Token", "ab").with_error("required");
    assert_eq!(field.format_summary(), "Token: ab [required]");
    assert_eq!(field.error(), Some("required"));
    field.set_focused(true);
    assert!(field.is_focused());
    assert!(field.push_char('c'));
    assert!(!field.push_char('\n'));
    assert_eq!(field.value(), "abc");
    assert!(field.backspace());
    assert_eq!(field.value(), "ab");
    assert!(field.set_value("z".repeat(MAX_KIT_FORM_BYTES + 40)));
    assert_eq!(field.value().len(), MAX_KIT_FORM_BYTES);
    assert!(!field.push_char('x'));

    let mut disabled = FormFieldModel::new(21, "Locked", "v").with_disabled(true);
    assert!(disabled.is_disabled());
    assert!(!disabled.set_value("nope"));
    assert!(!disabled.push_char('x'));
    assert!(!disabled.backspace());
    assert_eq!(disabled.value(), "v");

    let mut group = InputGroupModel::new(22, "https://", "tantrh", ".com");
    assert_eq!(group.format_summary(), "https://tantrh.com");
    assert!(group.push_char('x'));
    assert!(!group.push_char('\x1b'));
    assert!(group.backspace());
    assert_eq!(group.value(), "tantrh");
    group.set_value("sharbh");
    assert_eq!(group.format_summary(), "https://sharbh.com");

    let empty = NativeSelectModel::new(23, "Mode", Vec::new());
    assert_eq!(empty.options().len(), 1);
    assert_eq!(empty.selected_value(), "");

    let many: Vec<String> = (0..64).map(|i| format!("opt-{i}")).collect();
    let mut sel = NativeSelectModel::new(24, "Env", many);
    assert_eq!(sel.options().len(), MAX_NATIVE_SELECT_OPTIONS);
    assert_eq!(sel.step(-1), MAX_NATIVE_SELECT_OPTIONS - 1);
    assert_eq!(sel.step(1), 0);
    assert!(sel.select(3));
    assert!(!sel.select(MAX_NATIVE_SELECT_OPTIONS));
    assert_eq!(sel.selected_value(), "opt-3");
    assert_eq!(sel.format_summary(), "Env: opt-3");
}

#[test]
fn shadcn_models_scrub_ansi_bidi_and_k_inv_12_secrets() {
    let split_sk = "sk-li\u{200B}ve-1234567890abcdef1234567890";
    let ghp = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
    let hostile = format!("\x1b[31mOK\x1b[0m\x1b]0;t\x07\u{202E}X\x1b {split_sk} {ghp}");

    let long_atom = "a".repeat(MAX_KIT_ATOM_BYTES + 64);
    assert_eq!(
        StatusBadgeModel::new(30, long_atom, BadgeTone::Info)
            .label()
            .len(),
        MAX_KIT_ATOM_BYTES
    );

    let badge = StatusBadgeModel::new(31, &hostile, BadgeTone::Info);
    let label = FieldLabelModel::new(32, &hostile);
    let field = FormFieldModel::new(33, &hostile, &hostile).with_error(&hostile);
    let group = InputGroupModel::new(34, &hostile, &hostile, &hostile);
    let select = NativeSelectModel::new(35, &hostile, vec![hostile.clone()]);

    for text in [
        badge.label(),
        label.text(),
        field.label(),
        field.value(),
        field.error().unwrap_or(""),
        group.prefix(),
        group.value(),
        group.suffix(),
        select.label(),
        select.selected_value(),
    ] {
        assert!(!text.contains('\x1b'), "leaked ESC: {text:?}");
        assert!(!text.contains('\u{202E}'), "leaked BiDi RLO: {text:?}");
        assert!(!text.contains('\u{200B}'), "leaked ZWSP: {text:?}");
        assert!(!text.contains("1234567890abcdef"), "leaked sk-: {text:?}");
        assert!(!text.contains("ghp_1234567890"), "leaked ghp_: {text:?}");
    }
}

#[test]
fn shadcn_parity_map_matches_upstream_68_entries() {
    assert_eq!(SHADCN_PARITY_MAP.len(), 68);

    let mut seen = BTreeSet::new();
    for pair in SHADCN_PARITY_MAP.windows(2) {
        assert!(
            pair[0].shadcn_name < pair[1].shadcn_name,
            "map out of strict sorted order: {:?} vs {:?}",
            pair[0].shadcn_name,
            pair[1].shadcn_name
        );
    }
    for entry in SHADCN_PARITY_MAP {
        assert!(seen.insert(entry.shadcn_name), "duplicate name: {entry:?}");
        assert!(!entry.catalog_id.is_empty(), "empty catalog_id: {entry:?}");
    }

    assert_eq!(
        catalog_id_for_shadcn("Badge"),
        Some("controls.status_badge")
    );
    assert_eq!(catalog_id_for_shadcn("Form"), Some("controls.form_field"));
    assert_eq!(catalog_id_for_shadcn("Field"), Some("controls.form_field"));
    assert_eq!(
        catalog_id_for_shadcn("Sonner"),
        Some("composites.status_toast_bar")
    );
    assert_eq!(
        catalog_id_for_shadcn("Toast"),
        Some("composites.status_toast_bar")
    );
    assert_eq!(
        catalog_id_for_shadcn("Direction"),
        Some("controls.direction_scope")
    );
    assert_eq!(
        catalog_id_for_shadcn("Native Select"),
        Some("controls.native_select")
    );
    assert_eq!(catalog_id_for_shadcn("Spinner"), Some("controls.spinner"));
    assert_eq!(
        catalog_id_for_shadcn("Typography"),
        Some("controls.type_block")
    );
    assert_eq!(catalog_id_for_shadcn("Nonexistent"), None);

    assert_eq!(
        shadcn_names_for_catalog_id("controls.form_field"),
        vec!["Field", "Form"]
    );
}
