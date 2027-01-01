//! Parity tests for code-level Prangri M1-M3A primitives and M2 core controls in `srx-kit`.

use srx_icons::theme::ThemeId;
use srx_kit::{
    APPROVAL_ESC_HINT, AccordionGroupModel, AccordionSection, ActionItemModel, ActionListModel,
    ActionListOrientation, ButtonBarModel, CrumbSegment, CrumbTrailModel, DataTableModel,
    DialogSheetModel, EscOutcome, EscPrecedence, FocusModality, MAX_CRUMB_SEGMENTS,
    MAX_LOCAL_EDIT_BYTES, MAX_PRANGRI_TREE_DEPTH, MAX_PROGRESS_BPS, MAX_SELECT_OPTIONS,
    MAX_SELECTED_ITEMS, MAX_SPARKLINE_SAMPLES, MAX_SPLIT_RATIO_BP, MAX_STATUS_SEGMENTS, MAX_TOASTS,
    MAX_VISUAL_INDENT, MIN_SPLIT_RATIO_BP, ModalConfirmInput, OverlayDispatcher, OverlayKind,
    PointerCapture, PreeditClause, ProgressMeterModel, SelectModel, SelectionModel, SortOrder,
    SplitTabItem, SplitTabOrientation, SplitTabStripModel, StatusSegment, StatusToastBarModel,
    TableColumn, TableRow, TextFieldModel, TextFieldValidation, ThemePickerModel,
    ThemePolarityMode, ToastItem, ToastSeverity, ToggleKind, ToggleModel, TreeNodeModel,
    TreeViewModel, fold_text_ascii, should_show_focus_ring, strip_unsafe_ui_chars,
};

#[test]
fn sanitizer_and_folder_strip_unsafe_chars_and_fold_latin() {
    let dirty = "Ca\u{202E}fé\u{200B}\u{E0041}\x1b\u{3164}ﬁ";
    assert_eq!(strip_unsafe_ui_chars(dirty), "Caféﬁ");
    assert_eq!(fold_text_ascii(&strip_unsafe_ui_chars(dirty)), "cafefi");
}

#[test]
fn pointer_capture_deadzone_modal_cooldown_and_clock_regression() {
    let mut cap = PointerCapture::new();
    cap.begin_capture(10, 100, 100);
    assert!(!cap.update_pointer(102, 101));
    assert!(cap.update_pointer(102, 102));
    assert!(cap.is_dragging());

    // Mounting safety modal aborts active drag and starts 300 ms lazy cooldown.
    cap.on_safety_modal_mount(1_000);
    assert_eq!(cap.owner(), None);
    assert!(!cap.is_dragging());
    assert_eq!(cap.modal_cooldown_until_ms(), Some(1_300));
    assert!(!cap.allow_modal_confirm(ModalConfirmInput::PointerDown, 1_200));
    assert!(!cap.allow_modal_confirm(ModalConfirmInput::KeyConfirm, 1_299));

    // Clock regression re-anchors cooldown fail-closed.
    assert!(!cap.allow_modal_confirm(ModalConfirmInput::PointerDown, 900));
    assert_eq!(cap.modal_cooldown_until_ms(), Some(1_200));
    assert!(!cap.allow_modal_confirm(ModalConfirmInput::PointerDown, 1_199));

    // After expiry, PointerUp requires a fresh PointerDown.
    assert!(!cap.allow_modal_confirm(ModalConfirmInput::PointerUp, 1_250));
    assert!(cap.allow_modal_confirm(ModalConfirmInput::PointerDown, 1_250));
    assert!(cap.allow_modal_confirm(ModalConfirmInput::PointerUp, 1_260));
    assert!(cap.allow_modal_confirm(ModalConfirmInput::KeyConfirm, 1_260));
    assert!(cap.cooldown_rejections() >= 5);

    cap.on_safety_modal_dismiss();
    assert_eq!(cap.modal_cooldown_until_ms(), None);
    assert!(cap.allow_modal_confirm(ModalConfirmInput::PointerUp, 0));
}

#[test]
fn esc_precedence_blocks_approval_card_and_unblocks_after_minimize() {
    let mut overlays = OverlayDispatcher::new();
    overlays.push(OverlayKind::Palette);
    overlays.push(OverlayKind::ApprovalCard);

    // Step 1: active unminimized approval card blocks Esc.
    let (out, dismissed) =
        EscPrecedence::resolve_with_overlays(&mut overlays, false, false, false, true, true);
    assert_eq!(out, EscOutcome::BlockedBySafetyModal(APPROVAL_ESC_HINT));
    assert_eq!(dismissed, None);

    // Exception: IME preedit cancel inside focused approval modal.
    let (out_ime, _) =
        EscPrecedence::resolve_with_overlays(&mut overlays, false, true, true, false, false);
    assert_eq!(out_ime, EscOutcome::CancelledPreedit);

    // Minimized approval modal unblocks lower precedence steps.
    assert_eq!(
        EscPrecedence::resolve_core(true, true, false, false, true, true, true),
        EscOutcome::ClosedPopover
    );
    assert_eq!(
        EscPrecedence::resolve_core(true, true, false, false, false, true, true),
        EscOutcome::ClearedFilterOrSelection
    );

    overlays.dismiss(OverlayKind::ApprovalCard);
    let (out_pop, kind) =
        EscPrecedence::resolve_with_overlays(&mut overlays, false, false, false, false, false);
    assert_eq!(out_pop, EscOutcome::DismissedOverlay);
    assert_eq!(kind, Some(OverlayKind::Palette));
}

#[test]
fn text_field_freezes_rev_during_ime_and_enforces_local_edit_guard() {
    let mut field = TextFieldModel::new(7, "Search\u{202E}", "Type here", 64);
    field.set_focused(true);
    assert_eq!(field.label(), "Search");
    assert!(field.insert_str("hi\n\x1b"));
    assert_eq!(field.text(), "hi");
    assert_eq!(field.buffer_rev(), 1);

    // Invalid UTF-8 clause boundary fails closed.
    assert!(!field.set_preedit(
        "あ",
        &[PreeditClause {
            start_byte: 0,
            end_byte: 1,
            active: true,
        }],
    ));
    assert!(field.set_preedit(
        "あ",
        &[PreeditClause {
            start_byte: 0,
            end_byte: 3,
            active: true,
        }],
    ));
    assert_eq!(field.buffer_rev(), 1);
    assert!(!field.insert_str("blocked"));
    assert!(!field.local_edit_guard(false, 1, 2, 2).is_allowed());

    assert!(field.cancel_preedit());
    assert_eq!(field.buffer_rev(), 1);
    assert!(field.commit_preedit("ok"));
    assert_eq!(field.text(), "hiok");
    assert_eq!(field.buffer_rev(), 2);

    assert!(field.local_edit_guard(false, 2, 3, 3).is_allowed());
    assert!(!field.local_edit_guard(true, 2, 3, 3).is_allowed());
    assert!(!field.local_edit_guard(false, 1, 3, 3).is_allowed());
    assert!(!field.local_edit_guard(false, 2, 3, 4).is_allowed());

    let mut big = TextFieldModel::new(8, "Big", "", MAX_LOCAL_EDIT_BYTES + 10);
    big.set_focused(true);
    assert!(big.insert_str(&"x".repeat(MAX_LOCAL_EDIT_BYTES + 1)));
    assert!(
        !big.local_edit_guard(false, big.buffer_rev(), 1, 1)
            .is_allowed()
    );

    assert!(!field.validate_with(|_| TextFieldValidation::Invalid {
        message: "Bad\u{202E}value".to_owned(),
    }));
    assert_eq!(
        field.validation(),
        &TextFieldValidation::Invalid {
            message: "Badvalue".to_owned(),
        }
    );
}

#[test]
fn action_list_button_bar_and_selection_cap_behave_deterministically() {
    let mut list = ActionListModel::new(
        11,
        "Actions",
        vec![
            ActionItemModel::new(1, "Disabled", "").with_disabled(true),
            ActionItemModel::new(2, "Café Sync", "sync files"),
            ActionItemModel::new(3, "Quit", "exit"),
        ],
        ActionListOrientation::Vertical,
    );
    assert_eq!(list.focused_index(), Some(1));
    assert_eq!(list.move_next(), Some(2));
    assert_eq!(list.move_next(), Some(1));
    assert_eq!(list.activate_focused(), Some(2));

    list.set_filter("cafe");
    assert_eq!(list.filtered_indices(), vec![1]);
    assert_eq!(list.focused_index(), Some(1));

    let bar: ButtonBarModel = ActionListModel::new(
        12,
        "Buttons",
        vec![ActionItemModel::new(1, "Allow", "")],
        ActionListOrientation::Horizontal,
    );
    assert_eq!(bar.orientation(), ActionListOrientation::Horizontal);
    assert_eq!(ActionListModel::min_target_px(false, false), 34);
    assert_eq!(ActionListModel::min_target_px(true, false), 44);
    assert_eq!(ActionListModel::min_target_px(true, true), 64);

    let mut sel = SelectionModel::new();
    sel.select_single(0);
    sel.select_range_to(MAX_SELECTED_ITEMS + 50);
    assert_eq!(sel.len(), MAX_SELECTED_ITEMS);
}

#[test]
fn split_tab_strip_and_focus_modality_match_prangri_contract() {
    let mut strip = SplitTabStripModel::new(
        20,
        "Panels",
        vec![
            SplitTabItem::new(1, "Disabled").with_disabled(true),
            SplitTabItem::new(2, "Code"),
            SplitTabItem::new(3, "Diff"),
        ],
        SplitTabOrientation::Row,
        100,
    );
    assert_eq!(strip.active_tab(), 1);
    assert_eq!(strip.committed_ratio_bp(), MIN_SPLIT_RATIO_BP);
    assert_eq!(strip.select_next_tab(), Some(2));
    assert_eq!(strip.select_next_tab(), Some(1));
    assert!(strip.is_collapsed_for_width(639));
    assert!(!strip.is_collapsed_for_width(640));

    strip.begin_drag();
    assert_eq!(strip.preview_ratio_bp(9_999), MAX_SPLIT_RATIO_BP);
    assert_eq!(strip.committed_ratio_bp(), MIN_SPLIT_RATIO_BP);
    assert_eq!(strip.cancel_drag(), MIN_SPLIT_RATIO_BP);
    assert_eq!(strip.effective_ratio_bp(), MIN_SPLIT_RATIO_BP);
    assert!(!strip.is_dragging());

    strip.begin_drag();
    strip.preview_ratio_bp(6_000);
    assert_eq!(strip.commit_drag(), 6_000);

    assert!(!should_show_focus_ring(
        FocusModality::Pointer,
        false,
        false,
        false
    ));
    assert!(should_show_focus_ring(
        FocusModality::Keyboard,
        false,
        false,
        false
    ));
    assert!(should_show_focus_ring(
        FocusModality::Programmatic,
        false,
        false,
        false
    ));
    assert!(should_show_focus_ring(
        FocusModality::Pointer,
        true,
        false,
        true
    ));
    assert!(should_show_focus_ring(
        FocusModality::Pointer,
        false,
        true,
        true
    ));
}

#[test]
fn split_tab_strip_nudge_saturates_before_ratio_clamp() {
    let mut strip = SplitTabStripModel::new(
        21,
        "Workbench",
        vec![SplitTabItem::new(1, "Editor")],
        SplitTabOrientation::Row,
        5_000,
    );
    assert_eq!(strip.nudge_ratio_bp(250), 5_250);
    assert_eq!(strip.committed_ratio_bp(), 5_250);
    assert_eq!(strip.nudge_ratio_bp(i32::MAX), MAX_SPLIT_RATIO_BP);
    assert_eq!(strip.nudge_ratio_bp(i32::MIN), MIN_SPLIT_RATIO_BP);
    assert_eq!(strip.effective_ratio_bp(), MIN_SPLIT_RATIO_BP);
}

#[test]
fn toggle_and_select_enforce_markers_caps_redaction_and_modal_suppression() {
    let mut cb = ToggleModel::checkbox(1, "Key \u{202E}sk-proj-secret123456", false)
        .with_detail("detail\x1b[31m")
        .with_invalid(true);
    assert_eq!(cb.kind(), ToggleKind::Checkbox);
    assert_eq!(cb.marker(), "[ ]");
    assert!(!cb.label().contains("sk-proj-secret"));
    assert!(cb.label().contains("[REDACTED"));
    assert!(cb.is_invalid());
    assert_eq!(cb.toggle(), Some(true));
    assert_eq!(cb.marker(), "[x]");
    assert!(!cb.set_checked(true));

    let mut sw = ToggleModel::switch(2, "Telemetry", true).with_disabled(true);
    assert_eq!(sw.marker(), "[-]");
    assert_eq!(sw.toggle(), None);
    let sw_on = ToggleModel::switch(3, "Telemetry", true);
    assert_eq!(sw_on.marker(), "[ON ]");
    let sw_off = ToggleModel::switch(4, "Telemetry", false);
    assert_eq!(sw_off.marker(), "[OFF]");

    let many: Vec<ActionItemModel> = (0..MAX_SELECT_OPTIONS + 10)
        .map(|i| ActionItemModel::new(i as u64, format!("Opt {i}"), "").with_disabled(i == 0))
        .collect();
    let mut sel = SelectModel::new(5, "Model", "Choose", many);
    assert_eq!(sel.options().len(), MAX_SELECT_OPTIONS);
    assert_eq!(sel.display_label(), "Choose");
    assert_eq!(sel.focused_index(), Some(1));
    assert!(!sel.open_popup(true));
    assert!(!sel.is_open());
    assert!(sel.open_popup(false));
    assert_eq!(sel.move_next(), Some(2));
    assert_eq!(sel.confirm_focused(), Some(2));
    assert_eq!(sel.selected_index(), Some(2));
    assert_eq!(sel.display_label(), "Opt 2");
    assert!(!sel.is_open());
}

#[test]
fn status_toast_theme_picker_and_tree_view_match_m3b_contracts() {
    assert_eq!(ToastSeverity::Info.marker(), "[INFO]");
    assert_eq!(ToastSeverity::Pass.marker(), "[OK]");
    assert_eq!(ToastSeverity::Warn.marker(), "[WARN]");
    assert_eq!(ToastSeverity::Fail.marker(), "[FAIL]");
    assert!(ToastSeverity::Fail.is_assertive());
    assert!(!ToastSeverity::Warn.is_assertive());

    let segs: Vec<StatusSegment> = (0..MAX_STATUS_SEGMENTS + 3)
        .map(|i| StatusSegment::new(i as u64, format!("S{i}"), ToastSeverity::Info))
        .collect();
    let mut bar = StatusToastBarModel::new(10, "Status", segs);
    assert_eq!(bar.segments().len(), MAX_STATUS_SEGMENTS);

    // Sticky toast (ttl_ms == 0) survives eviction when non-sticky toasts exist.
    bar.push_toast(ToastItem::new(1, "Sticky", ToastSeverity::Fail, 100, 0));
    for i in 2..=(MAX_TOASTS + 2) {
        bar.push_toast(ToastItem::new(
            i as u64,
            format!("T{i}"),
            ToastSeverity::Info,
            200,
            100,
        ));
    }
    assert_eq!(bar.toasts().len(), MAX_TOASTS);
    assert!(bar.toasts().iter().any(|t| t.id == 1));
    // Clock regression (now_ms < created_ms) fails closed without expiring.
    assert_eq!(bar.sweep_expired(50), 0);
    // At t=300, all non-sticky toasts expire while sticky remains.
    assert_eq!(bar.sweep_expired(300), MAX_TOASTS - 1);
    assert_eq!(bar.toasts().len(), 1);
    assert_eq!(bar.toasts()[0].id, 1);

    let mut picker = ThemePickerModel::new(11, "Theme", ThemeId::SharbhDark, false);
    assert_eq!(ThemePickerModel::preset_count(), ThemeId::ALL.len());
    assert_eq!(picker.prev_theme(), ThemeId::HcLight);
    assert_eq!(picker.next_theme(), ThemeId::SharbhDark);
    assert!(picker.toggle_cvd_safe());
    assert!(picker.cvd_safe());

    let nodes = vec![
        TreeNodeModel::branch(1, None, 0, "Root", true),
        TreeNodeModel::leaf(2, Some(0), 1, "Café").with_disabled(false),
        TreeNodeModel::leaf(3, Some(0), 1, "Disabled").with_disabled(true),
        TreeNodeModel::leaf(4, Some(0), MAX_PRANGRI_TREE_DEPTH + 4, "Deep"),
        // Cycle: node 4 points to node 5 and node 5 points to node 4.
        TreeNodeModel::branch(5, Some(5), 1, "CycleA", true),
        TreeNodeModel::branch(6, Some(4), 2, "CycleB", true),
    ];
    let mut tree = TreeViewModel::new(12, "Files", nodes);
    assert_eq!(tree.nodes()[3].depth, MAX_PRANGRI_TREE_DEPTH);
    assert_eq!(tree.nodes()[3].visual_indent(), MAX_VISUAL_INDENT);
    // Cycle nodes 4 and 5 fail closed and are hidden.
    assert_eq!(tree.visible_indices(), vec![0, 1, 2, 3]);
    assert_eq!(tree.move_next(), Some(1));
    assert_eq!(tree.move_next(), Some(3)); // skips disabled index 2
    tree.set_filter("cafe");
    assert_eq!(tree.filtered_visible_indices(), vec![1]);
    tree.set_filter("");
    assert_eq!(tree.active_node(), Some(0));
    assert_eq!(tree.move_prev(), Some(3));
    assert_eq!(tree.move_next(), Some(0));
    assert_eq!(tree.toggle_expand_active(), Some(false));
    assert_eq!(tree.visible_indices(), vec![0]);
}

#[test]
fn theme_picker_defaults_to_system_polarity_and_resolves_pair() {
    let mut picker = ThemePickerModel::new(13, "Theme", ThemeId::PrangriDark, false);
    assert_eq!(picker.polarity(), ThemePolarityMode::System);
    assert_eq!(
        picker.resolve_theme_for_os_light(true),
        ThemeId::PrangriLight
    );
    assert_eq!(
        picker.resolve_theme_for_os_light(false),
        ThemeId::PrangriDark
    );
    assert_eq!(picker.cycle_polarity(), ThemePolarityMode::Light);
    assert_eq!(
        picker.resolve_theme_for_os_light(false),
        ThemeId::PrangriLight
    );
    assert_eq!(picker.cycle_polarity(), ThemePolarityMode::Dark);
    assert_eq!(
        picker.resolve_theme_for_os_light(true),
        ThemeId::PrangriDark
    );
    assert_eq!(picker.cycle_polarity(), ThemePolarityMode::System);
}

#[test]
fn progress_crumb_and_accordion_match_m3b_batch2_contracts() {
    let mut meter = ProgressMeterModel::new(14, "Build sk-proj-secret123456", 15_000);
    assert_eq!(meter.value_bps(), MAX_PROGRESS_BPS);
    assert_eq!(meter.percent(), 100);
    assert!(!meter.label().contains("sk-proj-secret"));
    assert!(meter.label().contains("[REDACTED"));
    meter.set_value_bps(5_000);
    assert_eq!(meter.format_ascii_bar(), "[####....] 50%");
    meter = meter.with_status_tag("Syncing");
    assert_eq!(meter.format_ascii_bar(), "[####....] Syncing");
    for i in 0..(MAX_SPARKLINE_SAMPLES + 5) {
        meter.push_sample((i as u16) * 500);
    }
    assert_eq!(meter.samples().len(), MAX_SPARKLINE_SAMPLES);
    assert_eq!(meter.samples()[0], 2_500);
    assert_eq!(meter.samples()[MAX_SPARKLINE_SAMPLES - 1], MAX_PROGRESS_BPS);

    let segs: Vec<CrumbSegment> = (0..MAX_CRUMB_SEGMENTS + 4)
        .map(|i| CrumbSegment::new(i as u64, format!("Dir{i}")).with_disabled(i == 1))
        .collect();
    let mut trail = CrumbTrailModel::new(15, "Path", segs);
    assert_eq!(trail.segments().len(), MAX_CRUMB_SEGMENTS);
    assert_eq!(trail.active_index(), Some(0));
    assert_eq!(trail.move_next(), Some(2)); // skips disabled index 1
    assert_eq!(trail.activate_focused(), Some(2));
    assert_eq!(trail.format_folded(12), "Dir0 / ... / Dir15");

    let sections = vec![
        AccordionSection::new(1, "First", "Body1", true),
        AccordionSection::new(2, "Disabled", "Body2", false).with_disabled(true),
        AccordionSection::new(3, "Third", "Body3", false),
    ];
    let mut single = AccordionGroupModel::new(16, "Prefs", sections.clone(), false);
    assert_eq!(single.move_next(), Some(2));
    assert_eq!(single.toggle_active(), Some(true));
    assert!(!single.sections()[0].expanded);
    assert!(single.sections()[2].expanded);
    assert_eq!(single.toggle_section(1), None);

    let mut multi = AccordionGroupModel::new(17, "Multi", sections, true);
    assert_eq!(multi.toggle_section(2), Some(true));
    assert!(multi.sections()[0].expanded);
    assert!(multi.sections()[2].expanded);
}

#[test]
fn data_table_and_dialog_sheet_match_m3b_batch2_contracts() {
    let cols = vec![
        TableColumn::new(1, "Name", 2),
        TableColumn::new(2, "Val", 8),
    ];
    let rows = vec![
        TableRow::new(1, vec!["zeta".to_owned(), "1".to_owned()]),
        TableRow::new(2, vec!["Café".to_owned(), "2".to_owned()]).with_disabled(true),
        TableRow::new(3, vec!["alpha".to_owned(), "3".to_owned()]),
        TableRow::new(4, vec!["alpha".to_owned(), "4".to_owned()]),
    ];
    let mut table = DataTableModel::new(18, "Items", cols, rows);
    assert_eq!(table.columns()[0].width_chars, 4);
    assert_eq!(table.matching_row_indices("cafe"), vec![1]);

    table.sort_by_column(0, SortOrder::Ascending);
    assert_eq!(table.sort_state(), (Some(0), SortOrder::Ascending));
    assert_eq!(table.display_order(), &[2, 3, 1, 0]);
    assert_eq!(table.active_raw_row_index(), Some(2));
    assert_eq!(table.move_next(), Some(1));
    assert_eq!(table.move_next(), Some(3)); // skips disabled raw row 1 at display index 2

    table.sort_by_column(0, SortOrder::Descending);
    assert_eq!(table.display_order(), &[0, 1, 2, 3]);
    table.sort_by_column(99, SortOrder::Ascending);
    assert_eq!(table.sort_state(), (None, SortOrder::None));
    assert_eq!(table.display_order(), &[0, 1, 2, 3]);

    let mut sheet = DialogSheetModel::new(
        19,
        "Confirm",
        "Proceed?",
        vec![ActionItemModel::new(1, "OK", "")],
        false,
    );
    assert!(!sheet.open_sheet(true));
    assert!(!sheet.is_visible(false));
    assert!(sheet.open_sheet(false));
    assert!(sheet.is_visible(false));
    assert!(!sheet.is_visible(true));
    assert!(sheet.is_bottom_sheet(639));
    assert!(!sheet.is_bottom_sheet(640));
    assert!(sheet.close_sheet());
    assert!(!sheet.is_open());
}

#[test]
fn m3b_batch3_stepper_chips_menu_logs_and_shortcuts() {
    use srx_kit::{
        ChipGroupModel, ChipItem, ContextMenuModel, LogEntry, LogLevel, LogStreamViewerModel,
        MAX_LOG_ENTRIES, MenuItem, NumericStepperModel, ShortcutEntry, ShortcutHelpSheetModel,
    };

    // NumericStepper: inverted bounds normalize, saturating step, disabled/read-only guard.
    let mut stepper = NumericStepperModel::new(20, "Font\x1b[31m Size", 28, 10, 0, 99)
        .with_unit("px")
        .with_page_step(5);
    assert_eq!(stepper.bounds_range(), (10, 28));
    assert_eq!(stepper.value(), 28);
    assert_eq!(stepper.format_display(), "28 px");
    assert!(stepper.step_down());
    assert_eq!(stepper.value(), 27);
    assert!(stepper.page_down());
    assert_eq!(stepper.value(), 22);
    assert!(stepper.step_by(i64::MIN)); // saturates to 10
    assert_eq!(stepper.value(), 10);
    assert!(!stepper.step_down());
    assert!(stepper.set_max());
    assert_eq!(stepper.value(), 28);
    let mut ro_mut = stepper.clone().with_read_only(true);
    assert!(!ro_mut.step_down());
    let mut dis = stepper.with_disabled(true);
    assert!(!dis.set_min());

    // ChipGroup: roving skips disabled, single-select clears peers, removal refocuses.
    let mut chips = ChipGroupModel::new(
        21,
        "Filters",
        vec![
            ChipItem::new(1, "Alpha").with_disabled(true),
            ChipItem::new(2, "Beta").with_removable(true),
            ChipItem::new(3, "Gamma").with_selected(true),
        ],
        false,
    );
    assert_eq!(chips.active_index(), Some(1));
    assert_eq!(chips.move_next(), Some(2));
    assert_eq!(chips.move_next(), Some(1));
    assert_eq!(chips.toggle_active(), Some(1));
    assert!(chips.chips()[1].selected);
    assert!(!chips.chips()[2].selected);
    assert_eq!(chips.chips()[0].format_marker(), "[- Alpha]");
    assert_eq!(chips.chips()[1].format_marker(), "[* Beta x]");
    let removed = chips.remove_active();
    assert_eq!(removed.map(|c| c.id), Some(2));
    assert_eq!(chips.active_index(), Some(1));

    // ContextMenu: skips separators/disabled, clamps origin, activates & closes.
    let mut menu = ContextMenuModel::new(
        22,
        "Actions",
        vec![
            MenuItem::separator(1),
            MenuItem::action(2, "Open").with_shortcut("Enter"),
            MenuItem::action(3, "Disabled").with_disabled(true),
            MenuItem::action(4, "Close"),
        ],
        500,
        -20,
        true,
    );
    assert_eq!(menu.active_index(), Some(1));
    assert_eq!(menu.move_next(), Some(3));
    assert_eq!(menu.move_prev(), Some(1));
    assert_eq!(menu.clamped_origin(200, 100, 80, 40), (120, 0));
    assert_eq!(menu.activate_active(), Some(2));
    assert!(!menu.is_open());

    // LogStreamViewer: level rank, folded query filter, follow_tail, ring cap.
    let mut logs = LogStreamViewerModel::new(23, "Logs");
    logs.push_entry(LogEntry::new(1, 1, LogLevel::Trace, "sys", "boot"));
    logs.push_entry(LogEntry::new(2, 2, LogLevel::Warn, "net", "Retry Alpha"));
    logs.push_entry(LogEntry::new(
        3,
        3,
        LogLevel::Error,
        "fs",
        "Disk ALPHA full",
    ));
    assert_eq!(logs.filtered_count(), 3);
    logs.set_min_level(LogLevel::Warn);
    assert_eq!(logs.filtered_count(), 2);
    logs.set_filter_query("alpha");
    assert_eq!(logs.filtered_indices(), vec![1, 2]);
    assert_eq!(logs.visible_entries(1)[0].id, 3);
    logs.set_follow_tail(false);
    assert_eq!(logs.visible_entries(1)[0].id, 2);
    logs.set_min_level(LogLevel::Trace);
    logs.set_filter_query("");
    let capped = LogStreamViewerModel::new(25, "Capped").with_max_entries(usize::MAX);
    assert_eq!(capped.max_entries(), MAX_LOG_ENTRIES);
    let mut ring = LogStreamViewerModel::new(26, "Ring").with_max_entries(4);
    for i in 0..6u64 {
        ring.push_entry(LogEntry::new(i + 1, i, LogLevel::Info, "t", "m"));
    }
    assert_eq!(ring.entries().len(), 4);
    assert_eq!(ring.filtered_count(), 4);
    assert_eq!(ring.entries().front().map(|e| e.id), Some(3));
    assert_eq!(ring.entries().back().map(|e| e.id), Some(6));

    // ShortcutHelpSheet: Unicode-folded matching across category, chord, and description.
    let mut sheet = ShortcutHelpSheetModel::new(
        24,
        "Shortcuts",
        vec![
            ShortcutEntry::new(1, "Editor", "Cmd+P", "Quick Open"),
            ShortcutEntry::new(2, "Nav", "Alt+A", "Minimize Approval"),
        ],
        true,
    );
    sheet.set_filter_query("alt+a");
    assert_eq!(sheet.filtered_indices(), vec![1]);
    sheet.set_filter_query("quick");
    assert_eq!(sheet.filtered_indices(), vec![0]);
}

#[test]
fn m3b_batch4_slider_radio_pagination_inspector_and_alert() {
    use srx_kit::{
        AlertBannerModel, MAX_INSPECTOR_ROWS, PaginationBarModel, PropertyEntry,
        PropertyInspectorModel, RadioGroupModel, RadioOption, RadioOrientation, RangeSliderModel,
        SliderThumb, ToastSeverity,
    };

    // RangeSlider: inverted bounds, extreme i64::MIN..=i64::MAX span, dual-thumb ordering, RO/disabled.
    let mut slider = RangeSliderModel::range(30, "Window", 100, 10, 5, 80, 30).with_unit("%");
    assert_eq!(slider.bounds_range(), (10, 100));
    assert_eq!((slider.low(), slider.high()), (30, 80));
    assert_eq!(slider.format_display(), "30..80 %");
    assert!(slider.step_up());
    assert_eq!(slider.low(), 35);
    slider.toggle_active_thumb();
    assert_eq!(slider.active_thumb(), SliderThumb::High);
    assert!(slider.page_down());
    assert_eq!(slider.high(), 35); // clamped to low
    let mut ro = slider.clone().with_read_only(true);
    assert!(!ro.step_down());
    let mut dis = slider.with_disabled(true);
    assert!(!dis.step_up());

    let extreme = RangeSliderModel::single(31, "Extreme", i64::MIN, i64::MAX, 1, 0);
    assert_eq!(extreme.thumb_ratio_bps(i64::MIN), 0);
    assert_eq!(extreme.thumb_ratio_bps(i64::MAX), 10_000);
    assert_eq!(extreme.thumb_ratio_bps(0), 5_000);

    // RadioGroup: disabled skipping, mutually exclusive selection, markers.
    let mut radio = RadioGroupModel::new(
        32,
        "Mode",
        vec![
            RadioOption::new(1, "Off").with_disabled(true),
            RadioOption::new(2, "Safe"),
            RadioOption::new(3, "Fast"),
        ],
        RadioOrientation::Horizontal,
    )
    .with_selected(1);
    assert_eq!(radio.selected_index(), Some(1));
    assert_eq!(radio.move_next(), Some(2));
    assert_eq!(radio.select_active(), Some(2));
    assert_eq!(radio.selected_index(), Some(2));
    assert_eq!(radio.options()[0].format_marker(false), "(-) Off");
    assert_eq!(radio.options()[2].format_marker(true), "(o) Fast");

    // PaginationBar: bounds, navigation, responsive compact vs wide formatting.
    let mut pager = PaginationBarModel::new(33, "Pages", 0, 10);
    assert_eq!(pager.current_page(), 1);
    assert_eq!(pager.format_bar(20), "[<] 1/10 [>]");
    assert!(pager.format_bar(40).contains("[Prev]"));
    assert!(pager.next_page());
    assert_eq!(pager.current_page(), 2);
    assert!(pager.last_page());
    assert_eq!(pager.current_page(), 10);
    assert!(!pager.next_page());
    assert!(pager.first_page());
    assert_eq!(pager.current_page(), 1);

    // PropertyInspector: folded filter, row cap, read-only activation guard.
    let mut inspector = PropertyInspectorModel::new(
        34,
        "Props",
        vec![
            PropertyEntry::new(1, "UI", "Theme", "Dark").with_read_only(true),
            PropertyEntry::new(2, "Net", "Peer", "Alpha"),
        ],
    );
    assert_eq!(inspector.activate_active(), None); // row 0 is read-only
    inspector.set_filter_query("alpha");
    assert_eq!(inspector.filtered_count(), 1);
    assert_eq!(inspector.activate_active(), Some(2));
    for i in 0..MAX_INSPECTOR_ROWS {
        let _ = inspector.push_entry(PropertyEntry::new((i + 10) as u64, "S", "K", "V"));
    }
    assert_eq!(inspector.entries().len(), MAX_INSPECTOR_ROWS);

    // AlertBanner: empty action dropped, non-dismissible guard, format markers.
    let mut locked =
        AlertBannerModel::new(35, ToastSeverity::Fail, "Disk", "Full").with_action_label("   ");
    assert!(locked.action_label().is_none());
    assert!(!locked.dismiss());
    assert_eq!(locked.format_banner(), "[FAIL] Disk: Full");
    let mut banner = AlertBannerModel::new(36, ToastSeverity::Warn, "Sync", "Pending")
        .with_action_label("Retry")
        .with_dismissible(true);
    assert_eq!(banner.format_banner(), "[WARN] Sync: Pending [Retry] [Esc]");
    assert!(banner.dismiss());
    assert!(banner.is_dismissed());
    banner.reopen();
    assert!(!banner.is_dismissed());
}

#[test]
fn m3b_batch5_textarea_combobox_segmented_tooltip_and_kpi() {
    use srx_kit::{
        ActionItemModel, ComboboxModel, KpiStatCardModel, MAX_STAT_SAMPLES,
        MAX_TEXT_AREA_LINE_BYTES, SegmentItem, SegmentedControlModel, TextAreaModel, ToastSeverity,
        TooltipPopoverModel,
    };

    // TextArea: multi-line set, newline, backspace merge, RO/disabled, byte cap.
    let mut area = TextAreaModel::new(40, "Notes", "Type...").with_text("hi");
    assert!(area.insert_char('\n'));
    assert!(area.insert_char('!'));
    assert_eq!(area.text(), "hi\n!");
    assert!(area.backspace());
    assert!(area.backspace());
    assert_eq!(area.text(), "hi");
    let mut ro = area.clone().with_read_only(true);
    assert!(!ro.insert_char('x'));
    let mut dis = area.clone().with_disabled(true);
    assert!(!dis.insert_newline());
    let long = "a".repeat(MAX_TEXT_AREA_LINE_BYTES + 40);
    area.set_text(&long);
    assert_eq!(area.lines()[0].len(), MAX_TEXT_AREA_LINE_BYTES);

    // Combobox: folded filter, disabled skip, commit closes dropdown.
    let mut combo = ComboboxModel::new(
        41,
        "Font",
        "Search...",
        vec![
            ActionItemModel::new(1, "Disabled Alpha", "").with_disabled(true),
            ActionItemModel::new(2, "Sharbh Go", ""),
            ActionItemModel::new(3, "JetBrains Mono", ""),
        ],
    );
    combo.open();
    combo.set_query("mono");
    assert_eq!(combo.filtered_indices(), &[2]);
    assert_eq!(combo.commit_active(), Some(2));
    assert!(!combo.is_open());
    assert_eq!(combo.selected_index(), Some(2));
    combo.set_query("");
    assert_eq!(combo.active_filtered_index(), Some(1)); // skips disabled index 0
    assert_eq!(combo.move_next(), Some(2));

    // SegmentedControl: disabled skip and canonical ASCII markers.
    let mut seg = SegmentedControlModel::new(
        42,
        "EOL",
        vec![
            SegmentItem::new(1, "LF"),
            SegmentItem::new(2, "Legacy").with_disabled(true),
            SegmentItem::new(3, "CRLF"),
        ],
    )
    .with_selected(0);
    assert_eq!(seg.items()[0].format_marker(true), "[*LF*]");
    assert_eq!(seg.items()[1].format_marker(false), "[-] Legacy");
    assert_eq!(seg.move_next(), Some(2));
    assert_eq!(seg.select_active(), Some(2));
    assert_eq!(seg.selected_index(), Some(2));

    // TooltipPopover: origin clamping and open/close.
    let mut tip = TooltipPopoverModel::new(43, "Hint", "Body", 900, -10, true);
    assert_eq!(tip.clamped_origin(200, 100, 50, 20), (150, 0));
    tip.set_open(false);
    assert!(!tip.is_open());

    // KpiStatCard: delta clamping/formatting and sparkline ring eviction.
    let mut kpi = KpiStatCardModel::new(44, "p95", "1.8", ToastSeverity::Pass)
        .with_unit("ms")
        .with_delta_bps(-120);
    assert_eq!(kpi.format_delta(), "[-1.2%]");
    assert_eq!(kpi.format_summary(), "p95: 1.8ms [-1.2%]");
    for i in 0..(MAX_STAT_SAMPLES + 5) {
        kpi.push_sample((i * 100) as u16);
    }
    assert_eq!(kpi.samples().len(), MAX_STAT_SAMPLES);
    assert_eq!(kpi.samples().front().copied(), Some(500));
}

#[test]
fn m3b_batch6_divider_search_empty_tab_panel_and_wizard() {
    use srx_kit::{
        EmptyStateCardModel, MAX_PANEL_LINES, MAX_SPLIT_RATIO_BP, MAX_TAB_PANELS, MAX_WIZARD_STEPS,
        MIN_SPLIT_RATIO_BP, SearchFilterBarModel, SplitDividerModel, SplitTabOrientation,
        StepperWizardModel, TabPanelContainerModel, TabPanelPage, ToastSeverity, WizardOrientation,
        WizardStep, WizardStepStatus,
    };

    // SplitDivider: ratio clamp, drag preview/commit/revert, disabled guard, split_extents.
    let mut div_m =
        SplitDividerModel::new(45, "Split", SplitTabOrientation::Row, 100, 4).with_step_bp(10);
    assert_eq!(div_m.ratio_bp(), MIN_SPLIT_RATIO_BP);
    assert_eq!(div_m.step_bp(), 50);
    assert!(div_m.begin_drag());
    assert_eq!(div_m.preview_ratio_bp(12_000), Some(MAX_SPLIT_RATIO_BP));
    assert_eq!(div_m.ratio_bp(), MIN_SPLIT_RATIO_BP);
    assert_eq!(div_m.effective_ratio_bp(), MAX_SPLIT_RATIO_BP);
    assert!(div_m.revert_drag());
    assert_eq!(div_m.effective_ratio_bp(), MIN_SPLIT_RATIO_BP);
    assert!(div_m.begin_drag());
    assert_eq!(div_m.preview_ratio_bp(5_000), Some(5_000));
    assert!(div_m.commit_drag());
    assert_eq!(div_m.ratio_bp(), 5_000);
    assert_eq!(div_m.split_extents(204), (100, 100));
    let mut div_dis = SplitDividerModel::new(46, "Locked", SplitTabOrientation::Column, 5_000, 0)
        .with_disabled(true);
    assert!(!div_dis.nudge_step(true));
    assert!(!div_dis.begin_drag());

    // SearchFilterBar: match wrap, toggles, Escape clear-then-dismiss, scrubbing.
    let mut bar = SearchFilterBarModel::new(47, "Find", "Type...")
        .with_query("ab\x1b[31mcd")
        .with_matches(3, 3);
    assert_eq!(bar.query(), "abcd");
    assert_eq!(bar.next_match(), 1);
    assert_eq!(bar.prev_match(), 3);
    assert!(bar.toggle_case_sensitive());
    assert!(bar.case_sensitive());
    assert!(bar.toggle_whole_word());
    assert!(bar.whole_word());
    assert!(bar.handle_escape());
    assert!(bar.query().is_empty());
    assert!(!bar.is_dismissed());
    assert!(bar.handle_escape());
    assert!(bar.is_dismissed());
    assert!(bar.set_query("fresh"));
    assert!(!bar.is_dismissed());

    // EmptyStateCard: whitespace CTA drop and disabled guard.
    let empty_ws =
        EmptyStateCardModel::new(48, ToastSeverity::Info, "Empty", "None").with_action("   ");
    assert_eq!(empty_ws.action_label(), None);
    assert!(!empty_ws.can_activate());
    let empty_dis = EmptyStateCardModel::new(49, ToastSeverity::Warn, "Locked", "Read-only")
        .with_action("Install")
        .with_action_disabled(true);
    assert_eq!(empty_dis.action_label(), Some("Install"));
    assert!(!empty_dis.can_activate());

    // TabPanelContainer: caps, disabled skip, scroll reset on tab switch.
    let many_lines: Vec<String> = (0..(MAX_PANEL_LINES + 10))
        .map(|i| format!("line-{i}"))
        .collect();
    let mut pages: Vec<TabPanelPage> = (0..(MAX_TAB_PANELS + 4))
        .map(|i| TabPanelPage::new(i as u64 + 1, format!("T{i}"), many_lines.clone()))
        .collect();
    pages[1] = pages[1].clone().with_disabled(true);
    let mut tabs = TabPanelContainerModel::new(50, "Panels", pages);
    assert_eq!(tabs.pages().len(), MAX_TAB_PANELS);
    assert_eq!(tabs.pages()[0].lines.len(), MAX_PANEL_LINES);
    assert_eq!(tabs.pages()[1].format_marker(false), "[-] T1");
    assert_eq!(tabs.scroll_by(5, 4), 5);
    assert!(tabs.step_next());
    assert_eq!(tabs.active_index(), 2);
    assert_eq!(tabs.scroll_row(), 0);
    assert!(!tabs.set_active(1));

    // StepperWizard: non-color markers, advance/retreat skipping disabled, cap.
    let mut steps: Vec<WizardStep> = (0..(MAX_WIZARD_STEPS + 3))
        .map(|i| WizardStep::new(i as u64 + 1, format!("S{i}"), "detail"))
        .collect();
    steps[0].status = WizardStepStatus::Active;
    steps[1].disabled = true;
    let mut wiz =
        StepperWizardModel::new(51, "Import", steps).with_orientation(WizardOrientation::Vertical);
    assert_eq!(wiz.steps().len(), MAX_WIZARD_STEPS);
    assert_eq!(wiz.steps()[0].format_row(), "[*] S0");
    assert!(wiz.advance());
    assert_eq!(wiz.active_index(), 2);
    assert_eq!(wiz.steps()[0].status, WizardStepStatus::Completed);
    assert_eq!(wiz.steps()[2].status, WizardStepStatus::Active);
    assert!(wiz.retreat());
    assert_eq!(wiz.active_index(), 0);
    assert_eq!(wiz.steps()[2].status, WizardStepStatus::Pending);
}

#[test]
fn m3b_batch7_swatch_calendar_drawer_kanban_and_terminal() {
    use srx_kit::{
        CalendarDate, CalendarGridModel, ColorSwatch, ColorSwatchPickerModel, DrawerEdge,
        DrawerSheetModel, KanbanBoardModel, KanbanCard, KanbanColumn, KanbanPriority,
        MAX_COLOR_SWATCHES, MAX_DRAWER_LINES, MAX_KANBAN_CARDS, MAX_SWATCH_COLUMNS, TerminalLine,
        TerminalLineKind, TerminalPaneModel, days_in_month, is_leap_year, weekday_sun0,
    };

    // ColorSwatchPicker: caps, #RRGGBB marker, disabled-skip 2D navigation, selection.
    let mut swatches: Vec<ColorSwatch> = (0..(MAX_COLOR_SWATCHES + 4))
        .map(|i| ColorSwatch::new(i as u64 + 1, format!("C{i}"), 0xFF00_0000 | (i as u32 * 16)))
        .collect();
    swatches[1] = swatches[1].clone().with_disabled(true);
    let mut picker = ColorSwatchPickerModel::new(52, "Accent", swatches, MAX_SWATCH_COLUMNS + 2)
        .with_selected(0);
    assert_eq!(picker.swatches().len(), MAX_COLOR_SWATCHES);
    assert_eq!(picker.columns(), MAX_SWATCH_COLUMNS);
    assert_eq!(picker.swatches()[0].hex_rgb(), "#000000");
    assert_eq!(picker.swatches()[0].format_marker(true), "[*#000000*]");
    assert!(
        picker.swatches()[1]
            .format_marker(false)
            .starts_with("[-] #")
    );
    assert!(picker.move_horizontal(true));
    assert_eq!(picker.active_index(), 2);
    assert_eq!(picker.select_active(), Some(2));
    assert!(picker.move_vertical(true));
    assert_eq!(picker.active_index(), 10);

    // CalendarDate & CalendarGrid: leap year, clamping, inverted bounds swap, disabled guard.
    assert!(is_leap_year(2024));
    assert!(!is_leap_year(2025));
    assert_eq!(days_in_month(2024, 2), 29);
    assert_eq!(days_in_month(2025, 2), 28);
    assert_eq!(weekday_sun0(2026, 12, 29), 2);
    let leap = CalendarDate::new(2024, 2, 31);
    assert_eq!(leap.format_iso(), "2024-02-29");
    assert_eq!(leap.add_months(12).format_iso(), "2025-02-28");
    let min = CalendarDate::new(2026, 1, 1);
    let max = CalendarDate::new(2026, 12, 31);
    let mut cal = CalendarGridModel::new(53, "Expiry", CalendarDate::new(2027, 3, 1))
        .with_bounds(Some(max), Some(min));
    assert_eq!(cal.min_date(), Some(min));
    assert_eq!(cal.max_date(), Some(max));
    assert_eq!(cal.selected(), max);
    assert!(cal.move_days(-10));
    assert!(cal.commit_focused());
    assert_eq!(cal.selected().format_iso(), "2026-12-21");
    let mut cal_dis = CalendarGridModel::new(54, "Locked", min).with_disabled(true);
    assert!(!cal_dis.move_days(1));

    // DrawerSheet: line cap, whitespace CTA drop, dismissible Escape, scroll bounds.
    let many: Vec<String> = (0..(MAX_DRAWER_LINES + 5))
        .map(|i| format!("row-{i}"))
        .collect();
    let mut drawer =
        DrawerSheetModel::new(55, DrawerEdge::Right, "Preview", many, 240, true).with_action("   ");
    assert_eq!(drawer.lines().len(), MAX_DRAWER_LINES);
    assert_eq!(drawer.action_label(), None);
    assert_eq!(drawer.scroll_by(10, 4), 10);
    assert!(drawer.handle_escape());
    assert!(!drawer.is_open());
    let mut pinned = DrawerSheetModel::new(56, DrawerEdge::Left, "Pinned", vec![], 200, true)
        .with_dismissible(false);
    assert!(!pinned.handle_escape());
    assert!(pinned.is_open());

    // KanbanBoard: priority tags, move_active_card, disabled block, capacity guard.
    let c0 = KanbanCard::new(1, "Task A", KanbanPriority::P0);
    let c1 = KanbanCard::new(2, "Locked", KanbanPriority::P2).with_disabled(true);
    assert_eq!(c0.format_row(true), ">[P0] Task A");
    let full_cards: Vec<KanbanCard> = (0..MAX_KANBAN_CARDS)
        .map(|i| KanbanCard::new(100 + i as u64, "X", KanbanPriority::P3))
        .collect();
    let mut board = KanbanBoardModel::new(
        57,
        "Queue",
        vec![
            KanbanColumn::new(1, "Todo", vec![c0, c1]),
            KanbanColumn::new(2, "Doing", vec![]),
            KanbanColumn::new(3, "Full", full_cards),
        ],
    );
    assert!(board.move_active_card(1));
    assert_eq!(board.columns()[1].cards.len(), 1);
    assert!(!board.move_active_card(1));
    assert!(board.move_column(-1));
    assert!(!board.move_active_card(1));

    // TerminalPane: ring eviction, TAIL/HOLD transitions, scrubbing, clear.
    let mut term = TerminalPaneModel::new(58, "Output").with_max_lines(4);
    for i in 0..6u64 {
        term.push_line(TerminalLine::new(
            i,
            TerminalLineKind::Command,
            format!("cmd-{i}\x1b[32m"),
        ));
    }
    assert_eq!(term.lines().len(), 4);
    assert_eq!(term.lines().front().map(|l| l.text.as_str()), Some("cmd-2"));
    assert!(term.follow_tail());
    assert_eq!(term.scroll_by(-1, 2), 1);
    assert!(!term.follow_tail());
    assert_eq!(term.scroll_by(1, 2), 2);
    assert!(term.follow_tail());
    term.clear();
    assert!(term.lines().is_empty());
}

#[test]
fn m3b_batch8_hotkey_rating_time_chart_and_notifications() {
    use srx_kit::{
        ChartBar, HotkeyRecorderModel, KeyBinding, MAX_CHART_BARS, MAX_RATING_STARS,
        MetricBarChartModel, NotificationCenterModel, NotificationEntry, RatingControlModel,
        TimeFieldSegment, TimeInputModel, TimeValue, ToastSeverity,
    };

    // HotkeyRecorder: format_chord, recording/cancel/record, empty reject, allow_clear/disabled, scrub.
    let mut rec = HotkeyRecorderModel::new(
        59,
        "Palette",
        Some(KeyBinding::new(true, false, true, false, "p\x1b[31m")),
    );
    assert_eq!(rec.display_chord(), "Ctrl+Shift+p");
    assert!(rec.begin_recording());
    assert_eq!(rec.display_chord(), "[Press keys...]");
    assert!(!rec.record_binding(KeyBinding::new(false, false, false, false, "   ")));
    assert!(rec.is_recording());
    assert!(rec.cancel_recording());
    assert!(!rec.is_recording());
    assert!(rec.record_binding(KeyBinding::new(true, false, false, false, "K")));
    assert_eq!(rec.display_chord(), "Ctrl+K");
    assert!(rec.clear_binding());
    assert_eq!(rec.display_chord(), "[Unbound]");
    let mut rec_locked = HotkeyRecorderModel::new(
        60,
        "Locked",
        Some(KeyBinding::new(true, false, false, false, "Q")),
    )
    .with_allow_clear(false)
    .with_disabled(true);
    assert!(!rec_locked.clear_binding());
    assert!(!rec_locked.begin_recording());

    // RatingControl: clamp, format_stars, allow_clear=false floor, read_only/disabled guards.
    let rate = RatingControlModel::new(61, "Trust", 20, 15);
    assert_eq!(rate.max_stars(), MAX_RATING_STARS);
    assert_eq!(rate.value(), MAX_RATING_STARS);
    let mut r5 = RatingControlModel::new(62, "Score", 5, 0).with_allow_clear(false);
    assert_eq!(r5.value(), 1);
    assert!(!r5.set_value(0));
    assert_eq!(r5.format_stars(), "[*][ ][ ][ ][ ] (1/5)");
    assert!(r5.jump_max());
    assert_eq!(r5.format_stars(), "[*][*][*][*][*] (5/5)");
    let mut r_ro = RatingControlModel::new(63, "RO", 5, 3).with_read_only(true);
    assert!(!r_ro.step(1));
    let r_dis = RatingControlModel::new(64, "Dis", 3, 2).with_disabled(true);
    assert_eq!(r_dis.format_stars(), "[-][-][-] (2/3)");

    // TimeInput: clamp, 24h/12h formatting, wraparound, hidden-seconds fallback.
    let t0 = TimeValue::new(99, 99, 99);
    assert_eq!(t0.format_24h(true), "23:59:59");
    assert_eq!(TimeValue::new(0, 5, 0).format_12h(false), "12:05 AM");
    assert_eq!(TimeValue::new(13, 5, 9).format_12h(true), "01:05:09 PM");
    let mut time = TimeInputModel::new(65, "Cutoff", TimeValue::new(23, 0, 59));
    assert!(time.step_segment(1));
    assert_eq!(time.value().hour, 0);
    assert!(time.set_segment(TimeFieldSegment::Minute));
    assert!(time.step_segment(-1));
    assert_eq!(time.value().minute, 59);
    let time_no_sec = TimeInputModel::new(66, "HHMM", TimeValue::new(9, 30, 0)).with_seconds(false);
    assert_eq!(time_no_sec.format_display(), "09:30");

    // MetricBarChart: bar cap, max_value=0 fail-closed, u128 ratio safety, navigation.
    let bars: Vec<ChartBar> = (0..(MAX_CHART_BARS + 5))
        .map(|i| {
            ChartBar::new(
                i as u64 + 1,
                format!("B{i}"),
                (i as u64) * 10,
                ToastSeverity::Info,
            )
        })
        .collect();
    let mut chart = MetricBarChartModel::new(67, "Latency", bars)
        .with_unit("us")
        .with_max_value(0);
    assert_eq!(chart.bars().len(), MAX_CHART_BARS);
    assert_eq!(chart.effective_max_value(), 1);
    assert_eq!(chart.bar_ratio_bps(u64::MAX), 10_000);
    assert!(chart.jump_last());
    assert_eq!(chart.active_index(), MAX_CHART_BARS - 1);
    assert!(chart.jump_first());
    assert_eq!(chart.active_index(), 0);

    // NotificationCenter: eviction + O(1) unread_count, mark_read, mark_all_read, filter, dismiss.
    let mut inbox = NotificationCenterModel::new(68, "Alerts").with_max_entries(3);
    inbox.push(NotificationEntry::new(1, ToastSeverity::Info, "A", "1", 10));
    inbox.push(NotificationEntry::new(2, ToastSeverity::Warn, "B", "2", 20).with_read(true));
    inbox.push(NotificationEntry::new(3, ToastSeverity::Fail, "C", "3", 30));
    assert_eq!(inbox.unread_count(), 2);
    inbox.push(NotificationEntry::new(4, ToastSeverity::Pass, "D", "4", 40));
    assert_eq!(inbox.entries().len(), 3);
    assert_eq!(inbox.unread_count(), 2);
    assert!(inbox.mark_read(3));
    assert_eq!(inbox.unread_count(), 1);
    inbox.set_unread_only(true);
    assert_eq!(inbox.visible_count(), 1);
    assert!(inbox.dismiss_active());
    assert_eq!(inbox.unread_count(), 0);
    inbox.mark_all_read();
    assert_eq!(inbox.unread_count(), 0);
}

#[test]
fn m3b_batch9_avatar_pin_skeleton_drop_zone_and_markdown() {
    use srx_kit::{
        AvatarBadgeModel, DropRejectReason, FileDropZoneModel, MAX_DROP_FILES, MAX_PIN_CELLS,
        MAX_SKELETON_ROWS, MIN_PIN_CELLS, MarkdownBlockKind, MarkdownViewerModel,
        PinCodeInputModel, PresenceStatus, SkeletonPlaceholderModel, SkeletonVariant,
        format_size_bytes, parse_markdown_lines,
    };

    // AvatarBadge: auto initials, override, presence tags, scrubbing.
    let badge = AvatarBadgeModel::new(69, "  ada\x1b[31m lovelace ", PresenceStatus::Online)
        .with_subtitle("Lead\x07");
    assert_eq!(badge.initials(), "AL");
    assert_eq!(badge.display_name().trim(), "ada lovelace");
    assert_eq!(badge.subtitle(), "Lead");
    assert_eq!(badge.status().tag(), "[ON]");
    let override_badge = badge.with_initials("z");
    assert_eq!(override_badge.initials(), "Z");
    assert_eq!(
        AvatarBadgeModel::new(70, "!!!", PresenceStatus::Away).initials(),
        "??"
    );

    // PinCodeInput: length clamp, masked formatting, alphanumeric, disabled, backspace.
    assert_eq!(
        PinCodeInputModel::new(71, "Short", 2).length(),
        MIN_PIN_CELLS
    );
    assert_eq!(
        PinCodeInputModel::new(72, "Long", 12).length(),
        MAX_PIN_CELLS
    );
    let mut pin = PinCodeInputModel::new(73, "OTP", 4).with_masked(true);
    pin.set_focused(true);
    assert!(!pin.push_char('a'));
    assert!(pin.push_char('1'));
    assert!(pin.push_char('2'));
    assert_eq!(pin.format_cells(), "[*] [*] [>] [_]");
    assert!(pin.backspace());
    assert_eq!(pin.value_string(), "1");
    let mut alpha = PinCodeInputModel::new(74, "Code", 4)
        .with_masked(false)
        .with_alphanumeric(true);
    assert!(alpha.push_char('a'));
    assert_eq!(alpha.format_cells(), "[A] [_] [_] [_]");
    let mut dis = PinCodeInputModel::new(75, "Locked", 4).with_disabled(true);
    assert!(!dis.push_char('9'));

    // SkeletonPlaceholder: row clamp, staggered widths, active toggle.
    let mut skel = SkeletonPlaceholderModel::new(76, "Load", SkeletonVariant::Card, 99);
    assert_eq!(skel.rows(), MAX_SKELETON_ROWS);
    assert!(SkeletonPlaceholderModel::row_width_bps(0) <= 10_000);
    assert!(skel.is_active());
    skel.set_active(false);
    assert!(!skel.is_active());

    // FileDropZone: traversal/unsafe rejection, allowlist, capacity cap, removal.
    let mut zone = FileDropZoneModel::new(77, "Configs").with_allowed_extensions(["json"]);
    assert_eq!(
        zone.try_add_file(1, "../evil.json", 10),
        Err(DropRejectReason::UnsafeName)
    );
    assert_eq!(
        zone.try_add_file(2, "a\\b.json", 10),
        Err(DropRejectReason::UnsafeName)
    );
    assert_eq!(
        zone.try_add_file(3, "bad\x1b[31m.json", 10),
        Err(DropRejectReason::UnsafeName)
    );
    assert_eq!(
        zone.try_add_file(4, "notes.txt", 10),
        Err(DropRejectReason::DisallowedExtension)
    );
    assert!(zone.try_add_file(5, "settings.json", 2_048).is_ok());
    assert_eq!(format_size_bytes(2_048), "2 KB");
    assert!(zone.remove_active());
    assert!(zone.files().is_empty());
    let mut full = FileDropZoneModel::new(78, "Bulk");
    for i in 0..MAX_DROP_FILES {
        assert!(full.try_add_file(i as u64, &format!("f{i}.log"), 1).is_ok());
    }
    assert_eq!(
        full.try_add_file(999, "overflow.log", 1),
        Err(DropRejectReason::CapacityFull)
    );

    // MarkdownViewer: scrub before fence/heading detection (ee68d178), bounded scroll.
    let lines = parse_markdown_lines("\x1b[31m# Title\n```\n# not-heading\n```\n- item\n---");
    assert_eq!(lines[0].kind, MarkdownBlockKind::Heading1);
    assert_eq!(lines[0].text, "Title");
    assert_eq!(lines[1].kind, MarkdownBlockKind::Code);
    assert_eq!(lines[2].kind, MarkdownBlockKind::Bullet);
    assert_eq!(lines[3].kind, MarkdownBlockKind::Rule);
    let mut viewer = MarkdownViewerModel::new(79, "Doc", "a\nb\nc\nd\ne");
    assert_eq!(viewer.scroll_by(10, 2), 3);
    assert_eq!(viewer.visible_lines(2).len(), 2);
}

#[test]
fn m3b_batch10_collapsible_meter_tag_command_bar_and_timeline() {
    use srx_kit::{
        CollapsibleSectionModel, CommandBarItem, CommandBarModel, GaugeZone, MAX_COLLAPSIBLE_LINES,
        MAX_TIMELINE_EVENTS, MeterGaugeModel, TagInputModel, TimelineEvent, TimelineFeedModel,
        ToastSeverity,
    };

    // CollapsibleSection: line cap, toggle, disabled guard, scrub.
    let many_lines: Vec<String> = (0..(MAX_COLLAPSIBLE_LINES + 10))
        .map(|i| format!("L{i}\x1b[31m"))
        .collect();
    let mut sec = CollapsibleSectionModel::new(80, "Details\x07", many_lines, false);
    assert_eq!(sec.summary(), "Details");
    assert_eq!(sec.lines().len(), MAX_COLLAPSIBLE_LINES);
    assert_eq!(sec.lines()[0], "L0");
    assert!(sec.toggle());
    assert!(sec.is_expanded());
    let mut sec_dis = sec.with_disabled(true);
    assert!(!sec_dis.toggle());

    // MeterGauge: min/max normalize, threshold clamp (18ea7fb), u128 ratio safety, zones.
    let mut gauge = MeterGaugeModel::new(81, "VRAM", 100, 0, 150)
        .with_unit("%")
        .with_thresholds(-50, 200, -10);
    assert_eq!(gauge.min(), 0);
    assert_eq!(gauge.max(), 100);
    assert_eq!(gauge.value(), 100);
    assert_eq!(gauge.low(), Some(0));
    assert_eq!(gauge.high(), Some(100));
    assert_eq!(gauge.optimum(), Some(0));
    gauge.set_value(20);
    assert_eq!(gauge.ratio_bps(), 2_000);
    let zoned = MeterGaugeModel::new(82, "Temp", 0, 100, 90).with_thresholds(50, 85, 25);
    assert_eq!(zoned.zone(), GaugeZone::Critical);
    assert_eq!(zoned.zone().tag(), "[CRIT]");
    let high_opt = MeterGaugeModel::new(83, "Score", 0, 100, 90).with_thresholds(40, 80, 95);
    assert_eq!(high_opt.zone(), GaugeZone::Optimum);
    let wide = MeterGaugeModel::new(84, "Wide", i64::MIN, i64::MAX, i64::MAX);
    assert_eq!(wide.ratio_bps(), 10_000);

    // TagInput: live draft scrub (18ea7fb), case-insensitive dedup, disabled guard.
    let mut tags = TagInputModel::new(
        85,
        "Tags",
        vec!["MCP".to_owned(), "mcp".to_owned(), "  ".to_owned()],
    );
    assert_eq!(tags.tags(), &["MCP".to_owned()]);
    tags.set_draft("rust\x1b[32m");
    assert_eq!(tags.draft(), "rust");
    assert!(tags.commit_draft());
    assert_eq!(tags.tags(), &["MCP".to_owned(), "rust".to_owned()]);
    assert!(!tags.try_push_tag("RUST"));
    assert!(tags.remove_last());
    let mut tags_dis = tags.with_disabled(true);
    tags_dis.set_draft("blocked");
    assert!(!tags_dis.commit_draft());
    assert!(!tags_dis.remove_last());

    // CommandBar: skip separator/disabled, toggle state, disabled focus guard (18ea7fb).
    let mut bar = CommandBarModel::new(
        86,
        "Bar",
        vec![
            CommandBarItem::separator(1),
            CommandBarItem::button(2, "Disabled").with_disabled(true),
            CommandBarItem::toggle(3, "Wrap", false),
            CommandBarItem::separator(4),
            CommandBarItem::button(5, "Save").with_shortcut("Cmd+S"),
        ],
    );
    bar.set_focused(true);
    assert_eq!(bar.active_index(), 2);
    assert!(bar.is_item_focused(2));
    assert!(!bar.is_item_focused(1));
    assert_eq!(bar.activate_active(), Some(3));
    assert_eq!(bar.items()[2].format_chip(), "[x] Wrap");
    assert!(bar.move_active(1));
    assert_eq!(bar.active_index(), 4);
    assert!(!bar.move_active(1));
    assert_eq!(bar.items()[4].format_chip(), "[Save] (Cmd+S)");

    // TimelineFeed: O(1) eviction shifts active index (18ea7fb).
    let mut feed = TimelineFeedModel::new(87, "Feed", Vec::new());
    for i in 0..MAX_TIMELINE_EVENTS {
        feed.push_event(TimelineEvent::new(
            i as u64,
            ToastSeverity::Info,
            "00:00",
            "sys",
            format!("ev-{i}\x1b[33m"),
        ));
    }
    assert!(feed.move_active(5));
    assert_eq!(feed.active_index(), 5);
    feed.push_event(TimelineEvent::new(
        999,
        ToastSeverity::Pass,
        "00:01",
        "sys",
        "newest",
    ));
    assert_eq!(feed.events().len(), MAX_TIMELINE_EVENTS);
    assert_eq!(feed.active_index(), 4);
    assert_eq!(feed.events()[0].summary, "ev-1");
}

#[test]
fn m3b_batch11_copy_slider_link_json_and_transfer() {
    use srx_kit::{
        CopyableCodeChipModel, DualRangeSliderModel, JsonTreeInspectorModel, JsonTreeNode,
        JsonValueKind, LinkButtonModel, LinkTargetKind, RangeThumb, TransferItem,
        TransferListModel, TransferSide, validate_safe_href,
    };

    // CopyableCodeChip: masked display, reveal, copy, disabled guard.
    let mut chip = CopyableCodeChipModel::new(88, "Token\x1b[31m", "tok-123\x07").with_masked(true);
    assert_eq!(chip.label(), "Token");
    assert_eq!(chip.raw_value(), "tok-123");
    assert_eq!(chip.display_value(), "********");
    chip.toggle_reveal();
    assert_eq!(chip.display_value(), "tok-123");
    assert!(chip.mark_copied());
    assert!(chip.is_copied());
    let mut chip_dis = chip.with_disabled(true);
    chip_dis.reset_copied();
    assert!(!chip_dis.mark_copied());

    // DualRangeSlider: normalize min/max & low/high, non-crossing step, u128 ratio safety.
    let mut slider = DualRangeSliderModel::new(89, "Band", 100, 0, 80, 20, 15).with_unit("Lc");
    assert_eq!(slider.low(), 20);
    assert_eq!(slider.high(), 80);
    assert_eq!(slider.low_ratio_bps(), 2_000);
    assert_eq!(slider.high_ratio_bps(), 8_000);
    slider.set_active_thumb(RangeThumb::Low);
    assert!(slider.step_active(true));
    assert_eq!(slider.low(), 35);
    slider.set_range(90, 90);
    assert!(!slider.step_active(true));
    let wide = DualRangeSliderModel::new(90, "Wide", i64::MIN, i64::MAX, i64::MIN, i64::MAX, 1);
    assert_eq!(wide.low_ratio_bps(), 0);
    assert_eq!(wide.high_ratio_bps(), 10_000);

    // LinkButton: allowlist scheme validation, fail-closed disable on unsafe href.
    assert_eq!(validate_safe_href("javascript:alert(1)"), None);
    assert_eq!(validate_safe_href("//evil.example/x"), None);
    assert_eq!(
        validate_safe_href("https://sharbh.dev/docs"),
        Some("https://sharbh.dev/docs".to_owned())
    );
    assert_eq!(validate_safe_href("/local"), Some("/local".to_owned()));
    let mut bad = LinkButtonModel::new(91, "Bad", "javascript:void(0)", LinkTargetKind::External);
    assert!(!bad.is_valid());
    assert!(bad.is_disabled());
    assert_eq!(bad.activate(), None);
    let mut good =
        LinkButtonModel::new(92, "Docs", "https://sharbh.dev/docs", LinkTargetKind::Docs);
    assert_eq!(good.activate(), Some("https://sharbh.dev/docs"));
    assert!(good.is_visited());

    // JsonTreeInspector: cycle-safe parent walk, expand/collapse toggle.
    let mut tree = JsonTreeInspectorModel::new(
        93,
        "Cfg",
        vec![
            JsonTreeNode::container(1, None, 0, "root", JsonValueKind::Object, true),
            JsonTreeNode::leaf(2, Some(0), 1, "ok", JsonValueKind::Bool, "true"),
            JsonTreeNode::leaf(3, Some(2), 1, "self_cycle", JsonValueKind::Null, "null"),
            JsonTreeNode::leaf(4, Some(4), 1, "bad_parent", JsonValueKind::Null, "null"),
        ],
    );
    assert_eq!(tree.visible_indices(), vec![0, 1]);
    assert!(tree.toggle_active());
    assert_eq!(tree.visible_indices(), vec![0]);

    // TransferList: ID deduplication, shuttle transfer, disabled guard.
    let mut list = TransferListModel::new(
        94,
        "Caps",
        vec![
            TransferItem::new(1, "a"),
            TransferItem::new(1, "dup"),
            TransferItem::new(2, "b"),
        ],
        vec![TransferItem::new(2, "cross_dup"), TransferItem::new(3, "c")],
    );
    assert_eq!(list.available().len(), 2);
    assert_eq!(list.selected().len(), 1);
    assert_eq!(list.transfer_active(), Some(1));
    assert_eq!(list.available().len(), 1);
    assert_eq!(list.selected().len(), 2);
    list.set_active_side(TransferSide::Selected);
    assert_eq!(list.transfer_active(), Some(1));
    let mut dis = list.with_disabled(true);
    assert_eq!(dis.transfer_active(), None);
}

#[test]
fn m3b_batch12_radial_bento_compare_cta_and_pipeline() {
    use srx_kit::{
        BentoCard, BentoGridModel, ComparisonMatrixModel, ComparisonMode, ComparisonRow, CtaBadge,
        GaugeMetric, GaugeTone, IslandCtaCardModel, MAX_BENTO_CARDS, MAX_CTA_BADGES,
        MAX_GAUGE_METRICS, MAX_PIPELINE_STAGES, PipelineFlowDiagramModel, PipelineStage,
        RadialGaugeStripModel,
    };

    // RadialGaugeStrip: cap, pct clamp, scrub, tone tag.
    let metrics: Vec<GaugeMetric> = (0..(MAX_GAUGE_METRICS + 3))
        .map(|i| GaugeMetric::new(i as u64, "99%\x07", "CPU", "OK", 150, GaugeTone::Ok))
        .collect();
    let strip = RadialGaugeStripModel::new(95, "Health\x1b[31m", metrics);
    assert_eq!(strip.metrics().len(), MAX_GAUGE_METRICS);
    assert_eq!(strip.metrics()[0].pct, 100);
    assert_eq!(strip.metrics()[0].value, "99%");
    assert_eq!(strip.metrics()[0].tone.tag(), "[OK]");

    // BentoGrid: span normalize, href validation, move_active.
    let mut cards: Vec<BentoCard> = (0..(MAX_BENTO_CARDS + 2))
        .map(|i| {
            BentoCard::new(i as u64, 5, "E", "T", "B", GaugeTone::Info)
                .with_foot("F")
                .with_href("javascript:alert(1)")
        })
        .collect();
    cards[0].href = Some("/safe".to_owned());
    let mut bento = BentoGridModel::new(96, "Grid", cards);
    assert_eq!(bento.cards().len(), MAX_BENTO_CARDS);
    assert_eq!(bento.cards()[0].span, 6);
    assert_eq!(bento.cards()[0].href.as_deref(), Some("/safe"));
    assert_eq!(bento.cards()[1].href, None);
    assert!(bento.move_active(1));
    assert_eq!(bento.active_index(), 1);

    // ComparisonMatrix: mode toggle, evidence toggle, pct clamp.
    let mut matrix = ComparisonMatrixModel::new(
        97,
        "Matrix",
        "Base",
        "Native",
        vec![ComparisonRow::new(
            1,
            "Idle",
            "60Hz",
            120,
            "0Hz",
            100,
            "-100%",
            GaugeTone::Ok,
        )],
    )
    .with_evidence("Notes", "Verified");
    assert_eq!(matrix.rows()[0].baseline_pct, 100);
    matrix.set_mode(ComparisonMode::Native);
    assert_eq!(matrix.mode(), ComparisonMode::Native);
    assert!(matrix.toggle_evidence());
    assert!(matrix.is_evidence_open());

    // IslandCtaCard: href allowlist, badge cap, action slot clamp.
    let badges: Vec<CtaBadge> = (0..(MAX_CTA_BADGES + 2))
        .map(|i| CtaBadge::new(format!("B{i}"), GaugeTone::Accent))
        .collect();
    let mut cta = IslandCtaCardModel::new(98, "Ey", "Ti", "Bo", "Go", "javascript:bad")
        .with_secondary("Docs", "https://sharbh.dev/docs")
        .with_badges(badges);
    assert_eq!(cta.primary_href(), None);
    assert_eq!(cta.secondary_href(), Some("https://sharbh.dev/docs"));
    assert_eq!(cta.badges().len(), MAX_CTA_BADGES);
    cta.set_active_action(9);
    assert_eq!(cta.active_action(), 1);

    // PipelineFlowDiagram: stage cap, navigation bounds.
    let stages: Vec<PipelineStage> = (0..(MAX_PIPELINE_STAGES + 2))
        .map(|i| PipelineStage::new(i as u64, "01", "Stage", "Sub", GaugeTone::Warn))
        .collect();
    let mut flow = PipelineFlowDiagramModel::new(99, "Pipe", stages);
    assert_eq!(flow.stages().len(), MAX_PIPELINE_STAGES);
    assert!(flow.move_active(10));
    assert_eq!(flow.active_index(), MAX_PIPELINE_STAGES - 1);
}

#[test]
fn m3b_hardening_href_open_redirect_cta_fallback_and_live_textarea_scrub() {
    use srx_kit::{IslandCtaCardModel, TextAreaModel, validate_safe_href};

    // 75accd6c: block backslash open-redirects and malformed HTTP(S) authorities.
    for bad in [
        "/\\evil.example",
        "https://",
        "https:///path",
        "https://\\evil",
        "https://?q=1",
        "https://#frag",
        "http://",
        "http:///a",
        "http://\\a",
    ] {
        assert_eq!(validate_safe_href(bad), None, "expected reject for {bad:?}");
    }
    for good in [
        "https://sharbh.dev/docs",
        "http://127.0.0.1:8080/ok",
        "/local/path",
        "#anchor",
    ] {
        assert_eq!(validate_safe_href(good), Some(good.to_owned()));
    }

    // 75accd6c: IslandCtaCard falls back to valid secondary and refuses blocked primary focus.
    let mut cta = IslandCtaCardModel::new(100, "Ey", "Ti", "Bo", "Bad", "https://\\evil")
        .with_secondary("Safe", "/safe");
    assert_eq!(cta.active_action(), 1);
    assert_eq!(cta.active_href(), Some("/safe"));
    cta.set_active_action(0);
    assert_eq!(cta.active_action(), 1);

    // cccd729b: TextArea live insert_char secret assembly is scrubbed on display_line.
    let mut area = TextAreaModel::new(101, "Notes", "Write");
    let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    for ch in secret.chars() {
        assert!(area.insert_char(ch));
    }
    let shown = area.display_line(0).unwrap_or_default();
    assert!(
        !shown.contains("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
        "expected scrubbed live secret, got {shown:?}"
    );
}

#[test]
fn button_bar_activate_index_skips_disabled_and_updates_focus_640a8d17() {
    use srx_kit::{ActionItemModel, ActionListOrientation, ButtonBarModel};

    let mut bar = ButtonBarModel::new(
        102,
        "Actions",
        vec![
            ActionItemModel::new(1, "Off", "").with_disabled(true),
            ActionItemModel::new(2, "Run", ""),
            ActionItemModel::new(3, "Stop", ""),
        ],
        ActionListOrientation::Horizontal,
    );
    assert_eq!(bar.activate_index(0), None);
    assert_eq!(bar.activate_index(99), None);
    assert_eq!(bar.focused_index(), Some(1));
    assert_eq!(bar.activate_index(2), Some(3));
    assert_eq!(bar.focused_index(), Some(2));
    assert!(bar.selection().contains(2));
    assert_eq!(bar.selection().len(), 1);
}

#[test]
fn text_field_scrubs_live_and_preedit_secrets_and_blocks_disabled_focus_5caf398b() {
    let mut field = TextFieldModel::new(103, "Token", "Enter token", 256);
    field.set_focused(true);
    assert!(field.is_focused());

    let secret = "ghp_1234567890abcdefghij1234567890abcd";
    let preedit_secret = "ghp_0987654321jihgfedcba0987654321dcba";
    assert!(field.insert_str(secret));
    assert!(field.set_preedit(preedit_secret, &[]));
    let shown = field.display_text();
    let shown_preedit = field.display_preedit();
    assert!(
        !shown.contains("ghp_"),
        "expected scrubbed text, got {shown:?}"
    );
    assert!(
        !shown_preedit.contains("ghp_"),
        "expected scrubbed preedit, got {shown_preedit:?}"
    );

    field.set_disabled(true);
    assert!(!field.is_focused());
    field.set_focused(true);
    assert!(!field.is_focused());
}

#[test]
fn pn_assure_03_invisible_format_ranges_stripped_and_zero_width_e9d2189e() {
    use srx_kit::{char_display_width, is_unsafe_ui_char, sanitize_lane_b_display};

    for ch in [
        '\u{0600}',
        '\u{0605}',
        '\u{06DD}',
        '\u{070F}',
        '\u{0890}',
        '\u{0891}',
        '\u{08E2}',
        '\u{180B}',
        '\u{180E}',
        '\u{FFF9}',
        '\u{FFFB}',
        '\u{1BCA0}',
        '\u{1BCA3}',
        '\u{1D173}',
        '\u{1D17A}',
        '\u{FE0F}',
        '\u{E0100}',
    ] {
        assert!(
            is_unsafe_ui_char(ch),
            "expected unsafe: U+{:04X}",
            ch as u32
        );
        let sample = format!("a{ch}b");
        assert_eq!(
            strip_unsafe_ui_chars(&sample),
            "ab",
            "strip_unsafe_ui_chars U+{:04X}",
            ch as u32
        );
        assert_eq!(
            char_display_width(ch),
            0,
            "char_display_width U+{:04X}",
            ch as u32
        );
        assert_eq!(
            sanitize_lane_b_display(&sample),
            "ab",
            "sanitize_lane_b_display U+{:04X}",
            ch as u32
        );
    }

    let mut field = TextFieldModel::new(104, "Token", "Enter token", 256);
    field.set_focused(true);
    let obfuscated = "ghp_\u{1BCA0}1234567890\u{0600}abcdefghij1234567890abcd";
    assert!(field.insert_str(obfuscated));
    let shown = field.display_text();
    assert!(
        !shown.contains("ghp_"),
        "expected obfuscated secret scrubbed, got {shown:?}"
    );
}

#[test]
fn m30_streaming_and_tabular_widgets_bound_raw_scan_and_block_split_secret_smuggling() {
    use srx_kit::{
        CommandBarItem, CommandBarModel, CopyableCodeChipModel, LogEntry, LogLevel,
        LogStreamViewerModel, MAX_ACTION_LABEL_BYTES, MAX_COMMAND_LABEL_BYTES,
        MAX_COPY_VALUE_BYTES, MAX_LOG_MESSAGE_BYTES, MAX_NOTIFICATION_TEXT_BYTES,
        MAX_TABLE_CELL_BYTES, MAX_TERMINAL_LINE_BYTES, MAX_TEXT_AREA_LINE_BYTES,
        MAX_TIMELINE_TEXT_BYTES, NotificationCenterModel, NotificationEntry, TerminalLine,
        TerminalLineKind, TerminalPaneModel, TextAreaModel, TimelineEvent, TimelineFeedModel,
        is_unsafe_ui_char, sanitize_bounded_ui_text,
    };

    assert_eq!(sanitize_bounded_ui_text("", 0), "");
    assert_eq!(sanitize_bounded_ui_text("sk-secret", 0), "");

    let mut huge = concat!(
        "sk-\u{200B}m30leak1234567890 ",
        "ghp_\u{200C}1234567890abcdefghij1234 ",
        "Bea\u{202E}rer m30tok9876543210 ",
        "sk-\nm30nlsecret123456 ",
        "ghp_\r1234567890crlfsecret1234 ",
        "sk-ant-\tm30tabsecret123456 ",
        "\x1b[31m\u{0600}\u{1BCA0}\u{1D173}\u{E0041}"
    )
    .to_owned();
    huge.push_str(&"x".repeat(128 * 1024));

    let leaks = [
        "m30leak1234567890",
        "abcdefghij1234",
        "m30tok9876543210",
        "m30nlsecret123456",
        "crlfsecret1234",
        "m30tabsecret123456",
    ];
    let assert_clean = |name: &str, value: &str, max_bytes: usize| {
        assert!(
            value.len() <= max_bytes,
            "{name} exceeded {max_bytes}: {}",
            value.len()
        );
        assert!(
            !value.chars().any(is_unsafe_ui_char),
            "{name} leaked unsafe char"
        );
        for leak in leaks {
            assert!(!value.contains(leak), "{name} leaked {leak}: {value:?}");
        }
    };

    assert_clean(
        "sanitize_bounded_ui_text",
        &sanitize_bounded_ui_text(&huge, 128),
        128,
    );

    // Also test a short payload so every split-secret variant lands inside the cap window.
    for (name, sample) in [
        ("zwsp", "sk-\u{200B}m30leak1234567890"),
        ("zwnj", "ghp_\u{200C}1234567890abcdefghij1234"),
        ("bidi", "Bea\u{202E}rer m30tok9876543210"),
        ("nl", "sk-\nm30nlsecret123456"),
        ("cr", "ghp_\r1234567890crlfsecret1234"),
        ("tab", "sk-ant-\tm30tabsecret123456"),
    ] {
        assert_clean(name, &sanitize_bounded_ui_text(sample, 128), 128);
    }

    let mut logs = LogStreamViewerModel::new(930, &huge);
    logs.push_entry(LogEntry::new(1, 1, LogLevel::Error, &huge, &huge));
    for entry in logs.entries() {
        assert_clean("log.source", &entry.source, MAX_LOG_MESSAGE_BYTES);
        assert_clean("log.message", &entry.message, MAX_LOG_MESSAGE_BYTES);
    }

    let mut term = TerminalPaneModel::new(931, &huge);
    term.push_line(TerminalLine::new(1, TerminalLineKind::Output, &huge));
    for line in term.lines() {
        assert_clean("term.text", &line.text, MAX_TERMINAL_LINE_BYTES);
    }

    let bar = CommandBarModel::new(932, &huge, vec![CommandBarItem::button(1, &huge)]);
    for item in bar.items() {
        assert_clean("cmd.label", &item.label, MAX_COMMAND_LABEL_BYTES);
    }

    let table = DataTableModel::new(
        933,
        &huge,
        vec![TableColumn::new(1, &huge, 16)],
        vec![TableRow::new(1, vec![huge.clone()])],
    );
    for col in table.columns() {
        assert_clean("table.col", &col.title, MAX_TABLE_CELL_BYTES);
    }
    for row in table.rows() {
        for cell in &row.cells {
            assert_clean("table.cell", cell, MAX_TABLE_CELL_BYTES);
        }
    }

    let mut notifs = NotificationCenterModel::new(934, &huge);
    notifs.push(NotificationEntry::new(
        1,
        ToastSeverity::Warn,
        &huge,
        &huge,
        1,
    ));
    for entry in notifs.entries() {
        assert_clean("notif.title", &entry.title, MAX_NOTIFICATION_TEXT_BYTES);
        assert_clean("notif.body", &entry.body, MAX_NOTIFICATION_TEXT_BYTES);
    }

    let feed = TimelineFeedModel::new(
        935,
        &huge,
        vec![TimelineEvent::new(
            1,
            ToastSeverity::Info,
            &huge,
            &huge,
            &huge,
        )],
    );
    for ev in feed.events() {
        assert_clean("tl.timestamp", &ev.timestamp, MAX_TIMELINE_TEXT_BYTES);
        assert_clean("tl.actor", &ev.actor, MAX_TIMELINE_TEXT_BYTES);
        assert_clean("tl.summary", &ev.summary, MAX_TIMELINE_TEXT_BYTES);
    }

    let actions = ActionListModel::new(
        936,
        &huge,
        vec![ActionItemModel::new(1, &huge, &huge)],
        ActionListOrientation::Vertical,
    );
    for item in actions.items() {
        assert_clean("action.label", &item.label, MAX_ACTION_LABEL_BYTES);
        assert_clean("action.detail", &item.detail, MAX_ACTION_LABEL_BYTES);
    }

    let mut field = TextFieldModel::new(937, &huge, &huge, 512);
    assert_clean("field.label", field.label(), 512);
    assert_clean("field.placeholder", field.placeholder(), 512);
    let _ = field.validate_with(|_| TextFieldValidation::Invalid {
        message: huge.clone(),
    });
    if let TextFieldValidation::Invalid { message } = field.validation() {
        assert_clean("field.validation", message, 512);
    }
    let _ = field.insert_str("sk-\nm30nlsecret123456 sk-ant-\tm30tabsecret123456");
    assert_clean("field.display", &field.display_text(), 512);

    let area = TextAreaModel::new(938, &huge, &huge).with_text(&huge);
    if let Some(line) = area.display_line(0) {
        assert_clean("area.display_line", &line, MAX_TEXT_AREA_LINE_BYTES);
    }

    let chip = CopyableCodeChipModel::new(939, &huge, &huge).with_masked(true);
    assert!(chip.raw_value().len() <= MAX_COPY_VALUE_BYTES);
    assert!(!chip.raw_value().chars().any(is_unsafe_ui_char));
    assert_eq!(chip.display_value(), "********");
}

#[test]
fn m31_remaining_composites_bound_raw_scan_and_block_split_secret_smuggling() {
    use srx_kit::{
        AlertBannerModel, BentoCard, BentoGridModel, ContextMenuModel, DrawerEdge,
        DrawerSheetModel, GaugeTone, KanbanBoardModel, KanbanCard, KanbanColumn, KanbanPriority,
        MAX_ACCORDION_TEXT_BYTES, MAX_ALERT_TEXT_BYTES, MAX_BENTO_TEXT_BYTES,
        MAX_DIALOG_TEXT_BYTES, MAX_DRAWER_TEXT_BYTES, MAX_INSPECTOR_TEXT_BYTES,
        MAX_KANBAN_TEXT_BYTES, MAX_MENU_TEXT_BYTES, MAX_TOOLTIP_BYTES, MAX_TREE_LABEL_BYTES,
        MAX_WIZARD_TEXT_BYTES, MenuItem, PropertyEntry, PropertyInspectorModel, StepperWizardModel,
        TooltipPopoverModel, WizardStep, is_unsafe_ui_char,
    };

    let mut huge = concat!(
        "sk-\u{200B}m31leak1234567890 ",
        "ghp_\u{200C}1234567890abcdefghij1234 ",
        "Bea\u{202E}rer m31tok9876543210 ",
        "sk-\nm31nlsecret123456 ",
        "ghp_\r1234567890crlfsecret1234 ",
        "sk-ant-\tm31tabsecret123456 ",
        "\x1b[31m\u{0600}\u{1BCA0}\u{1D173}\u{E0041}"
    )
    .to_owned();
    huge.push_str(&"z".repeat(128 * 1024));

    let leaks = [
        "m31leak1234567890",
        "abcdefghij1234",
        "m31tok9876543210",
        "m31nlsecret123456",
        "crlfsecret1234",
        "m31tabsecret123456",
    ];
    let assert_clean = |name: &str, value: &str, max_bytes: usize| {
        assert!(
            value.len() <= max_bytes,
            "{name} exceeded {max_bytes}: {}",
            value.len()
        );
        assert!(
            !value.chars().any(is_unsafe_ui_char),
            "{name} leaked unsafe char"
        );
        for leak in leaks {
            assert!(!value.contains(leak), "{name} leaked {leak}: {value:?}");
        }
    };

    let acc = AccordionGroupModel::new(
        940,
        &huge,
        vec![AccordionSection::new(1, &huge, &huge, true)],
        false,
    );
    assert_clean("acc.label", acc.label(), MAX_ACCORDION_TEXT_BYTES);
    for sec in acc.sections() {
        assert_clean("acc.title", &sec.title, MAX_ACCORDION_TEXT_BYTES);
        assert_clean("acc.body", &sec.body, MAX_ACCORDION_TEXT_BYTES);
    }

    let menu = ContextMenuModel::new(941, &huge, vec![MenuItem::action(1, &huge)], 0, 0, true);
    assert_clean("menu.label", menu.label(), MAX_MENU_TEXT_BYTES);
    for item in menu.items() {
        assert_clean("menu.item", &item.label, MAX_MENU_TEXT_BYTES);
    }

    let dlg = DialogSheetModel::new(
        942,
        &huge,
        &huge,
        vec![ActionItemModel::new(1, "OK", "")],
        true,
    );
    assert_clean("dlg.title", dlg.title(), MAX_DIALOG_TEXT_BYTES);
    assert_clean("dlg.body", dlg.body(), MAX_DIALOG_TEXT_BYTES);

    let drawer =
        DrawerSheetModel::new(943, DrawerEdge::Right, &huge, vec![huge.clone()], 160, true);
    assert_clean("drawer.title", drawer.title(), MAX_DRAWER_TEXT_BYTES);
    for line in drawer.lines() {
        assert_clean("drawer.line", line, MAX_DRAWER_TEXT_BYTES);
    }

    let board = KanbanBoardModel::new(
        944,
        &huge,
        vec![KanbanColumn::new(
            1,
            &huge,
            vec![KanbanCard::new(1, &huge, KanbanPriority::P0)],
        )],
    );
    assert_clean("kanban.label", board.label(), MAX_KANBAN_TEXT_BYTES);
    for col in board.columns() {
        assert_clean("kanban.col", &col.title, MAX_KANBAN_TEXT_BYTES);
        for card in &col.cards {
            assert_clean("kanban.card", &card.title, MAX_KANBAN_TEXT_BYTES);
        }
    }

    let inspector =
        PropertyInspectorModel::new(945, &huge, vec![PropertyEntry::new(1, &huge, &huge, &huge)]);
    assert_clean("insp.label", inspector.label(), MAX_INSPECTOR_TEXT_BYTES);
    for entry in inspector.entries() {
        assert_clean("insp.section", &entry.section, MAX_INSPECTOR_TEXT_BYTES);
        assert_clean("insp.key", &entry.key, MAX_INSPECTOR_TEXT_BYTES);
        assert_clean("insp.value", &entry.value, MAX_INSPECTOR_TEXT_BYTES);
    }

    let tree = TreeViewModel::new(
        946,
        &huge,
        vec![TreeNodeModel::branch(1, None, 0, &huge, true)],
    );
    assert_clean("tree.label", tree.label(), MAX_TREE_LABEL_BYTES);
    for node in tree.nodes() {
        assert_clean("tree.node", &node.label, MAX_TREE_LABEL_BYTES);
    }

    let alert = AlertBannerModel::new(947, ToastSeverity::Warn, &huge, &huge);
    assert_clean("alert.title", alert.title(), MAX_ALERT_TEXT_BYTES);
    assert_clean("alert.message", alert.message(), MAX_ALERT_TEXT_BYTES);

    let bento = BentoGridModel::new(
        948,
        &huge,
        vec![BentoCard::new(1, 4, &huge, &huge, &huge, GaugeTone::Info)],
    );
    assert_clean("bento.label", bento.label(), MAX_BENTO_TEXT_BYTES);
    for card in bento.cards() {
        assert_clean("bento.eyebrow", &card.eyebrow, MAX_BENTO_TEXT_BYTES);
        assert_clean("bento.title", &card.title, MAX_BENTO_TEXT_BYTES);
        assert_clean("bento.body", &card.body, MAX_BENTO_TEXT_BYTES);
    }

    let tip = TooltipPopoverModel::new(949, &huge, &huge, 10, 10, true);
    assert_clean("tip.title", tip.title(), MAX_TOOLTIP_BYTES);
    assert_clean("tip.body", tip.body(), MAX_TOOLTIP_BYTES);

    let wiz = StepperWizardModel::new(950, &huge, vec![WizardStep::new(1, &huge, &huge)]);
    assert_clean("wiz.label", wiz.label(), MAX_WIZARD_TEXT_BYTES);
    for step in wiz.steps() {
        assert_clean("wiz.step.label", &step.label, MAX_WIZARD_TEXT_BYTES);
        assert_clean("wiz.step.detail", &step.detail, MAX_WIZARD_TEXT_BYTES);
    }
}

#[test]
fn m32_migrated_controls_and_split_tab_strip_bound_raw_scan_and_block_split_secret_smuggling() {
    use srx_kit::{
        AvatarBadgeModel, CalendarDate, CalendarGridModel, ChipGroupModel, ChipItem,
        CollapsibleSectionModel, ColorSwatch, ColorSwatchPickerModel, ComboboxModel,
        DualRangeSliderModel, GaugeMetric, GaugeTone, HotkeyRecorderModel, LinkButtonModel,
        LinkTargetKind, MAX_ACTION_LABEL_BYTES, MAX_AVATAR_NAME_BYTES, MAX_AVATAR_ROLE_BYTES,
        MAX_CALENDAR_LABEL_BYTES, MAX_CHIP_LABEL_BYTES, MAX_COLLAPSIBLE_TEXT_BYTES,
        MAX_COMBOBOX_QUERY_BYTES, MAX_CRUMB_LABEL_BYTES, MAX_DUAL_SLIDER_LABEL_BYTES,
        MAX_DUAL_SLIDER_UNIT_BYTES, MAX_GAUGE_TEXT_BYTES, MAX_HOTKEY_LABEL_BYTES,
        MAX_LINK_LABEL_BYTES, MAX_METER_LABEL_BYTES, MAX_METER_UNIT_BYTES,
        MAX_PAGINATION_LABEL_BYTES, MAX_PIN_LABEL_BYTES, MAX_PROGRESS_LABEL_BYTES,
        MAX_RADIO_LABEL_BYTES, MAX_RATING_LABEL_BYTES, MAX_SEGMENT_LABEL_BYTES,
        MAX_SELECT_LABEL_BYTES, MAX_SKELETON_LABEL_BYTES, MAX_SLIDER_LABEL_BYTES,
        MAX_SLIDER_UNIT_BYTES, MAX_SPLITTER_LABEL_BYTES, MAX_STEPPER_LABEL_BYTES,
        MAX_STEPPER_UNIT_BYTES, MAX_SWATCH_LABEL_BYTES, MAX_TAB_LABEL_BYTES, MAX_TAG_BYTES,
        MAX_TAG_LABEL_BYTES, MAX_TEXT_FIELD_BYTES, MAX_TEXT_FIELD_META_BYTES, MAX_TIME_LABEL_BYTES,
        MAX_TOGGLE_LABEL_BYTES, MeterGaugeModel, NumericStepperModel, PaginationBarModel,
        PinCodeInputModel, PresenceStatus, RadialGaugeStripModel, RadioGroupModel, RadioOption,
        RadioOrientation, RangeSliderModel, RatingControlModel, SegmentItem, SegmentedControlModel,
        SkeletonPlaceholderModel, SkeletonVariant, SplitDividerModel, TagInputModel,
        TimeInputModel, TimeValue, is_unsafe_ui_char,
    };

    let mut huge = concat!(
        "sk-\u{200B}m32leak1234567890 ",
        "ghp_\u{200C}1234567890abcdefghij1234 ",
        "Bea\u{202E}rer m32tok9876543210 ",
        "sk-\nm32nlsecret123456 ",
        "ghp_\r1234567890crlfsecret1234 ",
        "sk-ant-\tm32tabsecret123456 ",
        "\x1b[31m\u{0600}\u{1BCA0}\u{1D173}\u{E0041}"
    )
    .to_owned();
    huge.push_str(&"x".repeat(128 * 1024));

    let leaks = [
        "m32leak1234567890",
        "abcdefghij1234",
        "m32tok9876543210",
        "m32nlsecret123456",
        "crlfsecret1234",
        "m32tabsecret123456",
    ];
    let assert_clean = |name: &str, value: &str, max_bytes: usize| {
        assert!(
            value.len() <= max_bytes,
            "{name} exceeded {max_bytes}: {}",
            value.len()
        );
        assert!(
            !value.chars().any(is_unsafe_ui_char),
            "{name} leaked unsafe char"
        );
        for leak in leaks {
            assert!(!value.contains(leak), "{name} leaked {leak}: {value:?}");
        }
    };

    // Core M32 set (Prangri f3521815 parity).
    let strip = SplitTabStripModel::new(
        960,
        &huge,
        vec![SplitTabItem::new(1, &huge)],
        SplitTabOrientation::Row,
        5_000,
    );
    assert_clean("strip.label", strip.label(), MAX_TAB_LABEL_BYTES);
    for tab in strip.tabs() {
        assert_clean("strip.tab", &tab.label, MAX_TAB_LABEL_BYTES);
    }

    let list = ActionListModel::new(
        961,
        &huge,
        vec![ActionItemModel::new(1, &huge, &huge)],
        ActionListOrientation::Vertical,
    );
    assert_clean("list.label", list.label(), MAX_ACTION_LABEL_BYTES);
    for item in list.items() {
        assert_clean("list.item.label", &item.label, MAX_ACTION_LABEL_BYTES);
        assert_clean("list.item.detail", &item.detail, MAX_ACTION_LABEL_BYTES);
    }

    let avatar = AvatarBadgeModel::new(962, &huge, PresenceStatus::Online).with_subtitle(&huge);
    assert_clean("avatar.name", avatar.display_name(), MAX_AVATAR_NAME_BYTES);
    assert_clean("avatar.subtitle", avatar.subtitle(), MAX_AVATAR_ROLE_BYTES);

    let crumbs = CrumbTrailModel::new(963, &huge, vec![CrumbSegment::new(1, &huge)]);
    assert_clean("crumbs.label", crumbs.label(), MAX_CRUMB_LABEL_BYTES);
    for seg in crumbs.segments() {
        assert_clean("crumbs.seg", &seg.label, MAX_CRUMB_LABEL_BYTES);
    }

    let mut combo = ComboboxModel::new(
        964,
        &huge,
        &huge,
        vec![ActionItemModel::new(1, &huge, &huge)],
    );
    combo.set_query(&huge);
    assert_clean("combo.label", combo.label(), MAX_COMBOBOX_QUERY_BYTES);
    assert_clean(
        "combo.placeholder",
        combo.placeholder(),
        MAX_COMBOBOX_QUERY_BYTES,
    );
    assert_clean("combo.query", combo.query(), MAX_COMBOBOX_QUERY_BYTES);
    for opt in combo.options() {
        assert_clean("combo.opt", &opt.label, MAX_COMBOBOX_QUERY_BYTES);
    }

    let link = LinkButtonModel::new(965, &huge, "https://example.com", LinkTargetKind::External);
    assert_clean("link.label", link.label(), MAX_LINK_LABEL_BYTES);

    let select = SelectModel::new(
        966,
        &huge,
        &huge,
        vec![ActionItemModel::new(1, &huge, &huge)],
    );
    assert_clean("select.label", select.label(), MAX_SELECT_LABEL_BYTES);
    for opt in select.options() {
        assert_clean("select.opt.label", &opt.label, MAX_SELECT_LABEL_BYTES);
        assert_clean("select.opt.detail", &opt.detail, MAX_SELECT_LABEL_BYTES);
    }

    let tags = TagInputModel::new(967, &huge, vec![huge.clone()]);
    assert_clean("tags.label", tags.label(), MAX_TAG_LABEL_BYTES);
    for tag in tags.tags() {
        assert_clean("tags.item", tag, MAX_TAG_BYTES);
    }

    let toggle = ToggleModel::new(968, ToggleKind::Switch, &huge, true);
    assert_clean("toggle.label", toggle.label(), MAX_TOGGLE_LABEL_BYTES);

    let mut field = TextFieldModel::new(969, &huge, &huge, 1_024);
    field.set_focused(true);
    let _ = field.insert_str(&huge);
    let _ = field.validate_with(|_| TextFieldValidation::Invalid {
        message: huge.clone(),
    });
    assert_clean("field.label", field.label(), MAX_TEXT_FIELD_META_BYTES);
    assert_clean(
        "field.placeholder",
        field.placeholder(),
        MAX_TEXT_FIELD_META_BYTES,
    );
    assert_clean(
        "field.display_text",
        &field.display_text(),
        MAX_TEXT_FIELD_BYTES,
    );
    assert_clean(
        "field.display_preedit",
        &field.display_preedit(),
        MAX_TEXT_FIELD_BYTES,
    );
    if let TextFieldValidation::Invalid { message } = field.validation() {
        assert_clean("field.validation", message, MAX_TEXT_FIELD_META_BYTES);
    }

    // Remaining migrated controls (Prangri af069596 / 687e5b42 parity).
    let stepper = NumericStepperModel::new(970, &huge, 0, 100, 1, 10).with_unit(&huge);
    assert_clean("stepper.label", stepper.label(), MAX_STEPPER_LABEL_BYTES);
    assert_clean("stepper.unit", stepper.unit(), MAX_STEPPER_UNIT_BYTES);

    let chips = ChipGroupModel::new(971, &huge, vec![ChipItem::new(1, &huge)], true);
    assert_clean("chips.label", chips.label(), MAX_CHIP_LABEL_BYTES);
    for chip in chips.chips() {
        assert_clean("chips.item", &chip.label, MAX_CHIP_LABEL_BYTES);
    }

    let slider = RangeSliderModel::single(972, &huge, 0, 100, 1, 50).with_unit(&huge);
    assert_clean("slider.label", slider.label(), MAX_SLIDER_LABEL_BYTES);
    assert_clean("slider.unit", slider.unit(), MAX_SLIDER_UNIT_BYTES);

    let radio = RadioGroupModel::new(
        973,
        &huge,
        vec![RadioOption::new(1, &huge)],
        RadioOrientation::Vertical,
    );
    assert_clean("radio.label", radio.label(), MAX_RADIO_LABEL_BYTES);
    for opt in radio.options() {
        assert_clean("radio.opt", &opt.label, MAX_RADIO_LABEL_BYTES);
    }

    let pager = PaginationBarModel::new(974, &huge, 1, 10);
    assert_clean("pager.label", pager.label(), MAX_PAGINATION_LABEL_BYTES);

    let seg = SegmentedControlModel::new(975, &huge, vec![SegmentItem::new(1, &huge)]);
    assert_clean("seg.label", seg.label(), MAX_SEGMENT_LABEL_BYTES);
    for item in seg.items() {
        assert_clean("seg.item", &item.label, MAX_SEGMENT_LABEL_BYTES);
    }

    let splitter = SplitDividerModel::new(976, &huge, SplitTabOrientation::Row, 5_000, 4);
    assert_clean("splitter.label", splitter.label(), MAX_SPLITTER_LABEL_BYTES);

    let swatches =
        ColorSwatchPickerModel::new(977, &huge, vec![ColorSwatch::new(1, &huge, 0xFF00_FF00)], 4);
    assert_clean("swatches.label", swatches.label(), MAX_SWATCH_LABEL_BYTES);
    for sw in swatches.swatches() {
        assert_clean("swatches.item", &sw.label, MAX_SWATCH_LABEL_BYTES);
    }

    let calendar = CalendarGridModel::new(978, &huge, CalendarDate::new(2026, 12, 31));
    assert_clean("calendar.label", calendar.label(), MAX_CALENDAR_LABEL_BYTES);

    let hotkey = HotkeyRecorderModel::new(979, &huge, None);
    assert_clean("hotkey.label", hotkey.label(), MAX_HOTKEY_LABEL_BYTES);

    let rating = RatingControlModel::new(980, &huge, 5, 3);
    assert_clean("rating.label", rating.label(), MAX_RATING_LABEL_BYTES);

    let time = TimeInputModel::new(981, &huge, TimeValue::new(12, 30, 0));
    assert_clean("time.label", time.label(), MAX_TIME_LABEL_BYTES);

    let pin = PinCodeInputModel::new(982, &huge, 6);
    assert_clean("pin.label", pin.label(), MAX_PIN_LABEL_BYTES);

    let skel = SkeletonPlaceholderModel::new(983, &huge, SkeletonVariant::Lines, 3);
    assert_clean("skel.label", skel.label(), MAX_SKELETON_LABEL_BYTES);

    let coll = CollapsibleSectionModel::new(984, &huge, vec![huge.clone()], true);
    assert_clean("coll.summary", coll.summary(), MAX_COLLAPSIBLE_TEXT_BYTES);
    for line in coll.lines() {
        assert_clean("coll.line", line, MAX_COLLAPSIBLE_TEXT_BYTES);
    }

    let meter = MeterGaugeModel::new(985, &huge, 0, 100, 42).with_unit(&huge);
    assert_clean("meter.label", meter.label(), MAX_METER_LABEL_BYTES);
    assert_clean("meter.unit", meter.unit(), MAX_METER_UNIT_BYTES);

    let dual = DualRangeSliderModel::new(986, &huge, 0, 100, 20, 80, 5).with_unit(&huge);
    assert_clean("dual.label", dual.label(), MAX_DUAL_SLIDER_LABEL_BYTES);
    assert_clean("dual.unit", dual.unit(), MAX_DUAL_SLIDER_UNIT_BYTES);

    let gauges = RadialGaugeStripModel::new(
        987,
        &huge,
        vec![GaugeMetric::new(1, &huge, &huge, &huge, 65, GaugeTone::Ok)],
    );
    assert_clean("gauges.label", gauges.label(), MAX_GAUGE_TEXT_BYTES);
    for m in gauges.metrics() {
        assert_clean("gauges.value", &m.value, MAX_GAUGE_TEXT_BYTES);
        assert_clean("gauges.item_label", &m.label, MAX_GAUGE_TEXT_BYTES);
        assert_clean("gauges.status", &m.status, MAX_GAUGE_TEXT_BYTES);
    }

    let progress = ProgressMeterModel::new(988, &huge, 5_000);
    assert_clean("progress.label", progress.label(), MAX_PROGRESS_LABEL_BYTES);
}

#[test]
fn m33_a11y_tv_and_telemetry_bound_raw_scans_and_block_split_secret_smuggling() {
    use srx_kit::{
        MAX_SRXCAP_RING_BYTES, SrxCapRing, TvSanitizedView, UiTelemetryEvent, UiTelemetrySink,
        is_unsafe_ui_char,
    };

    let core_payload = concat!(
        "sk-\u{200B}m33leak1234567890 ",
        "ghp_\u{200C}1234567890abcdefghij1234 ",
        "Bea\u{202E}rer m33tok9876543210 ",
        "sk-\nm33nlsecret123456 ",
        "ghp_\r1234567890crlfsecret1234 ",
        "sk-ant-\tm33tabsecret123456 ",
        "\x1b[31m\u{0600}\u{1BCA0}\u{1D173}\u{E0041}"
    );
    let mut huge = core_payload.to_owned();
    huge.push_str(&"x".repeat(128 * 1024));

    let leaks = [
        "m33leak1234567890",
        "abcdefghij1234",
        "m33tok9876543210",
        "m33nlsecret123456",
        "crlfsecret1234",
        "m33tabsecret123456",
    ];

    let tv = TvSanitizedView::new(&huge, &huge, 5, 0, None);
    for (name, field) in [
        ("tv.title", tv.title.as_str()),
        ("tv.status_badge", tv.status_badge.as_str()),
    ] {
        assert!(field.chars().count() <= 160, "{name} exceeded char cap");
        assert!(
            !field.chars().any(is_unsafe_ui_char),
            "{name} leaked unsafe char"
        );
        for leak in leaks {
            assert!(!field.contains(leak), "{name} leaked {leak}: {field:?}");
        }
    }

    let mut telemetry = core_payload.to_owned();
    telemetry.push_str(&"x".repeat(1_024));
    let mut ring = SrxCapRing::new(MAX_SRXCAP_RING_BYTES);
    ring.record(UiTelemetryEvent {
        timestamp_sec: 100,
        category: telemetry.clone(),
        detail: telemetry,
        pinned_startup: false,
    });
    let lines = ring
        .export_lines()
        .unwrap_or_else(|e| panic!("expected scrubbed telemetry lines: {e:?}"));
    assert_eq!(lines.len(), 1);
    assert!(!lines[0].chars().any(is_unsafe_ui_char));
    for leak in leaks {
        assert!(
            !lines[0].contains(leak),
            "srxcap ring leaked {leak}: {:?}",
            lines[0]
        );
    }

    #[cfg(feature = "editor")]
    {
        use srx_kit::{LiveRegionPoliteness, MAX_LIVE_REGION_BYTES, ThrottledA11yAdapter};

        let mut a11y = ThrottledA11yAdapter::default();
        let seq = a11y
            .announce_live_region(LiveRegionPoliteness::Polite, &huge)
            .unwrap_or_else(|| panic!("expected announcement seq"));
        assert_eq!(seq, 1);
        let msg = &a11y.live_announcements()[0].message;
        assert!(msg.len() <= MAX_LIVE_REGION_BYTES);
        assert!(!msg.chars().any(is_unsafe_ui_char));
        for leak in leaks {
            assert!(!msg.contains(leak), "live region leaked {leak}: {msg:?}");
        }

        let seq2 = a11y
            .announce_live_region(
                LiveRegionPoliteness::Polite,
                "Build \x1b[32mghp_1234\x1b[0m567890abcdef\n\t  done",
            )
            .unwrap_or_else(|| panic!("expected prose announcement seq"));
        assert_eq!(seq2, 2);
        assert_eq!(
            a11y.live_announcements()[1].message,
            "Build [REDACTED:SRX] done"
        );
    }
}

#[test]
fn m34_k_inv_12_case_insensitive_pem_bearer_and_srx_secret_parity() {
    use srx_kit::sanitize_bounded_ui_text;

    for (raw, leaked) in [
        (
            "-----begin private key-----\nm34pemsecret\n-----end private key-----",
            "m34pemsecret",
        ),
        (
            "-----be\u{200B}gin private key-----\nm34splitpem\n-----end private key-----",
            "m34splitpem",
        ),
        ("BeArEr m34bearertok1234", "m34bearertok1234"),
        ("Be\u{202E}ArEr m34splitbearer", "m34splitbearer"),
        ("SRX-SECRET:m34srxsecret123", "m34srxsecret123"),
        ("srx-secret:m34srxlower123", "m34srxlower123"),
        ("srx-\nsecret:m34splitsecret", "m34splitsecret"),
    ] {
        let cleaned = sanitize_bounded_ui_text(raw, 256);
        assert!(
            !cleaned.contains(leaked),
            "leaked {leaked} from {raw:?}: {cleaned:?}"
        );
    }
}

#[test]
fn m34_assurance_and_text_field_bound_raw_scans_and_block_split_secrets() {
    use srx_kit::{
        AssuranceBannerTone, MAX_ALERT_TEXT_BYTES, MAX_TEXT_FIELD_META_BYTES, TextFieldModel,
        format_assurance_banner, is_unsafe_ui_char,
    };
    use srx_proto::{ASSURANCE_CARD_EXT_SCHEMA_VER, AssuranceCardExtV1, TrustRank};

    let huge = format!(
        "head \x1b[31msk-m34\nsecret999999\u{202E}\u{0600} {}",
        "a".repeat(128 * 1024)
    );
    let ext = AssuranceCardExtV1 {
        schema_ver: ASSURANCE_CARD_EXT_SCHEMA_VER,
        source_trust_rank: TrustRank::UntrustedExternal,
        taint_origin_label: huge.clone(),
    };
    let banner = format_assurance_banner(AssuranceBannerTone::Blocked, &huge, Some(&ext));
    assert!(banner.detail.len() <= MAX_ALERT_TEXT_BYTES);
    assert!(!banner.detail.contains("secret999999"));
    assert!(!banner.detail.chars().any(is_unsafe_ui_char));
    let taint = banner
        .taint_label
        .as_deref()
        .unwrap_or_else(|| panic!("expected taint_label"));
    let taint_body = taint
        .strip_prefix("UntrustedExternal: ")
        .unwrap_or_else(|| panic!("expected trust rank prefix: {taint:?}"));
    assert!(taint_body.len() <= MAX_ALERT_TEXT_BYTES);
    assert!(!taint_body.contains("secret999999"));
    assert!(!taint_body.chars().any(is_unsafe_ui_char));

    let mut field = TextFieldModel::new(990, &huge, &huge, 128);
    assert!(field.label().len() <= MAX_TEXT_FIELD_META_BYTES);
    assert!(field.placeholder().len() <= MAX_TEXT_FIELD_META_BYTES);
    assert!(!field.label().contains("secret999999"));
    assert!(!field.placeholder().contains("secret999999"));
    assert!(!field.label().chars().any(is_unsafe_ui_char));
    assert!(!field.placeholder().chars().any(is_unsafe_ui_char));

    let zw_flood = format!("{}tail_after_cap", "\u{200B}".repeat(45_000));
    let _ = field.insert_str(&zw_flood);
    assert!(!field.text().contains("tail_after_cap"));
    assert!(!field.display_text().chars().any(is_unsafe_ui_char));

    let preedit_flood = format!("ok\u{202E}\u{0600}{}", "x".repeat(128 * 1024));
    assert!(field.set_preedit(&preedit_flood, &[]));
    assert!(field.display_preedit().len() <= 128);
    assert!(!field.display_preedit().chars().any(is_unsafe_ui_char));
}

#[test]
fn m38_csi_and_c1_osc_k_inv_12_parity() {
    use srx_kit::{
        A11Y_MIN_INTERVAL_MS, LiveRegionPoliteness, ThrottledA11yAdapter, TvSanitizedView,
        is_unsafe_ui_char, sanitize_bounded_ui_text,
    };

    let cases = [
        ("gh\x1b[p_barecsi456", "barecsi456"),
        ("gh\u{009B}p_c1barecsi123", "c1barecsi123"),
        ("sk\x1b[-ant-secret789", "secret789"),
        ("SRX-SECRET\x1b[:topsecret", "topsecret"),
        (
            "\x1b[-----BEGIN PRIVATE KEY-----\nMIIE_secret_body\n-----END PRIVATE KEY-----",
            "MIIE_secret_body",
        ),
        ("\x1b[31;ghp_csi_tail777", "csi_tail777"),
        ("Bearer \u{009D}0;tok_c1osc888", "tok_c1osc888"),
        ("Bearer \x1b]0;tok_7osc999", "tok_7osc999"),
        ("\u{0090}ghp_unterm_dcs999", "unterm_dcs999"),
        ("key=\x1b[ghp_abc123456", "abc123456"),
    ];

    for (sample, leaked) in cases {
        let ui = sanitize_bounded_ui_text(sample, 256);
        assert!(
            ui.contains("[REDACTED:SRX]"),
            "ui missing redaction marker for {sample:?}: {ui:?}"
        );
        assert!(!ui.contains(leaked), "ui leaked {leaked} in {ui:?}");
        assert!(
            !ui.chars().any(is_unsafe_ui_char),
            "ui retained unsafe char in {ui:?}"
        );

        let mut a11y = ThrottledA11yAdapter::new(A11Y_MIN_INTERVAL_MS);
        let _ = a11y.announce_live_region(LiveRegionPoliteness::Polite, sample);
        let announcements = a11y.drain_live_announcements();
        assert_eq!(announcements.len(), 1);
        let msg = &announcements[0].message;
        assert!(
            msg.contains("[REDACTED:SRX]"),
            "a11y missing redaction marker for {sample:?}: {msg:?}"
        );
        assert!(!msg.contains(leaked), "a11y leaked {leaked} in {msg:?}");
        assert!(
            !msg.chars().any(is_unsafe_ui_char),
            "a11y retained unsafe char in {msg:?}"
        );

        let tv = TvSanitizedView::new(sample, sample, 5, 0, None);
        assert!(
            tv.title.contains("[REDACTED:SRX]"),
            "tv title missing redaction marker for {sample:?}: {:?}",
            tv.title
        );
        assert!(
            !tv.title.contains(leaked),
            "tv title leaked {leaked} in {:?}",
            tv.title
        );
        assert!(
            !tv.title.chars().any(is_unsafe_ui_char),
            "tv title retained unsafe char in {:?}",
            tv.title
        );
    }

    let benign_csi = "\x1b[H\x1b[2J\x1b[31mhello\x1b[0m";
    assert_eq!(sanitize_bounded_ui_text(benign_csi, 64), "hello");

    let mut a11y = ThrottledA11yAdapter::new(A11Y_MIN_INTERVAL_MS);
    let _ = a11y.announce_live_region(LiveRegionPoliteness::Polite, benign_csi);
    assert_eq!(a11y.drain_live_announcements()[0].message, "hello");

    let tv = TvSanitizedView::new(benign_csi, benign_csi, 5, 0, None);
    assert_eq!(tv.title, "hello");
    assert_eq!(tv.status_badge, "hello");
}

#[test]
fn m40_raw_soft_csi_and_bare_esc_k_inv_12_parity() {
    use srx_kit::{
        A11Y_MIN_INTERVAL_MS, LiveRegionPoliteness, ThrottledA11yAdapter, TvSanitizedView,
        is_unsafe_ui_char, sanitize_bounded_ui_text,
    };

    for (sample, leaks) in [
        (
            "err: gh\x1bp_m40one \x1b[31;ghp_m40tail",
            &["m40one", "m40tail"][..],
        ),
        (
            "err: gh\x1b[p_m40bare \x1b[31;ghp_m40tail2",
            &["m40bare", "m40tail2"][..],
        ),
        (
            "err: sk\x1b[-ant-m40ant \x1b[31;ghp_m40tail3",
            &["m40ant", "m40tail3"][..],
        ),
        (
            "err: SRX-SECRET\x1b[:m40col \x1b[31;ghp_m40tail4",
            &["m40col", "m40tail4"][..],
        ),
        (
            "err: ghp_abc\x1b[31;1mm40semi \x1b[31;ghp_m40tail5",
            &["m40semi", "m40tail5"][..],
        ),
        (
            "err: \x1b[-----BEGIN PRIVATE KEY-----\nMIIE_m40pem\n-----END PRIVATE KEY----- \x1b[31;ghp_m40tail6",
            &["MIIE_m40pem", "PRIVATE KEY", "m40tail6"][..],
        ),
    ] {
        let ui = sanitize_bounded_ui_text(sample, 256);
        let mut a11y = ThrottledA11yAdapter::new(A11Y_MIN_INTERVAL_MS);
        let _ = a11y.announce_live_region(LiveRegionPoliteness::Polite, sample);
        let msg = a11y.drain_live_announcements()[0].message.clone();
        let tv = TvSanitizedView::new(sample, sample, 5, 0, None);

        for (surface, out) in [("ui", &ui), ("a11y", &msg), ("tv", &tv.title)] {
            assert!(
                out.contains("[REDACTED:SRX]"),
                "{surface} missing marker for {sample:?}: {out:?}"
            );
            assert!(
                !out.contains('\x1b') && !out.contains("[31m"),
                "{surface} leaked escape in {out:?}"
            );
            assert!(
                !out.chars().any(is_unsafe_ui_char),
                "{surface} retained unsafe char in {out:?}"
            );
            for leak in leaks {
                assert!(!out.contains(leak), "{surface} leaked {leak} in {out:?}");
            }
        }
    }
}
