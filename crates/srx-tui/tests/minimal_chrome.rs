//! Phase 3 pure-canvas chrome budget and `Zone-0` pierce tests for `srx-tui` (`design/minimal.md`).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use srx_icons::theme::OutputCapability;
use srx_kernel::PathRedactionContext;
use srx_kit::ChromePosture;
use srx_tui::{
    CANVAS_TURN0_HINT_TEXT, LayoutMode, TuiApp, TuiPane, dispatch_submitted_line, handle_key_event,
    render_app,
};

fn render_text(app: &TuiApp, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut term = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));
    term.draw(|f| render_app(f, app))
        .unwrap_or_else(|e| panic!("draw: {e}"));
    let buf = term.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn canvas_default_hides_bottom_hint_and_outer_borders_on_color_terminal() {
    let mut app = TuiApp::new();
    app.output_cap = OutputCapability::TrueColor;
    assert_eq!(app.layout_mode, LayoutMode::Minimal);
    assert_eq!(app.minimal_shell.posture, ChromePosture::Canvas);

    let policy = app.resolved_chrome_policy();
    assert!(policy.mask.hide_status_bar);
    assert!(policy.mask.hide_outer_borders);

    let canvas = render_text(&app, 80, 24);
    assert!(!canvas.contains("[/] cmd  [Ctrl+P] palette  [Tab] mode  [?] help"));
    assert!(!canvas.contains('┌') && !canvas.contains('╭'));

    // Switching to Pinned restores both outer box borders and bottom hint row.
    app.set_chrome_posture(ChromePosture::Pinned);
    let pinned = render_text(&app, 80, 24);
    assert!(pinned.contains("[/] cmd  [Ctrl+P] palette  [Tab] mode  [?] help"));
    assert!(pinned.contains('┌') || pinned.contains('╭'));
}

#[test]
fn no_color_restores_ascii_borders_for_accessibility_floor() {
    let mut app = TuiApp::new();
    app.output_cap = OutputCapability::NoColor;
    assert_eq!(app.minimal_shell.posture, ChromePosture::Canvas);

    let policy = app.resolved_chrome_policy();
    assert!(policy.restore_hc_hairlines);
    assert!(!policy.mask.hide_outer_borders);

    let screen = render_text(&app, 80, 24);
    assert!(
        screen.contains('┌') || screen.contains('+'),
        "expected border restoration under NoColor:\n{screen}"
    );
}

#[test]
fn alt_s_peeks_status_bar_and_esc_dismisses_it() {
    let mut app = TuiApp::new();
    app.output_cap = OutputCapability::TrueColor;
    let ctx = PathRedactionContext::default();

    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::ALT),
        &ctx,
        None,
        None,
    );
    assert!(app.status_bar_peek_open);
    let peeked = render_text(&app, 80, 24);
    assert!(peeked.contains("[/] cmd  [Ctrl+P] palette  [Tab] mode  [?] help"));

    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(!app.status_bar_peek_open);
    let closed = render_text(&app, 80, 24);
    assert!(!closed.contains("[/] cmd  [Ctrl+P] palette  [Tab] mode  [?] help"));
}

#[test]
fn editor_hides_df_badge_even_when_distraction_free_enabled() {
    let mut app = TuiApp::new();
    app.output_cap = OutputCapability::TrueColor;
    app.active_pane = TuiPane::Editor;
    app.editor.distraction_free = true;

    let screen = render_text(&app, 80, 24);
    assert!(
        !screen.contains("[DF]"),
        "noisy [DF] badge must not render:\n{screen}"
    );
}

#[test]
fn pending_approval_pierces_canvas_mode_unconditionally() {
    use srx_proto::{ApprovalCard, ContentDigest, SessionId, Sha256Digest};
    use srx_tui::ApprovalModal;

    let mut app = TuiApp::new();
    app.output_cap = OutputCapability::TrueColor;
    app.set_chrome_posture(ChromePosture::Canvas);
    let mut modal = ApprovalModal::new(ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "wt-main".to_owned(),
        agent_label: "agent-1".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["inv-5-egress-require-approval".to_owned()],
        scope_summary: "exec shell".to_owned(),
        command_preview: "cargo test".to_owned(),
        diff_hunks: Vec::new(),
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["src/lib.rs".to_owned()],
        action_risk: 2,
        reversible: true,
        tainted: false,
        session_scope_eligible: true,
        prompt_options: vec!["Allow once".to_owned(), "Deny".to_owned()],
        arming_deadzone_ms: 400,
        expires_ns: 9_999_999_999,
    });
    modal.minimized = true;
    app.approval_modal = Some(modal);

    assert!(app.has_pending_approval());
    assert!(app.resolved_chrome_policy().zone0_pierced);
    let screen = render_text(&app, 80, 24);
    assert!(
        screen.contains("[APPROVAL PENDING (Alt+A)]"),
        "expected pending approval beacon in row 0:\n{screen}"
    );
}

#[test]
fn canvas_turn0_hint_renders_at_rest_and_retires_cleanly() {
    use srx_proto::{ApprovalCard, ContentDigest, SessionId, Sha256Digest};
    use srx_tui::ApprovalModal;

    let ctx = PathRedactionContext::default();

    // 1. Fresh TrueColor Canvas app shows turn-0 hint with zero borders and no full hint bar.
    let mut app = TuiApp::new();
    app.output_cap = OutputCapability::TrueColor;
    assert!(app.should_show_canvas_turn0_hint());
    let canvas = render_text(&app, 80, 24);
    assert!(
        canvas.contains(CANVAS_TURN0_HINT_TEXT),
        "expected turn-0 hint on resting canvas:\n{canvas}"
    );
    assert!(!canvas.contains("[/] cmd  [Ctrl+P] palette  [Tab] mode  [?] help"));
    assert!(!canvas.contains('┌') && !canvas.contains('╭'));

    // 2. Pinned posture hides turn-0 hint; switching back to Canvas restores it before dismissal.
    app.set_chrome_posture(ChromePosture::Pinned);
    assert!(!app.should_show_canvas_turn0_hint());
    let pinned = render_text(&app, 80, 24);
    assert!(!pinned.contains(CANVAS_TURN0_HINT_TEXT));
    app.set_chrome_posture(ChromePosture::Canvas);
    assert!(app.should_show_canvas_turn0_hint());

    // 3. Pressing Esc retires the hint permanently without triggering turn cancel.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(app.canvas_hint_dismissed);
    assert!(!app.should_show_canvas_turn0_hint());
    assert!(
        !app.chat_lines
            .iter()
            .any(|l| l.contains("[turn] Cancel requested"))
    );
    let after_esc = render_text(&app, 80, 24);
    assert!(!after_esc.contains(CANVAS_TURN0_HINT_TEXT));

    // 4. Alt+S peeks the status bar and retires the turn-0 hint; Esc closes peek and keeps it retired.
    let mut alt_s_app = TuiApp::new();
    alt_s_app.output_cap = OutputCapability::TrueColor;
    handle_key_event(
        &mut alt_s_app,
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::ALT),
        &ctx,
        None,
        None,
    );
    assert!(alt_s_app.status_bar_peek_open);
    assert!(alt_s_app.canvas_hint_dismissed);
    handle_key_event(
        &mut alt_s_app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    assert!(!alt_s_app.status_bar_peek_open);
    assert!(alt_s_app.canvas_hint_dismissed);
    assert!(!render_text(&alt_s_app, 80, 24).contains(CANVAS_TURN0_HINT_TEXT));

    // 5. Ctrl+P opens the command palette and retires the turn-0 hint.
    let mut palette_app = TuiApp::new();
    palette_app.output_cap = OutputCapability::TrueColor;
    handle_key_event(
        &mut palette_app,
        KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL),
        &ctx,
        None,
        None,
    );
    assert!(palette_app.picker.is_some());
    assert!(palette_app.canvas_hint_dismissed);

    // 6. Submitting a line retires the turn-0 hint.
    let mut submit_app = TuiApp::new();
    submit_app.output_cap = OutputCapability::TrueColor;
    dispatch_submitted_line(&mut submit_app, "/help", &ctx, None, None);
    assert!(submit_app.canvas_hint_dismissed);

    // 7. Open ApprovalModal hides turn-0 hint and preserves VER-SURF-27 Esc immunity.
    let mut modal_app = TuiApp::new();
    modal_app.output_cap = OutputCapability::TrueColor;
    modal_app.approval_modal = Some(ApprovalModal::new(ApprovalCard {
        request_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        worktree_label: "wt-main".to_owned(),
        agent_label: "agent-1".to_owned(),
        action_digest: ContentDigest([3u8; 32]),
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        determining_policy_ids: vec!["inv-5-egress-require-approval".to_owned()],
        scope_summary: "exec shell".to_owned(),
        command_preview: "cargo test".to_owned(),
        diff_hunks: Vec::new(),
        impacted_file_count: 1,
        impacted_symbol_count: 1,
        top_impacted_paths: vec!["src/lib.rs".to_owned()],
        action_risk: 2,
        reversible: true,
        tainted: false,
        session_scope_eligible: true,
        prompt_options: vec!["Allow once".to_owned(), "Deny".to_owned()],
        arming_deadzone_ms: 400,
        expires_ns: 9_999_999_999,
    }));
    assert!(!modal_app.should_show_canvas_turn0_hint());
    handle_key_event(
        &mut modal_app,
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &ctx,
        None,
        None,
    );
    let modal = modal_app
        .approval_modal
        .as_ref()
        .unwrap_or_else(|| panic!("approval modal must remain open on Esc"));
    assert!(modal.is_open());
    assert!(modal.esc_hint_visible);
    assert!(!modal_app.canvas_hint_dismissed);
}
