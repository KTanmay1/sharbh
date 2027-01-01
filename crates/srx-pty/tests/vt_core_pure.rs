//! Pure Layer 0 verification suite for `srx-pty` (`--no-default-features`, zero `srx-*` deps).

use srx_pty::hooks::{
    DenyAllGate, EngineClock, EngineDiagEvent, EngineEffectIntent, EngineTelemetrySink,
    FALLBACK_SECRET_PREFIXES, LinearFallbackRedactor, NoopTelemetrySink, PolicyDecision,
    PolicyGate, SecretRedactor, StaticClock,
};
use srx_pty::paste::{DropPasteGuard, DropPastePayload, PasteGuardError, format_pty_paste};
use srx_pty::viewport::{
    PackedViewportFrameV1, VIEWPORT_HEADER_LEN, decode_viewport_frame, encode_viewport_frame,
};
use srx_pty::vt_core::{
    MAX_TERM_SCROLLBACK_LINES, TerminalColor, TerminalScreen, WasmVteGrid, encode_keystroke,
    encode_keystroke_with_alt,
};
use srx_pty::{
    EscapeGuard, ImageStorageConfig, InlineImageProtocol, InlineImageStore, Osc8Verdict,
    validate_osc8_link,
};

#[test]
fn layer0_hooks_and_redactor_fail_closed() {
    let gate = DenyAllGate;
    assert_eq!(
        gate.authorize(&EngineEffectIntent::ClipboardWrite { bytes: 8 }),
        PolicyDecision::Deny
    );
    let clock = StaticClock(42_000);
    assert_eq!(clock.now_ns(), 42_000);
    let sink = NoopTelemetrySink;
    sink.record_metric("vt.dirty_rows", 1);
    sink.record_event(EngineDiagEvent {
        code: "VT-0",
        message: "ok".to_owned(),
    });

    assert!(FALLBACK_SECRET_PREFIXES.contains(&"SRX-RK1-"));
    assert!(FALLBACK_SECRET_PREFIXES.contains(&"Bearer "));
    let redactor = LinearFallbackRedactor;
    let out = redactor.redact_str("tok=sk-test1234567890 auth=Bearer secret_tok_99");
    assert!(out.redacted_count >= 2);
    assert!(!out.text.contains("sk-test1234567890"));
    assert!(!out.text.contains("secret_tok_99"));

    // Invisible/BiDi split secret still redacted on second pass.
    let split = redactor.redact_str("sk-\u{200B}splitsecret99");
    assert!(split.redacted_count >= 1);
    assert!(!split.text.contains("splitsecret99"));
}

#[test]
fn wasm_vte_grid_covers_colors_scrollback_alt_screen_dirty_rows_and_hygiene() {
    let mut grid = WasmVteGrid::new(40, 6);
    let _ = grid.take_dirty_rows();

    grid.feed("\x1b[31mred\x1b[0m \x1b[38;5;208morange\x1b[0m \x1b[38;2;12;34;56mrgb\x1b[0m");
    let dirty = grid.take_dirty_rows();
    assert_eq!(dirty, vec![0]);
    assert!(grid.dirty_rows().is_empty());

    let row0 = grid.styled_row(0);
    assert_eq!(row0[0].ch, 'r');
    assert_eq!(row0[0].style.fg, TerminalColor::Ansi16(1));
    assert_eq!(row0[4].style.fg, TerminalColor::Indexed256(208));
    assert_eq!(row0[11].style.fg, TerminalColor::Rgb(12, 34, 56));

    // Selection and word bounds.
    grid.feed("\r\ncargo test_runner --all");
    assert_eq!(grid.extract_selection((1, 0), (1, 10)), "cargo test_");
    let bounds = grid.word_bounds_at(1, 8);
    assert_eq!(bounds, ((1, 6), (1, 16)));
    assert_eq!(grid.extract_selection(bounds.0, bounds.1), "test_runner");

    // OSC title sanitized and OSC 52 dropped.
    grid.feed("\x1b]2;zsh\tdev\u{200B}\x07\x1b]52;c;c2VjcmV0\x07");
    assert_eq!(grid.title(), "zshdev");
    assert!(grid.sanitize_stream("\x1b]52;c;dGVzdA==\x07").is_empty());

    // Alternate screen + bracketed paste toggle.
    assert!(!grid.is_alt_screen());
    grid.feed("\x1b[?2004h\x1b[?1049h\x1b[HALT");
    assert!(grid.is_alt_screen());
    assert!(grid.bracketed_paste_enabled());
    assert!(grid.plain_text_snapshot().starts_with("ALT"));
    grid.feed("\x1b[?1049l\x1b[?2004l");
    assert!(!grid.is_alt_screen());
    assert!(!grid.bracketed_paste_enabled());

    // Scrollback capped at 2000 lines.
    for i in 0..2_200 {
        grid.feed(&format!("\r\nline-{i}"));
    }
    assert!(grid.scrollback_len() <= MAX_TERM_SCROLLBACK_LINES);
    grid.scroll_up(5);
    assert_eq!(grid.scroll_offset(), 5);
    grid.snap_to_bottom();
    assert_eq!(grid.scroll_offset(), 0);

    // PackedViewportFrameV1 round-trip.
    assert_eq!(
        std::mem::size_of::<PackedViewportFrameV1>(),
        VIEWPORT_HEADER_LEN
    );
    let (hdr, cells) = grid.to_packed_viewport_frame(4, 1);
    let encoded = encode_viewport_frame(&hdr, &cells).unwrap_or_else(|e| panic!("{e}"));
    let decoded = decode_viewport_frame(&encoded).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(decoded.header, hdr);
    assert_eq!(decoded.cells.len(), grid.rows() * grid.cols());
}

#[test]
fn native_screen_dirty_rows_and_paste_guard_and_images_work_pure() {
    let mut screen = TerminalScreen::new(40, 6);
    let _ = screen.take_dirty_rows();
    screen.feed("hello\r\nworld");
    let dirty = screen.take_dirty_rows();
    assert!(dirty.contains(&0));
    assert!(dirty.contains(&1));
    assert_eq!(screen.styled_row(0)[0].ch, 'h');

    let guard = DropPasteGuard::new();
    assert!(guard.check_terminal_paste_newlines("a\nb", false));
    assert!(!guard.check_terminal_paste_newlines("a\nb", true));
    assert_eq!(
        guard.sanitize_text("evil\x1b[201~cmd"),
        Err(PasteGuardError::BracketedPasteTerminator)
    );
    assert_eq!(
        guard.sanitize_text("token=ghp_1234567890abcdef"),
        Err(PasteGuardError::SecretBlocked)
    );
    assert!(matches!(
        guard.validate_path("src/lib.rs"),
        Ok(DropPastePayload::Path(_))
    ));
    assert!(guard.validate_path(".env").is_err());
    assert!(guard.validate_path("../etc/passwd").is_err());
    assert_eq!(
        format_pty_paste("echo ok", true),
        Ok("\x1b[200~echo ok\x1b[201~".to_owned())
    );
    assert_eq!(
        encode_keystroke("enter", None, false, false),
        Some("\r".to_owned())
    );
    assert_eq!(
        encode_keystroke_with_alt("left", None, false, true, false),
        Some("\x1bb".to_owned())
    );

    // InlineImageStore 64 MiB LRU cap and OSC guards.
    let mut store = InlineImageStore::new(ImageStorageConfig::default());
    assert!(
        store
            .insert(InlineImageProtocol::KittyGraphics, vec![1, 2, 3])
            .is_ok()
    );
    assert_eq!(
        validate_osc8_link("javascript:alert(1)", "click"),
        Osc8Verdict::Blocked("forbidden_scheme")
    );
    let eg = EscapeGuard::default();
    assert!(!eg.allow_osc52("c;AAAA"));
}
