//! Desktop terminal adapter delegating to Layer 0 `srx_pty::vt_core` (`ADR-0005`, `design/apps.md`).
//!
//! Direct `alacritty_terminal` parsing has been retired from `srx-ui`. This module re-exports
//! the canonical screen emulator, types, and keystroke encoders from `srx-pty`, adds theme-token
//! resolution via [`TerminalColorExt`], and routes pasted text through ADE [`DropPasteGuard`].

use crate::security::{DropPasteGuard, DropPastePayload};
use srx_icons::theme::{AnsiTokens, Rgba8};

pub use srx_pty::vt_core::{
    CellStyle, DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS, MAX_CSI_PARAM_BYTES, MAX_KEYSTROKE_BYTES,
    MAX_OSC_TITLE_BYTES, MAX_TERM_COLS, MAX_TERM_ROWS, MAX_TERM_SCROLLBACK_LINES, MIN_TERM_COLS,
    MIN_TERM_ROWS, StyledCell, TerminalColor, TerminalRenderRow, TerminalScreen, TerminalSpan,
    encode_keystroke, encode_keystroke_with_alt,
};

/// Theme-token color resolution helpers for [`TerminalColor`].
pub trait TerminalColorExt {
    /// Resolves this foreground color strictly against a theme's [`AnsiTokens`].
    fn to_fg_rgba8(self, ansi: &AnsiTokens) -> Rgba8;
    /// Resolves this background color strictly against a theme's [`AnsiTokens`].
    fn to_bg_rgba8_with_ansi(self, ansi: &AnsiTokens) -> Rgba8;
    /// Converts this foreground color using caller-supplied fallback colors.
    fn to_rgba8(self, default_fg: Rgba8, default_bg: Rgba8, dark_surface: bool) -> Rgba8;
    /// Converts this background color using caller-supplied fallback colors.
    fn to_bg_rgba8(self, default_bg: Rgba8, dark_surface: bool) -> Rgba8;
}

impl TerminalColorExt for TerminalColor {
    fn to_fg_rgba8(self, ansi: &AnsiTokens) -> Rgba8 {
        match self {
            Self::Default => ansi.terminal_fg,
            Self::Ansi16(idx) => ansi.palette16[usize::from(idx & 0x0f)],
            Self::Indexed256(idx) => indexed256_to_rgba8(idx, ansi),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }

    fn to_bg_rgba8_with_ansi(self, ansi: &AnsiTokens) -> Rgba8 {
        match self {
            Self::Default => ansi.terminal_bg,
            Self::Ansi16(idx) => ansi.palette16[usize::from(idx & 0x0f)],
            Self::Indexed256(idx) => indexed256_to_rgba8(idx, ansi),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }

    fn to_rgba8(self, default_fg: Rgba8, _default_bg: Rgba8, dark_surface: bool) -> Rgba8 {
        match self {
            Self::Default => default_fg,
            Self::Ansi16(idx) => fallback_ansi16(idx, dark_surface),
            Self::Indexed256(idx) => indexed256_with_fallback(idx, dark_surface),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }

    fn to_bg_rgba8(self, default_bg: Rgba8, dark_surface: bool) -> Rgba8 {
        match self {
            Self::Default => default_bg,
            Self::Ansi16(idx) => fallback_ansi16(idx, dark_surface),
            Self::Indexed256(idx) => indexed256_with_fallback(idx, dark_surface),
            Self::Rgb(r, g, b) => Rgba8 { r, g, b, a: 255 },
        }
    }
}

fn indexed256_to_rgba8(idx: u8, ansi: &AnsiTokens) -> Rgba8 {
    if idx < 16 {
        return ansi.palette16[usize::from(idx)];
    }
    xterm_cube_or_gray(idx)
}

fn indexed256_with_fallback(idx: u8, dark_surface: bool) -> Rgba8 {
    if idx < 16 {
        return fallback_ansi16(idx, dark_surface);
    }
    xterm_cube_or_gray(idx)
}

fn xterm_cube_or_gray(idx: u8) -> Rgba8 {
    if idx >= 232 {
        let level = 8u8.saturating_add((idx - 232).saturating_mul(10));
        return Rgba8 {
            r: level,
            g: level,
            b: level,
            a: 255,
        };
    }
    let c = idx - 16;
    let r_idx = c / 36;
    let g_idx = (c / 6) % 6;
    let b_idx = c % 6;
    let step = |v: u8| if v == 0 { 0u8 } else { 55u8 + v * 40u8 };
    Rgba8 {
        r: step(r_idx),
        g: step(g_idx),
        b: step(b_idx),
        a: 255,
    }
}

fn fallback_ansi16(idx: u8, dark_surface: bool) -> Rgba8 {
    let spec = if dark_surface {
        srx_icons::theme::spec_for(srx_icons::theme::ThemeId::SharbhDark, false)
    } else {
        srx_icons::theme::spec_for(srx_icons::theme::ThemeId::SharbhLight, false)
    };
    spec.ansi().palette16[usize::from(idx & 0x0f)]
}

/// Validates pasted clipboard text with ADE [`DropPasteGuard`] and applies optional DEC `?2004` framing.
pub fn format_pty_paste(raw: &str, bracketed_paste: bool) -> Result<String, String> {
    let guard = DropPasteGuard::new();
    let payload = guard.sanitize_text(raw).map_err(|e| e.to_string())?;
    let DropPastePayload::Text(clean) = payload else {
        return Err("unsupported paste payload".to_owned());
    };
    if bracketed_paste {
        Ok(format!("\x1b[200~{clean}\x1b[201~"))
    } else {
        Ok(clean)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_text(row: &TerminalRenderRow) -> String {
        row.spans.iter().map(|s| s.text.as_str()).collect()
    }

    #[test]
    fn parses_sgr_ansi16_256_and_truecolor_spans() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("\x1b[1;31mRED\x1b[0m \x1b[38;5;208mORG\x1b[0m \x1b[38;2;12;34;56mRGB\x1b[0m");
        let rows = term.visible_rows(6);
        let spans = &rows[0].spans;
        assert!(spans[0].bold);
        assert_eq!(spans[0].text, "RED");
        assert_eq!(spans[0].fg, TerminalColor::Ansi16(1));

        let s256 = spans
            .iter()
            .find(|s| s.text.contains("ORG"))
            .unwrap_or_else(|| panic!("missing 256-color span: {spans:?}"));
        assert_eq!(s256.fg, TerminalColor::Indexed256(208));

        let srgb = spans
            .iter()
            .find(|s| s.text.contains("RGB"))
            .unwrap_or_else(|| panic!("missing truecolor span: {spans:?}"));
        assert_eq!(srgb.fg, TerminalColor::Rgb(12, 34, 56));
    }

    #[test]
    fn preserves_colons_in_sgr_truecolor_and_scrolls_lines() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("\x1b[38:2::10:20:30mCOLON\x1b[0m\r\n");
        for i in 0..8 {
            term.feed(&format!("line-{i}\r\n"));
        }
        term.scroll_up(10);
        let rows = term.visible_rows(6);
        assert!(row_text(&rows[0]).starts_with("COLON"));
        assert_eq!(rows[0].spans[0].fg, TerminalColor::Rgb(10, 20, 30));
    }

    #[test]
    fn handles_cursor_positioning_and_line_erase() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("HEADER\x1b[2;5HWorld\x1b[2;1H\x1b[2K");
        let rows = term.visible_rows(6);
        assert!(row_text(&rows[0]).starts_with("HEADER"));
    }

    #[test]
    fn switches_alternate_screen_and_tracks_bracketed_paste() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("primary");
        assert!(!term.is_alt_screen());
        assert!(!term.bracketed_paste_enabled());
        term.feed("\x1b[?2004h\x1b[?1049h\x1b[HALT");
        assert!(term.is_alt_screen());
        assert!(term.bracketed_paste_enabled());
        assert_eq!(row_text(&term.visible_rows(6)[0]), "ALT ");

        term.feed("\x1b[?1049l\x1b[?2004l");
        assert!(!term.is_alt_screen());
        assert!(!term.bracketed_paste_enabled());
        assert_eq!(row_text(&term.visible_rows(6)[0]), "primary ");
    }

    #[test]
    fn sanitizes_osc_title_and_drops_osc52() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("\x1b]2;zsh\tdev\x07");
        assert_eq!(term.title(), "zshdev");
        term.feed("\x1b]52;c;c2VjcmV0\x07");
        assert_eq!(term.title(), "zshdev");
    }

    #[test]
    fn extracts_selection_and_word_bounds_and_reflows_on_resize() {
        let mut term = TerminalScreen::new(40, 6);
        term.feed("cargo test_runner --all");
        assert_eq!(term.extract_selection((0, 0), (0, 10)), "cargo test_");
        let bounds = term.word_bounds_at(0, 8);
        assert_eq!(bounds, ((0, 6), (0, 16)));
        assert_eq!(term.extract_selection(bounds.0, bounds.1), "test_runner");

        term.resize(20, 6);
        assert_eq!(term.cols(), 20);
        assert_eq!(term.rows(), 6);
    }

    #[test]
    fn encodes_live_keystrokes_alt_and_sanitizes_paste() {
        assert_eq!(
            encode_keystroke("enter", None, false, false),
            Some("\r".to_owned())
        );
        assert_eq!(
            encode_keystroke("backspace", None, false, false),
            Some("\x7f".to_owned())
        );
        assert_eq!(
            encode_keystroke("tab", None, false, true),
            Some("\x1b[Z".to_owned())
        );
        assert_eq!(
            encode_keystroke("c", Some("c"), true, false),
            Some("\x03".to_owned())
        );
        assert_eq!(
            encode_keystroke_with_alt("b", Some("b"), false, true, false),
            Some("\x1bb".to_owned())
        );
        assert_eq!(
            encode_keystroke_with_alt("left", None, false, true, false),
            Some("\x1bb".to_owned())
        );
        assert_eq!(
            encode_keystroke_with_alt("f5", None, false, false, false),
            Some("\x1b[15~".to_owned())
        );
        assert_eq!(
            format_pty_paste("echo hi", true),
            Ok("\x1b[200~echo hi\x1b[201~".to_owned())
        );
        assert!(format_pty_paste("evil\x1b[201~rm -rf /", true).is_err());
    }

    #[test]
    fn resolves_ansi_tokens_without_hardcoded_tables() {
        let spec = srx_icons::theme::spec_for(srx_icons::theme::ThemeId::ShunyaDark, false);
        let ansi = spec.ansi();
        assert_eq!(TerminalColor::Default.to_fg_rgba8(ansi), ansi.terminal_fg);
        assert_eq!(
            TerminalColor::Default.to_bg_rgba8_with_ansi(ansi),
            ansi.terminal_bg
        );
        assert_eq!(
            TerminalColor::Ansi16(2).to_fg_rgba8(ansi),
            ansi.palette16[2]
        );
    }

    #[test]
    fn scrollback_cap_is_2000_and_plain_text_snapshot_clears() {
        assert_eq!(MAX_TERM_SCROLLBACK_LINES, 2_000);
        let mut term = TerminalScreen::new(40, 6);
        for i in 0..2_500 {
            term.feed(&format!("line-{i}\r\n"));
        }
        assert!(term.scrollback_len() <= MAX_TERM_SCROLLBACK_LINES);
        assert!(term.plain_text_snapshot().contains("line-2499"));
        term.clear();
        assert_eq!(term.scrollback_len(), 0);
        assert!(term.plain_text_snapshot().is_empty());
    }

    #[test]
    fn strips_7bit_string_escapes_and_osc52_and_tags_and_clears_title() {
        let mut term = TerminalScreen::new(60, 8);
        let cleaned = term
            .sanitize_stream("A\x1bP1$rsecret\x1b\\B\x1bXsos\x1b\\C\x1b^pm\x1b\\D\x1b_apc\x1b\\E");
        assert_eq!(cleaned, b"ABCDE");

        for osc52 in [
            "\x1b]52;c;dGVzdA==\x07",
            "\x1b]52;c;?\x1b\\",
            "\x1b]052;c;dGVzdA==\x07",
        ] {
            assert!(
                term.sanitize_stream(osc52).is_empty(),
                "OSC 52 must be dropped: {osc52:?}"
            );
        }

        term.feed("\x1b]0;Build\u{E0041}\u{200B}\u{3164}\u{FFA0}\x07hi\u{E0041}\u{3164}!");
        assert_eq!(term.title(), "Build");
        assert!(term.plain_text_snapshot().contains("hi!"));

        term.clear();
        assert_eq!(term.title(), "");
        term.feed("ok");
        assert_eq!(term.title(), "");
    }
}
