//! Layer 0 pure terminal screen emulator (`design/apps.md` Wave 1B, `ADR-0005`).
//!
//! Native targets use `alacritty_terminal::Term` with real damage tracking (`dirty_rows`).
//! `wasm32` targets use [`WasmVteGrid`], a pure `vte = "0.15"` cell grid with zero OS dependencies.
//! Both backends sit behind the unconditional stateful pre-sanitizer that drops `OSC 52`, strips
//! BiDi/invisible controls, drops DCS/SOS/PM/APC C1 strings, and caps CSI parameter length.

use crate::hooks::is_invisible_format;
use crate::viewport::{PackedCell, PackedViewportFrameV1, VIEWPORT_MAGIC, VIEWPORT_VERSION};
use std::collections::VecDeque;
use vte::{Params, Parser, Perform};

/// Minimum terminal width aligned with `srxd::pty_mgr`.
pub const MIN_TERM_COLS: usize = 20;
/// Minimum terminal height aligned with `srxd::pty_mgr`.
pub const MIN_TERM_ROWS: usize = 5;
/// Default terminal width in columns.
pub const DEFAULT_TERM_COLS: usize = 120;
/// Default terminal height in rows.
pub const DEFAULT_TERM_ROWS: usize = 28;
/// Maximum allowed terminal width aligned with `srxd::pty_mgr`.
pub const MAX_TERM_COLS: usize = 400;
/// Maximum allowed terminal height aligned with `srxd::pty_mgr`.
pub const MAX_TERM_ROWS: usize = 200;
/// Maximum scrollback history lines retained per terminal pane (`design/workbench.md` Wave 3).
pub const MAX_TERM_SCROLLBACK_LINES: usize = 2_000;
/// Maximum UTF-8 bytes retained for OSC window titles.
pub const MAX_OSC_TITLE_BYTES: usize = 128;
/// Maximum parameter bytes accepted in a single CSI sequence.
pub const MAX_CSI_PARAM_BYTES: usize = 64;
/// Maximum UTF-8 byte length accepted for a single encoded keystroke.
pub const MAX_KEYSTROKE_BYTES: usize = 256;
/// Maximum bytes buffered inside the OSC pre-sanitizer before dropping the sequence.
const MAX_OSC_RAW_BYTES: usize = 2_048;

/// Logical ANSI/VT100 terminal color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TerminalColor {
    #[default]
    Default,
    Ansi16(u8),
    Indexed256(u8),
    Rgb(u8, u8, u8),
}

impl TerminalColor {
    /// Packs this color into a compact 32-bit value for [`PackedCell`].
    ///
    /// Encoding: tag byte in bits `24..32` (`0` default, `1` ANSI16, `2` indexed256, `3` RGB).
    pub const fn pack_u32(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::Ansi16(idx) => 0x0100_0000 | (idx as u32),
            Self::Indexed256(idx) => 0x0200_0000 | (idx as u32),
            Self::Rgb(r, g, b) => 0x0300_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32),
        }
    }
}

/// Text attributes applied to a single terminal cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CellStyle {
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
}

impl CellStyle {
    /// Packs style flags into a compact bitfield for [`PackedCell::attrs_flags`].
    pub const fn pack_flags(self, is_cursor: bool, wide: bool) -> u32 {
        let mut bits = 0u32;
        if self.bold {
            bits |= 1 << 0;
        }
        if self.dim {
            bits |= 1 << 1;
        }
        if self.italic {
            bits |= 1 << 2;
        }
        if self.underline {
            bits |= 1 << 3;
        }
        if self.inverse {
            bits |= 1 << 4;
        }
        if is_cursor {
            bits |= 1 << 5;
        }
        if wide {
            bits |= 1 << 6;
        }
        bits
    }
}

/// One styled cell returned by [`TerminalScreen::styled_row`] and [`WasmVteGrid::styled_row`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StyledCell {
    pub ch: char,
    pub style: CellStyle,
    pub is_cursor: bool,
    pub wide: bool,
}

impl Default for StyledCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: CellStyle::default(),
            is_cursor: false,
            wide: false,
        }
    }
}

/// Coalesced style run for one rendered terminal line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSpan {
    pub text: String,
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
    pub is_cursor: bool,
}

/// Single rendered row containing adjacent style spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalRenderRow {
    pub spans: Vec<TerminalSpan>,
}

fn is_osc52_sequence(buf: &[u8]) -> bool {
    let rest = buf.strip_prefix(b"\x1b]").unwrap_or(buf);
    let param = rest.split(|&b| b == b';').next().unwrap_or(b"");
    !param.is_empty()
        && param.iter().all(u8::is_ascii_digit)
        && param.iter().fold(0u32, |acc, &b| {
            acc.saturating_mul(10).saturating_add(u32::from(b - b'0'))
        }) == 52
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn sanitize_title(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .collect();
    truncate_utf8(&clean, MAX_OSC_TITLE_BYTES).to_owned()
}

fn coalesce_grid_row(cells: Vec<(char, CellStyle, bool)>) -> TerminalRenderRow {
    let last_used = cells
        .iter()
        .rposition(|(ch, style, is_cursor)| {
            *is_cursor || *ch != ' ' || *style != CellStyle::default()
        })
        .map(|i| i + 1)
        .unwrap_or(0);
    if last_used == 0 {
        return TerminalRenderRow { spans: Vec::new() };
    }
    let mut spans: Vec<TerminalSpan> = Vec::new();
    for (ch, style, is_cursor) in cells.into_iter().take(last_used) {
        if let Some(prev) = spans.last_mut()
            && !is_cursor
            && !prev.is_cursor
            && prev.fg == style.fg
            && prev.bg == style.bg
            && prev.bold == style.bold
            && prev.dim == style.dim
            && prev.italic == style.italic
            && prev.underline == style.underline
            && prev.inverse == style.inverse
        {
            prev.text.push(ch);
            continue;
        }
        spans.push(TerminalSpan {
            text: ch.to_string(),
            fg: style.fg,
            bg: style.bg,
            bold: style.bold,
            dim: style.dim,
            italic: style.italic,
            underline: style.underline,
            inverse: style.inverse,
            is_cursor,
        });
    }
    TerminalRenderRow { spans }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SanState {
    #[default]
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    C1String,
    C1StringEsc,
}

#[derive(Debug, Default)]
struct StreamSanitizer {
    state: SanState,
    csi_len: usize,
    csi_buf: Vec<u8>,
    csi_overflow: bool,
    osc_buf: Vec<u8>,
    osc_poisoned: bool,
}

impl StreamSanitizer {
    fn reset(&mut self) {
        self.state = SanState::Ground;
        self.csi_len = 0;
        self.csi_buf.clear();
        self.csi_overflow = false;
        self.osc_buf.clear();
        self.osc_poisoned = false;
    }

    fn sanitize(&mut self, data: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut enc = [0u8; 4];
        for ch in data.chars() {
            if is_invisible_format(ch) {
                continue;
            }
            match self.state {
                SanState::Ground => match ch {
                    '\x1b' => self.state = SanState::Esc,
                    '\u{0090}' | '\u{0098}' | '\u{009d}' | '\u{009e}' | '\u{009f}' => {
                        self.state = SanState::C1String;
                    }
                    '\u{009b}' => {
                        self.csi_buf.clear();
                        self.csi_buf.extend_from_slice(b"\x1b[");
                        self.csi_len = 0;
                        self.csi_overflow = false;
                        self.state = SanState::Csi;
                    }
                    _ => out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes()),
                },
                SanState::Esc => match ch {
                    '[' => {
                        self.csi_buf.clear();
                        self.csi_buf.extend_from_slice(b"\x1b[");
                        self.csi_len = 0;
                        self.csi_overflow = false;
                        self.state = SanState::Csi;
                    }
                    ']' => {
                        self.osc_buf.clear();
                        self.osc_buf.extend_from_slice(b"\x1b]");
                        self.osc_poisoned = false;
                        self.state = SanState::Osc;
                    }
                    'P' | 'X' | '^' | '_' => {
                        self.state = SanState::C1String;
                    }
                    '\x1b' => {}
                    _ => {
                        out.push(b'\x1b');
                        out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                        self.state = SanState::Ground;
                    }
                },
                SanState::Csi => match ch {
                    '\x1b' => {
                        self.csi_buf.clear();
                        self.csi_len = 0;
                        self.csi_overflow = false;
                        self.state = SanState::Esc;
                    }
                    '\x18' | '\x1a' => {
                        self.csi_buf.clear();
                        self.csi_len = 0;
                        self.csi_overflow = false;
                        self.state = SanState::Ground;
                    }
                    '@'..='~' => {
                        if !self.csi_overflow {
                            self.csi_buf.push(ch as u8);
                            out.extend_from_slice(&self.csi_buf);
                        }
                        self.csi_buf.clear();
                        self.csi_len = 0;
                        self.csi_overflow = false;
                        self.state = SanState::Ground;
                    }
                    c if (c.is_ascii_graphic() || c == ' ')
                        && !self.csi_overflow
                        && self.csi_len < MAX_CSI_PARAM_BYTES =>
                    {
                        self.csi_buf.push(c as u8);
                        self.csi_len += 1;
                    }
                    _ => {
                        self.csi_overflow = true;
                    }
                },
                SanState::Osc => match ch {
                    '\x18' | '\x1a' => {
                        self.osc_buf.clear();
                        self.osc_poisoned = false;
                        self.state = SanState::Ground;
                    }
                    '\x07' | '\u{009c}' => {
                        if !self.osc_poisoned && !is_osc52_sequence(&self.osc_buf) {
                            self.osc_buf.push(b'\x07');
                            out.extend_from_slice(&self.osc_buf);
                        }
                        self.osc_buf.clear();
                        self.osc_poisoned = false;
                        self.state = SanState::Ground;
                    }
                    '\x1b' => self.state = SanState::OscEsc,
                    _ => {
                        if !self.osc_poisoned {
                            let bytes = ch.encode_utf8(&mut enc).as_bytes();
                            if self.osc_buf.len().saturating_add(bytes.len()) <= MAX_OSC_RAW_BYTES {
                                self.osc_buf.extend_from_slice(bytes);
                            } else {
                                self.osc_poisoned = true;
                            }
                        }
                    }
                },
                SanState::OscEsc => match ch {
                    '\x18' | '\x1a' => {
                        self.osc_buf.clear();
                        self.osc_poisoned = false;
                        self.state = SanState::Ground;
                    }
                    '\\' | '\x07' => {
                        if !self.osc_poisoned && !is_osc52_sequence(&self.osc_buf) {
                            self.osc_buf.extend_from_slice(b"\x1b\\");
                            out.extend_from_slice(&self.osc_buf);
                        }
                        self.osc_buf.clear();
                        self.osc_poisoned = false;
                        self.state = SanState::Ground;
                    }
                    '\x1b' => {
                        self.osc_poisoned = true;
                    }
                    _ => {
                        self.osc_poisoned = true;
                        self.state = SanState::Osc;
                    }
                },
                SanState::C1String => match ch {
                    '\u{009c}' | '\x07' | '\x18' | '\x1a' => self.state = SanState::Ground,
                    '\x1b' => self.state = SanState::C1StringEsc,
                    _ => {}
                },
                SanState::C1StringEsc => match ch {
                    '\\' | '\x07' | '\x18' | '\x1a' => self.state = SanState::Ground,
                    '\x1b' => {}
                    _ => self.state = SanState::C1String,
                },
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
struct VteGridCell {
    ch: char,
    style: CellStyle,
}

impl Default for VteGridCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: CellStyle::default(),
        }
    }
}

struct VteGridState {
    cols: usize,
    rows: usize,
    cells: Vec<Vec<VteGridCell>>,
    saved_cells: Vec<Vec<VteGridCell>>,
    scrollback: VecDeque<Vec<VteGridCell>>,
    scroll_offset: usize,
    cursor_row: usize,
    cursor_col: usize,
    saved_cursor: (usize, usize),
    cursor_visible: bool,
    alt_screen: bool,
    bracketed_paste: bool,
    pending_wrap: bool,
    cur_style: CellStyle,
    dirty_rows: Vec<bool>,
    title: String,
}

impl VteGridState {
    fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(MIN_TERM_COLS, MAX_TERM_COLS);
        let rows = rows.clamp(MIN_TERM_ROWS, MAX_TERM_ROWS);
        Self {
            cols,
            rows,
            cells: vec![vec![VteGridCell::default(); cols]; rows],
            saved_cells: Vec::new(),
            scrollback: VecDeque::new(),
            scroll_offset: 0,
            cursor_row: 0,
            cursor_col: 0,
            saved_cursor: (0, 0),
            cursor_visible: true,
            alt_screen: false,
            bracketed_paste: false,
            pending_wrap: false,
            cur_style: CellStyle::default(),
            dirty_rows: vec![false; rows],
            title: String::new(),
        }
    }

    fn mark_dirty(&mut self, row: usize) {
        if let Some(flag) = self.dirty_rows.get_mut(row) {
            *flag = true;
        }
    }

    fn mark_all_dirty(&mut self) {
        self.dirty_rows.fill(true);
    }

    fn scroll_up_one(&mut self) {
        if self.rows == 0 {
            return;
        }
        let top = self.cells.remove(0);
        if !self.alt_screen {
            if self.scrollback.len() >= MAX_TERM_SCROLLBACK_LINES {
                let _ = self.scrollback.pop_front();
            }
            self.scrollback.push_back(top);
        }
        self.cells.push(vec![VteGridCell::default(); self.cols]);
        self.mark_all_dirty();
    }

    fn scroll_down_one(&mut self) {
        if self.rows == 0 {
            return;
        }
        let _ = self.cells.pop();
        self.cells
            .insert(0, vec![VteGridCell::default(); self.cols]);
        self.mark_all_dirty();
    }

    fn line_feed(&mut self) {
        self.pending_wrap = false;
        if self.cursor_row + 1 >= self.rows {
            self.scroll_up_one();
        } else {
            self.cursor_row += 1;
        }
    }

    fn enter_alt_screen(&mut self) {
        if self.alt_screen {
            return;
        }
        self.saved_cells = std::mem::replace(
            &mut self.cells,
            vec![vec![VteGridCell::default(); self.cols]; self.rows],
        );
        self.saved_cursor = (self.cursor_row, self.cursor_col);
        self.cursor_row = 0;
        self.cursor_col = 0;
        self.pending_wrap = false;
        self.scroll_offset = 0;
        self.alt_screen = true;
        self.mark_all_dirty();
    }

    fn leave_alt_screen(&mut self) {
        if !self.alt_screen {
            return;
        }
        self.cells = std::mem::take(&mut self.saved_cells);
        if self.cells.len() != self.rows || self.cells.first().is_none_or(|r| r.len() != self.cols)
        {
            self.cells
                .resize(self.rows, vec![VteGridCell::default(); self.cols]);
            for row in &mut self.cells {
                row.resize(self.cols, VteGridCell::default());
            }
        }
        self.cursor_row = self.saved_cursor.0.min(self.rows.saturating_sub(1));
        self.cursor_col = self.saved_cursor.1.min(self.cols.saturating_sub(1));
        self.pending_wrap = false;
        self.alt_screen = false;
        self.mark_all_dirty();
    }

    fn apply_sgr(&mut self, params: &Params) {
        let mut iter = params.iter();
        let Some(first_group) = iter.next() else {
            self.cur_style = CellStyle::default();
            return;
        };
        let mut groups: Vec<&[u16]> = Vec::with_capacity(8);
        groups.push(first_group);
        groups.extend(iter);
        let mut idx = 0usize;
        while idx < groups.len() {
            let code = groups[idx].first().copied().unwrap_or(0);
            match code {
                0 => self.cur_style = CellStyle::default(),
                1 => self.cur_style.bold = true,
                2 => self.cur_style.dim = true,
                3 => self.cur_style.italic = true,
                4 => self.cur_style.underline = true,
                7 => self.cur_style.inverse = true,
                22 => {
                    self.cur_style.bold = false;
                    self.cur_style.dim = false;
                }
                23 => self.cur_style.italic = false,
                24 => self.cur_style.underline = false,
                27 => self.cur_style.inverse = false,
                30..=37 => self.cur_style.fg = TerminalColor::Ansi16((code - 30) as u8),
                39 => self.cur_style.fg = TerminalColor::Default,
                40..=47 => self.cur_style.bg = TerminalColor::Ansi16((code - 40) as u8),
                49 => self.cur_style.bg = TerminalColor::Default,
                90..=97 => self.cur_style.fg = TerminalColor::Ansi16((code - 90 + 8) as u8),
                100..=107 => self.cur_style.bg = TerminalColor::Ansi16((code - 100 + 8) as u8),
                38 | 48 => {
                    let is_fg = code == 38;
                    let color = parse_extended_color(&groups, &mut idx);
                    if let Some(c) = color {
                        if is_fg {
                            self.cur_style.fg = c;
                        } else {
                            self.cur_style.bg = c;
                        }
                    }
                }
                _ => {}
            }
            idx += 1;
        }
    }

    fn viewport_row_slice(&self, view_row: usize) -> Option<&[VteGridCell]> {
        let total_hist = self.scrollback.len();
        let abs = total_hist
            .saturating_sub(self.scroll_offset)
            .saturating_add(view_row);
        if abs < total_hist {
            self.scrollback.get(abs).map(Vec::as_slice)
        } else {
            self.cells.get(abs - total_hist).map(Vec::as_slice)
        }
    }
}

fn parse_extended_color(groups: &[&[u16]], idx: &mut usize) -> Option<TerminalColor> {
    let cur = groups.get(*idx)?;
    if cur.len() >= 3 && cur[1] == 5 {
        return Some(TerminalColor::Indexed256(cur[2].min(255) as u8));
    }
    if cur.len() >= 5 && cur[1] == 2 {
        return Some(TerminalColor::Rgb(
            cur[2].min(255) as u8,
            cur[3].min(255) as u8,
            cur[4].min(255) as u8,
        ));
    }
    let mode = groups.get(*idx + 1).and_then(|g| g.first().copied())?;
    if mode == 5 {
        let val = groups.get(*idx + 2).and_then(|g| g.first().copied())?;
        *idx += 2;
        return Some(TerminalColor::Indexed256(val.min(255) as u8));
    }
    if mode == 2 {
        let r = groups.get(*idx + 2).and_then(|g| g.first().copied())?;
        let g = groups.get(*idx + 3).and_then(|g| g.first().copied())?;
        let b = groups.get(*idx + 4).and_then(|g| g.first().copied())?;
        *idx += 4;
        return Some(TerminalColor::Rgb(
            r.min(255) as u8,
            g.min(255) as u8,
            b.min(255) as u8,
        ));
    }
    None
}

impl Perform for VteGridState {
    fn print(&mut self, c: char) {
        if self.pending_wrap {
            self.cursor_col = 0;
            self.line_feed();
        }
        if let Some(row) = self.cells.get_mut(self.cursor_row)
            && let Some(cell) = row.get_mut(self.cursor_col)
        {
            cell.ch = c;
            cell.style = self.cur_style;
            self.mark_dirty(self.cursor_row);
        }
        if self.cursor_col + 1 >= self.cols {
            self.pending_wrap = true;
        } else {
            self.cursor_col += 1;
        }
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            b'\r' => {
                self.cursor_col = 0;
                self.pending_wrap = false;
            }
            b'\n' | 0x0B | 0x0C => self.line_feed(),
            0x08 => {
                self.pending_wrap = false;
                self.cursor_col = self.cursor_col.saturating_sub(1);
            }
            b'\t' => {
                self.pending_wrap = false;
                let next_tab = ((self.cursor_col / 8) + 1) * 8;
                self.cursor_col = next_tab.min(self.cols.saturating_sub(1));
            }
            _ => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        if params.len() < 2 {
            return;
        }
        let code = params[0];
        if code == b"0" || code == b"2" {
            let joined: Vec<u8> = params[1..].join(&b';');
            if let Ok(raw) = std::str::from_utf8(&joined) {
                self.title = sanitize_title(raw);
            }
        }
        // OSC 52 and all other clipboard/query OSCs are hard-dropped.
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], _ignore: bool, action: char) {
        let first_param = |default: usize| -> usize {
            let v = params
                .iter()
                .next()
                .and_then(|g| g.first().copied())
                .unwrap_or(0) as usize;
            if v == 0 { default } else { v }
        };
        let nth_param = |n: usize, default: usize| -> usize {
            let v = params
                .iter()
                .nth(n)
                .and_then(|g| g.first().copied())
                .unwrap_or(0) as usize;
            if v == 0 { default } else { v }
        };

        if intermediates == b"?" {
            for group in params.iter() {
                let mode = group.first().copied().unwrap_or(0);
                match (mode, action) {
                    (1049 | 47 | 1047, 'h') => self.enter_alt_screen(),
                    (1049 | 47 | 1047, 'l') => self.leave_alt_screen(),
                    (2004, 'h') => self.bracketed_paste = true,
                    (2004, 'l') => self.bracketed_paste = false,
                    (25, 'h') => self.cursor_visible = true,
                    (25, 'l') => self.cursor_visible = false,
                    _ => {}
                }
            }
            return;
        }

        match action {
            'A' => {
                self.pending_wrap = false;
                self.cursor_row = self.cursor_row.saturating_sub(first_param(1));
            }
            'B' => {
                self.pending_wrap = false;
                self.cursor_row = self
                    .cursor_row
                    .saturating_add(first_param(1))
                    .min(self.rows.saturating_sub(1));
            }
            'C' => {
                self.pending_wrap = false;
                self.cursor_col = self
                    .cursor_col
                    .saturating_add(first_param(1))
                    .min(self.cols.saturating_sub(1));
            }
            'D' => {
                self.pending_wrap = false;
                self.cursor_col = self.cursor_col.saturating_sub(first_param(1));
            }
            'G' => {
                self.pending_wrap = false;
                self.cursor_col = first_param(1)
                    .saturating_sub(1)
                    .min(self.cols.saturating_sub(1));
            }
            'd' => {
                self.pending_wrap = false;
                self.cursor_row = first_param(1)
                    .saturating_sub(1)
                    .min(self.rows.saturating_sub(1));
            }
            'H' | 'f' => {
                self.pending_wrap = false;
                self.cursor_row = nth_param(0, 1)
                    .saturating_sub(1)
                    .min(self.rows.saturating_sub(1));
                self.cursor_col = nth_param(1, 1)
                    .saturating_sub(1)
                    .min(self.cols.saturating_sub(1));
            }
            'J' => {
                let mode = params
                    .iter()
                    .next()
                    .and_then(|g| g.first().copied())
                    .unwrap_or(0);
                match mode {
                    0 => {
                        for c in self.cursor_col..self.cols {
                            if let Some(cell) = self
                                .cells
                                .get_mut(self.cursor_row)
                                .and_then(|r| r.get_mut(c))
                            {
                                *cell = VteGridCell::default();
                            }
                        }
                        self.mark_dirty(self.cursor_row);
                        for r in (self.cursor_row + 1)..self.rows {
                            if let Some(row) = self.cells.get_mut(r) {
                                row.fill(VteGridCell::default());
                            }
                            self.mark_dirty(r);
                        }
                    }
                    1 => {
                        for r in 0..self.cursor_row {
                            if let Some(row) = self.cells.get_mut(r) {
                                row.fill(VteGridCell::default());
                            }
                            self.mark_dirty(r);
                        }
                        for c in 0..=self.cursor_col.min(self.cols.saturating_sub(1)) {
                            if let Some(cell) = self
                                .cells
                                .get_mut(self.cursor_row)
                                .and_then(|r| r.get_mut(c))
                            {
                                *cell = VteGridCell::default();
                            }
                        }
                        self.mark_dirty(self.cursor_row);
                    }
                    2 | 3 => {
                        for row in &mut self.cells {
                            row.fill(VteGridCell::default());
                        }
                        if mode == 3 {
                            self.scrollback.clear();
                            self.scroll_offset = 0;
                        }
                        self.mark_all_dirty();
                    }
                    _ => {}
                }
            }
            'K' => {
                let mode = params
                    .iter()
                    .next()
                    .and_then(|g| g.first().copied())
                    .unwrap_or(0);
                if let Some(row) = self.cells.get_mut(self.cursor_row) {
                    match mode {
                        0 => {
                            for cell in row.iter_mut().skip(self.cursor_col) {
                                *cell = VteGridCell::default();
                            }
                        }
                        1 => {
                            let end = self.cursor_col.saturating_add(1).min(self.cols);
                            for cell in row.iter_mut().take(end) {
                                *cell = VteGridCell::default();
                            }
                        }
                        2 => row.fill(VteGridCell::default()),
                        _ => {}
                    }
                    self.mark_dirty(self.cursor_row);
                }
            }
            'S' => {
                let count = first_param(1).min(self.rows);
                for _ in 0..count {
                    self.scroll_up_one();
                }
            }
            'T' => {
                let count = first_param(1).min(self.rows);
                for _ in 0..count {
                    self.scroll_down_one();
                }
            }
            'm' => self.apply_sgr(params),
            _ => {}
        }
    }
}

/// Pure `vte = "0.15"` terminal grid used on `wasm32` and testable directly on native targets.
pub struct WasmVteGrid {
    parser: Parser,
    state: VteGridState,
    sanitizer: StreamSanitizer,
    generation: u64,
}

impl std::fmt::Debug for WasmVteGrid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmVteGrid")
            .field("cols", &self.state.cols)
            .field("rows", &self.state.rows)
            .field("generation", &self.generation)
            .field("alt_screen", &self.state.alt_screen)
            .field("scrollback_len", &self.state.scrollback.len())
            .field("scroll_offset", &self.state.scroll_offset)
            .finish()
    }
}

impl WasmVteGrid {
    /// Creates a new `vte`-backed grid clamped to `srxd` bounds.
    pub fn new(cols: usize, rows: usize) -> Self {
        Self {
            parser: Parser::new(),
            state: VteGridState::new(cols, rows),
            sanitizer: StreamSanitizer::default(),
            generation: 0,
        }
    }

    pub fn cols(&self) -> usize {
        self.state.cols
    }

    pub fn rows(&self) -> usize {
        self.state.rows
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn title(&self) -> &str {
        &self.state.title
    }

    pub fn cursor_position(&self) -> (usize, usize) {
        (self.state.cursor_row, self.state.cursor_col)
    }

    pub fn is_alt_screen(&self) -> bool {
        self.state.alt_screen
    }

    pub fn bracketed_paste_enabled(&self) -> bool {
        self.state.bracketed_paste
    }

    pub fn scrollback_len(&self) -> usize {
        self.state.scrollback.len()
    }

    pub fn scroll_offset(&self) -> usize {
        self.state.scroll_offset
    }

    pub fn scroll_up(&mut self, lines: usize) {
        let cap = self.state.scrollback.len();
        self.state.scroll_offset = self
            .state
            .scroll_offset
            .saturating_add(lines.min(MAX_TERM_SCROLLBACK_LINES))
            .min(cap);
        self.state.mark_all_dirty();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn scroll_down(&mut self, lines: usize) {
        self.state.scroll_offset = self
            .state
            .scroll_offset
            .saturating_sub(lines.min(MAX_TERM_SCROLLBACK_LINES));
        self.state.mark_all_dirty();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn snap_to_bottom(&mut self) {
        self.state.scroll_offset = 0;
        self.state.mark_all_dirty();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn clear(&mut self) {
        let (cols, rows) = (self.state.cols, self.state.rows);
        self.parser = Parser::new();
        self.state = VteGridState::new(cols, rows);
        self.sanitizer.reset();
        self.state.mark_all_dirty();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let new_cols = cols.clamp(MIN_TERM_COLS, MAX_TERM_COLS);
        let new_rows = rows.clamp(MIN_TERM_ROWS, MAX_TERM_ROWS);
        if new_cols == self.state.cols && new_rows == self.state.rows {
            return;
        }
        self.state
            .cells
            .resize(new_rows, vec![VteGridCell::default(); new_cols]);
        for row in &mut self.state.cells {
            row.resize(new_cols, VteGridCell::default());
        }
        self.state.cols = new_cols;
        self.state.rows = new_rows;
        self.state.cursor_row = self.state.cursor_row.min(new_rows.saturating_sub(1));
        self.state.cursor_col = self.state.cursor_col.min(new_cols.saturating_sub(1));
        self.state.dirty_rows = vec![true; new_rows];
        self.state.pending_wrap = false;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Feeds UTF-8 PTY output through the unconditional pre-sanitizer into the `vte` parser.
    pub fn feed(&mut self, data: &str) {
        let sanitized = self.sanitizer.sanitize(data);
        if !sanitized.is_empty() {
            self.parser.advance(&mut self.state, &sanitized);
        }
        self.generation = self.generation.wrapping_add(1);
    }

    /// Returns sanitized output bytes without mutating grid state (used by security tests).
    pub fn sanitize_stream(&mut self, data: &str) -> Vec<u8> {
        self.sanitizer.sanitize(data)
    }

    /// Returns the sorted list of currently dirty row indices without clearing them.
    pub fn dirty_rows(&self) -> Vec<u16> {
        self.state
            .dirty_rows
            .iter()
            .enumerate()
            .filter_map(|(idx, &dirty)| dirty.then_some(idx as u16))
            .collect()
    }

    /// Returns the sorted list of dirty row indices and clears all dirty flags.
    pub fn take_dirty_rows(&mut self) -> Vec<u16> {
        let rows = self.dirty_rows();
        self.state.dirty_rows.fill(false);
        rows
    }

    /// Returns styled cells for one viewport row (`0..self.rows()`).
    pub fn styled_row(&self, view_row: usize) -> Vec<StyledCell> {
        let Some(row) = self.state.viewport_row_slice(view_row) else {
            return Vec::new();
        };
        let show_cursor = self.state.scroll_offset == 0 && self.state.cursor_visible;
        row.iter()
            .enumerate()
            .map(|(col, cell)| StyledCell {
                ch: cell.ch,
                style: cell.style,
                is_cursor: show_cursor
                    && view_row == self.state.cursor_row
                    && col == self.state.cursor_col,
                wide: false,
            })
            .collect()
    }

    /// Returns visible screen rows coalesced into minimal style spans.
    pub fn visible_rows(&self, max_rows: usize) -> Vec<TerminalRenderRow> {
        let take_rows = max_rows.min(self.state.rows);
        let start = self.state.rows.saturating_sub(take_rows);
        (start..self.state.rows)
            .map(|r| {
                let cells = self
                    .styled_row(r)
                    .into_iter()
                    .map(|c| (c.ch, c.style, c.is_cursor))
                    .collect();
                coalesce_grid_row(cells)
            })
            .collect()
    }

    /// Returns a plain-text snapshot of visible rows with trailing blank lines removed.
    pub fn plain_text_snapshot(&self) -> String {
        let mut lines: Vec<String> = self
            .visible_rows(self.state.rows)
            .into_iter()
            .map(|row| {
                let mut line = String::new();
                for span in row.spans {
                    line.push_str(&span.text);
                }
                line.trim_end().to_owned()
            })
            .collect();
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// Extracts plain UTF-8 text between two 0-based viewport `(row, col)` coordinates.
    pub fn extract_selection(&self, a: (usize, usize), b: (usize, usize)) -> String {
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        let max_row = self.state.rows.saturating_sub(1);
        let max_col = self.state.cols.saturating_sub(1);
        let r0 = start.0.min(max_row);
        let r1 = end.0.min(max_row);
        let mut lines = Vec::with_capacity(r1.saturating_sub(r0) + 1);
        for view_row in r0..=r1 {
            let Some(row) = self.state.viewport_row_slice(view_row) else {
                lines.push(String::new());
                continue;
            };
            let c0 = if view_row == r0 {
                start.1.min(max_col)
            } else {
                0
            };
            let c1 = if view_row == r1 {
                end.1.min(max_col)
            } else {
                max_col
            };
            let mut s = String::new();
            for c in c0..=c1 {
                if let Some(cell) = row.get(c) {
                    s.push(cell.ch);
                }
            }
            lines.push(s.trim_end().to_owned());
        }
        lines.join("\n")
    }

    /// Returns inclusive `(start, end)` bounds of the word under viewport `(row, col)`.
    pub fn word_bounds_at(&self, row: usize, col: usize) -> ((usize, usize), (usize, usize)) {
        let clamped_row = row.min(self.state.rows.saturating_sub(1));
        let max_col = self.state.cols.saturating_sub(1);
        let clamped_col = col.min(max_col);
        let Some(line) = self.state.viewport_row_slice(clamped_row) else {
            return ((clamped_row, clamped_col), (clamped_row, clamped_col));
        };
        if !line.get(clamped_col).is_some_and(|c| is_word_char(c.ch)) {
            return ((clamped_row, clamped_col), (clamped_row, clamped_col));
        }
        let mut left = clamped_col;
        while left > 0 && line.get(left - 1).is_some_and(|c| is_word_char(c.ch)) {
            left -= 1;
        }
        let mut right = clamped_col;
        while right < max_col && line.get(right + 1).is_some_and(|c| is_word_char(c.ch)) {
            right += 1;
        }
        ((clamped_row, left), (clamped_row, right))
    }

    /// Packs the visible viewport into a [`PackedViewportFrameV1`] header and cell slice.
    pub fn to_packed_viewport_frame(
        &self,
        active_slot_gen: u64,
        palette_gen: u32,
    ) -> (PackedViewportFrameV1, Vec<PackedCell>) {
        let (cur_row, cur_col) = self.cursor_position();
        let header = PackedViewportFrameV1 {
            magic: VIEWPORT_MAGIC,
            version: VIEWPORT_VERSION,
            cols: self.state.cols as u16,
            rows: self.state.rows as u16,
            cursor_col: (cur_col.min(self.state.cols.saturating_sub(1))) as u16,
            cursor_row: (cur_row.min(self.state.rows.saturating_sub(1))) as u16,
            cursor_style: u8::from(self.state.cursor_visible),
            flags: u8::from(self.state.alt_screen),
            active_slot_gen,
            sync_frame_gen: self.generation,
            palette_gen,
            grapheme_pool_off: 0,
            image_count: 0,
            dirty_row_bitmap_len: 0,
        };
        let mut cells = Vec::with_capacity(self.state.rows.saturating_mul(self.state.cols));
        for r in 0..self.state.rows {
            for c in self.styled_row(r) {
                cells.push(PackedCell {
                    codepoint_or_pool_idx: c.ch as u32,
                    fg: c.style.fg.pack_u32(),
                    bg: c.style.bg.pack_u32(),
                    attrs_flags: c.style.pack_flags(c.is_cursor, c.wide),
                });
            }
        }
        (header, cells)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use alacritty_terminal::Term;
    use alacritty_terminal::event::{Event, EventListener};
    use alacritty_terminal::grid::{Dimensions, Scroll};
    use alacritty_terminal::index::{Column, Line};
    use alacritty_terminal::term::cell::Flags;
    use alacritty_terminal::term::{Config as TermConfig, TermDamage, TermMode};
    use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    struct TermDims {
        cols: usize,
        lines: usize,
    }

    impl Dimensions for TermDims {
        fn total_lines(&self) -> usize {
            self.lines
        }

        fn screen_lines(&self) -> usize {
            self.lines
        }

        fn columns(&self) -> usize {
            self.cols
        }
    }

    fn map_alacritty_color(color: Color, is_fg: bool) -> TerminalColor {
        match color {
            Color::Spec(rgb) => TerminalColor::Rgb(rgb.r, rgb.g, rgb.b),
            Color::Indexed(idx) => TerminalColor::Indexed256(idx),
            Color::Named(named) => match named {
                NamedColor::Black | NamedColor::DimBlack => TerminalColor::Ansi16(0),
                NamedColor::Red | NamedColor::DimRed => TerminalColor::Ansi16(1),
                NamedColor::Green | NamedColor::DimGreen => TerminalColor::Ansi16(2),
                NamedColor::Yellow | NamedColor::DimYellow => TerminalColor::Ansi16(3),
                NamedColor::Blue | NamedColor::DimBlue => TerminalColor::Ansi16(4),
                NamedColor::Magenta | NamedColor::DimMagenta => TerminalColor::Ansi16(5),
                NamedColor::Cyan | NamedColor::DimCyan => TerminalColor::Ansi16(6),
                NamedColor::White | NamedColor::DimWhite => TerminalColor::Ansi16(7),
                NamedColor::BrightBlack => TerminalColor::Ansi16(8),
                NamedColor::BrightRed => TerminalColor::Ansi16(9),
                NamedColor::BrightGreen => TerminalColor::Ansi16(10),
                NamedColor::BrightYellow => TerminalColor::Ansi16(11),
                NamedColor::BrightBlue => TerminalColor::Ansi16(12),
                NamedColor::BrightMagenta => TerminalColor::Ansi16(13),
                NamedColor::BrightCyan => TerminalColor::Ansi16(14),
                NamedColor::BrightWhite => TerminalColor::Ansi16(15),
                NamedColor::Foreground | NamedColor::BrightForeground | NamedColor::Cursor => {
                    if is_fg {
                        TerminalColor::Default
                    } else {
                        TerminalColor::Ansi16(7)
                    }
                }
                NamedColor::Background | NamedColor::DimForeground => TerminalColor::Default,
            },
        }
    }

    /// Event listener that sanitizes OSC window titles and hard-drops `OSC 52` clipboard requests.
    #[derive(Clone, Default)]
    struct TitleListener {
        title: Arc<Mutex<String>>,
    }

    impl EventListener for TitleListener {
        fn send_event(&self, event: Event) {
            match event {
                Event::Title(raw) => {
                    let capped = sanitize_title(&raw);
                    if let Ok(mut guard) = self.title.lock() {
                        *guard = capped;
                    }
                }
                Event::ResetTitle => {
                    if let Ok(mut guard) = self.title.lock() {
                        guard.clear();
                    }
                }
                Event::ClipboardStore(_, _)
                | Event::ClipboardLoad(_, _)
                | Event::PtyWrite(_)
                | Event::ColorRequest(_, _)
                | Event::TextAreaSizeRequest(_)
                | Event::MouseCursorDirty
                | Event::CursorBlinkingChange
                | Event::Wakeup
                | Event::Bell
                | Event::Exit
                | Event::ChildExit(_) => {}
            }
        }
    }

    /// Canonical terminal screen emulator backed by `alacritty_terminal` on native hosts.
    pub struct TerminalScreen {
        cols: usize,
        rows: usize,
        term: Term<TitleListener>,
        processor: Processor,
        listener: TitleListener,
        title_cache: String,
        generation: u64,
        dirty_rows: Vec<bool>,
        sanitizer: StreamSanitizer,
    }

    impl std::fmt::Debug for TerminalScreen {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TerminalScreen")
                .field("cols", &self.cols)
                .field("rows", &self.rows)
                .field("generation", &self.generation)
                .field("alt_screen", &self.is_alt_screen())
                .field("scrollback_len", &self.scrollback_len())
                .field("scroll_offset", &self.scroll_offset())
                .finish()
        }
    }

    impl TerminalScreen {
        /// Creates a new `alacritty_terminal`-backed screen clamped to `srxd` bounds.
        pub fn new(cols: usize, rows: usize) -> Self {
            let cols = cols.clamp(MIN_TERM_COLS, MAX_TERM_COLS);
            let rows = rows.clamp(MIN_TERM_ROWS, MAX_TERM_ROWS);
            let listener = TitleListener::default();
            let cfg = TermConfig {
                scrolling_history: MAX_TERM_SCROLLBACK_LINES,
                ..TermConfig::default()
            };
            let term = Term::new(cfg, &TermDims { cols, lines: rows }, listener.clone());
            Self {
                cols,
                rows,
                term,
                processor: Processor::new(),
                listener,
                title_cache: String::new(),
                generation: 0,
                dirty_rows: vec![false; rows],
                sanitizer: StreamSanitizer::default(),
            }
        }

        fn capture_damage(&mut self) {
            match self.term.damage() {
                TermDamage::Full => {
                    self.dirty_rows.fill(true);
                }
                TermDamage::Partial(iter) => {
                    for bounds in iter {
                        if let Some(flag) = self.dirty_rows.get_mut(bounds.line) {
                            *flag = true;
                        }
                    }
                }
            }
            self.term.reset_damage();
        }

        /// Returns the active width in columns.
        pub fn cols(&self) -> usize {
            self.cols
        }

        /// Returns the active height in rows.
        pub fn rows(&self) -> usize {
            self.rows
        }

        /// Returns a monotonic mutation counter useful for render cache keys.
        pub fn generation(&self) -> u64 {
            self.generation
        }

        /// Returns the sanitized OSC window title.
        pub fn title(&self) -> &str {
            &self.title_cache
        }

        /// Returns the current 0-based cursor `(row, col)`.
        pub fn cursor_position(&self) -> (usize, usize) {
            let pt = self.term.grid().cursor.point;
            (pt.line.0.max(0) as usize, pt.column.0)
        }

        /// Returns `true` when the alternate screen buffer (`?1049h`/`?47h`) is active.
        pub fn is_alt_screen(&self) -> bool {
            self.term.mode().contains(TermMode::ALT_SCREEN)
        }

        /// Returns `true` when the shell enabled bracketed paste mode (`?2004h`).
        pub fn bracketed_paste_enabled(&self) -> bool {
            self.term.mode().contains(TermMode::BRACKETED_PASTE)
        }

        /// Returns the number of retained scrollback history lines.
        pub fn scrollback_len(&self) -> usize {
            self.term.grid().history_size()
        }

        /// Returns the active viewport scroll offset from the live bottom (`0` is live).
        pub fn scroll_offset(&self) -> usize {
            self.term.grid().display_offset()
        }

        /// Scrolls the viewport up into scrollback history.
        pub fn scroll_up(&mut self, lines: usize) {
            let delta = i32::try_from(lines.min(MAX_TERM_SCROLLBACK_LINES)).unwrap_or(i32::MAX);
            self.term.scroll_display(Scroll::Delta(delta));
            self.dirty_rows.fill(true);
            self.generation = self.generation.wrapping_add(1);
        }

        /// Scrolls the viewport down toward live output.
        pub fn scroll_down(&mut self, lines: usize) {
            let delta = i32::try_from(lines.min(MAX_TERM_SCROLLBACK_LINES)).unwrap_or(i32::MAX);
            self.term.scroll_display(Scroll::Delta(-delta));
            self.dirty_rows.fill(true);
            self.generation = self.generation.wrapping_add(1);
        }

        /// Returns the viewport to the live bottom row.
        pub fn snap_to_bottom(&mut self) {
            self.term.scroll_display(Scroll::Bottom);
            self.dirty_rows.fill(true);
            self.generation = self.generation.wrapping_add(1);
        }

        /// Clears the screen and scrollback history while keeping current dimensions.
        pub fn clear(&mut self) {
            let cfg = TermConfig {
                scrolling_history: MAX_TERM_SCROLLBACK_LINES,
                ..TermConfig::default()
            };
            self.term = Term::new(
                cfg,
                &TermDims {
                    cols: self.cols,
                    lines: self.rows,
                },
                self.listener.clone(),
            );
            self.processor = Processor::new();
            self.sanitizer.reset();
            self.title_cache.clear();
            if let Ok(mut guard) = self.listener.title.lock() {
                guard.clear();
            }
            self.dirty_rows.fill(true);
            self.generation = self.generation.wrapping_add(1);
        }

        /// Resizes the terminal grid with line reflow and alternate-screen resizing.
        pub fn resize(&mut self, cols: usize, rows: usize) {
            let new_cols = cols.clamp(MIN_TERM_COLS, MAX_TERM_COLS);
            let new_rows = rows.clamp(MIN_TERM_ROWS, MAX_TERM_ROWS);
            if new_cols == self.cols && new_rows == self.rows {
                return;
            }
            self.cols = new_cols;
            self.rows = new_rows;
            self.term.resize(TermDims {
                cols: new_cols,
                lines: new_rows,
            });
            self.dirty_rows = vec![true; new_rows];
            self.generation = self.generation.wrapping_add(1);
        }

        /// Feeds incremental UTF-8 PTY output through stateful security pre-sanitization.
        pub fn feed(&mut self, data: &str) {
            let sanitized = self.sanitizer.sanitize(data);
            if !sanitized.is_empty() {
                self.processor.advance(&mut self.term, &sanitized);
                self.capture_damage();
            }
            if let Ok(guard) = self.listener.title.lock()
                && self.title_cache != *guard
            {
                self.title_cache.clone_from(&guard);
            }
            self.generation = self.generation.wrapping_add(1);
        }

        /// Returns sanitized output bytes without mutating grid state.
        pub fn sanitize_stream(&mut self, data: &str) -> Vec<u8> {
            self.sanitizer.sanitize(data)
        }

        /// Returns the sorted list of currently dirty row indices without clearing them.
        pub fn dirty_rows(&self) -> Vec<u16> {
            self.dirty_rows
                .iter()
                .enumerate()
                .filter_map(|(idx, &dirty)| dirty.then_some(idx as u16))
                .collect()
        }

        /// Returns the sorted list of dirty row indices and clears all dirty flags.
        pub fn take_dirty_rows(&mut self) -> Vec<u16> {
            let rows = self.dirty_rows();
            self.dirty_rows.fill(false);
            rows
        }

        /// Returns styled cells for one viewport row (`0..self.rows()`).
        pub fn styled_row(&self, view_row: usize) -> Vec<StyledCell> {
            if view_row >= self.rows {
                return Vec::new();
            }
            let content = self.term.renderable_content();
            let display_offset = content.display_offset as i32;
            let show_cursor =
                content.display_offset == 0 && content.cursor.shape != CursorShape::Hidden;
            let cursor_pt = content.cursor.point;
            let grid = self.term.grid();
            let line = Line((view_row as i32) - display_offset);
            let mut out = Vec::with_capacity(self.cols);
            for col in 0..self.cols {
                let cell = &grid[line][Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                let style = CellStyle {
                    fg: map_alacritty_color(cell.fg, true),
                    bg: map_alacritty_color(cell.bg, false),
                    bold: cell.flags.contains(Flags::BOLD),
                    dim: cell.flags.contains(Flags::DIM),
                    italic: cell.flags.contains(Flags::ITALIC),
                    underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
                    inverse: cell.flags.contains(Flags::INVERSE),
                };
                let is_cursor = show_cursor && line == cursor_pt.line && col == cursor_pt.column.0;
                out.push(StyledCell {
                    ch: if cell.c == '\0' { ' ' } else { cell.c },
                    style,
                    is_cursor,
                    wide: cell.flags.contains(Flags::WIDE_CHAR),
                });
            }
            out
        }

        /// Returns visible screen rows coalesced into minimal style spans.
        pub fn visible_rows(&self, max_rows: usize) -> Vec<TerminalRenderRow> {
            let content = self.term.renderable_content();
            let take_rows = max_rows.min(self.rows);
            let mut grid_rows: Vec<Vec<(char, CellStyle, bool)>> = vec![Vec::new(); self.rows];
            let show_cursor =
                content.display_offset == 0 && content.cursor.shape != CursorShape::Hidden;
            let cursor_pt = content.cursor.point;
            let display_offset = content.display_offset as i32;

            for indexed in content.display_iter {
                let cell = indexed.cell;
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                let view_row_i32 = indexed.point.line.0 + display_offset;
                if view_row_i32 < 0 {
                    continue;
                }
                let view_row = view_row_i32 as usize;
                if view_row >= self.rows {
                    continue;
                }
                let col = indexed.point.column.0;
                let style = CellStyle {
                    fg: map_alacritty_color(cell.fg, true),
                    bg: map_alacritty_color(cell.bg, false),
                    bold: cell.flags.contains(Flags::BOLD),
                    dim: cell.flags.contains(Flags::DIM),
                    italic: cell.flags.contains(Flags::ITALIC),
                    underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
                    inverse: cell.flags.contains(Flags::INVERSE),
                };
                let is_cursor = show_cursor
                    && indexed.point.line == cursor_pt.line
                    && col == cursor_pt.column.0;
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                if let Some(row_buf) = grid_rows.get_mut(view_row) {
                    while row_buf.len() < col {
                        row_buf.push((' ', CellStyle::default(), false));
                    }
                    row_buf.push((ch, style, is_cursor));
                }
            }

            let start = self.rows.saturating_sub(take_rows);
            grid_rows
                .into_iter()
                .skip(start)
                .map(coalesce_grid_row)
                .collect()
        }

        /// Returns a plain-text snapshot of visible rows with trailing blank lines removed.
        pub fn plain_text_snapshot(&self) -> String {
            let mut lines: Vec<String> = self
                .visible_rows(self.rows)
                .into_iter()
                .map(|row| {
                    let mut line = String::new();
                    for span in row.spans {
                        line.push_str(&span.text);
                    }
                    line.trim_end().to_owned()
                })
                .collect();
            while lines.last().is_some_and(String::is_empty) {
                lines.pop();
            }
            lines.join("\n")
        }

        /// Extracts plain UTF-8 text between two 0-based viewport `(row, col)` coordinates.
        pub fn extract_selection(&self, a: (usize, usize), b: (usize, usize)) -> String {
            let (start, end) = if a <= b { (a, b) } else { (b, a) };
            let grid = self.term.grid();
            let display_offset = grid.display_offset() as i32;
            let max_row = self.rows.saturating_sub(1);
            let max_col = self.cols.saturating_sub(1);
            let r0 = start.0.min(max_row);
            let r1 = end.0.min(max_row);
            let mut lines = Vec::with_capacity(r1.saturating_sub(r0) + 1);

            for view_row in r0..=r1 {
                let line = Line((view_row as i32) - display_offset);
                let c0 = if view_row == r0 {
                    start.1.min(max_col)
                } else {
                    0
                };
                let c1 = if view_row == r1 {
                    end.1.min(max_col)
                } else {
                    max_col
                };
                let mut s = String::new();
                for c in c0..=c1 {
                    let cell = &grid[line][Column(c)];
                    if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                        continue;
                    }
                    s.push(if cell.c == '\0' { ' ' } else { cell.c });
                }
                lines.push(s.trim_end().to_owned());
            }
            lines.join("\n")
        }

        /// Returns inclusive `(start, end)` bounds of the word under viewport `(row, col)`.
        pub fn word_bounds_at(&self, row: usize, col: usize) -> ((usize, usize), (usize, usize)) {
            let grid = self.term.grid();
            let display_offset = grid.display_offset() as i32;
            let clamped_row = row.min(self.rows.saturating_sub(1));
            let max_col = self.cols.saturating_sub(1);
            let clamped_col = col.min(max_col);
            let line = Line((clamped_row as i32) - display_offset);
            if !is_word_char(grid[line][Column(clamped_col)].c) {
                return ((clamped_row, clamped_col), (clamped_row, clamped_col));
            }
            let mut left = clamped_col;
            while left > 0 && is_word_char(grid[line][Column(left - 1)].c) {
                left -= 1;
            }
            let mut right = clamped_col;
            while right < max_col && is_word_char(grid[line][Column(right + 1)].c) {
                right += 1;
            }
            ((clamped_row, left), (clamped_row, right))
        }

        /// Packs the visible viewport into a [`PackedViewportFrameV1`] header and cell slice.
        pub fn to_packed_viewport_frame(
            &self,
            active_slot_gen: u64,
            palette_gen: u32,
        ) -> (PackedViewportFrameV1, Vec<PackedCell>) {
            let content = self.term.renderable_content();
            let (cur_row, cur_col) = self.cursor_position();
            let show_cursor =
                content.display_offset == 0 && content.cursor.shape != CursorShape::Hidden;
            let header = PackedViewportFrameV1 {
                magic: VIEWPORT_MAGIC,
                version: VIEWPORT_VERSION,
                cols: self.cols as u16,
                rows: self.rows as u16,
                cursor_col: (cur_col.min(self.cols.saturating_sub(1))) as u16,
                cursor_row: (cur_row.min(self.rows.saturating_sub(1))) as u16,
                cursor_style: u8::from(show_cursor),
                flags: u8::from(self.is_alt_screen()),
                active_slot_gen,
                sync_frame_gen: self.generation,
                palette_gen,
                grapheme_pool_off: 0,
                image_count: 0,
                dirty_row_bitmap_len: 0,
            };
            let mut cells = Vec::with_capacity(self.rows.saturating_mul(self.cols));
            let grid = self.term.grid();
            let display_offset = content.display_offset as i32;
            let cursor_pt = content.cursor.point;
            for r in 0..self.rows {
                let line = Line((r as i32) - display_offset);
                for c in 0..self.cols {
                    let cell = &grid[line][Column(c)];
                    let style = CellStyle {
                        fg: map_alacritty_color(cell.fg, true),
                        bg: map_alacritty_color(cell.bg, false),
                        bold: cell.flags.contains(Flags::BOLD),
                        dim: cell.flags.contains(Flags::DIM),
                        italic: cell.flags.contains(Flags::ITALIC),
                        underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
                        inverse: cell.flags.contains(Flags::INVERSE),
                    };
                    let is_cursor =
                        show_cursor && line == cursor_pt.line && c == cursor_pt.column.0;
                    cells.push(PackedCell {
                        codepoint_or_pool_idx: if cell.c == '\0' { ' ' } else { cell.c } as u32,
                        fg: style.fg.pack_u32(),
                        bg: style.bg.pack_u32(),
                        attrs_flags: style
                            .pack_flags(is_cursor, cell.flags.contains(Flags::WIDE_CHAR)),
                    });
                }
            }
            (header, cells)
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::TerminalScreen;

#[cfg(target_arch = "wasm32")]
pub use WasmVteGrid as TerminalScreen;

/// Encodes a keyboard event into raw VT100/PTY bytes, including `Alt`/`Option` and `F1..=F12`.
pub fn encode_keystroke_with_alt(
    key: &str,
    key_char: Option<&str>,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    if ctrl {
        if lower.len() == 1 {
            let b = lower.as_bytes()[0];
            if b.is_ascii_lowercase() {
                return Some(((b - b'a') + 1) as char).map(|c| c.to_string());
            }
            match b {
                b'[' => return Some("\x1b".to_owned()),
                b'\\' => return Some("\x1c".to_owned()),
                b']' => return Some("\x1d".to_owned()),
                b' ' => return Some("\x00".to_owned()),
                _ => {}
            }
        }
        if lower == "space" {
            return Some("\x00".to_owned());
        }
    }

    let base = match lower.as_str() {
        "enter" | "return" => Some("\r".to_owned()),
        "backspace" => Some(if alt {
            "\x1b\x7f".to_owned()
        } else {
            "\x7f".to_owned()
        }),
        "tab" => Some(if shift { "\x1b[Z" } else { "\t" }.to_owned()),
        "escape" => Some("\x1b".to_owned()),
        "up" => Some("\x1b[A".to_owned()),
        "down" => Some("\x1b[B".to_owned()),
        "right" => Some(if alt { "\x1bf" } else { "\x1b[C" }.to_owned()),
        "left" => Some(if alt { "\x1bb" } else { "\x1b[D" }.to_owned()),
        "home" => Some("\x1b[H".to_owned()),
        "end" => Some("\x1b[F".to_owned()),
        "pageup" => Some("\x1b[5~".to_owned()),
        "pagedown" => Some("\x1b[6~".to_owned()),
        "delete" => Some("\x1b[3~".to_owned()),
        "f1" => Some("\x1bOP".to_owned()),
        "f2" => Some("\x1bOQ".to_owned()),
        "f3" => Some("\x1bOR".to_owned()),
        "f4" => Some("\x1bOS".to_owned()),
        "f5" => Some("\x1b[15~".to_owned()),
        "f6" => Some("\x1b[17~".to_owned()),
        "f7" => Some("\x1b[18~".to_owned()),
        "f8" => Some("\x1b[19~".to_owned()),
        "f9" => Some("\x1b[20~".to_owned()),
        "f10" => Some("\x1b[21~".to_owned()),
        "f11" => Some("\x1b[23~".to_owned()),
        "f12" => Some("\x1b[24~".to_owned()),
        "space" => Some(" ".to_owned()),
        _ => match key_char {
            Some(ch) if !ch.is_empty() => {
                if ch.len() <= MAX_KEYSTROKE_BYTES
                    && !ch.chars().any(|c| c.is_control() || is_invisible_format(c))
                {
                    Some(ch.to_owned())
                } else {
                    None
                }
            }
            _ if key.chars().count() == 1
                && key.len() <= MAX_KEYSTROKE_BYTES
                && !key
                    .chars()
                    .any(|c| c.is_control() || is_invisible_format(c)) =>
            {
                Some(key.to_owned())
            }
            _ => None,
        },
    };
    match base {
        Some(text) if alt && !text.starts_with('\x1b') => Some(format!("\x1b{text}")),
        other => other,
    }
}

/// Encodes a keyboard event into raw VT100/PTY bytes.
pub fn encode_keystroke(
    key: &str,
    key_char: Option<&str>,
    ctrl: bool,
    shift: bool,
) -> Option<String> {
    encode_keystroke_with_alt(key, key_char, ctrl, false, shift)
}
