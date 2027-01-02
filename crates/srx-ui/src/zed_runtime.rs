//! Clean-room `K-INV-15`-compliant headless workbench models for Wave 3 Zed parity:
//! DAP debugger, trust-gated REPL, SSH/WSL 2/DevContainer remote sessions, and signed WASI
//! extensions (`FF-110`, `FF-111`, `FF-113`, `FF-162`, `FF-164`, `FF-166`).

use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use srx_policy::{LinearSecretMatcher, SecretMatcher, is_invisible_format};
use std::collections::VecDeque;

/// Maximum scrubbed lines retained in the DAP debug console ring.
pub const MAX_DEBUG_CONSOLE_LINES: usize = 500;
/// Maximum sanitized output bytes retained per REPL cell.
pub const MAX_REPL_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum breakpoints retained in [`DapWorkbenchModel`].
pub const MAX_DAP_BREAKPOINTS: usize = 512;
/// Maximum watch expressions retained in [`DapWorkbenchModel`].
pub const MAX_DAP_WATCH_EXPRESSIONS: usize = 128;
/// Maximum cells retained in [`ReplWorkbenchModel`].
pub const MAX_REPL_CELLS: usize = 256;
/// Maximum remote sessions retained in [`RemoteWorkbenchModel`].
pub const MAX_REMOTE_SESSIONS: usize = 64;
/// Maximum forwarded ports per remote session.
pub const MAX_FORWARDED_PORTS: usize = 64;
/// Maximum installed extensions retained in [`ExtensionWorkbenchModel`].
pub const MAX_WASI_EXTENSIONS: usize = 128;
const MAX_RUNTIME_PATH_BYTES: usize = 1_024;
const MAX_WATCH_EXPR_BYTES: usize = 512;
const MAX_RUNTIME_ID_BYTES: usize = 128;
const MAX_REPL_CODE_BYTES: usize = 64 * 1024;

fn consume_string_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if matches!(ch, '\x07' | '\u{009C}' | '\x18' | '\x1a') {
            break;
        }
        if ch == '\x1b' && chars.peek() == Some(&'\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn consume_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for ch in chars.by_ref() {
        if ('@'..='~').contains(&ch) || matches!(ch, '\x18' | '\x1a') {
            break;
        }
    }
}

fn is_valid_rel_path(path: &str) -> bool {
    use std::path::{Component, Path};
    if path.trim().is_empty()
        || path.len() > MAX_RUNTIME_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return false;
    }
    let p = Path::new(path);
    !p.is_absolute()
        && !p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn is_valid_runtime_id(raw: &str) -> bool {
    !raw.trim().is_empty()
        && raw.len() <= MAX_RUNTIME_ID_BYTES
        && !raw
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
}

/// Strips ANSI CSI/OSC/DCS/SOS/PM/APC sequences, C0/C1 controls (except `\n`), and Unicode invisibles.
pub fn sanitize_runtime_output(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    consume_csi_sequence(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    consume_string_sequence(&mut chars);
                }
                Some(next) if (' '..='~').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            consume_csi_sequence(&mut chars);
            continue;
        }
        if matches!(
            c,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            consume_string_sequence(&mut chars);
            continue;
        }
        if is_invisible_format(c) || (c.is_control() && c != '\n') {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    let (redacted, _) = LinearSecretMatcher::new().redact(&out);
    redacted
}

fn is_sensitive_or_mutating_expr(expr: &str) -> bool {
    let lower: String = expr
        .chars()
        .filter(|&c| !c.is_control() && !is_invisible_format(c))
        .collect::<String>()
        .to_ascii_lowercase();
    lower.contains("std::fs::remove")
        || lower.contains("std::process::command")
        || lower.contains("std::env")
        || lower.contains("env!")
        || lower.contains("os.system")
        || lower.contains("subprocess")
        || lower.contains("exec(")
        || lower.contains("eval(")
        || lower.contains("rm -rf")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("credential")
        || lower.contains("private_key")
        || lower.contains("bearer")
        || lower.contains("api_key")
        || lower.contains("token")
}

/// Breakpoint trigger variant inside [`DapWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DapBreakpointKind {
    Line,
    Conditional(String),
    HitCount(u32),
    Logpoint(String),
}

/// One editor breakpoint entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapBreakpoint {
    pub id: u64,
    pub rel_path: String,
    pub line_1based: usize,
    pub kind: DapBreakpointKind,
    pub enabled: bool,
}

/// One stack frame in the DAP Call Stack view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapStackFrame {
    pub id: u64,
    pub name: String,
    pub rel_path: String,
    pub line_1based: usize,
}

/// One variable entry in the DAP Variables view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DapVariable {
    pub name: String,
    pub value: String,
    pub ty: String,
}

/// One Watch panel entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEntry {
    pub expression: String,
    pub last_value: Option<String>,
}

/// Stepping control actions supported by [`DapWorkbenchModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DapStepAction {
    Continue,
    Pause,
    StepOver,
    StepInto,
    StepOut,
    Restart,
    Stop,
}

/// Headless DAP debugger workbench state.
#[derive(Debug, Default)]
pub struct DapWorkbenchModel {
    pub active: bool,
    pub paused: bool,
    pub session_id: Option<String>,
    pub last_action: Option<DapStepAction>,
    next_bp_id: u64,
    breakpoints: Vec<DapBreakpoint>,
    pub call_stack: Vec<DapStackFrame>,
    pub variables: Vec<DapVariable>,
    watch: Vec<WatchEntry>,
    console: VecDeque<String>,
}

impl DapWorkbenchModel {
    pub fn breakpoints(&self) -> &[DapBreakpoint] {
        &self.breakpoints
    }

    pub fn watch(&self) -> &[WatchEntry] {
        &self.watch
    }

    pub fn console(&self) -> &VecDeque<String> {
        &self.console
    }

    pub fn add_breakpoint(
        &mut self,
        rel_path: impl Into<String>,
        line_1based: usize,
        kind: DapBreakpointKind,
        kiosk_tv: bool,
    ) -> Result<u64, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let rel_path = rel_path.into();
        if line_1based == 0 || !is_valid_rel_path(&rel_path) {
            return Err(SurfaceError::Platform("invalid breakpoint".to_owned()));
        }
        if self.breakpoints.len() >= MAX_DAP_BREAKPOINTS {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("breakpoint cap reached ({MAX_DAP_BREAKPOINTS})"),
            });
        }
        self.next_bp_id = self.next_bp_id.saturating_add(1);
        let id = self.next_bp_id;
        self.breakpoints.push(DapBreakpoint {
            id,
            rel_path,
            line_1based,
            kind,
            enabled: true,
        });
        Ok(id)
    }

    pub fn toggle_breakpoint(&mut self, id: u64, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(bp) = self.breakpoints.iter_mut().find(|b| b.id == id) {
            bp.enabled = !bp.enabled;
            return Ok(bp.enabled);
        }
        Err(SurfaceError::Platform("breakpoint not found".to_owned()))
    }

    pub fn remove_breakpoint(
        &mut self,
        id: u64,
        kiosk_tv: bool,
    ) -> Result<DapBreakpoint, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self.breakpoints.iter().position(|b| b.id == id) else {
            return Err(SurfaceError::Platform("breakpoint not found".to_owned()));
        };
        Ok(self.breakpoints.remove(pos))
    }

    pub fn clear_breakpoints(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = self.breakpoints.len();
        self.breakpoints.clear();
        Ok(count)
    }

    pub fn remove_watch(&mut self, expr: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self.watch.iter().position(|w| w.expression == expr) else {
            return Err(SurfaceError::Platform(
                "watch expression not found".to_owned(),
            ));
        };
        self.watch.remove(pos);
        Ok(())
    }

    pub fn clear_console(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.console.clear();
        Ok(())
    }

    pub fn add_watch(
        &mut self,
        expr: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let expr = expr.into();
        if expr.trim().is_empty()
            || expr.len() > MAX_WATCH_EXPR_BYTES
            || expr
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
            || is_sensitive_or_mutating_expr(&expr)
        {
            return Err(SurfaceError::Platform(
                "mutating or sensitive watch expression blocked".to_owned(),
            ));
        }
        if !self.watch.iter().any(|w| w.expression == expr) {
            if self.watch.len() >= MAX_DAP_WATCH_EXPRESSIONS {
                return Err(SurfaceError::PlanCapExceeded {
                    detail: format!("watch cap reached ({MAX_DAP_WATCH_EXPRESSIONS})"),
                });
            }
            self.watch.push(WatchEntry {
                expression: expr,
                last_value: None,
            });
        }
        Ok(())
    }

    pub fn set_watch_result(&mut self, expr: &str, value: &str) {
        if let Some(entry) = self.watch.iter_mut().find(|w| w.expression == expr) {
            entry.last_value = Some(sanitize_runtime_output(value, 512));
        }
    }

    pub fn step(&mut self, action: DapStepAction, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.last_action = Some(action);
        match action {
            DapStepAction::Stop => {
                self.active = false;
                self.paused = false;
                self.session_id = None;
            }
            DapStepAction::Pause => {
                self.active = true;
                self.paused = true;
            }
            DapStepAction::Continue => {
                self.active = true;
                self.paused = false;
            }
            DapStepAction::StepOver
            | DapStepAction::StepInto
            | DapStepAction::StepOut
            | DapStepAction::Restart => {
                self.active = true;
                self.paused = true;
            }
        }
        Ok(())
    }

    pub fn push_console_line(&mut self, raw: &str) {
        if self.console.len() >= MAX_DEBUG_CONSOLE_LINES {
            self.console.pop_front();
        }
        self.console.push_back(sanitize_runtime_output(raw, 4_096));
    }
}

/// Trust state gating interactive REPL code execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplTrustState {
    #[default]
    Untrusted,
    Trusted {
        granted_by: String,
    },
}

/// One executed or queued cell inside [`ReplWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplCell {
    pub id: u64,
    pub code: String,
    pub output: String,
    pub completed: bool,
}

/// Trust-gated interactive REPL model.
#[derive(Debug, Default)]
pub struct ReplWorkbenchModel {
    pub trust: ReplTrustState,
    pub session_id: Option<String>,
    next_cell_id: u64,
    cells: Vec<ReplCell>,
    pub interrupted: bool,
    active_cell_id: Option<u64>,
    active_marker: Option<String>,
    output_buf: String,
}

impl ReplWorkbenchModel {
    pub fn cells(&self) -> &[ReplCell] {
        &self.cells
    }

    /// Returns the active streaming cell identifier, if a cell is currently running.
    pub fn active_cell_id(&self) -> Option<u64> {
        self.active_cell_id
    }

    /// Returns the most recently queued or executed cell, if any.
    pub fn latest_cell(&self) -> Option<&ReplCell> {
        self.cells.last()
    }

    pub fn grant_trust(
        &mut self,
        granted_by: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let who = granted_by.into();
        if !is_valid_runtime_id(&who) {
            return Err(SurfaceError::Platform("invalid trust grantor".to_owned()));
        }
        self.trust = ReplTrustState::Trusted { granted_by: who };
        Ok(())
    }

    pub fn queue_cell(
        &mut self,
        code: impl Into<String>,
        simulated_output: &str,
        kiosk_tv: bool,
    ) -> Result<u64, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !matches!(self.trust, ReplTrustState::Trusted { .. }) {
            return Err(SurfaceError::Platform(
                "REPL execution denied: workspace untrusted".to_owned(),
            ));
        }
        let code = code.into();
        if code.len() > MAX_REPL_CODE_BYTES {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("REPL cell code exceeds {MAX_REPL_CODE_BYTES} bytes"),
            });
        }
        if self.cells.len() >= MAX_REPL_CELLS {
            self.cells.remove(0);
        }
        self.next_cell_id = self.next_cell_id.saturating_add(1);
        let id = self.next_cell_id;
        self.cells.push(ReplCell {
            id,
            code,
            output: sanitize_runtime_output(simulated_output, MAX_REPL_OUTPUT_BYTES),
            completed: true,
        });
        self.interrupted = false;
        Ok(id)
    }

    /// Starts a live trust-gated REPL cell and returns `(cell_id, completion_marker)`.
    pub fn begin_live_cell(
        &mut self,
        code: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(u64, String), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !matches!(self.trust, ReplTrustState::Trusted { .. }) {
            return Err(SurfaceError::Platform(
                "REPL execution denied: workspace untrusted".to_owned(),
            ));
        }
        let code = code.into();
        if code.len() > MAX_REPL_CODE_BYTES {
            return Err(SurfaceError::PlanCapExceeded {
                detail: format!("REPL cell code exceeds {MAX_REPL_CODE_BYTES} bytes"),
            });
        }
        if self.cells.len() >= MAX_REPL_CELLS {
            self.cells.remove(0);
        }
        self.next_cell_id = self.next_cell_id.saturating_add(1);
        let id = self.next_cell_id;
        let marker = format!("__SRX_REPL_DONE_{id}__");
        self.cells.push(ReplCell {
            id,
            code,
            output: "running...".to_owned(),
            completed: false,
        });
        self.active_cell_id = Some(id);
        self.active_marker = Some(marker.clone());
        self.output_buf.clear();
        self.interrupted = false;
        Ok((id, marker))
    }

    /// Ingests an incremental PTY output chunk for the active live REPL cell.
    pub fn ingest_stream_chunk(&mut self, session_id: &str, chunk_utf8: &str, alive: bool) -> bool {
        if self.session_id.as_deref() != Some(session_id) {
            return false;
        }
        let (Some(active_id), Some(marker)) = (self.active_cell_id, self.active_marker.clone())
        else {
            return false;
        };

        if !chunk_utf8.is_empty() {
            let stripped = crate::subsystems::strip_ansi_sequences(chunk_utf8)
                .replace("\r\n", "\n")
                .replace('\r', "\n");
            self.output_buf.push_str(&stripped);
            let cap = MAX_REPL_OUTPUT_BYTES.saturating_mul(2);
            if self.output_buf.len() > cap {
                let mut drop_at = self.output_buf.len() - cap;
                while drop_at < self.output_buf.len() && !self.output_buf.is_char_boundary(drop_at)
                {
                    drop_at += 1;
                }
                self.output_buf.drain(..drop_at);
            }
        }

        let cell_code_lines: Vec<String> = self
            .cells
            .iter()
            .find(|c| c.id == active_id)
            .map(|c| {
                c.code
                    .lines()
                    .map(|l| l.trim().to_owned())
                    .filter(|l| !l.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut saw_marker = false;
        let mut kept: Vec<&str> = Vec::new();
        for line in self.output_buf.lines() {
            let trimmed = line.trim();
            if trimmed == marker {
                saw_marker = true;
                break;
            }
            if trimmed.contains("printf '\\n%s%s\\n'") {
                continue;
            }
            if is_echoed_repl_input_line(trimmed, &cell_code_lines) {
                continue;
            }
            if kept.is_empty() && trimmed.is_empty() {
                continue;
            }
            kept.push(line.trim_end());
        }
        while kept.last().is_some_and(|l| l.trim().is_empty()) {
            kept.pop();
        }
        let cleaned = kept.join("\n");
        let scrubbed = sanitize_runtime_output(&cleaned, MAX_REPL_OUTPUT_BYTES);

        if saw_marker || !alive {
            let final_out = if scrubbed.is_empty() {
                "(no output)".to_owned()
            } else {
                scrubbed
            };
            if let Some(cell) = self.cells.iter_mut().find(|c| c.id == active_id) {
                cell.output = final_out;
                cell.completed = true;
            }
            self.active_cell_id = None;
            self.active_marker = None;
            self.output_buf.clear();
            return true;
        }

        if !scrubbed.is_empty()
            && let Some(cell) = self.cells.iter_mut().find(|c| c.id == active_id)
            && cell.output != scrubbed
        {
            cell.output = scrubbed;
            return true;
        }
        false
    }

    pub fn interrupt(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(active_id) = self.active_cell_id.take()
            && let Some(cell) = self.cells.iter_mut().find(|c| c.id == active_id)
        {
            cell.completed = true;
            if cell.output == "running..." {
                cell.output = "(interrupted)".to_owned();
            }
        }
        self.active_marker = None;
        self.output_buf.clear();
        self.interrupted = true;
        Ok(())
    }

    pub fn restart(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.cells.clear();
        self.session_id = None;
        self.active_cell_id = None;
        self.active_marker = None;
        self.output_buf.clear();
        self.interrupted = false;
        Ok(())
    }

    /// Updates a queued cell's scrubbed output and marks it completed.
    pub fn complete_cell(&mut self, id: u64, raw_output: &str) {
        if let Some(cell) = self.cells.iter_mut().find(|c| c.id == id) {
            cell.output = sanitize_runtime_output(raw_output, MAX_REPL_OUTPUT_BYTES);
            cell.completed = true;
        }
        if self.active_cell_id == Some(id) {
            self.active_cell_id = None;
            self.active_marker = None;
            self.output_buf.clear();
        }
    }

    /// Clears recorded REPL cell outputs while keeping kernel session and trust intact.
    pub fn clear_outputs(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = self.cells.len();
        self.cells.clear();
        self.active_cell_id = None;
        self.active_marker = None;
        self.output_buf.clear();
        Ok(count)
    }

    /// Revokes interactive REPL trust and resets active session state.
    pub fn revoke_trust(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.trust = ReplTrustState::Untrusted;
        self.session_id = None;
        self.active_cell_id = None;
        self.active_marker = None;
        self.output_buf.clear();
        self.interrupted = false;
        Ok(())
    }
}

fn is_echoed_repl_input_line(trimmed: &str, code_lines: &[String]) -> bool {
    if trimmed.is_empty() || code_lines.is_empty() {
        return false;
    }
    if code_lines.iter().any(|c| c == trimmed) {
        return true;
    }
    for prompt in ["$ ", "% ", "# "] {
        if let Some((_, after)) = trimmed.rsplit_once(prompt)
            && code_lines.iter().any(|c| c == after.trim())
        {
            return true;
        }
    }
    false
}

/// Extracts non-empty editor selection slices when present, otherwise falls back
/// to the fenced `# %%` / `// %%` cell (or line) at `cursor_line_0based`.
/// Returns `(code, from_selection)`.
pub fn extract_repl_selection_or_cell(
    doc_text: &str,
    selections: &[(usize, usize)],
    cursor_line_0based: usize,
) -> (String, bool) {
    let mut parts: Vec<&str> = Vec::new();
    for &(raw_start, raw_end) in selections {
        let start = raw_start.min(doc_text.len());
        let end = raw_end.min(doc_text.len());
        if start < end && doc_text.is_char_boundary(start) && doc_text.is_char_boundary(end) {
            let slice = &doc_text[start..end];
            if !slice.trim().is_empty() {
                parts.push(slice.trim_end_matches(['\r', '\n']));
            }
        }
    }
    if !parts.is_empty() {
        let joined = parts.join("\n");
        if joined.len() <= MAX_REPL_CODE_BYTES {
            return (joined, true);
        }
        let mut cut = MAX_REPL_CODE_BYTES;
        while !joined.is_char_boundary(cut) {
            cut -= 1;
        }
        return (joined[..cut].to_owned(), true);
    }
    (
        extract_repl_cell_at_line(doc_text, cursor_line_0based),
        false,
    )
}

/// Builds a shell PTY payload that appends a split completion sentinel so the echoed
/// command line never matches the emitted sentinel line.
pub fn build_repl_pty_payload(code: &str, marker: &str) -> String {
    let trimmed = code.trim_end_matches(['\r', '\n']);
    let mut split = marker.len() / 2;
    while split < marker.len() && !marker.is_char_boundary(split) {
        split += 1;
    }
    let (head, tail) = marker.split_at(split);
    format!("{trimmed}\nprintf '\\n%s%s\\n' '{head}' '{tail}'\n")
}

/// One `# %%` or `// %%` fenced REPL cell discovered in an editor buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplCellRange {
    pub index_1based: usize,
    pub start_line_0based: usize,
    pub end_line_0based: usize,
    pub title: String,
}

/// Lists `# %%` / `// %%` fenced REPL cells in `doc_text` (capped at 128 cells).
pub fn list_repl_cell_ranges(doc_text: &str) -> Vec<ReplCellRange> {
    const MAX_CELLS: usize = 128;
    let lines: Vec<&str> = doc_text.lines().collect();
    let mut fence_lines: Vec<(usize, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let rest = trimmed
            .strip_prefix("# %%")
            .or_else(|| trimmed.strip_prefix("// %%"));
        if let Some(after) = rest {
            let clean = sanitize_runtime_output(after.trim(), 80);
            fence_lines.push((idx, clean));
            if fence_lines.len() >= MAX_CELLS {
                break;
            }
        }
    }
    if fence_lines.is_empty() {
        return Vec::new();
    }
    let last_line = lines.len().saturating_sub(1);
    fence_lines
        .iter()
        .enumerate()
        .map(|(i, (start, raw_title))| {
            let index_1based = i + 1;
            let end_line_0based = fence_lines
                .get(i + 1)
                .map_or(last_line, |(next_start, _)| next_start.saturating_sub(1))
                .max(*start);
            let title = if raw_title.is_empty() {
                format!("Cell {index_1based}")
            } else {
                raw_title.clone()
            };
            ReplCellRange {
                index_1based,
                start_line_0based: *start,
                end_line_0based,
                title,
            }
        })
        .collect()
}

/// Extracts the `# %%` / `// %%` fenced REPL cell enclosing `cursor_line_0based`,
/// or falls back to that single trimmed line (capped at `16 KiB`).
pub fn extract_repl_cell_at_line(doc_text: &str, cursor_line_0based: usize) -> String {
    const MAX_CELL_BYTES: usize = 16 * 1024;
    let lines: Vec<&str> = doc_text.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let idx = cursor_line_0based.min(lines.len().saturating_sub(1));
    let is_fence = |line: &str| {
        let t = line.trim_start();
        t.starts_with("# %%") || t.starts_with("// %%")
    };
    let has_fences = lines.iter().any(|l| is_fence(l));
    let raw = if has_fences {
        let start = (0..=idx)
            .rev()
            .find(|&i| is_fence(lines[i]))
            .map_or(0, |i| i + 1);
        let end = ((idx + 1)..lines.len())
            .find(|&i| is_fence(lines[i]))
            .unwrap_or(lines.len());
        if start >= end {
            lines[idx].trim().to_owned()
        } else {
            lines[start..end].join("\n").trim().to_owned()
        }
    } else {
        lines[idx].trim().to_owned()
    };
    if raw.len() <= MAX_CELL_BYTES {
        return raw;
    }
    let mut cut = MAX_CELL_BYTES;
    while !raw.is_char_boundary(cut) {
        cut -= 1;
    }
    raw[..cut].to_owned()
}

/// Remote workspace transport kind (`FF-110`, `FF-111`, `FF-113`, `FF-164`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteTargetKind {
    Ssh,
    Wsl2Vsock,
    DevContainer,
}

/// One remote session entry tracked in [`RemoteWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSessionEntry {
    pub id: String,
    pub label: String,
    pub kind: RemoteTargetKind,
    pub transport: String,
    pub trusted: bool,
    pub connected: bool,
    pub forwarded_ports: Vec<u16>,
}

/// Headless SSH / WSL 2 (`vsock`-only) / DevContainer remote sessions workbench.
#[derive(Debug, Default)]
pub struct RemoteWorkbenchModel {
    sessions: Vec<RemoteSessionEntry>,
}

impl RemoteWorkbenchModel {
    pub fn sessions(&self) -> &[RemoteSessionEntry] {
        &self.sessions
    }

    /// Synchronizes daemon `MachineRecord` entries into remote sessions without losing connection state.
    pub fn sync_from_machines(&mut self, records: &[srx_proto::MachineRecord]) -> usize {
        for rec in records {
            if !is_valid_runtime_id(&rec.machine_id) || !is_valid_runtime_id(&rec.label) {
                continue;
            }
            let kind = match rec.transport.to_ascii_lowercase().as_str() {
                "vsock" | "wsl" | "wsl2" => RemoteTargetKind::Wsl2Vsock,
                "devcontainer" | "docker" => RemoteTargetKind::DevContainer,
                _ => RemoteTargetKind::Ssh,
            };
            if let Some(existing) = self.sessions.iter_mut().find(|s| s.id == rec.machine_id) {
                existing.label = rec.label.clone();
                existing.kind = kind;
                existing.transport = rec.transport.clone();
                existing.trusted = rec.verified;
            } else if self.sessions.len() < MAX_REMOTE_SESSIONS {
                self.sessions.push(RemoteSessionEntry {
                    id: rec.machine_id.clone(),
                    label: rec.label.clone(),
                    kind,
                    transport: rec.transport.clone(),
                    trusted: rec.verified,
                    connected: false,
                    forwarded_ports: Vec::new(),
                });
            }
        }
        self.sessions.len()
    }

    pub fn connect(
        &mut self,
        entry: RemoteSessionEntry,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !is_valid_runtime_id(&entry.id) || !is_valid_runtime_id(&entry.label) {
            return Err(SurfaceError::Platform(
                "invalid remote session id or label".to_owned(),
            ));
        }
        if entry.kind == RemoteTargetKind::Wsl2Vsock && entry.transport != "vsock" {
            return Err(SurfaceError::Platform(
                "WSL 2 remote sessions require vsock transport".to_owned(),
            ));
        }
        if entry.kind == RemoteTargetKind::DevContainer && !entry.trusted {
            return Err(SurfaceError::Platform(
                "DevContainer requires explicit trust grant before connecting".to_owned(),
            ));
        }
        let mut connected = entry;
        connected.connected = true;
        if let Some(existing) = self.sessions.iter_mut().find(|s| s.id == connected.id) {
            *existing = connected;
        } else {
            if self.sessions.len() >= MAX_REMOTE_SESSIONS {
                return Err(SurfaceError::PlanCapExceeded {
                    detail: format!("remote session cap reached ({MAX_REMOTE_SESSIONS})"),
                });
            }
            self.sessions.push(connected);
        }
        Ok(())
    }

    pub fn disconnect(&mut self, id: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) {
            s.connected = false;
            return Ok(());
        }
        Err(SurfaceError::Platform(
            "remote session not found".to_owned(),
        ))
    }

    pub fn forward_port(
        &mut self,
        id: &str,
        port: u16,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if port == 0 {
            return Err(SurfaceError::Platform("port 0 rejected".to_owned()));
        }
        let s = self
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| SurfaceError::Platform("remote session not found".to_owned()))?;
        if !s.forwarded_ports.contains(&port) {
            if s.forwarded_ports.len() >= MAX_FORWARDED_PORTS {
                return Err(SurfaceError::PlanCapExceeded {
                    detail: format!("forwarded port cap reached ({MAX_FORWARDED_PORTS})"),
                });
            }
            s.forwarded_ports.push(port);
        }
        Ok(())
    }

    pub fn unforward_port(
        &mut self,
        id: &str,
        port: u16,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let s = self
            .sessions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| SurfaceError::Platform("remote session not found".to_owned()))?;
        let Some(pos) = s.forwarded_ports.iter().position(|&p| p == port) else {
            return Err(SurfaceError::Platform(
                "forwarded port not found".to_owned(),
            ));
        };
        s.forwarded_ports.remove(pos);
        Ok(())
    }

    pub fn remove_session(&mut self, id: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self.sessions.iter().position(|s| s.id == id) else {
            return Err(SurfaceError::Platform(
                "remote session not found".to_owned(),
            ));
        };
        self.sessions.remove(pos);
        Ok(())
    }
}

/// Installed or candidate signed `WASI 0.3` extension metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasiExtensionEntry {
    pub id: String,
    pub version: String,
    pub verified_signature: bool,
    pub capabilities: Vec<String>,
    pub enabled: bool,
}

/// Headless signed `WASI 0.3` extension manager workbench.
#[derive(Debug, Default)]
pub struct ExtensionWorkbenchModel {
    extensions: Vec<WasiExtensionEntry>,
}

impl ExtensionWorkbenchModel {
    pub fn extensions(&self) -> &[WasiExtensionEntry] {
        &self.extensions
    }

    pub fn install(
        &mut self,
        entry: WasiExtensionEntry,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !entry.verified_signature {
            return Err(SurfaceError::Platform(
                "unsigned WASI extension refused".to_owned(),
            ));
        }
        if !is_valid_runtime_id(&entry.id) {
            return Err(SurfaceError::Platform("invalid extension id".to_owned()));
        }
        if let Some(existing) = self.extensions.iter_mut().find(|e| e.id == entry.id) {
            *existing = entry;
        } else {
            if self.extensions.len() >= MAX_WASI_EXTENSIONS {
                return Err(SurfaceError::PlanCapExceeded {
                    detail: format!("WASI extension cap reached ({MAX_WASI_EXTENSIONS})"),
                });
            }
            self.extensions.push(entry);
        }
        Ok(())
    }

    pub fn toggle_enabled(&mut self, id: &str, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let ext = self
            .extensions
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| SurfaceError::Platform("extension not found".to_owned()))?;
        ext.enabled = !ext.enabled;
        Ok(ext.enabled)
    }

    pub fn uninstall(&mut self, id: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.extensions.retain(|e| e.id != id);
        Ok(())
    }

    pub fn set_all_enabled(
        &mut self,
        enabled: bool,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        for ext in &mut self.extensions {
            ext.enabled = enabled;
        }
        Ok(self.extensions.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_output_strips_ansi_invisible_and_redacts_secrets() {
        let raw = "\x1b[31mhi\u{200B}\u{202E}\x1b[0m Authorization: Bearer my-secret-jwt sk-test-secret-123";
        let clean = sanitize_runtime_output(raw, 4_096);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("my-secret-jwt"));
        assert!(!clean.contains("sk-test-secret-123"));
        assert!(clean.contains("[REDACTED:SRX]"));
    }

    #[test]
    fn dap_and_repl_redact_secrets_and_reject_invisible_chars() {
        let mut dap = DapWorkbenchModel::default();
        assert!(
            dap.add_breakpoint("src/\u{200B}main.rs", 1, DapBreakpointKind::Line, false)
                .is_err()
        );
        dap.push_console_line("token=sk-test-secret-456");
        assert!(
            dap.console
                .back()
                .is_some_and(|l| !l.contains("sk-test-secret-456") && l.contains("[REDACTED:SRX]"))
        );

        let mut repl = ReplWorkbenchModel::default();
        assert!(repl.grant_trust("alice\u{202E}", false).is_err());
        assert!(repl.grant_trust("alice", false).is_ok());
        assert!(
            repl.queue_cell("1+1", "Bearer my-repl-token", false)
                .is_ok()
        );
        assert!(repl.cells.last().is_some_and(
            |c| !c.output.contains("my-repl-token") && c.output.contains("[REDACTED:SRX]")
        ));
    }

    #[test]
    fn hardens_dcs_apc_c1_watch_paths_and_runtime_caps() {
        let stripped = sanitize_runtime_output(
            "A\x1bPdcs\x1b\\B\x1b_apc\x1b\\C\x1bXsos\x1b\\D\x1b^pm\x1b\\E\u{009B}31mF\u{009D}0;t\u{009C}G\u{0090}d\u{009C}H\u{009F}a\u{009C}\u{E0041}I",
            1_024,
        );
        assert_eq!(stripped, "ABCDEFGHI");

        let mut dap = DapWorkbenchModel::default();
        for bad_path in ["../secret.rs", "/etc/passwd", "a\\b.rs", "ok\u{E0041}.rs"] {
            assert!(
                dap.add_breakpoint(bad_path, 1, DapBreakpointKind::Line, false)
                    .is_err(),
                "expected breakpoint rejection for {bad_path:?}"
            );
        }
        for i in 0..MAX_DAP_BREAKPOINTS {
            assert!(
                dap.add_breakpoint(format!("src/f{i}.rs"), 1, DapBreakpointKind::Line, false)
                    .is_ok()
            );
        }
        assert!(matches!(
            dap.add_breakpoint("src/over.rs", 1, DapBreakpointKind::Line, false),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));

        for bad_watch in [
            "x\u{200B}",
            "sec\u{200B}ret",
            "std::e\u{E0041}nv",
            "env!(\"HOME\")",
            "password",
        ] {
            assert!(
                dap.add_watch(bad_watch, false).is_err(),
                "expected watch rejection for {bad_watch:?}"
            );
        }
        for i in 0..MAX_DAP_WATCH_EXPRESSIONS {
            assert!(dap.add_watch(format!("v{i}"), false).is_ok());
        }
        assert!(matches!(
            dap.add_watch("overflow", false),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));

        let mut repl = ReplWorkbenchModel::default();
        assert!(repl.grant_trust("alice", false).is_ok());
        let huge = "a".repeat(MAX_REPL_CODE_BYTES + 1);
        assert!(matches!(
            repl.queue_cell(huge, "ok", false),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));
        for i in 0..(MAX_REPL_CELLS + 5) {
            assert!(repl.queue_cell(format!("{i}"), "ok", false).is_ok());
        }
        assert_eq!(repl.cells().len(), MAX_REPL_CELLS);
        assert_eq!(repl.cells()[0].code, "5");

        let mut remote = RemoteWorkbenchModel::default();
        for i in 0..MAX_REMOTE_SESSIONS {
            assert!(
                remote
                    .connect(
                        RemoteSessionEntry {
                            id: format!("s{i}"),
                            label: format!("Box {i}"),
                            kind: RemoteTargetKind::Ssh,
                            transport: "ssh".to_owned(),
                            trusted: true,
                            connected: false,
                            forwarded_ports: Vec::new(),
                        },
                        false,
                    )
                    .is_ok()
            );
        }
        assert!(matches!(
            remote.connect(
                RemoteSessionEntry {
                    id: "overflow".to_owned(),
                    label: "Box".to_owned(),
                    kind: RemoteTargetKind::Ssh,
                    transport: "ssh".to_owned(),
                    trusted: true,
                    connected: false,
                    forwarded_ports: Vec::new(),
                },
                false,
            ),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));
        for p in 1..=(MAX_FORWARDED_PORTS as u16) {
            assert!(remote.forward_port("s0", p, false).is_ok());
        }
        assert!(matches!(
            remote.forward_port("s0", 9999, false),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));

        let mut ext = ExtensionWorkbenchModel::default();
        for i in 0..MAX_WASI_EXTENSIONS {
            assert!(
                ext.install(
                    WasiExtensionEntry {
                        id: format!("ext-{i}"),
                        version: "1.0.0".to_owned(),
                        verified_signature: true,
                        capabilities: Vec::new(),
                        enabled: true,
                    },
                    false,
                )
                .is_ok()
            );
        }
        assert!(matches!(
            ext.install(
                WasiExtensionEntry {
                    id: "overflow".to_owned(),
                    version: "1.0.0".to_owned(),
                    verified_signature: true,
                    capabilities: Vec::new(),
                    enabled: true,
                },
                false,
            ),
            Err(SurfaceError::PlanCapExceeded { .. })
        ));
    }

    #[test]
    fn repl_extract_selection_or_cell_prefers_selection_and_falls_back_to_fenced_cell() {
        let doc = "# %% math\necho \"ignored\"\nprintf 'SUM=%d\\n' \"$((19+23))\"\n";
        let start = doc.find("printf").unwrap_or(0);
        let end = doc.len();
        let (sel_code, from_sel) = extract_repl_selection_or_cell(doc, &[(start, end)], 1);
        assert!(from_sel);
        assert_eq!(sel_code, "printf 'SUM=%d\\n' \"$((19+23))\"");

        let (cell_code, from_cell) = extract_repl_selection_or_cell(doc, &[(5, 5)], 1);
        assert!(!from_cell);
        assert!(cell_code.contains("echo \"ignored\""));
        assert!(cell_code.contains("printf 'SUM=%d\\n'"));
    }

    #[test]
    fn repl_live_stream_captures_real_output_strips_ansi_and_ignores_echoed_marker() {
        let mut repl = ReplWorkbenchModel::default();
        assert!(repl.begin_live_cell("echo ok", false).is_err());
        assert!(repl.grant_trust("local-user", false).is_ok());
        repl.session_id = Some("sess-1".to_owned());

        let (cell_id, marker) = repl
            .begin_live_cell("printf 'SRX_REPL_SUM=42\\n'", false)
            .unwrap_or_else(|e| panic!("begin_live_cell: {e}"));
        let payload = build_repl_pty_payload("printf 'SRX_REPL_SUM=42\\n'", &marker);
        assert!(
            !payload.contains(&marker),
            "marker must be split in payload"
        );

        assert!(!repl.ingest_stream_chunk("other-sess", "noise\n", true));
        let echoed_cmd = payload.lines().nth(1).unwrap_or("");
        assert!(repl.ingest_stream_chunk(
            "sess-1",
            &format!("$ printf 'SRX_REPL_SUM=42\\n'\r\n\x1b[32mSRX_REPL_SUM=42\x1b[0m\r\n{echoed_cmd}\r\n{marker}\r\n"),
            true,
        ));
        assert!(repl.active_cell_id().is_none());
        let cell = repl.latest_cell().unwrap_or_else(|| panic!("latest cell"));
        assert_eq!(cell.id, cell_id);
        assert!(cell.completed);
        assert_eq!(cell.output, "SRX_REPL_SUM=42");
    }
}
