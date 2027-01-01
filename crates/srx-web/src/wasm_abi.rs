//! Scalar-only linear-memory C-ABI exports for [`WebEditorIsland`] and [`WebClientRuntime`].
//!
//! Matches the `srx-arcade-sys` scratch-buffer pattern: zero caller pointer dereferences,
//! zero `unsafe` blocks, and zero browser persistence APIs (`FF-185`).

use crate::wasm_client::{WEB_MAX_EDITABLE_BYTES, WebClientRuntime, WebEditorIsland};
use serde::Serialize;
use std::ptr;
use std::sync::Mutex;

/// Monotonic ABI version for `srx_web_editor_*` exports.
pub const WEB_EDITOR_ABI_VERSION: u32 = 1;

/// Maximum input scratch buffer allocation in bytes (`4 MiB`).
pub const MAX_WASM_IO_BYTES: usize = WEB_MAX_EDITABLE_BYTES as usize;

/// Operation succeeded.
pub const RC_OK: u32 = 0;
/// Host or editor island is not initialized.
pub const RC_UNINIT: u32 = 1;
/// Input slice is not valid UTF-8.
pub const RC_INVALID_UTF8: u32 = 2;
/// Requested buffer length exceeds [`MAX_WASM_IO_BYTES`].
pub const RC_TOO_LARGE: u32 = 3;
/// Requested slice length overflows or exceeds the prepared input buffer.
pub const RC_OUT_OF_RANGE: u32 = 4;
/// Buffer mutation, undo, or redo returned an error.
pub const RC_EDIT_FAILED: u32 = 5;
/// Regular expression compilation or replacement returned an error.
pub const RC_REGEX_ERROR: u32 = 6;
/// Host mutex is poisoned; call [`srx_web_editor_reset`] to recover.
pub const RC_POISONED: u32 = 7;
/// Operation completed with no state change.
pub const RC_NO_CHANGE: u32 = 8;
/// Output JSON serialization failed.
pub const RC_SERIALIZE_ERROR: u32 = 9;

/// Status bit: [`WebEditorIsland`] is initialized.
pub const STATUS_ISLAND_INIT: u32 = 1 << 0;
/// Status bit: active buffer has unsaved edits.
pub const STATUS_ISLAND_DIRTY: u32 = 1 << 1;
/// Status bit: active buffer exceeds editable/full-analysis thresholds.
pub const STATUS_LARGE_FILE_MODE: u32 = 1 << 2;
/// Status bit: distraction-free view mode is enabled.
pub const STATUS_DISTRACTION_FREE: u32 = 1 << 3;
/// Status bit: [`WebClientRuntime`] is initialized.
pub const STATUS_RUNTIME_INIT: u32 = 1 << 4;
/// Status bit: soft word wrap is enabled on [`WebEditorIsland`].
pub const STATUS_WORD_WRAP: u32 = 1 << 5;

/// Scalar command identifiers for [`srx_web_editor_exec_command`].
pub const CMD_SELECT_ALL: u32 = 1;
pub const CMD_COLLAPSE_CURSORS: u32 = 2;
pub const CMD_ADD_NEXT_MATCH: u32 = 3;
pub const CMD_SKIP_NEXT_MATCH: u32 = 4;
pub const CMD_SELECT_ALL_MATCHES: u32 = 5;
pub const CMD_SPLIT_SELECTION_INTO_LINES: u32 = 6;
pub const CMD_EXPAND_SELECTION_TO_LINE: u32 = 7;
pub const CMD_ADD_CURSOR_VERTICAL: u32 = 8;
pub const CMD_BACKSPACE: u32 = 9;
pub const CMD_DELETE_FORWARD: u32 = 10;
pub const CMD_TOGGLE_LINE_COMMENT: u32 = 11;
pub const CMD_DUPLICATE_LINE: u32 = 12;
pub const CMD_DELETE_LINE: u32 = 13;
pub const CMD_SWAP_LINES: u32 = 14;
pub const CMD_INSERT_LINE: u32 = 15;
pub const CMD_INDENT_LINES: u32 = 16;
pub const CMD_JOIN_LINES: u32 = 17;
pub const CMD_TRANSFORM_CASE: u32 = 18;
pub const CMD_TRANSPOSE: u32 = 19;
pub const CMD_SORT_LINES: u32 = 20;
pub const CMD_COPY: u32 = 21;
pub const CMD_CUT: u32 = 22;
pub const CMD_PASTE: u32 = 23;
pub const CMD_CONVERT_INDENTATION: u32 = 24;
pub const CMD_SET_LINE_ENDING: u32 = 25;
pub const CMD_TRIM_TRAILING_WHITESPACE: u32 = 26;
pub const CMD_ENSURE_FINAL_NEWLINE: u32 = 27;
pub const CMD_TOGGLE_WORD_WRAP: u32 = 28;
pub const CMD_DETECT_INDENTATION: u32 = 29;
pub const CMD_DELETE_TO_LINE_BOUNDARY: u32 = 30;
pub const CMD_SMART_BACKSPACE: u32 = 31;
pub const CMD_FOLD_ALL: u32 = 32;
pub const CMD_UNFOLD_ALL: u32 = 33;
pub const CMD_FOLD_LEVEL: u32 = 34;
pub const CMD_MOVE_SUBWORD: u32 = 35;
pub const CMD_TOGGLE_BLOCK_COMMENT: u32 = 36;
pub const CMD_EXPAND_SELECTION_TO_INDENTATION: u32 = 37;
pub const CMD_EXPAND_SELECTION_TO_QUOTES: u32 = 38;
pub const CMD_DELETE_WORD: u32 = 39;
pub const CMD_EXTRACT_FIND_TARGET: u32 = 40;
pub const CMD_SELECT_ALL_BOOKMARKS: u32 = 41;
pub const CMD_INVERT_SELECTION: u32 = 42;
pub const CMD_EXPAND_SELECTION_TO_PARAGRAPH: u32 = 43;
pub const CMD_INSERT_SEQUENCE: u32 = 44;
pub const CMD_SET_MARK: u32 = 45;
pub const CMD_SELECT_TO_MARK: u32 = 46;
pub const CMD_SWAP_WITH_MARK: u32 = 47;
pub const CMD_DELETE_TO_MARK: u32 = 48;
pub const CMD_CLEAR_MARK: u32 = 49;
pub const CMD_PASTE_AND_INDENT: u32 = 50;
pub const CMD_CLOSE_TAG: u32 = 51;
pub const CMD_EXPAND_SELECTION_TO_TAG: u32 = 52;
pub const CMD_WRAP_WITH_TAG: u32 = 53;
pub const CMD_FLIP_SELECTION: u32 = 54;
pub const CMD_ALIGN_CURSORS: u32 = 55;
pub const CMD_INCREMENT_NUMBER: u32 = 56;
pub const CMD_SET_RULER: u32 = 57;
pub const CMD_WRAP_PARAGRAPH: u32 = 58;
pub const CMD_EVALUATE_ARITHMETIC: u32 = 59;
pub const CMD_UNWRAP_PARAGRAPH: u32 = 60;
pub const CMD_TRIM_LEADING_WHITESPACE: u32 = 61;
pub const CMD_POP_LAST_CURSOR: u32 = 62;
pub const CMD_TEXT_CODEC: u32 = 63;
pub const CMD_EXPAND_SELECTION_TO_WORD: u32 = 64;
pub const CMD_EXPAND_SELECTION_TO_BRACKETS: u32 = 65;
pub const CMD_CLEAR_BOOKMARKS: u32 = 66;
pub const CMD_WORD_COUNT: u32 = 67;
pub const CMD_CYCLE_QUOTES: u32 = 68;
pub const CMD_COLLAPSE_WHITESPACE: u32 = 69;
pub const CMD_DELETE_BOOKMARKED_LINES: u32 = 70;
pub const CMD_INVERT_BOOKMARKS: u32 = 71;
pub const CMD_UNWRAP_DELIMITERS: u32 = 72;
pub const CMD_TOGGLE_WORD: u32 = 73;
pub const CMD_SORT_SELECTIONS: u32 = 74;
pub const CMD_DELETE_UNBOOKMARKED_LINES: u32 = 75;
pub const CMD_TOGGLE_TRAILING_COMMA: u32 = 76;
pub const CMD_TOGGLE_TRAILING_SEMICOLON: u32 = 77;
pub const CMD_ALIGN_ON_DELIMITER: u32 = 78;
pub const CMD_COPY_BOOKMARKED_LINES: u32 = 79;
pub const CMD_UNIQUE_SELECTIONS: u32 = 80;
pub const CMD_CYCLE_BRACKETS: u32 = 81;
pub const CMD_TRIM_SELECTIONS: u32 = 82;
pub const CMD_CUT_BOOKMARKED_LINES: u32 = 83;
pub const CMD_DROP_EMPTY_SELECTIONS: u32 = 84;
pub const CMD_ROTATE_SELECTIONS: u32 = 85;
pub const CMD_WRAP_SELECTIONS: u32 = 86;
pub const CMD_SHRINK_SELECTIONS: u32 = 87;
pub const CMD_EXPAND_SELECTIONS: u32 = 88;
pub const CMD_KEEP_FIRST_CURSOR: u32 = 89;
pub const CMD_KEEP_LAST_CURSOR: u32 = 90;
pub const CMD_SELECT_LINE_CONTENTS: u32 = 91;
pub const CMD_SELECT_TO_LINE_BOUNDARY: u32 = 92;
pub const CMD_DUPLICATE_SELECTIONS: u32 = 93;
pub const CMD_SELECT_TO_DOC_BOUNDARY: u32 = 94;
pub const CMD_COLLAPSE_SELECTIONS_TO_EDGE: u32 = 95;
pub const CMD_DROP_FIRST_CURSOR: u32 = 96;
pub const CMD_KEEP_ALTERNATING_CURSORS: u32 = 97;
pub const CMD_SPLIT_SELECTIONS_INTO_WORDS: u32 = 98;
pub const CMD_SPLIT_SELECTIONS_INTO_CHARS: u32 = 99;
pub const CMD_TOGGLE_TRAILING_COLON: u32 = 100;
pub const CMD_TOGGLE_TRAILING_PERIOD: u32 = 101;

#[derive(Default)]
struct WasmEditorHost {
    island: Option<WebEditorIsland>,
    runtime: Option<WebClientRuntime>,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    last_count: u32,
}

#[derive(Serialize)]
struct RuntimeInitJson {
    breakpoint: String,
    backend: String,
    tv_mode: bool,
    morph_profile: String,
}

#[derive(Serialize)]
struct GotoParsedJson {
    file_query: String,
    symbol: Option<String>,
    line: Option<u32>,
    col: Option<u32>,
    word: Option<String>,
    workspace_word: bool,
}

static HOST: Mutex<Option<WasmEditorHost>> = Mutex::new(None);

fn with_host<T>(fallback: T, f: impl FnOnce(&mut WasmEditorHost) -> T) -> T {
    match HOST.lock() {
        Ok(mut guard) => match guard.as_mut() {
            Some(host) => f(host),
            None => fallback,
        },
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = None;
            fallback
        }
    }
}

fn with_host_rc(f: impl FnOnce(&mut WasmEditorHost) -> u32) -> u32 {
    match HOST.lock() {
        Ok(mut guard) => match guard.as_mut() {
            Some(host) => f(host),
            None => RC_UNINIT,
        },
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = None;
            RC_POISONED
        }
    }
}

fn slice_checked_utf8(in_buf: &[u8], start: usize, len: u32) -> Result<&str, u32> {
    let len_usize = usize::try_from(len).map_err(|_| RC_OUT_OF_RANGE)?;
    let end = start.checked_add(len_usize).ok_or(RC_OUT_OF_RANGE)?;
    let slice = in_buf.get(start..end).ok_or(RC_OUT_OF_RANGE)?;
    std::str::from_utf8(slice).map_err(|_| RC_INVALID_UTF8)
}

fn write_error_out(host: &mut WasmEditorHost, msg: String) {
    host.out_buf = msg.into_bytes();
    host.last_count = 0;
}

fn contains_secret_token(text: &str) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
        matches!(
            LinearSecretMatcher::default().scan(text.as_bytes()),
            ScrubStatus::SecretFound { .. }
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        const PREFIXES: &[&str] = &[
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "sk-",
            "AKIA",
            "ASIA",
            "AIza",
            "xoxb-",
            "xoxp-",
            "-----BEGIN ",
            "Bearer ",
        ];
        PREFIXES.iter().any(|p| text.contains(p))
    }
}

/// Mutates a YAML whiteboard document in `in_buf` (`0` = parse, `1` = add, `2` = remove, `3` = nudge).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_whiteboard_mutate(op_kind: u32) -> u32 {
    #[derive(serde::Deserialize)]
    struct Req {
        #[serde(default)]
        yaml: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        dx_bp: i32,
        #[serde(default)]
        dy_bp: i32,
    }
    #[derive(Serialize)]
    struct Resp {
        yaml: String,
        shape_count: usize,
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(req) = serde_json::from_slice::<Req>(&host.in_buf) else {
        write_error_out(host, "invalid whiteboard mutate JSON".to_owned());
        return RC_INVALID_UTF8;
    };
    let mut doc = if req.yaml.trim().is_empty() {
        srx_kit::WhiteboardDocument {
            version: 1,
            title: req.title.unwrap_or_else(|| "default".to_owned()),
            shapes: Vec::new(),
        }
    } else {
        match srx_kit::parse_whiteboard_yaml(&req.yaml) {
            Ok(d) => d,
            Err(e) => {
                write_error_out(host, e);
                return RC_EDIT_FAILED;
            }
        }
    };
    match op_kind {
        0 => {}
        1 => {
            let label = req.label.unwrap_or_default();
            let target = req.target.unwrap_or_default();
            if contains_secret_token(&label) || contains_secret_token(&target) {
                write_error_out(
                    host,
                    "secret detected in whiteboard shape; mutation rejected".to_owned(),
                );
                return RC_EDIT_FAILED;
            }
            if doc.shapes.len() >= srx_kit::MAX_WHITEBOARD_SHAPES {
                write_error_out(host, "whiteboard shape limit reached".to_owned());
                return RC_EDIT_FAILED;
            }
            let kind =
                match srx_kit::WhiteboardShapeKind::parse(req.kind.as_deref().unwrap_or("rect")) {
                    Ok(k) => k,
                    Err(e) => {
                        write_error_out(host, e);
                        return RC_EDIT_FAILED;
                    }
                };
            let mut n = doc.shapes.len().saturating_add(1);
            let id = loop {
                let candidate = format!("s{n}");
                if !doc.shapes.iter().any(|s| s.id == candidate) {
                    break candidate;
                }
                n = n.saturating_add(1);
            };
            let idx = doc.shapes.len();
            let x_bp = u16::try_from(500 + (idx % 5) * 1800)
                .unwrap_or(8_500)
                .min(8_500);
            let y_bp = u16::try_from(500 + (idx / 5) * 1400)
                .unwrap_or(8_500)
                .min(8_500);
            doc.shapes.push(srx_kit::WhiteboardShape {
                id,
                kind,
                x_bp,
                y_bp,
                w_bp: 1_600,
                h_bp: 900,
                label,
                target,
                from_id: None,
                to_id: None,
                color: None,
            });
        }
        2 => {
            let Some(target_id) = req.id.as_deref() else {
                write_error_out(host, "missing shape id".to_owned());
                return RC_EDIT_FAILED;
            };
            let before = doc.shapes.len();
            doc.shapes.retain(|s| s.id != target_id);
            if doc.shapes.len() == before {
                return RC_NO_CHANGE;
            }
        }
        3 => {
            let Some(target_id) = req.id.as_deref() else {
                write_error_out(host, "missing shape id".to_owned());
                return RC_EDIT_FAILED;
            };
            let Some(shape) = doc.shapes.iter_mut().find(|s| s.id == target_id) else {
                return RC_NO_CHANGE;
            };
            let nx = (i32::from(shape.x_bp).saturating_add(req.dx_bp)).clamp(0, 10_000);
            let ny = (i32::from(shape.y_bp).saturating_add(req.dy_bp)).clamp(0, 10_000);
            shape.x_bp = u16::try_from(nx).unwrap_or(0);
            shape.y_bp = u16::try_from(ny).unwrap_or(0);
        }
        _ => return RC_EDIT_FAILED,
    }
    let yaml = match srx_kit::render_whiteboard_yaml(&doc) {
        Ok(y) => y,
        Err(e) => {
            write_error_out(host, e);
            return RC_EDIT_FAILED;
        }
    };
    let shape_count = doc.shapes.len();
    match serde_json::to_vec(&Resp { yaml, shape_count }) {
        Ok(bytes) => {
            host.last_count = u32::try_from(shape_count).unwrap_or(u32::MAX);
            host.out_buf = bytes;
            RC_OK
        }
        Err(_) => RC_SERIALIZE_ERROR,
    }
}

/// Mutates a PDF annotation sidecar YAML document in `in_buf` (`0` = parse, `1` = add, `2` = remove).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_pdf_annot_mutate(op_kind: u32) -> u32 {
    #[derive(serde::Deserialize)]
    struct Req {
        #[serde(default)]
        yaml: String,
        #[serde(default)]
        pdf_stem: Option<String>,
        #[serde(default)]
        page: u32,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        id: Option<String>,
    }
    #[derive(Serialize)]
    struct Resp {
        yaml: String,
        annotation_count: usize,
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(req) = serde_json::from_slice::<Req>(&host.in_buf) else {
        write_error_out(host, "invalid pdf annotation mutate JSON".to_owned());
        return RC_INVALID_UTF8;
    };
    let mut sidecar = if req.yaml.trim().is_empty() {
        srx_kit::PdfAnnotationSidecar {
            version: 1,
            pdf_stem: req.pdf_stem.unwrap_or_else(|| "notes".to_owned()),
            annotations: Vec::new(),
        }
    } else {
        match srx_kit::parse_pdf_annot_yaml(&req.yaml) {
            Ok(s) => s,
            Err(e) => {
                write_error_out(host, e);
                return RC_EDIT_FAILED;
            }
        }
    };
    match op_kind {
        0 => {}
        1 => {
            let note = req.note.unwrap_or_default();
            if contains_secret_token(&note) {
                write_error_out(
                    host,
                    "secret detected in pdf annotation; mutation rejected".to_owned(),
                );
                return RC_EDIT_FAILED;
            }
            if sidecar.annotations.len() >= srx_kit::MAX_PDF_ANNOTATIONS {
                write_error_out(host, "pdf annotation limit reached".to_owned());
                return RC_EDIT_FAILED;
            }
            let kind =
                match srx_kit::PdfAnnotKind::parse(req.kind.as_deref().unwrap_or("highlight")) {
                    Ok(k) => k,
                    Err(e) => {
                        write_error_out(host, e);
                        return RC_EDIT_FAILED;
                    }
                };
            let mut n = sidecar.annotations.len().saturating_add(1);
            let id = loop {
                let candidate = format!("a{n}");
                if !sidecar.annotations.iter().any(|a| a.id == candidate) {
                    break candidate;
                }
                n = n.saturating_add(1);
            };
            let color = match kind {
                srx_kit::PdfAnnotKind::Highlight => "#f5c542",
                srx_kit::PdfAnnotKind::StickyNote => "#4aa3ff",
                srx_kit::PdfAnnotKind::InkStroke => "#ff6b6b",
            };
            let idx = sidecar.annotations.len();
            let y_bp = u16::try_from(1_000 + (idx % 8) * 900)
                .unwrap_or(8_200)
                .min(9_000);
            sidecar.annotations.push(srx_kit::PdfAnnotation {
                id,
                page: req.page.max(1),
                kind,
                x_bp: 1_000,
                y_bp,
                w_bp: 3_000,
                h_bp: 500,
                color: color.to_owned(),
                note_redacted: note,
                quote_redacted: None,
                block_uuid: None,
            });
        }
        2 => {
            let Some(target_id) = req.id.as_deref() else {
                write_error_out(host, "missing annotation id".to_owned());
                return RC_EDIT_FAILED;
            };
            let before = sidecar.annotations.len();
            sidecar.annotations.retain(|a| a.id != target_id);
            if sidecar.annotations.len() == before {
                return RC_NO_CHANGE;
            }
        }
        _ => return RC_EDIT_FAILED,
    }
    let yaml = match srx_kit::render_pdf_annot_yaml(&sidecar) {
        Ok(y) => y,
        Err(e) => {
            write_error_out(host, e);
            return RC_EDIT_FAILED;
        }
    };
    let annotation_count = sidecar.annotations.len();
    match serde_json::to_vec(&Resp {
        yaml,
        annotation_count,
    }) {
        Ok(bytes) => {
            host.last_count = u32::try_from(annotation_count).unwrap_or(u32::MAX);
            host.out_buf = bytes;
            RC_OK
        }
        Err(_) => RC_SERIALIZE_ERROR,
    }
}

/// Parses `in_buf` UTF-8 Markdown into a compact JSON `BlockTree` summary (`WEB_EDITOR_ABI_VERSION = 1`).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_outliner_parse() -> u32 {
    #[derive(Serialize)]
    struct ParseSummary {
        grammar: &'static str,
        raw_fallback: bool,
        block_count: usize,
        task_count: usize,
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(text) = std::str::from_utf8(&host.in_buf) else {
        return RC_INVALID_UTF8;
    };
    let tree = srx_editor::outliner::parse_outliner("journals/active.md", true, text);
    let grammar = match tree.grammar {
        srx_editor::outliner::DocumentGrammar::BulletOutliner => "bullet",
        srx_editor::outliner::DocumentGrammar::ProseSections => "prose",
        srx_editor::outliner::DocumentGrammar::OrgOutliner => "org",
    };
    let task_count = tree
        .blocks
        .iter()
        .filter(|b| b.task_state.is_some())
        .count();
    let summary = ParseSummary {
        grammar,
        raw_fallback: tree.raw_fallback,
        block_count: tree.blocks.len(),
        task_count,
    };
    match serde_json::to_vec(&summary) {
        Ok(bytes) => {
            host.last_count = u32::try_from(summary.block_count).unwrap_or(u32::MAX);
            host.out_buf = bytes;
            RC_OK
        }
        Err(_) => RC_SERIALIZE_ERROR,
    }
}

/// Applies one lossless outliner edit (`0` = indent, `1` = outdent, `2` = toggle task) to `in_buf`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_outliner_apply_edit(op_kind: u32, block_idx: u32) -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(text) = std::str::from_utf8(&host.in_buf) else {
        return RC_INVALID_UTF8;
    };
    let idx = block_idx as usize;
    let tree = srx_editor::outliner::parse_outliner("journals/active.md", true, text);
    if idx >= tree.blocks.len() {
        return RC_OUT_OF_RANGE;
    }
    let maybe_edit = match op_kind {
        0 => srx_editor::outliner::indent_block_edit(&tree, idx),
        1 => srx_editor::outliner::outdent_block_edit(text, &tree, idx),
        2 => srx_editor::outliner::toggle_task_edit(text, &tree, idx),
        _ => return RC_EDIT_FAILED,
    };
    let Some(edit) = maybe_edit else {
        return RC_NO_CHANGE;
    };
    let start = edit.range.start.0 as usize;
    let end = edit.range.end.0 as usize;
    if start > end
        || end > text.len()
        || !text.is_char_boundary(start)
        || !text.is_char_boundary(end)
    {
        return RC_OUT_OF_RANGE;
    }
    let mut next = text.to_owned();
    next.replace_range(start..end, &edit.replacement);
    host.last_count = u32::try_from(next.len()).unwrap_or(u32::MAX);
    host.out_buf = next.into_bytes();
    RC_OK
}

/// Renders `in_buf` blocks via `live_preview_for_block` into a compact JSON string array.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_outliner_render_spans(focused_block: u32, raw_mode: u32) -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let Ok(text) = std::str::from_utf8(&host.in_buf) else {
        return RC_INVALID_UTF8;
    };
    let tree = srx_editor::outliner::parse_outliner("journals/active.md", true, text);
    let focus_idx = focused_block as usize;
    let raw = raw_mode != 0;
    let lines: Vec<String> = tree
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| {
            match srx_editor::outliner::live_preview_for_block(text, b, i == focus_idx, raw) {
                srx_editor::outliner::BlockPreview::Raw(s) => s.to_owned(),
                srx_editor::outliner::BlockPreview::Rendered(spans) => {
                    let mut out = String::new();
                    for sp in spans {
                        match sp {
                            srx_editor::outliner::InlineSpan::Text(s)
                            | srx_editor::outliner::InlineSpan::Bold(s)
                            | srx_editor::outliner::InlineSpan::Italic(s)
                            | srx_editor::outliner::InlineSpan::Code(s)
                            | srx_editor::outliner::InlineSpan::Highlight(s)
                            | srx_editor::outliner::InlineSpan::Strike(s)
                            | srx_editor::outliner::InlineSpan::Cloze(s)
                            | srx_editor::outliner::InlineSpan::Query(s)
                            | srx_editor::outliner::InlineSpan::Url(s)
                            | srx_editor::outliner::InlineSpan::WikiLink(s)
                            | srx_editor::outliner::InlineSpan::Tag(s)
                            | srx_editor::outliner::InlineSpan::BlockRef(s)
                            | srx_editor::outliner::InlineSpan::EmbedCode(s)
                            | srx_editor::outliner::InlineSpan::EmbedThread(s)
                            | srx_editor::outliner::InlineSpan::EmbedTerminal(s)
                            | srx_editor::outliner::InlineSpan::EmbedPage(s)
                            | srx_editor::outliner::InlineSpan::EmbedBlock(s)
                            | srx_editor::outliner::InlineSpan::Math(s)
                            | srx_editor::outliner::InlineSpan::DisplayMath(s)
                            | srx_editor::outliner::InlineSpan::Video(s)
                            | srx_editor::outliner::InlineSpan::Renderer(s) => out.push_str(s),
                            srx_editor::outliner::InlineSpan::Macro { name, args } => {
                                out.push_str(name);
                                for a in args {
                                    out.push(' ');
                                    out.push_str(a);
                                }
                            }
                            srx_editor::outliner::InlineSpan::Image { alt, path } => {
                                if alt.is_empty() {
                                    out.push_str(path)
                                } else {
                                    out.push_str(alt)
                                }
                            }
                            srx_editor::outliner::InlineSpan::ExternalLink { label, .. } => {
                                out.push_str(label)
                            }
                        }
                    }
                    out
                }
            }
        })
        .collect();
    match serde_json::to_vec(&lines) {
        Ok(bytes) => {
            host.last_count = u32::try_from(lines.len()).unwrap_or(u32::MAX);
            host.out_buf = bytes;
            RC_OK
        }
        Err(_) => RC_SERIALIZE_ERROR,
    }
}

/// Returns the ABI version of the `srx_web_editor_*` interface.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_abi_version() -> u32 {
    WEB_EDITOR_ABI_VERSION
}

/// Clears all host state and recovers from a poisoned mutex.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_reset() -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = None;
    HOST.clear_poison();
    RC_OK
}

/// Reserves `byte_len` bytes in the host input scratch buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_in_prepare(byte_len: u32) -> u32 {
    let Ok(len) = usize::try_from(byte_len) else {
        return RC_TOO_LARGE;
    };
    if len > MAX_WASM_IO_BYTES {
        return RC_TOO_LARGE;
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    host.in_buf.fill(0);
    host.in_buf.resize(len, 0);
    RC_OK
}

/// Returns a mutable pointer to the prepared input scratch buffer, or null when empty.
// SAFETY: Returns a pointer into `HOST.in_buf` linear memory valid until the next `in_prepare` or `reset`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_in_ptr() -> *mut u8 {
    with_host(ptr::null_mut(), |host| {
        if host.in_buf.is_empty() {
            ptr::null_mut()
        } else {
            host.in_buf.as_mut_ptr()
        }
    })
}

/// Returns the byte length of the prepared input scratch buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_in_len() -> u32 {
    with_host(0, |host| {
        u32::try_from(host.in_buf.len()).unwrap_or(u32::MAX)
    })
}

/// Returns a const pointer to the output scratch buffer, or null when empty.
// SAFETY: Returns a pointer into `HOST.out_buf` linear memory valid until the next mutating ABI call.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_out_ptr() -> *const u8 {
    with_host(ptr::null(), |host| {
        if host.out_buf.is_empty() {
            ptr::null()
        } else {
            host.out_buf.as_ptr()
        }
    })
}

/// Returns the byte length of the output scratch buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_out_len() -> u32 {
    with_host(0, |host| {
        u32::try_from(host.out_buf.len()).unwrap_or(u32::MAX)
    })
}

/// Returns the scalar count recorded by the most recent editor query or operation.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_last_count() -> u32 {
    with_host(0, |host| host.last_count)
}

/// Initializes [`WebClientRuntime`] and writes its JSON summary to the output buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_init_runtime(
    width_px: u32,
    height_px: u32,
    webgpu_available: u32,
    tv_mode: u32,
) -> u32 {
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    let runtime = WebClientRuntime::new(width_px, height_px, webgpu_available != 0, tv_mode != 0);
    let summary = RuntimeInitJson {
        breakpoint: format!("{:?}", runtime.breakpoint),
        backend: format!("{:?}", runtime.failover.backend),
        tv_mode: runtime.tv_focus.is_some(),
        morph_profile: format!("{:?}", runtime.effect_intent.profile),
    };
    host.runtime = Some(runtime);
    match serde_json::to_vec(&summary) {
        Ok(json) => {
            host.last_count = u32::try_from(json.len()).unwrap_or(u32::MAX);
            host.out_buf = json;
            RC_OK
        }
        Err(err) => {
            write_error_out(host, err.to_string());
            RC_SERIALIZE_ERROR
        }
    }
}

/// Opens a UTF-8 buffer from `in_buf[..path_len]` and `in_buf[path_len..path_len + text_len]`.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_open(path_len: u32, text_len: u32) -> u32 {
    let Some(total) = path_len.checked_add(text_len) else {
        return RC_OUT_OF_RANGE;
    };
    with_host_rc(|host| {
        let Ok(total_usize) = usize::try_from(total) else {
            return RC_OUT_OF_RANGE;
        };
        if total_usize > host.in_buf.len() {
            return RC_OUT_OF_RANGE;
        }
        let path = match slice_checked_utf8(&host.in_buf, 0, path_len) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let path_usize = match usize::try_from(path_len) {
            Ok(n) => n,
            Err(_) => return RC_OUT_OF_RANGE,
        };
        let text = match slice_checked_utf8(&host.in_buf, path_usize, text_len) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        host.island = Some(WebEditorIsland::open_text(path, text));
        host.out_buf.clear();
        host.last_count = 0;
        RC_OK
    })
}

/// Inserts UTF-8 text from `in_buf[..text_len]` at the active caret.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_insert(text_len: u32) -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let text = match slice_checked_utf8(&host.in_buf, 0, text_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.insert_text(&text) {
            Ok(()) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(text.len()).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Expands a UTF-8 snippet template from `in_buf` at the active caret and stores tabstop count.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_expand_snippet() -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let template = match std::str::from_utf8(&host.in_buf) {
            Ok(s) => s.to_owned(),
            Err(_) => return RC_INVALID_UTF8,
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.expand_snippet_template(&template) {
            Ok(tabstops) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(tabstops).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Undoes the active edit transaction.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_undo() -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        host.out_buf.clear();
        host.last_count = 0;
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.undo() {
            Ok(true) => RC_OK,
            Ok(false) => RC_NO_CHANGE,
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Redoes the active edit transaction.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_redo() -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        host.out_buf.clear();
        host.last_count = 0;
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.redo() {
            Ok(true) => RC_OK,
            Ok(false) => RC_NO_CHANGE,
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_EDIT_FAILED
            }
        }
    })
}

/// Steps back one cursor selection snapshot without changing text.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_soft_undo() -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        host.out_buf.clear();
        host.last_count = 0;
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        if island.soft_undo() {
            RC_OK
        } else {
            RC_NO_CHANGE
        }
    })
}

/// Steps forward one cursor selection snapshot without changing text.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_soft_redo() -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        host.out_buf.clear();
        host.last_count = 0;
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        if island.soft_redo() {
            RC_OK
        } else {
            RC_NO_CHANGE
        }
    })
}

/// Toggles a bookmark on `line` and stores `1` (inserted) or `0` (removed) in `last_count`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_toggle_bookmark(line: u32) -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        host.out_buf.clear();
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        let inserted = island.toggle_bookmark(line);
        host.last_count = u32::from(inserted);
        RC_OK
    })
}

/// Runs linear-time regex find using `in_buf[..pattern_len]` and stores the match count.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_find_regex(pattern_len: u32, case_sensitive: u32) -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let pattern = match slice_checked_utf8(&host.in_buf, 0, pattern_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_ref() else {
            return RC_UNINIT;
        };
        match island.find_regex(&pattern, case_sensitive != 0) {
            Ok(count) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(count).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_REGEX_ERROR
            }
        }
    })
}

/// Runs linear-time regex replace-all from `in_buf` and stores the replacement count.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_replace_regex_all(
    pattern_len: u32,
    replacement_len: u32,
    case_sensitive: u32,
) -> u32 {
    let Some(total) = pattern_len.checked_add(replacement_len) else {
        return RC_OUT_OF_RANGE;
    };
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let Ok(total_usize) = usize::try_from(total) else {
            return RC_OUT_OF_RANGE;
        };
        if total_usize > host.in_buf.len() {
            return RC_OUT_OF_RANGE;
        }
        let pattern = match slice_checked_utf8(&host.in_buf, 0, pattern_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let pat_usize = match usize::try_from(pattern_len) {
            Ok(n) => n,
            Err(_) => return RC_OUT_OF_RANGE,
        };
        let replacement = match slice_checked_utf8(&host.in_buf, pat_usize, replacement_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        match island.replace_regex_all(&pattern, &replacement, case_sensitive != 0) {
            Ok(count) => {
                host.out_buf.clear();
                host.last_count = u32::try_from(count).unwrap_or(u32::MAX);
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_REGEX_ERROR
            }
        }
    })
}

/// Parses a compound Goto Anything query from `in_buf[..query_len]` into JSON in `out_buf`.
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_parse_goto(query_len: u32) -> u32 {
    with_host_rc(|host| {
        if host.island.is_none() {
            return RC_UNINIT;
        }
        let query = match slice_checked_utf8(&host.in_buf, 0, query_len) {
            Ok(s) => s.to_owned(),
            Err(rc) => return rc,
        };
        let Some(island) = host.island.as_ref() else {
            return RC_UNINIT;
        };
        let parsed = island.parse_goto_anything(&query, |p| p == island.rel_path);
        let dto = GotoParsedJson {
            file_query: parsed.file_query,
            symbol: parsed.symbol,
            line: parsed.line,
            col: parsed.col,
            word: parsed.word,
            workspace_word: parsed.workspace_word,
        };
        match serde_json::to_vec(&dto) {
            Ok(json) => {
                host.last_count = u32::try_from(json.len()).unwrap_or(u32::MAX);
                host.out_buf = json;
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_SERIALIZE_ERROR
            }
        }
    })
}

/// Copies the active buffer UTF-8 bytes into `out_buf` and stores its length in `last_count`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_read_text() -> u32 {
    with_host_rc(|host| {
        let Some(island) = host.island.as_ref() else {
            return RC_UNINIT;
        };
        let bytes = island.text().into_bytes();
        host.last_count = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        host.out_buf = bytes;
        RC_OK
    })
}

/// Applies a JSON-encoded `SessionReadV2Resp` from `in_buf[..json_len]` to [`WebClientRuntime`].
// SAFETY: Exports a flat scalar-only C ABI symbol reading only from owned `HOST.in_buf`.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_apply_terminal_read_v2(json_len: u32) -> u32 {
    #[derive(Serialize)]
    struct TerminalReadV2ResultJson {
        update: String,
        generation: Option<u64>,
        next_seq: u64,
        cols: u16,
        rows: u16,
        cursor_col: u16,
        cursor_row: u16,
    }

    with_host_rc(|host| {
        if host.runtime.is_none() {
            return RC_UNINIT;
        }
        let raw = match slice_checked_utf8(&host.in_buf, 0, json_len) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let resp: srx_proto::SessionReadV2Resp = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                write_error_out(host, err.to_string());
                return RC_EDIT_FAILED;
            }
        };
        let Some(runtime) = host.runtime.as_mut() else {
            return RC_UNINIT;
        };
        let update = runtime.apply_terminal_read_v2(&resp);
        let summary = TerminalReadV2ResultJson {
            update: format!("{update:?}"),
            generation: runtime.terminal_cursor.expected_generation(),
            next_seq: runtime.terminal_cursor.after_seq(),
            cols: runtime.grid.cols(),
            rows: runtime.grid.rows(),
            cursor_col: runtime.grid.cursor_col(),
            cursor_row: runtime.grid.cursor_row(),
        };
        match serde_json::to_vec(&summary) {
            Ok(json) => {
                host.last_count = u32::try_from(json.len()).unwrap_or(u32::MAX);
                host.out_buf = json;
                RC_OK
            }
            Err(err) => {
                write_error_out(host, err.to_string());
                RC_SERIALIZE_ERROR
            }
        }
    })
}

/// Returns the 6-bit host status mask (`0` when uninitialized or poisoned).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_status_flags() -> u32 {
    with_host(0, |host| {
        let mut flags = 0_u32;
        if let Some(island) = host.island.as_ref() {
            flags |= STATUS_ISLAND_INIT;
            if island.dirty {
                flags |= STATUS_ISLAND_DIRTY;
            }
            if island.is_large_file_mode() {
                flags |= STATUS_LARGE_FILE_MODE;
            }
            if island.distraction_free {
                flags |= STATUS_DISTRACTION_FREE;
            }
            if island.word_wrap {
                flags |= STATUS_WORD_WRAP;
            }
        }
        if host.runtime.is_some() {
            flags |= STATUS_RUNTIME_INIT;
        }
        flags
    })
}

/// Dispatches Wave 5H-5L [`WebEditorIsland`] commands over the scalar-only C ABI.
///
/// For [`CMD_PASTE`], reads UTF-8 slice `0..arg` from `in_buf` and blocks secrets.
/// For [`CMD_COPY`] and [`CMD_CUT`], writes the payload UTF-8 bytes into `out_buf`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code))]
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn srx_web_editor_exec_command(cmd_id: u32, arg: u32) -> u32 {
    use srx_editor::{CaseTransform, LineEnding, LinePermuteOp, TextCodecOp};
    with_host_rc(|host| {
        let paste_text = if cmd_id == CMD_PASTE || cmd_id == CMD_PASTE_AND_INDENT {
            let text = match slice_checked_utf8(&host.in_buf, 0, arg) {
                Ok(s) => s.to_owned(),
                Err(rc) => return rc,
            };
            if contains_secret_token(&text) {
                write_error_out(host, "paste blocked: secret detected".to_owned());
                return RC_EDIT_FAILED;
            }
            Some(text)
        } else if cmd_id == CMD_EVALUATE_ARITHMETIC && arg > 0 {
            match slice_checked_utf8(&host.in_buf, 0, arg) {
                Ok(s) => Some(s.to_owned()),
                Err(rc) => return rc,
            }
        } else {
            None
        };
        let Some(island) = host.island.as_mut() else {
            return RC_UNINIT;
        };
        host.last_count = 0;
        let res: Result<Option<String>, String> = match cmd_id {
            CMD_SELECT_ALL => {
                island.select_all();
                Ok(None)
            }
            CMD_COLLAPSE_CURSORS => {
                host.last_count = u32::from(island.collapse_cursors());
                Ok(None)
            }
            CMD_ADD_NEXT_MATCH => island
                .add_next_match()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SKIP_NEXT_MATCH => island
                .skip_next_match()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SELECT_ALL_MATCHES => island
                .select_all_matches()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SPLIT_SELECTION_INTO_LINES => island
                .split_selection_into_lines()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EXPAND_SELECTION_TO_LINE => island
                .expand_selection_to_line()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_ADD_CURSOR_VERTICAL => island
                .add_cursor_vertical(arg != 0)
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_BACKSPACE => island.backspace().map(|()| None).map_err(|e| e.to_string()),
            CMD_DELETE_FORWARD => island
                .delete_forward()
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_LINE_COMMENT => island
                .toggle_line_comment()
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_DUPLICATE_LINE => island
                .duplicate_line_or_selection()
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_DELETE_LINE => island
                .delete_line()
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_SWAP_LINES => island
                .swap_lines(arg != 0)
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_INSERT_LINE => island
                .insert_line(arg != 0)
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_INDENT_LINES => island
                .indent_lines(arg != 0)
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_JOIN_LINES => island
                .join_lines()
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_TRANSFORM_CASE => {
                let kind = match arg {
                    0 => CaseTransform::Upper,
                    1 => CaseTransform::Lower,
                    2 => CaseTransform::Title,
                    3 => CaseTransform::Swap,
                    4 => CaseTransform::Snake,
                    5 => CaseTransform::Camel,
                    6 => CaseTransform::Pascal,
                    7 => CaseTransform::Kebab,
                    8 => CaseTransform::ScreamingSnake,
                    9 => CaseTransform::Dot,
                    10 => CaseTransform::Path,
                    11 => CaseTransform::Sentence,
                    12 => CaseTransform::Train,
                    _ => CaseTransform::Swap,
                };
                island
                    .transform_case(kind)
                    .map(|()| None)
                    .map_err(|e| e.to_string())
            }
            CMD_TRANSPOSE => island.transpose().map(|()| None).map_err(|e| e.to_string()),
            CMD_SORT_LINES => {
                let op = match arg {
                    0 => LinePermuteOp::SortAsc,
                    1 => LinePermuteOp::SortDesc,
                    2 => LinePermuteOp::Reverse,
                    3 => LinePermuteOp::Unique,
                    4 => LinePermuteOp::SortAscIgnoreCase,
                    5 => LinePermuteOp::RemoveEmpty,
                    6 => LinePermuteOp::SortNatural,
                    7 => LinePermuteOp::CollapseBlank,
                    8 => LinePermuteOp::SortLength,
                    9 => LinePermuteOp::Shuffle,
                    10 => LinePermuteOp::UniqueIgnoreCase,
                    11 => LinePermuteOp::KeepDuplicates,
                    12 => LinePermuteOp::SortLengthDesc,
                    13 => LinePermuteOp::SortNumeric,
                    14 => LinePermuteOp::UniqueAdjacent,
                    15 => LinePermuteOp::TrimLines,
                    16 => LinePermuteOp::NumberLines,
                    17 => LinePermuteOp::StripLineNumbers,
                    18 => LinePermuteOp::QuoteLinesDouble,
                    19 => LinePermuteOp::QuoteLinesSingle,
                    20 => LinePermuteOp::JoinLinesComma,
                    21 => LinePermuteOp::SplitOnComma,
                    22 => LinePermuteOp::UnquoteLines,
                    23 => LinePermuteOp::SplitOnWhitespace,
                    24 => LinePermuteOp::ToggleBulletList,
                    25 => LinePermuteOp::ToggleTodoCheckbox,
                    26 => LinePermuteOp::SortDescIgnoreCase,
                    27 => LinePermuteOp::SortNaturalDesc,
                    28 => LinePermuteOp::QuoteLinesBacktick,
                    29 => LinePermuteOp::JoinLinesSpace,
                    30 => LinePermuteOp::SortNumericDesc,
                    31 => LinePermuteOp::SortByWordCount,
                    32 => LinePermuteOp::KeepUniqueOnly,
                    33 => LinePermuteOp::JoinLinesTab,
                    34 => LinePermuteOp::SortByWordCountDesc,
                    35 => LinePermuteOp::SplitOnSemicolon,
                    36 => LinePermuteOp::JoinLinesSemicolon,
                    37 => LinePermuteOp::ToggleBlockquote,
                    38 => LinePermuteOp::SplitOnPipe,
                    39 => LinePermuteOp::JoinLinesPipe,
                    40 => LinePermuteOp::SortByLastWord,
                    41 => LinePermuteOp::TrimEmptyEdgeLines,
                    42 => LinePermuteOp::SortByLastWordDesc,
                    43 => LinePermuteOp::SplitOnTab,
                    44 => LinePermuteOp::ToggleNumberedList,
                    45 => LinePermuteOp::SortByExtension,
                    46 => LinePermuteOp::SortByExtensionDesc,
                    47 => LinePermuteOp::SplitOnColon,
                    48 => LinePermuteOp::JoinLinesColon,
                    49 => LinePermuteOp::DoubleSpaceLines,
                    _ => LinePermuteOp::SortAscIgnoreCase,
                };
                island
                    .sort_lines(op)
                    .map(|()| None)
                    .map_err(|e| e.to_string())
            }
            CMD_COPY => island.copy_selection().map(Some).map_err(|e| e.to_string()),
            CMD_CUT => island.cut_selection().map(Some).map_err(|e| e.to_string()),
            CMD_PASTE => {
                let txt = paste_text.unwrap_or_default();
                island
                    .paste_text(&txt)
                    .map(|()| None)
                    .map_err(|e| e.to_string())
            }
            CMD_CONVERT_INDENTATION => island
                .convert_indentation(arg != 0)
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SET_LINE_ENDING => {
                let eol = if arg != 0 {
                    LineEnding::Crlf
                } else {
                    LineEnding::Lf
                };
                island
                    .set_line_ending(eol)
                    .map(|b| {
                        host.last_count = u32::from(b);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_TRIM_TRAILING_WHITESPACE => island
                .trim_trailing_whitespace()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_ENSURE_FINAL_NEWLINE => island
                .ensure_final_newline()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_WORD_WRAP => {
                host.last_count = u32::from(island.toggle_word_wrap());
                Ok(None)
            }
            CMD_DETECT_INDENTATION => {
                let style = island.detect_indentation();
                Ok(Some(style.label()))
            }
            CMD_DELETE_TO_LINE_BOUNDARY => island
                .delete_to_line_boundary(arg != 0)
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_SMART_BACKSPACE => island
                .smart_backspace()
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_FOLD_ALL => {
                island.fold_all();
                Ok(None)
            }
            CMD_UNFOLD_ALL => {
                island.unfold_all();
                Ok(None)
            }
            CMD_FOLD_LEVEL => {
                host.last_count =
                    u32::try_from(island.fold_level(arg as usize)).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_MOVE_SUBWORD => {
                let forward = (arg & 1) != 0;
                let extend = (arg & 2) != 0;
                island
                    .move_subword(forward, extend)
                    .map(|b| {
                        host.last_count = u32::from(b);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_TOGGLE_BLOCK_COMMENT => island
                .toggle_block_comment()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EXPAND_SELECTION_TO_INDENTATION => island
                .expand_selection_to_indentation()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EXPAND_SELECTION_TO_QUOTES => island
                .expand_selection_to_quotes()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_DELETE_WORD => {
                let forward = (arg & 1) != 0;
                let subword = (arg & 2) != 0;
                island
                    .delete_word(forward, subword)
                    .map(|b| {
                        host.last_count = u32::from(b);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_EXTRACT_FIND_TARGET => island.extract_find_target().map_err(|e| e.to_string()),
            CMD_SELECT_ALL_BOOKMARKS => {
                host.last_count = u32::try_from(island.select_all_bookmarks()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_INVERT_SELECTION => island
                .invert_selection()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EXPAND_SELECTION_TO_PARAGRAPH => island
                .expand_selection_to_paragraph()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_INSERT_SEQUENCE => island
                .insert_sequence(i64::from(arg), 1)
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SET_MARK => {
                host.last_count = u32::try_from(island.set_mark()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_SELECT_TO_MARK => {
                host.last_count = u32::from(island.select_to_mark());
                Ok(None)
            }
            CMD_SWAP_WITH_MARK => {
                host.last_count = u32::from(island.swap_with_mark());
                Ok(None)
            }
            CMD_DELETE_TO_MARK => island
                .delete_to_mark()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_CLEAR_MARK => {
                host.last_count = u32::from(island.clear_mark());
                Ok(None)
            }
            CMD_PASTE_AND_INDENT => {
                let txt = paste_text.unwrap_or_default();
                island
                    .paste_and_indent_text(&txt)
                    .map(|()| None)
                    .map_err(|e| e.to_string())
            }
            CMD_CLOSE_TAG => island
                .close_tag()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EXPAND_SELECTION_TO_TAG => island
                .expand_selection_to_tag()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_WRAP_WITH_TAG => island
                .wrap_with_tag("p")
                .map(|()| None)
                .map_err(|e| e.to_string()),
            CMD_FLIP_SELECTION => {
                host.last_count = u32::from(island.flip_selections());
                Ok(None)
            }
            CMD_ALIGN_CURSORS => island
                .align_cursors()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_INCREMENT_NUMBER => {
                let step = if arg == 0 { 1 } else { i64::from(arg as i32) };
                island
                    .increment_number(step)
                    .map(|b| {
                        host.last_count = u32::from(b);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_SET_RULER => {
                let col = (arg != 0).then(|| arg.clamp(1, 500) as u16);
                island.set_ruler_column(col);
                host.last_count = u32::from(col.unwrap_or(0));
                Ok(None)
            }
            CMD_WRAP_PARAGRAPH => island
                .wrap_paragraph()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EVALUATE_ARITHMETIC => island
                .evaluate_arithmetic(paste_text.as_deref())
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_UNWRAP_PARAGRAPH => island
                .unwrap_paragraph()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TRIM_LEADING_WHITESPACE => island
                .trim_leading_whitespace()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_POP_LAST_CURSOR => {
                host.last_count = u32::from(island.pop_last_cursor());
                Ok(None)
            }
            CMD_TEXT_CODEC => {
                let op = match arg {
                    0 => TextCodecOp::Base64Encode,
                    1 => TextCodecOp::Base64Decode,
                    2 => TextCodecOp::UrlEncode,
                    3 => TextCodecOp::UrlDecode,
                    4 => TextCodecOp::HtmlEncode,
                    5 => TextCodecOp::HtmlDecode,
                    6 => TextCodecOp::JsonEscape,
                    7 => TextCodecOp::JsonUnescape,
                    8 => TextCodecOp::Rot13,
                    9 => TextCodecOp::HexEncode,
                    10 => TextCodecOp::HexDecode,
                    11 => TextCodecOp::ReverseChars,
                    12 => TextCodecOp::JsonPretty,
                    13 => TextCodecOp::JsonMinify,
                    14 => TextCodecOp::JsonSortKeys,
                    15 => TextCodecOp::UnicodeEscape,
                    16 => TextCodecOp::UnicodeUnescape,
                    17 => TextCodecOp::StripAnsi,
                    18 => TextCodecOp::Blake3Hex,
                    19 => TextCodecOp::Slugify,
                    20 => TextCodecOp::RegexEscape,
                    21 => TextCodecOp::Base64UrlEncode,
                    22 => TextCodecOp::Base64UrlDecode,
                    23 => TextCodecOp::ShellQuote,
                    24 => TextCodecOp::StripHtmlTags,
                    25 => TextCodecOp::NormalizeWhitespace,
                    26 => TextCodecOp::QueryStringToJson,
                    27 => TextCodecOp::JsonToQueryString,
                    28 => TextCodecOp::DecToHex,
                    29 => TextCodecOp::HexToDec,
                    30 => TextCodecOp::DecToBin,
                    31 => TextCodecOp::BinToDec,
                    32 => TextCodecOp::AsciiFold,
                    33 => TextCodecOp::CsvEscape,
                    34 => TextCodecOp::CsvUnescape,
                    35 => TextCodecOp::DecToOct,
                    36 => TextCodecOp::OctToDec,
                    37 => TextCodecOp::SqlEscape,
                    38 => TextCodecOp::SqlUnescape,
                    39 => TextCodecOp::StripPunctuation,
                    40 => TextCodecOp::XmlEscape,
                    41 => TextCodecOp::XmlUnescape,
                    42 => TextCodecOp::StripDigits,
                    43 => TextCodecOp::KeepDigitsOnly,
                    44 => TextCodecOp::ReverseWords,
                    45 => TextCodecOp::StripMarkdown,
                    46 => TextCodecOp::CStringEscape,
                    47 => TextCodecOp::CStringUnescape,
                    48 => TextCodecOp::Rot47,
                    49 => TextCodecOp::StripNonAscii,
                    50 => TextCodecOp::CollapseSpaces,
                    51 => TextCodecOp::ReverseCharsPerLine,
                    52 => TextCodecOp::HexToBin,
                    53 => TextCodecOp::BinToHex,
                    54 => TextCodecOp::StripControlChars,
                    55 => TextCodecOp::KeepLettersOnly,
                    56 => TextCodecOp::KeepAlphanumeric,
                    57 => TextCodecOp::SortWordsPerLine,
                    58 => TextCodecOp::OctToHex,
                    59 => TextCodecOp::HexToOct,
                    60 => TextCodecOp::OctToBin,
                    61 => TextCodecOp::BinToOct,
                    62 => TextCodecOp::UniqueWordsPerLine,
                    63 => TextCodecOp::SortWordsPerLineDesc,
                    _ => return RC_OUT_OF_RANGE,
                };
                island
                    .transform_text_codec(op)
                    .map(|b| {
                        host.last_count = u32::from(b);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_EXPAND_SELECTION_TO_WORD => island
                .expand_selection_to_word()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_EXPAND_SELECTION_TO_BRACKETS => island
                .expand_selection_to_brackets()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_CLEAR_BOOKMARKS => {
                host.last_count = u32::try_from(island.clear_bookmarks()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_WORD_COUNT => island
                .word_count()
                .map(|s| Some(s.format_summary()))
                .map_err(|e| e.to_string()),
            CMD_CYCLE_QUOTES => island
                .cycle_quotes()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_COLLAPSE_WHITESPACE => island
                .collapse_whitespace()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_DELETE_BOOKMARKED_LINES => island
                .delete_bookmarked_lines()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_INVERT_BOOKMARKS => {
                host.last_count = u32::try_from(island.invert_bookmarks()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_UNWRAP_DELIMITERS => island
                .unwrap_delimiters()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_WORD => island
                .toggle_word()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SORT_SELECTIONS => island
                .sort_selections(arg != 0)
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_DELETE_UNBOOKMARKED_LINES => island
                .delete_unbookmarked_lines()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_TRAILING_COMMA => island
                .toggle_line_suffix(',')
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_TRAILING_SEMICOLON => island
                .toggle_line_suffix(';')
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_ALIGN_ON_DELIMITER => {
                let delim = match arg {
                    0 => '=',
                    1 => ':',
                    2 => '|',
                    3 => ',',
                    _ => return RC_OUT_OF_RANGE,
                };
                island
                    .align_on_delimiter(delim)
                    .map(|n| {
                        host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_COPY_BOOKMARKED_LINES => island
                .copy_bookmarked_lines()
                .map(Some)
                .map_err(|e| e.to_string()),
            CMD_UNIQUE_SELECTIONS => island
                .unique_selections()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_CYCLE_BRACKETS => island
                .cycle_brackets()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TRIM_SELECTIONS => island
                .trim_selections()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_CUT_BOOKMARKED_LINES => island
                .cut_bookmarked_lines()
                .map(Some)
                .map_err(|e| e.to_string()),
            CMD_DROP_EMPTY_SELECTIONS => {
                host.last_count = u32::try_from(island.drop_empty_selections()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_ROTATE_SELECTIONS => island
                .rotate_selections(arg == 0)
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_WRAP_SELECTIONS => {
                let (open, close) = match arg {
                    0 => ('(', ')'),
                    1 => ('[', ']'),
                    2 => ('{', '}'),
                    3 => ('`', '`'),
                    4 => ('"', '"'),
                    5 => ('\'', '\''),
                    6 => ('<', '>'),
                    _ => return RC_OUT_OF_RANGE,
                };
                island
                    .wrap_selections(open, close)
                    .map(|n| {
                        host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                        None
                    })
                    .map_err(|e| e.to_string())
            }
            CMD_SHRINK_SELECTIONS => {
                host.last_count = u32::try_from(island.shrink_selections()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_EXPAND_SELECTIONS => {
                host.last_count = u32::try_from(island.expand_selections()).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_KEEP_FIRST_CURSOR => {
                host.last_count = u32::from(island.keep_first_cursor());
                Ok(None)
            }
            CMD_KEEP_LAST_CURSOR => {
                host.last_count = u32::from(island.keep_last_cursor());
                Ok(None)
            }
            CMD_SELECT_LINE_CONTENTS => island
                .select_line_contents()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SELECT_TO_LINE_BOUNDARY => island
                .select_to_line_boundary(arg != 0)
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_DUPLICATE_SELECTIONS => island
                .duplicate_selections()
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SELECT_TO_DOC_BOUNDARY => island
                .select_to_doc_boundary(arg != 0)
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_COLLAPSE_SELECTIONS_TO_EDGE => {
                host.last_count = u32::from(island.collapse_selections_to_edge(arg != 0));
                Ok(None)
            }
            CMD_DROP_FIRST_CURSOR => {
                host.last_count = u32::from(island.drop_first_cursor());
                Ok(None)
            }
            CMD_KEEP_ALTERNATING_CURSORS => {
                host.last_count =
                    u32::try_from(island.keep_alternating_cursors(arg != 0)).unwrap_or(u32::MAX);
                Ok(None)
            }
            CMD_SPLIT_SELECTIONS_INTO_WORDS => island
                .split_selections_into_words()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_SPLIT_SELECTIONS_INTO_CHARS => island
                .split_selections_into_chars()
                .map(|b| {
                    host.last_count = u32::from(b);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_TRAILING_COLON => island
                .toggle_line_suffix(':')
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            CMD_TOGGLE_TRAILING_PERIOD => island
                .toggle_line_suffix('.')
                .map(|n| {
                    host.last_count = u32::try_from(n).unwrap_or(u32::MAX);
                    None
                })
                .map_err(|e| e.to_string()),
            _ => return RC_OUT_OF_RANGE,
        };
        match res {
            Ok(Some(payload)) => {
                let bytes = payload.into_bytes();
                host.last_count = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                host.out_buf = bytes;
                RC_OK
            }
            Ok(None) => RC_OK,
            Err(err) => {
                write_error_out(host, err);
                RC_EDIT_FAILED
            }
        }
    })
}

/// Safe Rust helper that writes `bytes` into the host input scratch buffer.
pub fn wasm_abi_write_input(bytes: &[u8]) -> u32 {
    if bytes.len() > MAX_WASM_IO_BYTES {
        return RC_TOO_LARGE;
    }
    let mut guard = match HOST.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = None;
            return RC_POISONED;
        }
    };
    let host = guard.get_or_insert_with(WasmEditorHost::default);
    host.in_buf.clear();
    host.in_buf.extend_from_slice(bytes);
    RC_OK
}

/// Safe Rust helper that clones the current host output scratch buffer.
pub fn wasm_abi_read_output() -> Vec<u8> {
    with_host(Vec::new(), |host| host.out_buf.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn uninit_fails_closed_and_bounds_are_enforced() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), WEB_EDITOR_ABI_VERSION);
        assert_eq!(srx_web_editor_status_flags(), 0);
        assert!(srx_web_editor_in_ptr().is_null());
        assert!(srx_web_editor_out_ptr().is_null());
        assert_eq!(srx_web_editor_in_len(), 0);
        assert_eq!(srx_web_editor_out_len(), 0);
        assert_eq!(srx_web_editor_open(0, 0), RC_UNINIT);
        assert_eq!(srx_web_editor_insert(0), RC_UNINIT);
        assert_eq!(srx_web_editor_expand_snippet(), RC_UNINIT);
        assert_eq!(srx_web_editor_undo(), RC_UNINIT);
        assert_eq!(srx_web_editor_redo(), RC_UNINIT);
        assert_eq!(srx_web_editor_soft_undo(), RC_UNINIT);
        assert_eq!(srx_web_editor_soft_redo(), RC_UNINIT);
        assert_eq!(srx_web_editor_toggle_bookmark(0), RC_UNINIT);
        assert_eq!(srx_web_editor_find_regex(0, 1), RC_UNINIT);
        assert_eq!(srx_web_editor_replace_regex_all(0, 0, 1), RC_UNINIT);
        assert_eq!(srx_web_editor_parse_goto(0), RC_UNINIT);
        assert_eq!(srx_web_editor_read_text(), RC_UNINIT);

        assert_eq!(
            srx_web_editor_in_prepare((MAX_WASM_IO_BYTES as u32).saturating_add(1)),
            RC_TOO_LARGE
        );
        assert_eq!(wasm_abi_write_input(&[0xFF, 0xFE]), RC_OK);
        assert_eq!(srx_web_editor_in_len(), 2);
        assert!(!srx_web_editor_in_ptr().is_null());
        assert_eq!(srx_web_editor_open(2, 0), RC_INVALID_UTF8);
        assert_eq!(srx_web_editor_open(3, 0), RC_OUT_OF_RANGE);
        assert_eq!(srx_web_editor_open(u32::MAX, 1), RC_OUT_OF_RANGE);
        assert_eq!(
            srx_web_editor_replace_regex_all(u32::MAX, 1, 0),
            RC_OUT_OF_RANGE
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn full_editor_and_runtime_abi_round_trip() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);

        assert_eq!(srx_web_editor_init_runtime(1440, 900, 1, 0), RC_OK);
        let rt_bytes = wasm_abi_read_output();
        let rt_json = String::from_utf8(rt_bytes).unwrap_or_default();
        assert!(rt_json.contains("\"tv_mode\":false"));
        assert_eq!(
            srx_web_editor_status_flags() & STATUS_RUNTIME_INIT,
            STATUS_RUNTIME_INIT
        );

        assert_eq!(srx_web_editor_init_runtime(1920, 1080, 0, 1), RC_OK);
        let tv_json = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(tv_json.contains("\"tv_mode\":true"));

        let path = "src/lib.rs";
        let body = "alpha beta alpha\nline two\n";
        let mut payload = Vec::new();
        payload.extend_from_slice(path.as_bytes());
        payload.extend_from_slice(body.as_bytes());
        assert_eq!(wasm_abi_write_input(&payload), RC_OK);
        assert_eq!(
            srx_web_editor_open(path.len() as u32, body.len() as u32),
            RC_OK
        );
        let flags_open = srx_web_editor_status_flags();
        assert_ne!(flags_open & STATUS_ISLAND_INIT, 0);
        assert_eq!(flags_open & STATUS_ISLAND_DIRTY, 0);
        assert_ne!(flags_open & STATUS_RUNTIME_INIT, 0);

        let ins = "hi ";
        assert_eq!(wasm_abi_write_input(ins.as_bytes()), RC_OK);
        assert_eq!(srx_web_editor_insert(ins.len() as u32), RC_OK);
        assert_ne!(srx_web_editor_status_flags() & STATUS_ISLAND_DIRTY, 0);
        assert_eq!(srx_web_editor_read_text(), RC_OK);
        assert_eq!(
            String::from_utf8(wasm_abi_read_output()).unwrap_or_default(),
            "hi alpha beta alpha\nline two\n"
        );

        assert_eq!(srx_web_editor_undo(), RC_OK);
        assert_eq!(srx_web_editor_status_flags() & STATUS_ISLAND_DIRTY, 0);
        assert_eq!(srx_web_editor_undo(), RC_NO_CHANGE);
        assert_eq!(srx_web_editor_redo(), RC_OK);
        assert_ne!(srx_web_editor_status_flags() & STATUS_ISLAND_DIRTY, 0);
        assert_eq!(srx_web_editor_redo(), RC_NO_CHANGE);

        // Soft undo/redo exercise cursor selection history without failing when empty.
        let su = srx_web_editor_soft_undo();
        assert!(su == RC_OK || su == RC_NO_CHANGE);
        let sr = srx_web_editor_soft_redo();
        assert!(sr == RC_OK || sr == RC_NO_CHANGE);

        assert_eq!(srx_web_editor_toggle_bookmark(1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(srx_web_editor_toggle_bookmark(1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 0);

        assert_eq!(wasm_abi_write_input(b"alpha"), RC_OK);
        assert_eq!(srx_web_editor_find_regex(5, 1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 2);

        assert_eq!(wasm_abi_write_input(b"[invalid"), RC_OK);
        assert_eq!(srx_web_editor_find_regex(8, 1), RC_REGEX_ERROR);
        assert!(!wasm_abi_read_output().is_empty());

        assert_eq!(wasm_abi_write_input(b"alphaomega"), RC_OK);
        assert_eq!(srx_web_editor_replace_regex_all(5, 5, 1), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 2);
        assert_eq!(srx_web_editor_read_text(), RC_OK);
        assert_eq!(
            String::from_utf8(wasm_abi_read_output()).unwrap_or_default(),
            "hi omega beta omega\nline two\n"
        );

        let q1 = "src/lib.rs@main:42:5";
        assert_eq!(wasm_abi_write_input(q1.as_bytes()), RC_OK);
        assert_eq!(srx_web_editor_parse_goto(q1.len() as u32), RC_OK);
        let parsed1 = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(parsed1.contains("\"file_query\":\"src/lib.rs\""));
        assert!(parsed1.contains("\"symbol\":\"main\""));
        assert!(parsed1.contains("\"line\":42"));
        assert!(parsed1.contains("\"col\":5"));

        let q2 = "##needle";
        assert_eq!(wasm_abi_write_input(q2.as_bytes()), RC_OK);
        assert_eq!(srx_web_editor_parse_goto(q2.len() as u32), RC_OK);
        let parsed2 = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(parsed2.contains("\"word\":\"needle\""));
        assert!(parsed2.contains("\"workspace_word\":true"));

        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn poisoned_host_fails_closed_until_reset() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(wasm_abi_write_input(b"a.rsx"), RC_OK);
        assert_eq!(srx_web_editor_open(4, 1), RC_OK);

        let caught = std::panic::catch_unwind(|| {
            let mut guard = match HOST.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = Some(WasmEditorHost::default());
            panic!("simulated panic while holding HOST");
        });
        assert!(caught.is_err());
        assert!(HOST.is_poisoned());

        assert_eq!(srx_web_editor_in_prepare(4), RC_POISONED);
        assert_eq!(srx_web_editor_init_runtime(800, 600, 0, 0), RC_POISONED);
        assert_eq!(wasm_abi_write_input(b"test"), RC_POISONED);
        assert_eq!(srx_web_editor_status_flags(), 0);
        assert!(srx_web_editor_out_ptr().is_null());

        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert!(!HOST.is_poisoned());
        assert_eq!(wasm_abi_write_input(b"a.rsx"), RC_OK);
        assert_eq!(srx_web_editor_open(4, 1), RC_OK);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn outliner_wasm_abi_parse_edit_and_render_preserve_version_1() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        let src = b"- TODO Ship wasm outliner\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_outliner_parse(), RC_OK);
        let summary = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(summary.contains("\"grammar\":\"bullet\""));
        assert!(summary.contains("\"task_count\":1"));

        assert_eq!(srx_web_outliner_apply_edit(0, 0), RC_OK);
        let indented = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(indented.starts_with("  - "));

        assert_eq!(wasm_abi_write_input(indented.as_bytes()), RC_OK);
        assert_eq!(srx_web_outliner_apply_edit(1, 0), RC_OK);
        let outdented = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(outdented.starts_with("- "));

        assert_eq!(wasm_abi_write_input(outdented.as_bytes()), RC_OK);
        assert_eq!(srx_web_outliner_apply_edit(2, 0), RC_OK);
        let toggled = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(toggled.contains("DONE") || toggled.contains("DOING"));

        assert_eq!(srx_web_outliner_render_spans(0, 0), RC_OK);
        let spans_json = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert!(spans_json.starts_with('['));
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn expand_snippet_wasm_abi_preserves_version_1_and_updates_buffer() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        assert_eq!(wasm_abi_write_input(b"main.rs"), RC_OK);
        assert_eq!(srx_web_editor_open(7, 0), RC_OK);

        assert_eq!(wasm_abi_write_input(&[0xFF, 0xFE]), RC_OK);
        assert_eq!(srx_web_editor_expand_snippet(), RC_INVALID_UTF8);

        assert_eq!(wasm_abi_write_input(b"fn ${1:name}() {$0}"), RC_OK);
        assert_eq!(srx_web_editor_expand_snippet(), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 1);

        assert_eq!(srx_web_editor_read_text(), RC_OK);
        let text = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(text, "fn name() {}");
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wasm_whiteboard_and_pdf_mutators_roundtrip_and_block_secrets() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);

        // Secret rejected on whiteboard add.
        let secret_req = br#"{"yaml":"","title":"arch","kind":"text","label":"ghp_1234567890abcdef1234567890abcdef1234"}"#;
        assert_eq!(wasm_abi_write_input(secret_req), RC_OK);
        assert_eq!(srx_web_whiteboard_mutate(1), RC_EDIT_FAILED);

        // Add shape -> nudge -> remove roundtrip.
        let add_req = br#"{"yaml":"","title":"arch","kind":"rect","label":"API"}"#;
        assert_eq!(wasm_abi_write_input(add_req), RC_OK);
        assert_eq!(srx_web_whiteboard_mutate(1), RC_OK);
        let added: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(added["shape_count"], 1);
        let wb_yaml = added["yaml"].as_str().unwrap_or_default();

        let nudge_req = serde_json::json!({
            "yaml": wb_yaml,
            "id": "s1",
            "dx_bp": 20000,
            "dy_bp": -5000
        });
        assert_eq!(
            wasm_abi_write_input(nudge_req.to_string().as_bytes()),
            RC_OK
        );
        assert_eq!(srx_web_whiteboard_mutate(3), RC_OK);
        let nudged: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        let nudged_doc =
            srx_kit::parse_whiteboard_yaml(nudged["yaml"].as_str().unwrap_or_default())
                .unwrap_or_else(|e| panic!("parse nudged: {e}"));
        assert_eq!(nudged_doc.shapes[0].x_bp, 10_000);
        assert_eq!(nudged_doc.shapes[0].y_bp, 0);

        let del_req = serde_json::json!({
            "yaml": nudged["yaml"].as_str().unwrap_or_default(),
            "id": "s1"
        });
        assert_eq!(wasm_abi_write_input(del_req.to_string().as_bytes()), RC_OK);
        assert_eq!(srx_web_whiteboard_mutate(2), RC_OK);
        let removed: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(removed["shape_count"], 0);

        // Secret rejected on PDF annotation add.
        let pdf_secret = br#"{"yaml":"","pdf_stem":"paper","page":1,"kind":"sticky_note","note":"ghp_1234567890abcdef1234567890abcdef1234"}"#;
        assert_eq!(wasm_abi_write_input(pdf_secret), RC_OK);
        assert_eq!(srx_web_pdf_annot_mutate(1), RC_EDIT_FAILED);

        // Add -> remove PDF annotation roundtrip.
        let pdf_add =
            br#"{"yaml":"","pdf_stem":"paper","page":2,"kind":"highlight","note":"Key point"}"#;
        assert_eq!(wasm_abi_write_input(pdf_add), RC_OK);
        assert_eq!(srx_web_pdf_annot_mutate(1), RC_OK);
        let pdf_added: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(pdf_added["annotation_count"], 1);

        let pdf_del = serde_json::json!({
            "yaml": pdf_added["yaml"].as_str().unwrap_or_default(),
            "id": "a1"
        });
        assert_eq!(wasm_abi_write_input(pdf_del.to_string().as_bytes()), RC_OK);
        assert_eq!(srx_web_pdf_annot_mutate(2), RC_OK);
        let pdf_removed: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(pdf_removed["annotation_count"], 0);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5l_wasm_abi_exec_command_hygiene_wrap_and_secret_paste_block() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        let initial = b"main.rs\talpha   \n\tbeta\t";
        assert_eq!(wasm_abi_write_input(initial), RC_OK);
        assert_eq!(srx_web_editor_open(7, (initial.len() - 7) as u32), RC_OK);

        assert_eq!(srx_web_editor_exec_command(999, 0), RC_OUT_OF_RANGE);
        assert_eq!(
            srx_web_editor_exec_command(CMD_CONVERT_INDENTATION, 1),
            RC_OK
        );
        assert_eq!(srx_web_editor_last_count(), 2);
        assert_eq!(
            srx_web_editor_exec_command(CMD_TRIM_TRAILING_WHITESPACE, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_ENSURE_FINAL_NEWLINE, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_exec_command(CMD_SET_LINE_ENDING, 1), RC_OK);

        assert_eq!(srx_web_editor_exec_command(CMD_TOGGLE_WORD_WRAP, 0), RC_OK);
        assert_ne!(srx_web_editor_status_flags() & STATUS_WORD_WRAP, 0);

        // Secret paste is rejected.
        let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
        assert_eq!(wasm_abi_write_input(secret.as_bytes()), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_PASTE, secret.len() as u32),
            RC_EDIT_FAILED
        );

        // Safe copy + read text roundtrip.
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_COPY, 0), RC_OK);
        let copied = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(copied, "    alpha\n    beta\n");

        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn apply_terminal_read_v2_wasm_abi_handles_uninit_bad_json_append_and_reset() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        // Uninitialized runtime returns RC_UNINIT.
        assert_eq!(wasm_abi_write_input(b"{}"), RC_OK);
        assert_eq!(srx_web_editor_apply_terminal_read_v2(2), RC_UNINIT);

        assert_eq!(srx_web_editor_init_runtime(800, 320, 0, 0), RC_OK);

        // Malformed JSON returns RC_EDIT_FAILED.
        assert_eq!(wasm_abi_write_input(b"{bad"), RC_OK);
        assert_eq!(srx_web_editor_apply_terminal_read_v2(4), RC_EDIT_FAILED);

        // Valid v2 append advances cursor and grid column.
        let r1 = serde_json::to_vec(&srx_proto::SessionReadV2Resp {
            session_id: "s1".to_owned(),
            generation: 7,
            next_seq: 4,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "hi".to_owned(),
            alive: true,
            exit_code: None,
        })
        .unwrap_or_default();
        assert_eq!(wasm_abi_write_input(&r1), RC_OK);
        assert_eq!(
            srx_web_editor_apply_terminal_read_v2(r1.len() as u32),
            RC_OK
        );
        let s1: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(s1["update"], "Append");
        assert_eq!(s1["generation"], 7);
        assert_eq!(s1["next_seq"], 4);
        assert_eq!(s1["cursor_col"], 2);

        // Generation change resets grid and cursor cleanly.
        let r2 = serde_json::to_vec(&srx_proto::SessionReadV2Resp {
            session_id: "s1".to_owned(),
            generation: 8,
            next_seq: 1,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: String::new(),
            alive: true,
            exit_code: None,
        })
        .unwrap_or_default();
        assert_eq!(wasm_abi_write_input(&r2), RC_OK);
        assert_eq!(
            srx_web_editor_apply_terminal_read_v2(r2.len() as u32),
            RC_OK
        );
        let s2: serde_json::Value =
            serde_json::from_slice(&wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(s2["update"], "Reset(GenerationChanged)");
        assert_eq!(s2["generation"], 8);
        assert_eq!(s2["next_seq"], 1);
        assert_eq!(s2["cursor_col"], 0);
        assert_eq!(s2["cursor_row"], 0);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5m_wasm_abi_folds_detect_indent_and_line_boundary() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_abi_version(), 1);

        let src = b"main.rsfn a() {\n  if true {\n    let x = 1;\n  }\n}\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(7, (src.len() - 7) as u32), RC_OK);

        assert_eq!(
            srx_web_editor_exec_command(CMD_DETECT_INDENTATION, 0),
            RC_OK
        );
        let label = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(label, "Spaces: 2");
        assert_eq!(srx_web_editor_last_count(), label.len() as u32);

        assert_eq!(srx_web_editor_exec_command(CMD_FOLD_LEVEL, 2), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(srx_web_editor_exec_command(CMD_UNFOLD_ALL, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_FOLD_ALL, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SMART_BACKSPACE, 0), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_DELETE_TO_LINE_BOUNDARY, 1),
            RC_OK
        );
        assert_eq!(srx_web_editor_exec_command(CMD_MOVE_SUBWORD, 1), RC_OK);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5o_wasm_abi_block_comment_and_expansion() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let src = b"main.rslet s = \"hi\";\n    a();\n    b();\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(7, (src.len() - 7) as u32), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_TOGGLE_BLOCK_COMMENT, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXPAND_SELECTION_TO_QUOTES, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXPAND_SELECTION_TO_INDENTATION, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wasm_abi_zeroizes_in_buf_clears_out_buf_and_reports_poisoned() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);

        // Prepare zeroizes stale bytes on shrink and re-grow.
        assert_eq!(wasm_abi_write_input(b"secret-token"), RC_OK);
        assert_eq!(srx_web_editor_in_prepare(4), RC_OK);
        assert_eq!(srx_web_editor_in_len(), 4);
        assert!(with_host(false, |host| host.in_buf.iter().all(|&b| b == 0)));
        assert_eq!(srx_web_editor_in_prepare(12), RC_OK);
        assert_eq!(srx_web_editor_in_len(), 12);
        assert!(with_host(false, |host| host.in_buf.iter().all(|&b| b == 0)));

        // Undo/redo/soft_undo/soft_redo/toggle_bookmark clear stale out_buf.
        let src = b"a.rshello";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(4, 5), RC_OK);
        assert_eq!(wasm_abi_write_input(b"!"), RC_OK);
        assert_eq!(srx_web_editor_insert(1), RC_OK);

        for op in [
            srx_web_editor_undo as extern "C" fn() -> u32,
            srx_web_editor_redo,
            srx_web_editor_soft_undo,
            srx_web_editor_soft_redo,
        ] {
            assert_eq!(srx_web_editor_read_text(), RC_OK);
            assert!(srx_web_editor_out_len() > 0);
            let rc = op();
            assert!(rc == RC_OK || rc == RC_NO_CHANGE);
            assert_eq!(srx_web_editor_out_len(), 0);
            assert_eq!(srx_web_editor_last_count(), 0);
        }

        assert_eq!(srx_web_editor_read_text(), RC_OK);
        assert!(srx_web_editor_out_len() > 0);
        assert_eq!(srx_web_editor_toggle_bookmark(0), RC_OK);
        assert_eq!(srx_web_editor_out_len(), 0);
        assert_eq!(srx_web_editor_last_count(), 1);

        // Poison HOST mutex via a panicking thread and verify all 14 entrypoints return RC_POISONED.
        let _ = std::thread::spawn(|| {
            let _guard = HOST.lock();
            panic!("intentional poison for wasm_abi test");
        })
        .join();

        assert_eq!(srx_web_editor_open(0, 0), RC_POISONED);
        assert_eq!(srx_web_editor_insert(0), RC_POISONED);
        assert_eq!(srx_web_editor_expand_snippet(), RC_POISONED);
        assert_eq!(srx_web_editor_undo(), RC_POISONED);
        assert_eq!(srx_web_editor_redo(), RC_POISONED);
        assert_eq!(srx_web_editor_soft_undo(), RC_POISONED);
        assert_eq!(srx_web_editor_soft_redo(), RC_POISONED);
        assert_eq!(srx_web_editor_toggle_bookmark(0), RC_POISONED);
        assert_eq!(srx_web_editor_find_regex(0, 1), RC_POISONED);
        assert_eq!(srx_web_editor_replace_regex_all(0, 0, 1), RC_POISONED);
        assert_eq!(srx_web_editor_parse_goto(0), RC_POISONED);
        assert_eq!(srx_web_editor_read_text(), RC_POISONED);
        assert_eq!(srx_web_editor_apply_terminal_read_v2(0), RC_POISONED);
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_POISONED);

        // Reset recovers cleanly.
        assert_eq!(srx_web_editor_reset(), RC_OK);
        assert_eq!(srx_web_editor_open(0, 0), RC_UNINIT);
    }

    #[test]
    fn wave5p_wasm_abi_delete_word_find_target_and_bookmarks() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let src = b"main.rsalpha beta\nneedle\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(7, (src.len() - 7) as u32), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXTRACT_FIND_TARGET, 0),
            RC_OK
        );
        let target = String::from_utf8(wasm_abi_read_output()).unwrap_or_default();
        assert_eq!(target, "alpha");
        assert_eq!(srx_web_editor_exec_command(CMD_DELETE_WORD, 1), RC_OK);
        assert_eq!(srx_web_editor_toggle_bookmark(0), RC_OK);
        assert_eq!(srx_web_editor_toggle_bookmark(1), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_SELECT_ALL_BOOKMARKS, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_last_count(), 2);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5q_wasm_abi_invert_paragraph_sequence_and_ci_sort() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let src = b"main.rsbanana\nApple\ncherry\n\npara two\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(7, (src.len() - 7) as u32), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXPAND_SELECTION_TO_PARAGRAPH, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 4), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_INVERT_SELECTION, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_INSERT_SEQUENCE, 1), RC_OK);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5r_wasm_abi_marks_paste_indent_tags_cases_and_remove_empty() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let src = b"t.html<div><br>\n\nHTTPServer\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(6, (src.len() - 6) as u32), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SET_MARK, 0), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_TO_MARK, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SWAP_WITH_MARK, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_CLEAR_MARK, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_CLOSE_TAG, 0), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXPAND_SELECTION_TO_TAG, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_exec_command(CMD_TRANSFORM_CASE, 4), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 5), RC_OK);
        let snippet = b"  a\n    b";
        assert_eq!(wasm_abi_write_input(snippet), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_PASTE_AND_INDENT, snippet.len() as u32),
            RC_OK
        );
        let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
        assert_eq!(wasm_abi_write_input(secret.as_bytes()), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_PASTE_AND_INDENT, secret.len() as u32),
            RC_EDIT_FAILED
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5s_wasm_abi_wrap_tag_flip_align_natural_number_and_rulers() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let src = b"w.htmlitem10\n\n\nitem2\n009\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(6, (src.len() - 6) as u32), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 6), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 7), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_WRAP_WITH_TAG, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_FLIP_SELECTION, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_ALIGN_CURSORS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_INCREMENT_NUMBER, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SET_RULER, 40), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 40);
        assert_eq!(srx_web_editor_exec_command(CMD_WRAP_PARAGRAPH, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SET_RULER, 0), RC_OK);
        assert_eq!(srx_web_editor_last_count(), 0);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5t_wasm_abi_arithmetic_unwrap_sort_length_trim_and_pop() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let src = b"t.txt  bb\n  a\n\n  ccc\n";
        assert_eq!(wasm_abi_write_input(src), RC_OK);
        assert_eq!(srx_web_editor_open(5, (src.len() - 5) as u32), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_TRIM_LEADING_WHITESPACE, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_last_count(), 3);
        assert_eq!(srx_web_editor_exec_command(CMD_UNWRAP_PARAGRAPH, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 8), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_POP_LAST_CURSOR, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_OK);
        let expr = b"10 + 32";
        assert_eq!(wasm_abi_write_input(expr), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_EVALUATE_ARITHMETIC, expr.len() as u32),
            RC_OK
        );
        assert_eq!(srx_web_editor_last_count(), 1);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5u_wasm_abi_shuffle_word_brackets_and_codecs() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"u.txtalpha\n(beta)\ngamma\ndelta\n";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 9), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_OK);
        for op in 0..=5 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_TEXT_CODEC, 99),
            RC_OUT_OF_RANGE
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXPAND_SELECTION_TO_WORD, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_EXPAND_SELECTION_TO_BRACKETS, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5v_wasm_abi_cases_json_clear_bookmarks_and_word_count() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"v.txthttpServer \"q\"";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_TRANSFORM_CASE, 8), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_TRANSFORM_CASE, 9), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, 6), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, 7), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_CLEAR_BOOKMARKS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_WORD_COUNT, 0), RC_OK);
        assert!(srx_web_editor_last_count() > 0);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5w_wasm_abi_rot13_hex_reverse_dups_quotes_whitespace_and_bookmarks() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"w.txtFoo   \"hi\"\nfoo\nbar\nbar\n";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 10), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, 11), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_OK);
        for op in 8..=11 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(srx_web_editor_exec_command(CMD_CYCLE_QUOTES, 0), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_COLLAPSE_WHITESPACE, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_exec_command(CMD_INVERT_BOOKMARKS, 0), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_DELETE_BOOKMARKED_LINES, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5x_wasm_abi_cases_sorts_unwrap_toggle_selections_and_unbookmarked() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"x.txt10 enabled\nalpha\n-2 (hi)\n-2 (hi)\n";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 12..=14 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        assert_eq!(srx_web_editor_exec_command(CMD_SELECT_ALL, 0), RC_OK);
        for op in 10..=12 {
            assert_eq!(srx_web_editor_exec_command(CMD_TRANSFORM_CASE, op), RC_OK);
        }
        assert_eq!(srx_web_editor_exec_command(CMD_UNWRAP_DELIMITERS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_TOGGLE_WORD, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_SELECTIONS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_SORT_SELECTIONS, 1), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_DELETE_UNBOOKMARKED_LINES, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5y_wasm_abi_json_unicode_ansi_lines_suffix_align_and_copy_bookmarks() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"y.json{\"b\":1,\"a\":2}";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(6, (init.len() - 6) as u32), RC_OK);
        for op in 12..=17 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        for op in 15..=17 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_TOGGLE_TRAILING_COMMA, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_TOGGLE_TRAILING_SEMICOLON, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_ALIGN_ON_DELIMITER, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_ALIGN_ON_DELIMITER, 1),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_COPY_BOOKMARKED_LINES, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave5z_wasm_abi_quote_join_split_codecs_selections_brackets_and_cut_bookmarks() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"z.txt(hello world)";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 18..=21 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 18..=22 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(srx_web_editor_exec_command(CMD_UNIQUE_SELECTIONS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_CYCLE_BRACKETS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_TRIM_SELECTIONS, 0), RC_OK);
        assert_eq!(
            srx_web_editor_exec_command(CMD_CUT_BOOKMARKED_LINES, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6a_wasm_abi_unquote_split_markdown_codecs_drop_rotate_and_wrap() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"a.txt?b=2&a=hi";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 22..=25 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 23..=27 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_DROP_EMPTY_SELECTIONS, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_exec_command(CMD_ROTATE_SELECTIONS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_ROTATE_SELECTIONS, 1), RC_OK);
        for arg in 0..=3 {
            assert_eq!(srx_web_editor_exec_command(CMD_WRAP_SELECTIONS, arg), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_WRAP_SELECTIONS, 99),
            RC_OUT_OF_RANGE
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6b_wasm_abi_sorts_backtick_join_radix_ascii_csv_and_cursor_bounds() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"b.txt255";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 26..=29 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 28..=33 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(srx_web_editor_exec_command(CMD_SHRINK_SELECTIONS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_EXPAND_SELECTIONS, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_KEEP_FIRST_CURSOR, 0), RC_OK);
        assert_eq!(srx_web_editor_exec_command(CMD_KEEP_LAST_CURSOR, 0), RC_OK);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6c_wasm_abi_sorts_unique_tab_csv_oct_sql_punct_and_line_select_dup() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"c.txt64";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 30..=33 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 34..=39 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_SELECT_LINE_CONTENTS, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_SELECT_TO_LINE_BOUNDARY, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_SELECT_TO_LINE_BOUNDARY, 1),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_DUPLICATE_SELECTIONS, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6d_wasm_abi_word_desc_semicolon_blockquote_xml_digits_md_and_doc_edge_cursors() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"d.txt<a>1; 2</a>";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 34..=37 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 40..=45 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_SELECT_TO_DOC_BOUNDARY, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_SELECT_TO_DOC_BOUNDARY, 1),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_COLLAPSE_SELECTIONS_TO_EDGE, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_COLLAPSE_SELECTIONS_TO_EDGE, 1),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6e_wasm_abi_pipe_last_word_trim_edge_c_rot47_ascii_spaces_rev_wrap_drop() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"e.txta | b\nc";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 38..=41 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 46..=51 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        for arg in 4..=6 {
            assert_eq!(srx_web_editor_exec_command(CMD_WRAP_SELECTIONS, arg), RC_OK);
        }
        assert_eq!(srx_web_editor_exec_command(CMD_DROP_FIRST_CURSOR, 0), RC_OK);
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6f_wasm_abi_last_word_desc_tab_numbered_ext_radix_filter_sort_words_align_alt() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"f.txta | 1\nlong | 2\n";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 42..=45 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 52..=57 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        for arg in 2..=3 {
            assert_eq!(
                srx_web_editor_exec_command(CMD_ALIGN_ON_DELIMITER, arg),
                RC_OK
            );
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_ALIGN_ON_DELIMITER, 4),
            RC_OUT_OF_RANGE
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_KEEP_ALTERNATING_CURSORS, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_KEEP_ALTERNATING_CURSORS, 1),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }

    #[test]
    fn wave6g_wasm_abi_ext_desc_colon_double_space_radix_words_split_and_suffixes() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(srx_web_editor_reset(), RC_OK);
        let init = b"g.txt0o12\nalpha: beta\n";
        assert_eq!(wasm_abi_write_input(init), RC_OK);
        assert_eq!(srx_web_editor_open(5, (init.len() - 5) as u32), RC_OK);
        for op in 46..=49 {
            assert_eq!(srx_web_editor_exec_command(CMD_SORT_LINES, op), RC_OK);
        }
        for op in 58..=63 {
            assert_eq!(srx_web_editor_exec_command(CMD_TEXT_CODEC, op), RC_OK);
        }
        assert_eq!(
            srx_web_editor_exec_command(CMD_TEXT_CODEC, 64),
            RC_OUT_OF_RANGE
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_SPLIT_SELECTIONS_INTO_WORDS, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_SPLIT_SELECTIONS_INTO_CHARS, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_TOGGLE_TRAILING_COLON, 0),
            RC_OK
        );
        assert_eq!(
            srx_web_editor_exec_command(CMD_TOGGLE_TRAILING_PERIOD, 0),
            RC_OK
        );
        assert_eq!(srx_web_editor_reset(), RC_OK);
    }
}
