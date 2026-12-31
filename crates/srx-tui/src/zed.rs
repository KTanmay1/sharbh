//! Clean-room `K-INV-15`-compliant Zed Editor and Zed Delta state and slash workflows for
//! `srx-tui` (`/zed`, `/delta`).
//!
//! Pure data + `srx-kit` JSONC importers: zero `srx-vcs`, zero `rusqlite`, zero `tokio`,
//! zero proprietary `delta.dev` / `zed.dev` / `zed.industries` endpoints.

use srx_kit::{
    ImportedZedThemeFamily, SettingScope, ZedAutosave, ZedBaseKeymap, ZedCursorShape,
    ZedDebugConfig, ZedFormatOnSave, ZedKeymapBinding, ZedLayoutStyle, ZedLineHeight, ZedSettings,
    ZedShowWhitespaces, ZedSnippetCatalog, ZedSoftWrap, ZedThemeMode, import_zed_debug_jsonc,
    import_zed_keymap_jsonc, import_zed_settings_jsonc, import_zed_snippets_jsonc,
    merge_zed_settings,
};
use srx_policy::{
    LinearSecretMatcher, SecretMatcher, is_invisible_format, validate_relay_authority,
};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Component, Path};

/// Maximum causal provenance operations cached in `srx-tui`.
pub const MAX_TUI_DELTA_OPS: usize = 512;
/// Maximum virtual worktrees tracked in `srx-tui`.
pub const MAX_TUI_DELTA_WORKTREES: usize = 64;
/// Maximum anchored review comments tracked in `srx-tui`.
pub const MAX_TUI_DELTA_COMMENTS: usize = 256;
const MAX_TUI_IGNORED_UNSAFE_KEYS: usize = 256;
const MAX_ZED_FILE_BYTES: u64 = 256 * 1024;

fn is_bidi_or_invisible(ch: char) -> bool {
    is_invisible_format(ch) || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn skip_csi_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if ('@'..='~').contains(&c) {
            break;
        }
    }
}

fn skip_osc_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\x07' || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn skip_st_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn scrub_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_seq(&mut chars);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_osc_seq(&mut chars);
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_st_seq(&mut chars);
                }
                Some(' '..='/') => {
                    while let Some(next) = chars.peek().copied() {
                        let _ = chars.next();
                        if !(' '..='/').contains(&next) {
                            break;
                        }
                    }
                }
                Some('0'..='~') => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            skip_csi_seq(&mut chars);
            continue;
        }
        if c == '\u{009D}' {
            skip_osc_seq(&mut chars);
            continue;
        }
        if matches!(c, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            skip_st_seq(&mut chars);
            continue;
        }
        if is_bidi_or_invisible(c) || c.is_control() {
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

fn validate_clean_id(id: &str, label: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

fn validate_tui_rel_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > 1_024
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || path
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err("invalid Delta file path".to_owned());
    }
    Ok(())
}

fn validate_self_hosted_relay_url(relay_url: &str) -> Result<String, String> {
    let validated = validate_relay_authority(relay_url.trim()).map_err(|err| err.to_string())?;
    let rest = validated
        .canonical_url
        .split_once("://")
        .map_or("", |(_, tail)| tail);
    let path = rest.find('/').map_or("", |idx| &rest[idx..]);
    let path_lower = path.to_ascii_lowercase();
    if path.split('/').any(|seg| seg == "..")
        || path_lower
            .split('/')
            .any(|seg| seg.replace("%2e", ".") == "..")
        || ["%2f", "%5c"].iter().any(|tok| path_lower.contains(tok))
    {
        return Err("relay URL path must not contain traversal segments".to_owned());
    }
    Ok(validated.canonical_url)
}

fn validate_delta_preview_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.is_empty()
        || url.len() > 2048
        || url.contains('\\')
        || url
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c) || c.is_whitespace())
    {
        return Err("preview URL blocked: invalid characters or length".to_owned());
    }
    let lower = url.to_ascii_lowercase();
    let after_scheme = if let Some(rest) = lower.strip_prefix("https://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("http://") {
        rest
    } else {
        return Err("preview URL blocked: scheme must be http:// or https://".to_owned());
    };
    let path = after_scheme
        .find('/')
        .map_or("", |idx| &after_scheme[idx..]);
    if path.split('/').any(|seg| seg == "..")
        || path.split('/').any(|seg| seg.replace("%2e", ".") == "..")
        || ["%2f", "%5c"].iter().any(|tok| lower.contains(tok))
    {
        return Err("preview URL blocked: path traversal denied".to_owned());
    }
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("preview URL blocked: userinfo denied".to_owned());
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return Err("preview URL blocked: invalid port".to_owned());
            }
            h
        }
        None => authority,
    };
    if host.is_empty()
        || host == "127.0.0.1"
        || host == "0.0.0.0"
        || host == "localhost"
        || host == "169.254.169.254"
        || host.starts_with('[')
    {
        return Err("preview URL blocked: raw loopback or metadata host denied".to_owned());
    }
    let Some(sub) = host.strip_suffix(".localhost") else {
        return Err("preview URL blocked: host must match <branch>-<hash>.localhost".to_owned());
    };
    let valid_label = !sub.is_empty()
        && sub.len() <= 63
        && !sub.starts_with('-')
        && !sub.ends_with('-')
        && sub.contains('-')
        && sub
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_label {
        return Err("preview URL blocked: invalid worktree preview subdomain".to_owned());
    }
    Ok(url.to_owned())
}

fn is_safe_import_dir(dir: &Path) -> bool {
    !dir.as_os_str().is_empty()
        && !dir.components().any(|c| matches!(c, Component::ParentDir))
        && !dir
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
}

fn read_regular_capped(path: &Path) -> Option<String> {
    let buf = srx_sys::read_regular_file_capped(path, MAX_ZED_FILE_BYTES, "zed config").ok()?;
    String::from_utf8(buf).ok()
}

/// One causal provenance operation cached inside [`TuiZedDeltaState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDeltaOp {
    pub op_id: u64,
    pub worktree_id: String,
    pub author_label: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub summary: String,
}

/// Lightweight virtual worktree pointer inside [`TuiZedDeltaState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDeltaWorktree {
    pub id: String,
    pub name: String,
    pub head_op_id: u64,
    pub thread_id: String,
}

/// Anchored review comment cached inside [`TuiZedDeltaState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDeltaComment {
    pub id: u64,
    pub file_path: String,
    pub line_1based: usize,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Passive task definition imported from `.zed/tasks.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiZedTaskRecord {
    pub label: String,
    pub command: String,
    pub args: Vec<String>,
}

/// Headless Zed + Zed Delta state backing `/zed` and `/delta` commands in `srx-tui`.
#[derive(Clone, Debug)]
pub struct TuiZedDeltaState {
    pub settings: ZedSettings,
    pub keymap_bindings: Vec<ZedKeymapBinding>,
    pub debug_configs: Vec<ZedDebugConfig>,
    pub tasks: Vec<TuiZedTaskRecord>,
    pub snippets: ZedSnippetCatalog,
    pub imported_theme: Option<ImportedZedThemeFamily>,
    pub ignored_unsafe_keys: Vec<String>,
    pub workspace_trusted: bool,
    pub show_inline_blame: bool,
    pub active_thread_id: String,
    pub active_worktree_id: String,
    pub last_share_link: Option<String>,
    pub embedded_preview_url: Option<String>,
    next_op_id: u64,
    next_vwt_seq: u64,
    next_comment_id: u64,
    pub ops: VecDeque<TuiDeltaOp>,
    pub worktrees: BTreeMap<String, TuiDeltaWorktree>,
    pub comments: Vec<TuiDeltaComment>,
}

impl Default for TuiZedDeltaState {
    fn default() -> Self {
        let mut worktrees = BTreeMap::new();
        worktrees.insert(
            "vwt-main".to_owned(),
            TuiDeltaWorktree {
                id: "vwt-main".to_owned(),
                name: "main".to_owned(),
                head_op_id: 0,
                thread_id: "thread-main".to_owned(),
            },
        );
        Self {
            settings: ZedSettings::default(),
            keymap_bindings: Vec::new(),
            debug_configs: Vec::new(),
            tasks: Vec::new(),
            snippets: ZedSnippetCatalog::default(),
            imported_theme: None,
            ignored_unsafe_keys: Vec::new(),
            workspace_trusted: false,
            show_inline_blame: false,
            active_thread_id: "thread-main".to_owned(),
            active_worktree_id: "vwt-main".to_owned(),
            last_share_link: None,
            embedded_preview_url: None,
            next_op_id: 1,
            next_vwt_seq: 1,
            next_comment_id: 1,
            ops: VecDeque::new(),
            worktrees,
            comments: Vec::new(),
        }
    }
}

impl TuiZedDeltaState {
    /// Returns a compact header badge string when Zed config or Delta state is active.
    pub fn header_badge(&self) -> String {
        format!(
            "Delta:{} ({})",
            self.active_worktree_id,
            self.settings.layout_style.label()
        )
    }

    fn push_ignored_keys(&mut self, keys: Vec<String>) {
        for key in keys {
            if self.ignored_unsafe_keys.len() >= MAX_TUI_IGNORED_UNSAFE_KEYS {
                break;
            }
            let clean = scrub_text(&key, 128);
            if !clean.is_empty() && !self.ignored_unsafe_keys.contains(&clean) {
                self.ignored_unsafe_keys.push(clean);
            }
        }
    }

    /// Passively imports regular non-symlink `.zed/*.json` files from `dir/.zed/`.
    pub fn import_workspace_dir(&mut self, dir: &Path) -> usize {
        if !is_safe_import_dir(dir) {
            return 0;
        }
        let zed_dir = dir.join(".zed");
        let Ok(meta) = fs::symlink_metadata(&zed_dir) else {
            return 0;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return 0;
        }
        let mut count = 0usize;
        if let Some(raw) = read_regular_capped(&zed_dir.join("settings.json"))
            && let Ok(imported) = import_zed_settings_jsonc(&raw, SettingScope::Workspace)
        {
            self.push_ignored_keys(imported.ignored_unsafe_keys);
            self.settings =
                merge_zed_settings(&self.settings, &imported.settings, self.workspace_trusted);
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("keymap.json"))
            && let Ok(bindings) = import_zed_keymap_jsonc(&raw)
        {
            self.keymap_bindings = bindings;
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("debug.json"))
            && let Ok(dbg) = import_zed_debug_jsonc(&raw)
        {
            self.push_ignored_keys(dbg.ignored_unsafe_keys);
            self.debug_configs = dbg.configs;
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("snippets.json"))
            && let Ok(cat) = import_zed_snippets_jsonc(&raw)
        {
            self.snippets = cat;
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("tasks.json"))
            && let Ok(stripped) = srx_editor::JsoncDocument::strip_comments(&raw)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&stripped)
            && let Some(items) = val.as_array()
        {
            let mut parsed = Vec::new();
            let mut env_flags = Vec::new();
            for item in items.iter().take(128) {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let (Some(label), Some(command)) = (
                    obj.get("label").and_then(serde_json::Value::as_str),
                    obj.get("command").and_then(serde_json::Value::as_str),
                ) else {
                    continue;
                };
                let clean_label = scrub_text(label, 96);
                let clean_cmd = scrub_text(command, 256);
                if obj.contains_key("env") {
                    env_flags.push(format!("task:{clean_label}:env"));
                }
                let args = obj
                    .get("args")
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(|a| scrub_text(a, 128))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                parsed.push(TuiZedTaskRecord {
                    label: clean_label,
                    command: clean_cmd,
                    args,
                });
            }
            self.push_ignored_keys(env_flags);
            self.tasks = parsed;
            count += 1;
        }
        count
    }

    /// Hydrates sanitized Delta provenance, worktrees, and comments from `srxd`.
    pub fn apply_daemon_snapshot(&mut self, snap: &srx_proto::DeltaSnapshotResp) {
        self.active_worktree_id = scrub_text(&snap.active_worktree_id, 64);
        self.worktrees.clear();
        for wt in snap.worktrees.iter().take(MAX_TUI_DELTA_WORKTREES) {
            let clean_id = scrub_text(&wt.id, 64);
            if clean_id.is_empty() {
                continue;
            }
            self.worktrees.insert(
                clean_id.clone(),
                TuiDeltaWorktree {
                    id: clean_id,
                    name: scrub_text(&wt.name, 64),
                    head_op_id: wt.head_op_id,
                    thread_id: scrub_text(&wt.thread_id, 64),
                },
            );
        }
        if self.worktrees.is_empty() {
            self.worktrees.insert(
                "vwt-main".to_owned(),
                TuiDeltaWorktree {
                    id: "vwt-main".to_owned(),
                    name: "main".to_owned(),
                    head_op_id: 0,
                    thread_id: "thread-main".to_owned(),
                },
            );
        }
        if self.active_worktree_id.is_empty()
            || !self.worktrees.contains_key(&self.active_worktree_id)
        {
            self.active_worktree_id = if self.worktrees.contains_key("vwt-main") {
                "vwt-main".to_owned()
            } else {
                self.worktrees
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "vwt-main".to_owned())
            };
        }
        self.ops.clear();
        let mut max_op = 0u64;
        for op in snap.ops.iter().rev().take(MAX_TUI_DELTA_OPS).rev() {
            max_op = max_op.max(op.op_id);
            self.ops.push_back(TuiDeltaOp {
                op_id: op.op_id,
                worktree_id: scrub_text(&op.worktree_id, 64),
                author_label: scrub_text(&op.author_label, 64),
                file_path: scrub_text(&op.file_path, 256),
                line_start: op.line_start,
                line_end: op.line_end,
                summary: scrub_text(&op.summary, 256),
            });
        }
        self.next_op_id = max_op.saturating_add(1);
        self.comments.clear();
        let mut max_c = 0u64;
        for c in snap.comments.iter().take(MAX_TUI_DELTA_COMMENTS) {
            max_c = max_c.max(c.id);
            self.comments.push(TuiDeltaComment {
                id: c.id,
                file_path: scrub_text(&c.file_path, 256),
                line_1based: c.line_1based,
                author: scrub_text(&c.author, 64),
                body: scrub_text(&c.body, 256),
                resolved: c.resolved,
            });
        }
        self.next_comment_id = max_c.saturating_add(1);
    }

    /// Executes a `/zed <subcommand>` action with trust and kiosk enforcement.
    pub fn run_zed_command(&mut self, args: &str, kiosk: bool) -> Result<String, String> {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("status");
        match sub {
            "status" => Ok(format!(
                "[zed] layout={} keymap={} theme={} tab={} relnum={} blame={} trusted={} unsafe_stripped={} wrap={:?} autosave={:?}",
                self.settings.layout_style.label(),
                self.settings.base_keymap.label(),
                self.settings.theme.mode.label(),
                self.settings.tab_size,
                self.settings.relative_line_numbers,
                self.show_inline_blame,
                self.workspace_trusted,
                self.ignored_unsafe_keys.len(),
                self.settings.soft_wrap,
                self.settings.autosave
            )),
            "import" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let dir = parts.next().unwrap_or(".");
                let dir_path = Path::new(dir);
                if !is_safe_import_dir(dir_path) {
                    return Err("invalid import directory path".to_owned());
                }
                let loaded = self.import_workspace_dir(dir_path);
                let safe_dir = scrub_text(dir, 256);
                Ok(format!(
                    "[zed] imported {loaded} config file(s) from {safe_dir}"
                ))
            }
            "layout" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.layout_style = match self.settings.layout_style {
                    ZedLayoutStyle::Classic => ZedLayoutStyle::AgenticDelta,
                    ZedLayoutStyle::AgenticDelta => ZedLayoutStyle::Classic,
                };
                Ok(format!(
                    "[zed] layout={}",
                    self.settings.layout_style.label()
                ))
            }
            "keymap" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.base_keymap = match self.settings.base_keymap {
                    ZedBaseKeymap::VSCode => ZedBaseKeymap::JetBrains,
                    ZedBaseKeymap::JetBrains => ZedBaseKeymap::SublimeText,
                    ZedBaseKeymap::SublimeText => ZedBaseKeymap::Atom,
                    ZedBaseKeymap::Atom => ZedBaseKeymap::Emacs,
                    ZedBaseKeymap::Emacs => ZedBaseKeymap::TextMate,
                    ZedBaseKeymap::TextMate => ZedBaseKeymap::None,
                    ZedBaseKeymap::None => ZedBaseKeymap::VSCode,
                };
                Ok(format!(
                    "[zed] keymap={}",
                    self.settings.base_keymap.label()
                ))
            }
            "theme-mode" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.theme.mode = match self.settings.theme.mode {
                    ZedThemeMode::System => ZedThemeMode::Dark,
                    ZedThemeMode::Dark => ZedThemeMode::Light,
                    ZedThemeMode::Light => ZedThemeMode::System,
                };
                Ok(format!(
                    "[zed] theme-mode={}",
                    self.settings.theme.mode.label()
                ))
            }
            "wrap" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.soft_wrap = match self.settings.soft_wrap {
                    ZedSoftWrap::None => ZedSoftWrap::EditorWidth,
                    ZedSoftWrap::EditorWidth => ZedSoftWrap::PreferredLineLength,
                    ZedSoftWrap::PreferredLineLength => ZedSoftWrap::Bounded,
                    ZedSoftWrap::Bounded => ZedSoftWrap::None,
                };
                Ok(format!("[zed] wrap={:?}", self.settings.soft_wrap))
            }
            "autosave" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.autosave = match self.settings.autosave {
                    ZedAutosave::Off => ZedAutosave::OnFocusChange,
                    ZedAutosave::OnFocusChange => ZedAutosave::OnWindowChange,
                    ZedAutosave::OnWindowChange => ZedAutosave::AfterDelayMs(1_000),
                    ZedAutosave::AfterDelayMs(_) => ZedAutosave::Off,
                };
                Ok(format!("[zed] autosave={:?}", self.settings.autosave))
            }
            "format-on-save" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.format_on_save = match self.settings.format_on_save {
                    ZedFormatOnSave::On => ZedFormatOnSave::LanguageServer,
                    ZedFormatOnSave::LanguageServer => ZedFormatOnSave::Prettier,
                    ZedFormatOnSave::Prettier => ZedFormatOnSave::Off,
                    ZedFormatOnSave::Off => ZedFormatOnSave::On,
                };
                Ok(format!(
                    "[zed] format-on-save={:?}",
                    self.settings.format_on_save
                ))
            }
            "whitespaces" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.show_whitespaces = match self.settings.show_whitespaces {
                    ZedShowWhitespaces::Selection => ZedShowWhitespaces::Trailing,
                    ZedShowWhitespaces::Trailing => ZedShowWhitespaces::Boundary,
                    ZedShowWhitespaces::Boundary => ZedShowWhitespaces::All,
                    ZedShowWhitespaces::All => ZedShowWhitespaces::None,
                    ZedShowWhitespaces::None => ZedShowWhitespaces::Selection,
                };
                Ok(format!(
                    "[zed] whitespaces={:?}",
                    self.settings.show_whitespaces
                ))
            }
            "tab-size" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let size: usize = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (1..=16).contains(n))
                    .ok_or_else(|| "usage: /zed tab-size <1..=16>".to_owned())?;
                self.settings.tab_size = size;
                Ok(format!("[zed] tab_size={size}"))
            }
            "font-size" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let pt: u16 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (8..=36).contains(n))
                    .ok_or_else(|| "usage: /zed font-size <8..=36>".to_owned())?;
                self.settings.buffer_font_size = pt;
                Ok(format!("[zed] buffer_font_size={pt}"))
            }
            "cursor" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.cursor_shape = match self.settings.cursor_shape {
                    ZedCursorShape::Bar => ZedCursorShape::Block,
                    ZedCursorShape::Block => ZedCursorShape::Underline,
                    ZedCursorShape::Underline => ZedCursorShape::Hollow,
                    ZedCursorShape::Hollow => ZedCursorShape::Bar,
                };
                Ok(format!("[zed] cursor={:?}", self.settings.cursor_shape))
            }
            "line-height" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.buffer_line_height = match self.settings.buffer_line_height {
                    ZedLineHeight::Comfortable => ZedLineHeight::Standard,
                    ZedLineHeight::Standard => ZedLineHeight::CustomHundredths(180),
                    ZedLineHeight::CustomHundredths(_) => ZedLineHeight::Comfortable,
                };
                Ok(format!(
                    "[zed] line_height={:?}",
                    self.settings.buffer_line_height
                ))
            }
            "hard-tabs" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.hard_tabs = !self.settings.hard_tabs;
                Ok(format!("[zed] hard_tabs={}", self.settings.hard_tabs))
            }
            "git-gutter" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.git_gutter = !self.settings.git_gutter;
                Ok(format!("[zed] git_gutter={}", self.settings.git_gutter))
            }
            "indent-guides" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.indent_guides_enabled = !self.settings.indent_guides_enabled;
                Ok(format!(
                    "[zed] indent_guides={}",
                    self.settings.indent_guides_enabled
                ))
            }
            "inlay-hints" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.inlay_hints_enabled = !self.settings.inlay_hints_enabled;
                Ok(format!(
                    "[zed] inlay_hints={}",
                    self.settings.inlay_hints_enabled
                ))
            }
            "relnum" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.relative_line_numbers = !self.settings.relative_line_numbers;
                Ok(format!(
                    "[zed] relative_line_numbers={}",
                    self.settings.relative_line_numbers
                ))
            }
            "blame" => {
                self.show_inline_blame = !self.show_inline_blame;
                Ok(format!("[zed] inline_blame={}", self.show_inline_blame))
            }
            "trust" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.workspace_trusted = true;
                Ok("[zed] workspace marked trusted".to_owned())
            }
            "revoke-trust" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.workspace_trusted = false;
                Ok("[zed] workspace trust revoked".to_owned())
            }
            "snippets" => {
                let query = parts.next();
                match query {
                    None => {
                        if self.snippets.entries().is_empty() {
                            return Ok("[zed] snippets: none".to_owned());
                        }
                        let list = self
                            .snippets
                            .entries()
                            .iter()
                            .take(8)
                            .map(|e| {
                                let pfx = e
                                    .prefixes
                                    .first()
                                    .map(|s| scrub_text(s, 24))
                                    .unwrap_or_default();
                                let name = scrub_text(&e.name, 48);
                                if pfx.is_empty() {
                                    name
                                } else {
                                    format!("{pfx} ({name})")
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        Ok(format!("[zed] snippets: {list}"))
                    }
                    Some(raw_q) => {
                        let q = raw_q.trim();
                        let entry = self
                            .snippets
                            .find_by_prefix(q)
                            .or_else(|| {
                                self.snippets
                                    .entries()
                                    .iter()
                                    .find(|e| e.name.eq_ignore_ascii_case(q))
                            })
                            .ok_or_else(|| format!("unknown snippet: {}", scrub_text(q, 64)))?;
                        let expanded = srx_editor::parse_and_expand_snippet(&entry.body);
                        Ok(format!(
                            "[zed] snippet {}: {}",
                            scrub_text(&entry.name, 64),
                            scrub_text(&expanded.text, 256)
                        ))
                    }
                }
            }
            "tasks" => {
                if self.tasks.is_empty() {
                    return Ok("[zed] tasks: none".to_owned());
                }
                let list = self
                    .tasks
                    .iter()
                    .take(8)
                    .map(|t| format!("{} ({})", t.label, t.command))
                    .collect::<Vec<_>>()
                    .join(", ");
                Ok(format!("[zed] tasks: {list}"))
            }
            "debugs" => {
                if self.debug_configs.is_empty() {
                    return Ok("[zed] debug configs: none".to_owned());
                }
                let list = self
                    .debug_configs
                    .iter()
                    .take(8)
                    .map(|d| {
                        format!(
                            "{} [{}]",
                            scrub_text(&d.label, 64),
                            scrub_text(&d.adapter, 32)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                Ok(format!("[zed] debug configs: {list}"))
            }
            "task" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                if !self.workspace_trusted {
                    return Err("untrusted workspace: run /zed trust first".to_owned());
                }
                let query = parts.collect::<Vec<_>>().join(" ");
                if !query.is_empty() {
                    let matched = self
                        .tasks
                        .iter()
                        .find(|t| t.label.eq_ignore_ascii_case(&query))
                        .ok_or_else(|| format!("unknown task: {}", scrub_text(&query, 64)))?;
                    Ok(format!(
                        "[zed] task authorized: {} -> {}",
                        matched.label, matched.command
                    ))
                } else if let Some(first) = self.tasks.first() {
                    Ok(format!(
                        "[zed] task authorized: {} -> {}",
                        first.label, first.command
                    ))
                } else {
                    Ok("[zed] task dispatch authorized for trusted workspace".to_owned())
                }
            }
            "debug" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                if !self.workspace_trusted {
                    return Err("untrusted workspace: run /zed trust first".to_owned());
                }
                let query = parts.collect::<Vec<_>>().join(" ");
                if !query.is_empty() {
                    let matched = self
                        .debug_configs
                        .iter()
                        .find(|c| c.label.eq_ignore_ascii_case(&query))
                        .ok_or_else(|| {
                            format!("unknown debug config: {}", scrub_text(&query, 64))
                        })?;
                    Ok(format!(
                        "[zed] debug ready: {} [{}]",
                        scrub_text(&matched.label, 64),
                        scrub_text(&matched.adapter, 32)
                    ))
                } else {
                    Ok(format!(
                        "[zed] debug ready ({} imported config(s))",
                        self.debug_configs.len()
                    ))
                }
            }
            other => Err(format!(
                "unknown /zed subcommand: {}",
                scrub_text(other, 64)
            )),
        }
    }

    /// Executes a `/delta <subcommand>` action with immutable rewind and cloud-refusal guards.
    pub fn run_delta_command(&mut self, args: &str, kiosk: bool) -> Result<String, String> {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("status");
        match sub {
            "status" => Ok(format!(
                "[delta] worktree={} ops={} worktrees={} comments={}",
                self.active_worktree_id,
                self.ops.len(),
                self.worktrees.len(),
                self.comments.len()
            )),
            "ops" => {
                if self.ops.is_empty() {
                    return Ok("[delta] no recorded causal ops yet".to_owned());
                }
                let lines = self
                    .ops
                    .iter()
                    .rev()
                    .take(5)
                    .map(|o| {
                        format!(
                            "#{} {} {}:{}..{} {}",
                            o.op_id,
                            o.author_label,
                            o.file_path,
                            o.line_start,
                            o.line_end,
                            o.summary
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                Ok(format!("[delta] {lines}"))
            }
            "fork" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let name = scrub_text(parts.next().unwrap_or("branch"), 64);
                if name.is_empty() || self.worktrees.len() >= MAX_TUI_DELTA_WORKTREES {
                    return Err("cannot fork virtual worktree".to_owned());
                }
                let base = self
                    .worktrees
                    .get(&self.active_worktree_id)
                    .map_or(0, |w| w.head_op_id);
                self.next_vwt_seq = self.next_vwt_seq.saturating_add(1);
                let id = format!("vwt-{}", self.next_vwt_seq);
                self.worktrees.insert(
                    id.clone(),
                    TuiDeltaWorktree {
                        id: id.clone(),
                        name: name.clone(),
                        head_op_id: base,
                        thread_id: self.active_thread_id.clone(),
                    },
                );
                self.active_worktree_id = id.clone();
                Ok(format!(
                    "[delta] forked virtual worktree {id} ({name}) at op {base}"
                ))
            }
            "switch" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let target = parts.next().unwrap_or("");
                if !self.worktrees.contains_key(target) {
                    return Err(format!(
                        "unknown virtual worktree: {}",
                        scrub_text(target, 64)
                    ));
                }
                self.active_worktree_id = target.to_owned();
                Ok(format!("[delta] switched to {target}"))
            }
            "rewind" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let op_id: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "usage: /delta rewind <op_id>".to_owned())?;
                if op_id != 0 && !self.ops.iter().any(|o| o.op_id == op_id) {
                    return Err(format!("unknown op_id: {op_id}"));
                }
                if let Some(wt) = self.worktrees.get_mut(&self.active_worktree_id) {
                    wt.head_op_id = op_id;
                }
                Ok(format!(
                    "[delta] rewound {} to op {op_id} ({} immutable ops preserved)",
                    self.active_worktree_id,
                    self.ops.len()
                ))
            }
            "blame" => {
                let target = parts.next().unwrap_or("");
                let Some((file, line_s)) = target.rsplit_once(':') else {
                    return Err("usage: /delta blame <file>:<line>".to_owned());
                };
                validate_tui_rel_path(file)?;
                let line: usize = line_s
                    .parse()
                    .map_err(|_| "invalid blame line number".to_owned())?;
                if let Some(op) =
                    self.ops.iter().rev().find(|o| {
                        o.file_path == file && (o.line_start..=o.line_end).contains(&line)
                    })
                {
                    Ok(format!(
                        "[delta] blame {file}:{line} -> {} (op #{}): {}",
                        op.author_label, op.op_id, op.summary
                    ))
                } else {
                    Ok(format!("[delta] no provenance at {file}:{line}"))
                }
            }
            "comment" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let target = parts.next().unwrap_or("");
                let Some((file, line_s)) = target.rsplit_once(':') else {
                    return Err("usage: /delta comment <file>:<line> <text>".to_owned());
                };
                validate_tui_rel_path(file)?;
                let line: usize = line_s
                    .parse()
                    .map_err(|_| "invalid comment line number".to_owned())?;
                let body = scrub_text(&parts.collect::<Vec<_>>().join(" "), 256);
                if line == 0 || body.is_empty() || self.comments.len() >= MAX_TUI_DELTA_COMMENTS {
                    return Err("invalid review comment".to_owned());
                }
                let id = self.next_comment_id;
                self.next_comment_id = self.next_comment_id.saturating_add(1);
                self.comments.push(TuiDeltaComment {
                    id,
                    file_path: file.to_owned(),
                    line_1based: line,
                    author: "tui".to_owned(),
                    body,
                    resolved: false,
                });
                Ok(format!("[delta] added comment #{id} at {file}:{line}"))
            }
            "resolve" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let id: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "usage: /delta resolve <id>".to_owned())?;
                let Some(c) = self.comments.iter_mut().find(|c| c.id == id) else {
                    return Err(format!("comment not found: {id}"));
                };
                c.resolved = true;
                Ok(format!("[delta] resolved comment #{id}"))
            }
            "reopen" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let id: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "usage: /delta reopen <id>".to_owned())?;
                let Some(c) = self.comments.iter_mut().find(|c| c.id == id) else {
                    return Err(format!("comment not found: {id}"));
                };
                c.resolved = false;
                Ok(format!("[delta] reopened comment #{id}"))
            }
            "delete" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let target = parts.next().unwrap_or("");
                if target.is_empty() {
                    return Err("usage: /delta delete <worktree_id>".to_owned());
                }
                if target == "vwt-main" {
                    return Err("cannot delete primary virtual worktree (vwt-main)".to_owned());
                }
                if !self.worktrees.contains_key(target) {
                    return Err(format!(
                        "unknown virtual worktree: {}",
                        scrub_text(target, 64)
                    ));
                }
                self.worktrees.remove(target);
                if self.active_worktree_id == target {
                    self.active_worktree_id = "vwt-main".to_owned();
                    if let Some(main_wt) = self.worktrees.get("vwt-main") {
                        self.active_thread_id = main_wt.thread_id.clone();
                    }
                }
                Ok(format!(
                    "[delta] deleted virtual worktree {target} (active: {})",
                    self.active_worktree_id
                ))
            }
            "worktrees" => {
                let list = self
                    .worktrees
                    .values()
                    .take(12)
                    .map(|w| {
                        let marker = if w.id == self.active_worktree_id {
                            "*"
                        } else {
                            ""
                        };
                        format!(
                            "{marker}{} ({}, head=#{})",
                            w.id,
                            scrub_text(&w.name, 48),
                            w.head_op_id
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                Ok(format!("[delta] worktrees: {list}"))
            }
            "comments" => {
                let include_resolved = matches!(parts.next(), Some("all"));
                let rows = self
                    .comments
                    .iter()
                    .filter(|c| include_resolved || !c.resolved)
                    .take(8)
                    .map(|c| {
                        format!(
                            "#{} [{}] {}:{} {}",
                            c.id,
                            if c.resolved { "resolved" } else { "open" },
                            c.file_path,
                            c.line_1based,
                            scrub_text(&c.body, 80)
                        )
                    })
                    .collect::<Vec<_>>();
                if rows.is_empty() {
                    Ok("[delta] no matching comments".to_owned())
                } else {
                    Ok(format!("[delta] comments: {}", rows.join(" | ")))
                }
            }
            "share" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let thread_id = parts.next().unwrap_or(&self.active_thread_id);
                validate_clean_id(thread_id, "thread_id")?;
                let relay_url = parts
                    .next()
                    .ok_or_else(|| "usage: /delta share <thread_id> <relay_url>".to_owned())?;
                let clean_relay = validate_self_hosted_relay_url(relay_url)?;
                let link = format!("srx://thread/{thread_id}?relay={clean_relay}");
                self.last_share_link = Some(link.clone());
                Ok(format!("[delta] share {link}"))
            }
            "preview" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let raw = parts
                    .next()
                    .ok_or_else(|| "usage: /delta preview <url|off>".to_owned())?;
                if raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("close") {
                    self.embedded_preview_url = None;
                    return Ok("[delta] preview closed".to_owned());
                }
                let url = validate_delta_preview_url(raw)?;
                self.embedded_preview_url = Some(url.clone());
                Ok(format!("[delta] preview {url}"))
            }
            other => Err(format!(
                "unknown /delta subcommand: {}",
                scrub_text(other, 64)
            )),
        }
    }
}

/// Validated `/collab` slash command action dispatched to `srxd` (`0x00D0..=0x00D4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TuiCollabAction {
    Join {
        thread_id: String,
        relay_url: Option<String>,
    },
    Leave {
        room_id: String,
    },
    Follow {
        target_node_id: Option<[u8; 32]>,
    },
    Voice {
        room_id: String,
        muted: bool,
        deafened: bool,
    },
    Cursors {
        room_id: String,
    },
}

fn parse_hex_node_id(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("node_id must be 64 hexadecimal characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (idx, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex node_id".to_owned())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex node_id".to_owned())?;
    }
    Ok(out)
}

/// Parses and validates a `/collab` command against TV kiosk and relay SSRF policies.
pub fn parse_tui_collab_command(arg: &str, kiosk: bool) -> Result<TuiCollabAction, String> {
    let mut parts = arg.split_whitespace();
    let sub = parts
        .next()
        .ok_or_else(|| "usage: /collab <join|leave|follow|voice|cursors> ...".to_owned())?;
    match sub {
        "join" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let thread_id = parts
                .next()
                .ok_or_else(|| "usage: /collab join <thread_id> [relay_url]".to_owned())?;
            validate_clean_id(thread_id, "thread_id")?;
            let relay_url = match parts.next() {
                Some(raw) => Some(validate_self_hosted_relay_url(raw)?),
                None => None,
            };
            Ok(TuiCollabAction::Join {
                thread_id: thread_id.to_owned(),
                relay_url,
            })
        }
        "leave" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let room_id = parts
                .next()
                .ok_or_else(|| "usage: /collab leave <room_id>".to_owned())?;
            validate_clean_id(room_id, "room_id")?;
            Ok(TuiCollabAction::Leave {
                room_id: room_id.to_owned(),
            })
        }
        "follow" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let target = parts
                .next()
                .ok_or_else(|| "usage: /collab follow <node_id_hex|off>".to_owned())?;
            let target_node_id =
                if target.eq_ignore_ascii_case("off") || target.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(parse_hex_node_id(target)?)
                };
            Ok(TuiCollabAction::Follow { target_node_id })
        }
        "voice" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let room_id = parts.next().ok_or_else(|| {
                "usage: /collab voice <room_id> <mute|unmute|deafen|undeafen>".to_owned()
            })?;
            validate_clean_id(room_id, "room_id")?;
            let mode = parts.next().ok_or_else(|| {
                "usage: /collab voice <room_id> <mute|unmute|deafen|undeafen>".to_owned()
            })?;
            let (muted, deafened) = match mode {
                "mute" => (true, false),
                "unmute" | "undeafen" => (false, false),
                "deafen" => (true, true),
                other => {
                    return Err(format!(
                        "unknown voice mode '{}'; expected mute|unmute|deafen|undeafen",
                        scrub_text(other, 32)
                    ));
                }
            };
            Ok(TuiCollabAction::Voice {
                room_id: room_id.to_owned(),
                muted,
                deafened,
            })
        }
        "cursors" => {
            let room_id = match parts.next() {
                Some(raw) if !raw.is_empty() => {
                    validate_clean_id(raw, "room_id")?;
                    raw.to_owned()
                }
                _ => String::new(),
            };
            Ok(TuiCollabAction::Cursors { room_id })
        }
        other => Err(format!(
            "unknown /collab subcommand: {}",
            scrub_text(other, 64)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_text_strips_ansi_bodies_and_unicode_tags_before_redaction() {
        let csi_secret = format!("ghp_\x1b[31m{}", "1234567890abcdefghijklmnop");
        assert!(!scrub_text(&csi_secret, 256).contains("ghp_"));

        let osc_secret = format!("ghp_\x1b]0;title\x07{}", "1234567890abcdefghijklmnop");
        assert!(!scrub_text(&osc_secret, 256).contains("ghp_"));

        let dcs_secret = format!("ghp_\x1bP1$q\x1b\\{}", "1234567890abcdefghijklmnop");
        assert!(!scrub_text(&dcs_secret, 256).contains("ghp_"));

        let apc_secret = format!("ghp_\x1b_apc\u{009C}{}", "1234567890abcdefghijklmnop");
        assert!(!scrub_text(&apc_secret, 256).contains("ghp_"));

        let tag_secret = format!("ghp_\u{E0061}\u{3164}{}", "1234567890abcdefghijklmnop");
        assert!(!scrub_text(&tag_secret, 256).contains("ghp_"));
    }

    #[test]
    fn validate_self_hosted_relay_url_blocks_unspecified_ips_and_traversal() {
        assert_eq!(
            validate_self_hosted_relay_url("https://relay.example.com/v1"),
            Ok("https://relay.example.com/v1".to_owned())
        );
        for bad in [
            "https://0.0.0.0/ws",
            "https://[::]/ws",
            "https://relay.example.com/a/../admin",
            "https://relay.example.com/%2e%2e/admin",
            "https://relay.example.com/%2fadmin",
        ] {
            assert!(
                validate_self_hosted_relay_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn tui_zed_phase36_snippets_revoke_trust_worktrees_and_comments() {
        let mut st = TuiZedDeltaState::default();
        // Snippets: empty -> populated -> expand by prefix -> unknown error -> kiosk safe.
        assert_eq!(
            st.run_zed_command("snippets", true),
            Ok("[zed] snippets: none".to_owned())
        );
        st.snippets.add(srx_kit::ZedSnippetEntry {
            name: "Trace Info".to_owned(),
            prefixes: vec!["log".to_owned()],
            body: "tracing::info!(\"${1:msg}\");".to_owned(),
            description: None,
        });
        assert!(
            st.run_zed_command("snippets", true)
                .unwrap_or_default()
                .contains("log (Trace Info)")
        );
        assert!(
            st.run_zed_command("snippets log", true)
                .unwrap_or_default()
                .contains("tracing::info!(\"msg\");")
        );
        assert!(st.run_zed_command("snippets missing", false).is_err());

        // Trust grant -> task allowed -> revoke-trust -> task blocked; kiosk rejects revoke.
        assert!(st.run_zed_command("trust", false).is_ok());
        assert!(st.run_zed_command("task", false).is_ok());
        assert!(st.run_zed_command("revoke-trust", true).is_err());
        assert!(st.run_zed_command("revoke-trust", false).is_ok());
        assert!(st.run_zed_command("task", false).is_err());

        // Worktrees list marks active worktree with `*` and works in kiosk.
        assert!(st.run_delta_command("fork exp", false).is_ok());
        let wts = st.run_delta_command("worktrees", true).unwrap_or_default();
        assert!(wts.contains("*vwt-"), "expected active marker: {wts}");
        assert!(st.run_delta_command("switch vwt-main", false).is_ok());
        let wts2 = st.run_delta_command("worktrees", true).unwrap_or_default();
        assert!(wts2.contains("*vwt-main"), "expected main active: {wts2}");

        // Comments default to open only; `all` includes resolved; kiosk safe.
        assert!(
            st.run_delta_command("comment src/lib.rs:3 check", false)
                .is_ok()
        );
        assert!(
            st.run_delta_command("comment src/lib.rs:5 fixed", false)
                .is_ok()
        );
        assert!(st.run_delta_command("resolve 2", false).is_ok());
        let open = st.run_delta_command("comments", true).unwrap_or_default();
        assert!(
            open.contains("check") && !open.contains("fixed"),
            "got: {open}"
        );
        let all = st
            .run_delta_command("comments all", true)
            .unwrap_or_default();
        assert!(all.contains("check") && all.contains("fixed"), "got: {all}");
    }

    #[test]
    fn tui_zed_phase39_delta_delete_worktree_and_reopen_comment() {
        let mut st = TuiZedDeltaState::default();

        // Worktree delete refuses vwt-main and missing ids, resets active to vwt-main, rejects kiosk.
        assert!(st.run_delta_command("fork exp", false).is_ok());
        let forked_id = st.active_worktree_id.clone();
        assert_ne!(forked_id, "vwt-main");
        assert!(st.run_delta_command("delete vwt-main", false).is_err());
        assert!(st.run_delta_command("delete vwt-missing", false).is_err());
        assert!(
            st.run_delta_command(&format!("delete {forked_id}"), true)
                .is_err()
        );
        let deleted = st
            .run_delta_command(&format!("delete {forked_id}"), false)
            .unwrap_or_default();
        assert!(deleted.contains(&forked_id), "got: {deleted}");
        assert_eq!(st.active_worktree_id, "vwt-main");

        // Comment resolve hides from open list; reopen restores it; unknown id and kiosk fail.
        assert!(
            st.run_delta_command("comment src/lib.rs:9 revisit", false)
                .is_ok()
        );
        assert!(st.run_delta_command("resolve 1", false).is_ok());
        assert!(
            !st.run_delta_command("comments", false)
                .unwrap_or_default()
                .contains("revisit")
        );
        assert!(st.run_delta_command("reopen 999", false).is_err());
        assert!(st.run_delta_command("reopen 1", true).is_err());
        assert!(st.run_delta_command("reopen 1", false).is_ok());
        assert!(
            st.run_delta_command("comments", false)
                .unwrap_or_default()
                .contains("revisit")
        );
    }

    #[test]
    fn tui_zed_phase41_tasks_and_debug_passive_import_and_lookup() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-tui-zed-p41-{}", std::process::id()));
        let zed_dir = dir.join(".zed");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&zed_dir).map_err(|e| e.to_string())?;
        fs::write(
            zed_dir.join("tasks.json"),
            "// JSONC comment\n[{\"label\":\"Run Tests\",\"command\":\"cargo\",\"args\":[\"test\"],\"env\":{\"RUST_LOG\":\"info\"}}]\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            zed_dir.join("debug.json"),
            r#"[{"label":"Debug App","adapter":"CodeLLDB","request":"launch","program":"target/debug/app"}]"#,
        )
        .map_err(|e| e.to_string())?;

        let mut st = TuiZedDeltaState::default();
        assert_eq!(st.import_workspace_dir(&dir), 2);
        assert!(
            st.ignored_unsafe_keys
                .iter()
                .any(|k| k == "task:Run Tests:env")
        );

        // Listing works even in read-only TV kiosk mode.
        assert!(
            st.run_zed_command("tasks", true)?
                .contains("Run Tests (cargo)")
        );
        assert!(
            st.run_zed_command("debugs", true)?
                .contains("Debug App [CodeLLDB]")
        );

        // Named dispatch requires trust and rejects kiosk or unknown labels.
        assert!(st.run_zed_command("task Run Tests", false).is_err());
        assert!(st.run_zed_command("debug Debug App", false).is_err());
        assert!(st.run_zed_command("trust", false).is_ok());
        assert!(st.run_zed_command("task Run Tests", true).is_err());
        assert!(st.run_zed_command("debug Debug App", true).is_err());
        assert!(
            st.run_zed_command("task Run Tests", false)?
                .contains("Run Tests -> cargo")
        );
        assert!(
            st.run_zed_command("debug Debug App", false)?
                .contains("Debug App [CodeLLDB]")
        );
        assert!(st.run_zed_command("task Missing", false).is_err());
        assert!(st.run_zed_command("debug Missing", false).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn tui_zed_phase42_settings_cycles_and_tab_size() -> Result<(), String> {
        let mut st = TuiZedDeltaState::default();

        assert!(
            st.run_zed_command("wrap", false)?
                .contains("wrap=EditorWidth")
        );
        assert!(
            st.run_zed_command("autosave", false)?
                .contains("autosave=OnFocusChange")
        );
        assert!(
            st.run_zed_command("format-on-save", false)?
                .contains("format-on-save=LanguageServer")
        );
        assert!(
            st.run_zed_command("whitespaces", false)?
                .contains("whitespaces=Trailing")
        );
        assert_eq!(st.run_zed_command("tab-size 2", false)?, "[zed] tab_size=2");
        assert_eq!(st.settings.tab_size, 2);

        let status = st.run_zed_command("status", true)?;
        assert!(status.contains("wrap=EditorWidth"));
        assert!(status.contains("autosave=OnFocusChange"));

        for bad in ["tab-size 0", "tab-size 17", "tab-size abc"] {
            assert!(
                st.run_zed_command(bad, false).is_err(),
                "expected err: {bad}"
            );
        }
        for cmd in [
            "wrap",
            "autosave",
            "format-on-save",
            "whitespaces",
            "tab-size 4",
        ] {
            assert!(
                st.run_zed_command(cmd, true).is_err(),
                "expected kiosk err: {cmd}"
            );
        }
        Ok(())
    }

    #[test]
    fn tui_zed_phase43_remaining_editor_settings() -> Result<(), String> {
        let mut st = TuiZedDeltaState::default();

        assert!(
            st.run_zed_command("cursor", false)?
                .contains("cursor=Block")
        );
        assert!(
            st.run_zed_command("line-height", false)?
                .contains("line_height=Standard")
        );
        let ht0 = st.settings.hard_tabs;
        assert!(st.run_zed_command("hard-tabs", false).is_ok());
        assert_eq!(st.settings.hard_tabs, !ht0);

        let gg0 = st.settings.git_gutter;
        assert!(st.run_zed_command("git-gutter", false).is_ok());
        assert_eq!(st.settings.git_gutter, !gg0);

        let ig0 = st.settings.indent_guides_enabled;
        assert!(st.run_zed_command("indent-guides", false).is_ok());
        assert_eq!(st.settings.indent_guides_enabled, !ig0);

        let ih0 = st.settings.inlay_hints_enabled;
        assert!(st.run_zed_command("inlay-hints", false).is_ok());
        assert_eq!(st.settings.inlay_hints_enabled, !ih0);

        for cmd in [
            "cursor",
            "line-height",
            "hard-tabs",
            "git-gutter",
            "indent-guides",
            "inlay-hints",
        ] {
            assert!(
                st.run_zed_command(cmd, true).is_err(),
                "expected kiosk refusal for {cmd}"
            );
        }
        Ok(())
    }

    #[test]
    fn tui_zed_phase45_font_size_and_delta_preview() -> Result<(), String> {
        let mut st = TuiZedDeltaState::default();

        assert_eq!(
            st.run_zed_command("font-size 16", false)?,
            "[zed] buffer_font_size=16"
        );
        assert_eq!(st.settings.buffer_font_size, 16);
        for bad in ["font-size", "font-size 7", "font-size 37", "font-size abc"] {
            assert!(
                st.run_zed_command(bad, false).is_err(),
                "expected err: {bad}"
            );
        }
        assert!(st.run_zed_command("font-size 16", true).is_err());

        let ok_url = "http://feat-a1b2c3.localhost:3000";
        assert_eq!(
            st.run_delta_command(&format!("preview {ok_url}"), false)?,
            format!("[delta] preview {ok_url}")
        );
        assert_eq!(st.embedded_preview_url.as_deref(), Some(ok_url));
        assert_eq!(
            st.run_delta_command("preview off", false)?,
            "[delta] preview closed"
        );
        assert_eq!(st.embedded_preview_url, None);

        for bad in [
            "preview",
            "preview http://127.0.0.1:3000",
            "preview https://example.com",
            "preview javascript:alert(1)",
            "preview http://169.254.169.254/latest",
            "preview http://feat-a1b2c3.localhost:3000/../etc",
        ] {
            assert!(
                st.run_delta_command(bad, false).is_err(),
                "expected err: {bad}"
            );
        }
        assert!(
            st.run_delta_command(&format!("preview {ok_url}"), true)
                .is_err()
        );
        Ok(())
    }
}
