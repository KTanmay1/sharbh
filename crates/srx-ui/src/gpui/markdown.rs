//! Incremental thread Markdown renderer using `pulldown-cmark` and `gpui::list`.
//!
//! Sealed assistant turns live in an immutable prefix (`sealed_blocks`); streaming deltas re-parse
//! only `streaming_tail_raw`. Zero `uniform_list` and zero parallel `HeightIndex`.

use crate::security::{Osc8LinkGuard, strip_bidi_controls};
use crate::syntax::{SyntaxRole, tokenize_line};
use gpui::{
    AnyElement, Context, IntoElement, ListAlignment, ListState, ParentElement, Render,
    SharedString, Styled, Window, div, list, px,
};
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use std::ops::Range;

/// Overdraw margin supplied to [`ListState::new`] for variable-height thread blocks.
const TIMELINE_LIST_OVERDRAW_PX: f32 = 200.0;

/// Maps a Markdown fenced code block info string to a synthetic filename recognized by
/// [`crate::syntax::tokenize_line`].
#[must_use]
pub fn fence_lang_to_synthetic_path(lang: &str) -> &'static str {
    let token = lang
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match token.as_str() {
        "rs" | "rust" => "snippet.rs",
        "sn" | "shulni" => "snippet.sn",
        "toml" => "snippet.toml",
        "yaml" | "yml" => "snippet.yaml",
        "json" => "snippet.json",
        "jsonl" => "snippet.jsonl",
        "md" | "markdown" => "snippet.md",
        "cedar" => "snippet.cedar",
        "sh" | "bash" | "zsh" | "shell" => "snippet.sh",
        "ts" | "typescript" => "snippet.ts",
        "tsx" => "snippet.tsx",
        "js" | "javascript" => "snippet.js",
        "jsx" => "snippet.jsx",
        "py" | "python" => "snippet.py",
        "swift" => "snippet.swift",
        "kt" | "kotlin" => "snippet.kt",
        "go" | "golang" => "snippet.go",
        _ => "snippet.txt",
    }
}

/// One syntax-highlighted line inside a fenced code block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightedCodeLine {
    pub text: String,
    pub spans: Vec<(Range<usize>, SyntaxRole)>,
}

/// Lifecycle state of a tool-call row.
///
/// A row starts `Running`, becomes `Ok` or `Failed` on completion, and becomes `Stopped` when a
/// cancelled or failed turn closes it before it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolRowStatus {
    Running,
    Ok,
    Failed,
    Stopped,
}

/// Returns the short static status word for a tool row. Static text keeps reduced-motion and
/// `Dormant0Hz` safe, since nothing animates.
#[must_use]
pub fn tool_status_label(status: ToolRowStatus) -> &'static str {
    match status {
        ToolRowStatus::Running => "running",
        ToolRowStatus::Ok => "done",
        ToolRowStatus::Failed => "failed",
        ToolRowStatus::Stopped => "stopped",
    }
}

/// Variable-height block item stored in [`IncrementalMarkdownDoc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkdownBlock {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph {
        text: String,
        links: Vec<String>,
    },
    CodeFence {
        lang: String,
        synthetic_path: &'static str,
        lines: Vec<HighlightedCodeLine>,
    },
    ListItem {
        depth: u8,
        ordered: bool,
        text: String,
    },
    BlockQuote {
        text: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    ThinkingRow {
        id: u64,
        summary: String,
        body: String,
        expanded: bool,
    },
    ToolRow {
        id: u64,
        turn_id: String,
        call_id: String,
        title: String,
        output: String,
        cas_digest: Option<String>,
        total_bytes: u64,
        expanded: bool,
        status: ToolRowStatus,
    },
}

/// Incremental document holding an immutable sealed prefix plus one mutable streaming tail.
#[derive(Debug, Clone)]
pub struct IncrementalMarkdownDoc {
    sealed_blocks: Vec<MarkdownBlock>,
    streaming_tail_raw: String,
    streaming_tail_blocks: Vec<MarkdownBlock>,
    worktree_root: String,
    next_row_id: u64,
}

impl IncrementalMarkdownDoc {
    /// Creates an empty incremental document scoped to `worktree_root` for link validation.
    #[must_use]
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            sealed_blocks: Vec::new(),
            streaming_tail_raw: String::new(),
            streaming_tail_blocks: Vec::new(),
            worktree_root: worktree_root.into(),
            next_row_id: 1,
        }
    }

    /// Appends a streaming Markdown delta and re-parses only the unsealed tail.
    pub fn push_delta(&mut self, delta: &str) {
        let cleaned = strip_bidi_controls(delta);
        self.streaming_tail_raw.push_str(&cleaned);
        let guard = Osc8LinkGuard::new(&self.worktree_root);
        self.streaming_tail_blocks = parse_markdown_blocks(&self.streaming_tail_raw, &guard);
    }

    /// Seals the current streaming tail into immutable `sealed_blocks`.
    pub fn seal_turn(&mut self) {
        self.sealed_blocks.append(&mut self.streaming_tail_blocks);
        self.streaming_tail_raw.clear();
    }

    /// Seals the streaming tail before a thinking or tool row joins the sealed prefix.
    ///
    /// A row goes into `sealed_blocks`, which renders above the streaming tail. Text that the
    /// model wrote earlier in the same turn sits in the tail. Without this step, a new row jumps
    /// above that earlier text. This seals the earlier text first, so the row stays below it.
    ///
    /// An open code fence stays unsealed. If the tail sealed mid-fence, the parser would close the
    /// fence at the text end, and the next delta would open a second fence. One block would split
    /// into two broken halves. The open fence stays in the tail and completes with later deltas.
    fn seal_tail_before_row(&mut self) {
        if self.streaming_tail_raw.is_empty() {
            return;
        }
        if tail_in_open_code_fence(&self.streaming_tail_raw) {
            return;
        }
        self.sealed_blocks.append(&mut self.streaming_tail_blocks);
        self.streaming_tail_raw.clear();
    }

    /// Clears all sealed and unsealed blocks from the timeline.
    pub fn clear(&mut self) {
        self.sealed_blocks.clear();
        self.streaming_tail_raw.clear();
        self.streaming_tail_blocks.clear();
    }

    /// Returns `true` when unsealed streaming Markdown text is buffered.
    #[must_use]
    pub fn has_streaming_tail(&self) -> bool {
        !self.streaming_tail_raw.is_empty()
    }

    /// Appends a collapsible thinking row to the sealed timeline and returns its id.
    pub fn push_thinking(&mut self, summary: impl Into<String>, body: impl Into<String>) -> u64 {
        self.seal_tail_before_row();
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ThinkingRow {
            id,
            summary: strip_bidi_controls(&summary.into()),
            body: strip_bidi_controls(&body.into()),
            expanded: false,
        });
        id
    }

    /// Appends a collapsible tool-output row to the sealed timeline and returns its id.
    pub fn push_tool_output(&mut self, title: impl Into<String>, output: impl Into<String>) -> u64 {
        let output_str = output.into();
        let total_bytes = u64::try_from(output_str.len()).unwrap_or(u64::MAX);
        self.push_tool_output_with_cas(title, output_str, None, total_bytes)
    }

    /// Appends a collapsible tool-output row with optional CAS spill metadata.
    pub fn push_tool_output_with_cas(
        &mut self,
        title: impl Into<String>,
        output: impl Into<String>,
        cas_digest: Option<String>,
        total_bytes: u64,
    ) -> u64 {
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ToolRow {
            id,
            turn_id: String::new(),
            call_id: String::new(),
            title: strip_bidi_controls(&title.into()),
            output: strip_bidi_controls(&output.into()),
            cas_digest: cas_digest.map(|d| strip_bidi_controls(&d)),
            total_bytes,
            expanded: false,
            status: ToolRowStatus::Ok,
        });
        id
    }

    /// Finds the sealed tool row for one turn's `call_id`, if one is present.
    ///
    /// The key is the pair (`turn_id`, `call_id`), not `call_id` alone. An outside program may
    /// re-use the same call id in each turn, so a lone id would let the tool of a later turn
    /// change the finished row of an earlier turn. The turn id in each event keeps the match on
    /// the matching turn, and keeps a stream replay or a history reload from adding a second row.
    /// An empty turn id (the legacy direct callers) never matches, so those rows stay untouched.
    fn tool_row_index(&self, turn_id: &str, call_id: &str) -> Option<usize> {
        if turn_id.is_empty() {
            return None;
        }
        self.sealed_blocks.iter().position(|b| {
            matches!(
                b,
                MarkdownBlock::ToolRow { turn_id: t, call_id: c, .. }
                    if t == turn_id && c == call_id
            )
        })
    }

    /// Starts, or re-uses, a running tool row keyed by (`turn_id`, `call_id`) and titled `title`.
    ///
    /// Re-using the existing row keeps a stream replay or a history reload from adding a second
    /// row for the same call. Two calls with the same name but different ids get two rows. The
    /// same id in two turns gets two rows, one for each turn.
    pub fn upsert_tool_start(
        &mut self,
        turn_id: impl Into<String>,
        call_id: impl Into<String>,
        title: impl Into<String>,
    ) -> u64 {
        let turn_id = turn_id.into();
        let call_id = call_id.into();
        let clean_title = strip_bidi_controls(&title.into());
        if let Some(idx) = self.tool_row_index(&turn_id, &call_id)
            && let MarkdownBlock::ToolRow {
                id,
                title: row_title,
                ..
            } = &mut self.sealed_blocks[idx]
        {
            if row_title.is_empty() && !clean_title.is_empty() {
                *row_title = clean_title;
            }
            return *id;
        }
        self.seal_tail_before_row();
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ToolRow {
            id,
            turn_id,
            call_id,
            title: clean_title,
            output: String::new(),
            cas_digest: None,
            total_bytes: 0,
            expanded: false,
            status: ToolRowStatus::Running,
        });
        id
    }

    /// Fills the output of the turn's tool row for `call_id`, creating one when the start was missed.
    pub fn set_tool_output_for_call(
        &mut self,
        turn_id: impl Into<String>,
        call_id: impl Into<String>,
        output: impl Into<String>,
        cas_digest: Option<String>,
        total_bytes: u64,
    ) -> u64 {
        let turn_id = turn_id.into();
        let call_id = call_id.into();
        let clean_output = strip_bidi_controls(&output.into());
        let clean_digest = cas_digest.map(|d| strip_bidi_controls(&d));
        if let Some(idx) = self.tool_row_index(&turn_id, &call_id)
            && let MarkdownBlock::ToolRow {
                id,
                output: row_output,
                cas_digest: row_digest,
                total_bytes: row_total,
                ..
            } = &mut self.sealed_blocks[idx]
        {
            *row_output = clean_output;
            *row_digest = clean_digest;
            *row_total = total_bytes;
            return *id;
        }
        self.seal_tail_before_row();
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ToolRow {
            id,
            turn_id,
            call_id,
            title: String::new(),
            output: clean_output,
            cas_digest: clean_digest,
            total_bytes,
            expanded: false,
            status: ToolRowStatus::Running,
        });
        id
    }

    /// Marks the turn's tool row for `call_id` finished, ok or failed. Returns `true` on a match.
    pub fn finish_tool_call(&mut self, turn_id: &str, call_id: &str, ok: bool) -> bool {
        if let Some(idx) = self.tool_row_index(turn_id, call_id)
            && let MarkdownBlock::ToolRow { status, .. } = &mut self.sealed_blocks[idx]
        {
            *status = if ok {
                ToolRowStatus::Ok
            } else {
                ToolRowStatus::Failed
            };
            return true;
        }
        false
    }

    /// Closes a completed turn's still-running tool rows. Returns the count that changed.
    ///
    /// The program may complete the turn and send no `tool/done`. A row with output becomes
    /// `done`, a row with no output becomes `stopped`, so no row stays at `running` for ever.
    pub fn finalize_completed_turn(&mut self, turn_id: &str) -> usize {
        if turn_id.is_empty() {
            return 0;
        }
        let mut changed = 0;
        for block in &mut self.sealed_blocks {
            if let MarkdownBlock::ToolRow {
                turn_id: t,
                status,
                output,
                cas_digest,
                total_bytes,
                ..
            } = block
                && t == turn_id
                && *status == ToolRowStatus::Running
            {
                let has_output = !output.is_empty() || cas_digest.is_some() || *total_bytes > 0;
                *status = if has_output {
                    ToolRowStatus::Ok
                } else {
                    ToolRowStatus::Stopped
                };
                changed += 1;
            }
        }
        changed
    }

    /// Marks a turn's still-running tool rows stopped, for a cancelled or failed turn. Returns the count.
    pub fn stop_turn_tool_rows(&mut self, turn_id: &str) -> usize {
        if turn_id.is_empty() {
            return 0;
        }
        let mut stopped = 0;
        for block in &mut self.sealed_blocks {
            if let MarkdownBlock::ToolRow {
                turn_id: t, status, ..
            } = block
                && t == turn_id
                && *status == ToolRowStatus::Running
            {
                *status = ToolRowStatus::Stopped;
                stopped += 1;
            }
        }
        stopped
    }

    /// Toggles the expanded state of a thinking or tool row by `id`.
    pub fn toggle_row(&mut self, id: u64) -> bool {
        for block in &mut self.sealed_blocks {
            match block {
                MarkdownBlock::ThinkingRow {
                    id: row_id,
                    expanded,
                    ..
                }
                | MarkdownBlock::ToolRow {
                    id: row_id,
                    expanded,
                    ..
                } if *row_id == id => {
                    *expanded = !*expanded;
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Returns the total block count across sealed and streaming sections.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.sealed_blocks
            .len()
            .saturating_add(self.streaming_tail_blocks.len())
    }

    /// Returns the number of immutable sealed blocks.
    #[must_use]
    pub fn sealed_len(&self) -> usize {
        self.sealed_blocks.len()
    }

    /// Returns the block at flat index `idx`.
    #[must_use]
    pub fn block_at(&self, idx: usize) -> Option<&MarkdownBlock> {
        if let Some(b) = self.sealed_blocks.get(idx) {
            return Some(b);
        }
        self.streaming_tail_blocks
            .get(idx.saturating_sub(self.sealed_blocks.len()))
    }
}

fn heading_level_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// Returns `true` when `raw` ends inside an unclosed fenced code block.
///
/// The scan tracks backtick and tilde fences. An opening fence needs three or more marker
/// characters. A closing fence uses the same character, a length at or above the opening run, and
/// no trailing text. The scan ignores indented code, which never leaves a stray fence marker.
fn tail_in_open_code_fence(raw: &str) -> bool {
    let mut open: Option<(char, usize)> = None;
    for line in raw.split('\n') {
        let trimmed = line.trim_start();
        let marker = match trimmed.chars().next() {
            Some(c @ ('`' | '~')) => {
                let run = trimmed.chars().take_while(|&x| x == c).count();
                if run >= 3 { Some((c, run)) } else { None }
            }
            _ => None,
        };
        match (open, marker) {
            (None, Some((marker_char, run))) => {
                let info = &trimmed[run..];
                // A backtick fence info string must hold no backtick, so inline code never opens one.
                if marker_char == '`' && info.contains('`') {
                    continue;
                }
                open = Some((marker_char, run));
            }
            (Some((open_char, open_run)), Some((marker_char, run)))
                if marker_char == open_char
                    && run >= open_run
                    && trimmed[run..].trim().is_empty() =>
            {
                open = None;
            }
            _ => {}
        }
    }
    open.is_some()
}

fn parse_markdown_blocks(input: &str, link_guard: &Osc8LinkGuard) -> Vec<MarkdownBlock> {
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH;
    let parser = Parser::new_ext(input, opts);
    let mut blocks = Vec::new();

    let mut heading: Option<(u8, String)> = None;
    let mut paragraph: Option<(String, Vec<String>)> = None;
    let mut code: Option<(String, String)> = None;
    let mut list_stack: Vec<bool> = Vec::new();
    let mut item_text: Option<String> = None;
    let mut quote_text: Option<String> = None;
    let mut table_headers: Vec<String> = Vec::new();
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_cell: Option<String> = None;
    let mut in_table = false;
    let mut in_table_head = false;

    let push_text = |chunk: &str,
                     heading: &mut Option<(u8, String)>,
                     paragraph: &mut Option<(String, Vec<String>)>,
                     code: &mut Option<(String, String)>,
                     item_text: &mut Option<String>,
                     quote_text: &mut Option<String>,
                     current_cell: &mut Option<String>| {
        if let Some((_, buf)) = code.as_mut() {
            buf.push_str(chunk);
        } else if let Some(cell) = current_cell.as_mut() {
            cell.push_str(chunk);
        } else if let Some((_, buf)) = heading.as_mut() {
            buf.push_str(chunk);
        } else if let Some(buf) = item_text.as_mut() {
            buf.push_str(chunk);
        } else if let Some(buf) = quote_text.as_mut() {
            buf.push_str(chunk);
        } else if let Some((buf, _)) = paragraph.as_mut() {
            buf.push_str(chunk);
        }
    };

    for event in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some((heading_level_num(level), String::new()));
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((lvl, text)) = heading.take() {
                    blocks.push(MarkdownBlock::Heading {
                        level: lvl,
                        text: strip_bidi_controls(&text),
                    });
                }
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                let lang = match kind {
                    CodeBlockKind::Fenced(info) => info.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
                code = Some((lang, String::new()));
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some((lang, body)) = code.take() {
                    let synthetic_path = fence_lang_to_synthetic_path(&lang);
                    let lines = body
                        .lines()
                        .map(|ln| {
                            let clean = strip_bidi_controls(ln);
                            let spans = tokenize_line(synthetic_path, &clean);
                            HighlightedCodeLine { text: clean, spans }
                        })
                        .collect();
                    blocks.push(MarkdownBlock::CodeFence {
                        lang,
                        synthetic_path,
                        lines,
                    });
                }
            }
            Event::Start(Tag::Paragraph) => {
                if item_text.is_none() && quote_text.is_none() && !in_table {
                    paragraph = Some((String::new(), Vec::new()));
                }
            }
            Event::End(TagEnd::Paragraph) => {
                if let Some((text, links)) = paragraph.take() {
                    blocks.push(MarkdownBlock::Paragraph {
                        text: strip_bidi_controls(&text),
                        links,
                    });
                }
            }
            Event::Start(Tag::List(first)) => {
                list_stack.push(first.is_some());
            }
            Event::End(TagEnd::List(_)) => {
                let _ = list_stack.pop();
            }
            Event::Start(Tag::Item) => {
                item_text = Some(String::new());
            }
            Event::End(TagEnd::Item) => {
                if let Some(text) = item_text.take() {
                    let depth = list_stack.len().saturating_sub(1) as u8;
                    let ordered = list_stack.last().copied().unwrap_or(false);
                    blocks.push(MarkdownBlock::ListItem {
                        depth,
                        ordered,
                        text: strip_bidi_controls(text.trim()),
                    });
                }
            }
            Event::Start(Tag::BlockQuote(_)) => {
                quote_text = Some(String::new());
            }
            Event::End(TagEnd::BlockQuote(_)) => {
                if let Some(text) = quote_text.take() {
                    blocks.push(MarkdownBlock::BlockQuote {
                        text: strip_bidi_controls(text.trim()),
                    });
                }
            }
            Event::Start(Tag::Table(_)) => {
                in_table = true;
                table_headers.clear();
                table_rows.clear();
            }
            Event::End(TagEnd::Table) => {
                if in_table {
                    blocks.push(MarkdownBlock::Table {
                        headers: std::mem::take(&mut table_headers),
                        rows: std::mem::take(&mut table_rows),
                    });
                }
                in_table = false;
            }
            Event::Start(Tag::TableHead) => {
                in_table_head = true;
                current_row.clear();
            }
            Event::End(TagEnd::TableHead) => {
                table_headers = std::mem::take(&mut current_row);
                in_table_head = false;
            }
            Event::Start(Tag::TableRow) => {
                current_row.clear();
            }
            Event::End(TagEnd::TableRow) => {
                if !in_table_head {
                    table_rows.push(std::mem::take(&mut current_row));
                }
            }
            Event::Start(Tag::TableCell) => {
                current_cell = Some(String::new());
            }
            Event::End(TagEnd::TableCell) => {
                if let Some(cell) = current_cell.take() {
                    current_row.push(strip_bidi_controls(cell.trim()));
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                if let Some((_, links)) = paragraph.as_mut()
                    && let Ok(valid) = link_guard.validate(dest_url.as_ref())
                {
                    links.push(valid.url);
                }
            }
            Event::Text(t) | Event::Code(t) => {
                push_text(
                    t.as_ref(),
                    &mut heading,
                    &mut paragraph,
                    &mut code,
                    &mut item_text,
                    &mut quote_text,
                    &mut current_cell,
                );
            }
            Event::SoftBreak | Event::HardBreak => {
                push_text(
                    "\n",
                    &mut heading,
                    &mut paragraph,
                    &mut code,
                    &mut item_text,
                    &mut quote_text,
                    &mut current_cell,
                );
            }
            _ => {}
        }
    }

    // Flush unclosed streaming blocks so mid-turn deltas stay visible.
    if let Some((lang, body)) = code.take() {
        let synthetic_path = fence_lang_to_synthetic_path(&lang);
        let lines = body
            .lines()
            .map(|ln| {
                let clean = strip_bidi_controls(ln);
                let spans = tokenize_line(synthetic_path, &clean);
                HighlightedCodeLine { text: clean, spans }
            })
            .collect();
        blocks.push(MarkdownBlock::CodeFence {
            lang,
            synthetic_path,
            lines,
        });
    }
    if let Some((lvl, text)) = heading.take() {
        blocks.push(MarkdownBlock::Heading {
            level: lvl,
            text: strip_bidi_controls(&text),
        });
    }
    if let Some((text, links)) = paragraph.take() {
        blocks.push(MarkdownBlock::Paragraph {
            text: strip_bidi_controls(&text),
            links,
        });
    }
    blocks
}

fn render_block_element(block: &MarkdownBlock) -> AnyElement {
    match block {
        MarkdownBlock::Heading { text, .. } => div()
            .text_base()
            .py(px(4.0))
            .child(SharedString::from(text.clone()))
            .into_any_element(),
        MarkdownBlock::Paragraph { text, .. } => div()
            .text_sm()
            .py(px(2.0))
            .child(SharedString::from(text.clone()))
            .into_any_element(),
        MarkdownBlock::CodeFence { lines, .. } => {
            let mut col = div()
                .flex()
                .flex_col()
                .py(px(4.0))
                .px(px(8.0))
                .rounded(px(6.0));
            for line in lines {
                col = col.child(div().text_xs().child(SharedString::from(line.text.clone())));
            }
            col.into_any_element()
        }
        MarkdownBlock::ListItem { depth, text, .. } => div()
            .pl(px(f32::from(*depth) * 14.0 + 10.0))
            .text_sm()
            .child(SharedString::from(format!("• {text}")))
            .into_any_element(),
        MarkdownBlock::BlockQuote { text } => div()
            .pl(px(10.0))
            .text_sm()
            .child(SharedString::from(text.clone()))
            .into_any_element(),
        MarkdownBlock::Table { headers, rows } => {
            let mut col = div().flex().flex_col().py(px(4.0));
            col = col.child(
                div()
                    .text_xs()
                    .child(SharedString::from(headers.join(" | "))),
            );
            for row in rows {
                col = col.child(div().text_xs().child(SharedString::from(row.join(" | "))));
            }
            col.into_any_element()
        }
        MarkdownBlock::ThinkingRow {
            summary,
            body,
            expanded,
            ..
        } => {
            let mut col = div().flex().flex_col().py(px(2.0));
            col = col.child(div().text_xs().child(SharedString::from(summary.clone())));
            if *expanded {
                col = col.child(div().text_xs().child(SharedString::from(body.clone())));
            }
            col.into_any_element()
        }
        MarkdownBlock::ToolRow {
            call_id,
            title,
            output,
            expanded,
            status,
            ..
        } => {
            let shown = if title.is_empty() {
                format!("Tool {}", strip_bidi_controls(call_id))
            } else {
                title.clone()
            };
            let state = tool_status_label(*status);
            let mut col = div().flex().flex_col().py(px(2.0));
            col = col.child(
                div()
                    .text_xs()
                    .child(SharedString::from(format!("{state} {shown}"))),
            );
            if *expanded {
                col = col.child(div().text_xs().child(SharedString::from(output.clone())));
            }
            col.into_any_element()
        }
    }
}

/// GPUI entity presenting [`IncrementalMarkdownDoc`] via variable-height [`gpui::list`].
pub struct TimelineView {
    pub doc: IncrementalMarkdownDoc,
    pub list_state: ListState,
    last_rendered_len: usize,
}

impl TimelineView {
    /// Creates a bottom-aligned timeline view with zero initial items.
    #[must_use]
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            doc: IncrementalMarkdownDoc::new(worktree_root),
            list_state: ListState::new(0, ListAlignment::Bottom, px(TIMELINE_LIST_OVERDRAW_PX)),
            last_rendered_len: 0,
        }
    }

    /// Reconciles `list_state` item count after appending or updating blocks.
    pub fn sync_list_state(&mut self) {
        let next_len = self.doc.block_count();
        if next_len != self.last_rendered_len {
            self.list_state.reset(next_len);
            self.last_rendered_len = next_len;
        }
    }
}

impl Render for TimelineView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<'_, Self>) -> impl IntoElement {
        self.sync_list_state();
        let blocks: Vec<MarkdownBlock> = (0..self.doc.block_count())
            .filter_map(|i| self.doc.block_at(i).cloned())
            .collect();
        list(self.list_state.clone(), move |idx, _window, _cx| {
            blocks
                .get(idx)
                .map(render_block_element)
                .unwrap_or_else(|| div().into_any_element())
        })
        .size_full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_lang_covers_all_syntax_extensions() {
        let cases = [
            ("rs", "snippet.rs"),
            ("rust", "snippet.rs"),
            ("sn", "snippet.sn"),
            ("toml", "snippet.toml"),
            ("yaml", "snippet.yaml"),
            ("yml", "snippet.yaml"),
            ("json", "snippet.json"),
            ("jsonl", "snippet.jsonl"),
            ("md", "snippet.md"),
            ("cedar", "snippet.cedar"),
            ("sh", "snippet.sh"),
            ("bash", "snippet.sh"),
            ("zsh", "snippet.sh"),
            ("ts", "snippet.ts"),
            ("tsx", "snippet.tsx"),
            ("js", "snippet.js"),
            ("jsx", "snippet.jsx"),
            ("py", "snippet.py"),
            ("swift", "snippet.swift"),
            ("kt", "snippet.kt"),
            ("go", "snippet.go"),
            ("unknown", "snippet.txt"),
        ];
        for (lang, expected) in cases {
            assert_eq!(fence_lang_to_synthetic_path(lang), expected);
        }
    }

    #[test]
    fn incremental_markdown_seals_prefix_filters_links_and_highlights_code() {
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        doc.push_delta(
            "# Title\n\nSafe [ok](https://example.com) and [bad](javascript:alert(1))\n\n",
        );
        doc.push_delta("```rust\nfn main() {}\n```\n");
        assert!(doc.block_count() >= 3);
        assert_eq!(doc.sealed_len(), 0);

        if let Some(MarkdownBlock::Paragraph { links, .. }) = doc.block_at(1) {
            assert_eq!(links, &vec!["https://example.com".to_owned()]);
        } else {
            panic!("expected paragraph block at index 1");
        }
        if let Some(MarkdownBlock::CodeFence {
            synthetic_path,
            lines,
            ..
        }) = doc.block_at(2)
        {
            assert_eq!(*synthetic_path, "snippet.rs");
            assert_eq!(lines.len(), 1);
            assert!(!lines[0].spans.is_empty());
        } else {
            panic!("expected code fence block at index 2");
        }

        doc.seal_turn();
        assert_eq!(doc.sealed_len(), doc.block_count());
        let think_id = doc.push_thinking("Thought", "details\u{202E}");
        let tool_id = doc.push_tool_output("cargo test", "ok");
        assert!(doc.toggle_row(think_id));
        assert!(doc.toggle_row(tool_id));
        assert!(!doc.toggle_row(9999));

        doc.push_delta("Next\u{202E} turn");
        assert!(doc.block_count() > doc.sealed_len());
        if let Some(MarkdownBlock::Paragraph { text, .. }) = doc.block_at(doc.block_count() - 1) {
            assert_eq!(text, "Next turn");
        } else {
            panic!("expected streaming paragraph");
        }
    }

    #[test]
    fn open_code_fence_detector_tracks_backtick_and_tilde() {
        assert!(!tail_in_open_code_fence("I will look at the file."));
        assert!(!tail_in_open_code_fence("```rust\nlet x = 1;\n```"));
        assert!(tail_in_open_code_fence("Here:\n```rust\nlet x = 1;"));
        assert!(tail_in_open_code_fence("~~~\ncode"));
        assert!(!tail_in_open_code_fence("~~~\ncode\n~~~"));
        // A shorter run does not close a longer fence; a longer run does.
        assert!(tail_in_open_code_fence("````\ncode\n```"));
        assert!(!tail_in_open_code_fence("```\ncode\n````"));
        // Inline backticks do not open a fence.
        assert!(!tail_in_open_code_fence("use `cargo` now"));
    }

    #[test]
    fn row_seals_open_text_but_keeps_open_fence_whole() {
        // A tool row seals the earlier text first, so the row stays below it.
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        doc.push_delta("I will look at the file.");
        let _ = doc.upsert_tool_start("t-1", "c-1", "read_file");
        assert_eq!(doc.sealed_len(), 2);
        assert!(matches!(
            doc.block_at(0),
            Some(MarkdownBlock::Paragraph { .. })
        ));
        assert!(matches!(
            doc.block_at(1),
            Some(MarkdownBlock::ToolRow { .. })
        ));
        assert!(!doc.has_streaming_tail());

        // An open fence stays in the tail, so a later delta completes one fence, not two halves.
        let mut doc2 = IncrementalMarkdownDoc::new("/tmp/repo");
        doc2.push_delta("Here:\n```rust\nlet x = 1;");
        let _ = doc2.upsert_tool_start("t-1", "c-1", "read_file");
        assert!(doc2.has_streaming_tail());
        doc2.push_delta("\nlet y = 2;\n```\n");
        doc2.seal_turn();
        let fences = (0..doc2.block_count())
            .filter(|&i| matches!(doc2.block_at(i), Some(MarkdownBlock::CodeFence { .. })))
            .count();
        assert_eq!(fences, 1, "open fence must not split into two halves");
    }
}
