//! Canonical `wasm32`-clean dual-grammar Logseq Outliner Core parser and lossless edit engine.
//!
//! Used by both `srx-editor` (Desktop/TUI/Web Live-Preview) and `srx-index`
//! (`default-features = false`, zero C `tree-sitter` dependency).
//! Keeps non-bullet repository Markdown (`README.md`, `design/*.md`, `plan/**`) untouched.

use crate::buffer::TextEdit;
use serde::{Deserialize, Serialize};
use srx_proto::ByteOffset;
use std::ops::Range;
use thiserror::Error;

/// Maximum document byte size parsed into the structured `BlockTree` (`600 KiB`).
pub const MAX_OUTLINER_BYTES: usize = 600 * 1024;

/// Maximum transitive `((block-uuid))` transclusion recursion depth.
pub const MAX_TRANSCLUSION_DEPTH: u8 = 4;

/// Errors returned by slug validation and outliner helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OutlinerError {
    #[error("page slug must not be empty")]
    EmptySlug,
    #[error("page slug contains invalid path traversal or separator characters")]
    InvalidSlugPath,
    #[error("page slug contains control or invisible characters")]
    InvalidSlugChars,
    #[error("page slug matches a Windows reserved device name: {0}")]
    ReservedDeviceName(String),
}

/// Document grammar mode for dual-grammar lossless parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum DocumentGrammar {
    /// Indented bullet tree inside a marked File Graph (`pages/`, `journals/`).
    BulletOutliner = 0,
    /// Standard prose Markdown kept intact without bullet rewriting or `id::` injection.
    ProseSections = 1,
    /// Org-mode outline inside a marked File Graph (`.org`; passive `#+BEGIN_SRC`, zero Babel exec).
    OrgOutliner = 2,
}

/// Task status markers recognized at the start of a block body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskMarker {
    Todo,
    Doing,
    Done,
    Later,
    Now,
    Waiting,
    Cancelled,
}

impl TaskMarker {
    /// Returns the uppercase keyword stored in Markdown.
    pub const fn as_keyword(self) -> &'static str {
        match self {
            Self::Todo => "TODO",
            Self::Doing => "DOING",
            Self::Done => "DONE",
            Self::Later => "LATER",
            Self::Now => "NOW",
            Self::Waiting => "WAITING",
            Self::Cancelled => "CANCELLED",
        }
    }

    /// Returns the next task state in the standard click cycle.
    pub const fn next_cycle(self) -> Self {
        match self {
            Self::Todo => Self::Doing,
            Self::Doing => Self::Done,
            Self::Done => Self::Todo,
            Self::Later => Self::Now,
            Self::Now => Self::Done,
            Self::Waiting => Self::Doing,
            Self::Cancelled => Self::Todo,
        }
    }

    /// Parses a leading task keyword followed by whitespace or end-of-line.
    pub fn parse_leading(text: &str) -> Option<(Self, usize)> {
        let candidates = [
            ("CANCELLED", Self::Cancelled),
            ("CANCELED", Self::Cancelled),
            ("WAITING", Self::Waiting),
            ("DOING", Self::Doing),
            ("LATER", Self::Later),
            ("TODO", Self::Todo),
            ("DONE", Self::Done),
            ("NOW", Self::Now),
        ];
        for (kw, marker) in candidates {
            if let Some(rest) = text.strip_prefix(kw)
                && (rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t'))
            {
                return Some((marker, kw.len()));
            }
        }
        None
    }
}

/// Inferred type for a `key:: value` block property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PropertyType {
    Text,
    Number,
    Date,
    Bool,
    Url,
    Ref,
}

/// Parsed `key:: value` property attached to a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProperty {
    pub key: String,
    pub value: String,
    pub prop_type: PropertyType,
}

/// Link target extracted from a block for indexing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutlinerLinkKind {
    Page,
    Tag,
    Alias,
    Block,
    Plan,
}

/// Directed link edge emitted by parsing a block.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutlinerLink {
    pub kind: OutlinerLinkKind,
    pub target: String,
}

/// Styled inline span produced for Live-Preview rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InlineSpan {
    Text(String),
    Bold(String),
    Italic(String),
    Code(String),
    Highlight(String),
    Strike(String),
    Cloze(String),
    Query(String),
    WikiLink(String),
    Tag(String),
    BlockRef(String),
    EmbedCode(String),
    EmbedThread(String),
    EmbedTerminal(String),
    EmbedPage(String),
    EmbedBlock(String),
    Url(String),
    ExternalLink { label: String, url: String },
}

/// Single parsed block inside a [`BlockTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlinerBlock {
    /// Full byte span including indentation and bullet marker.
    pub byte_range: Range<ByteOffset>,
    /// Editable body byte span excluding leading indentation and bullet marker.
    pub content_range: Range<ByteOffset>,
    pub line_start: usize,
    pub line_end: usize,
    pub depth: u16,
    pub parent: Option<usize>,
    pub explicit_uuid: Option<String>,
    pub task_state: Option<TaskMarker>,
    /// `1` = `[#A]`, `2` = `[#B]`, `3` = `[#C]`.
    pub priority: Option<u8>,
    pub scheduled_ns: Option<i64>,
    pub deadline_ns: Option<i64>,
    pub properties: Vec<BlockProperty>,
    pub links: Vec<OutlinerLink>,
    pub spans: Vec<InlineSpan>,
}

impl OutlinerBlock {
    /// Returns the effective due timestamp (`deadline_ns` takes precedence over `scheduled_ns`).
    pub const fn due_ns(&self) -> Option<i64> {
        match self.deadline_ns {
            Some(ns) => Some(ns),
            None => self.scheduled_ns,
        }
    }
}

/// Parsed dual-grammar document representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTree {
    pub grammar: DocumentGrammar,
    /// `true` when input exceeded [`MAX_OUTLINER_BYTES`] and skipped structured parsing.
    pub raw_fallback: bool,
    pub page_properties: Vec<BlockProperty>,
    pub blocks: Vec<OutlinerBlock>,
}

/// Live-Preview display view for one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockPreview<'a> {
    Raw(&'a str),
    Rendered(&'a [InlineSpan]),
}

/// Returns `true` when `rel_path` sits under `pages/` or `journals/`.
fn is_vault_note_path(rel_path: &str) -> bool {
    let trimmed = rel_path.trim().replace('\\', "/");
    let stripped = trimmed
        .strip_prefix("./")
        .or_else(|| trimmed.strip_prefix('/'))
        .unwrap_or(&trimmed);
    let lower = stripped.to_ascii_lowercase();
    lower.starts_with("pages/") || lower.starts_with("journals/")
}

/// Detects `BulletOutliner` vs. `ProseSections` strictly without false positives.
///
/// Bare `pages/` directories outside a marked vault (e.g., Next.js/Nuxt/Astro repos)
/// always classify as `ProseSections`.
pub fn detect_document_grammar(
    rel_path: &str,
    in_marked_vault: bool,
    text: &str,
) -> DocumentGrammar {
    if !in_marked_vault {
        return DocumentGrammar::ProseSections;
    }
    let normalized = rel_path.trim().replace('\\', "/");
    let stripped = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
        .unwrap_or(&normalized);
    let lower = stripped.to_ascii_lowercase();
    if lower.starts_with("plan/")
        || text.contains("<!-- srx:sync:start:")
        || text.contains("<!-- srx:plan:meta")
    {
        return DocumentGrammar::ProseSections;
    }
    if lower.ends_with(".org") {
        return DocumentGrammar::OrgOutliner;
    }
    if !is_vault_note_path(stripped) {
        return DocumentGrammar::ProseSections;
    }

    let mut in_fence = false;
    let mut saw_body = false;
    let mut saw_bullet = false;
    let mut in_front_matter = true;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            saw_body = true;
            in_front_matter = false;
            continue;
        }
        if in_fence {
            continue;
        }
        if parse_property_line(trimmed).is_some() {
            continue;
        }
        in_front_matter = false;
        saw_body = true;
        if trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
            || trimmed == "-"
            || trimmed == "*"
        {
            saw_bullet = true;
            continue;
        }
        if saw_bullet && (line.starts_with(' ') || line.starts_with('\t')) {
            continue;
        }
        return DocumentGrammar::ProseSections;
    }
    let _ = (saw_body, in_front_matter);
    DocumentGrammar::BulletOutliner
}

/// Validates and normalizes a Logseq page slug safely across macOS, Linux, and Windows.
///
/// Supports Logseq namespaces (`Project/Design` and `Project___Design` both normalize to
/// `project/design`) while strictly rejecting traversal (`..`), absolute paths, backslashes,
/// empty segments, invisible/BiDi chars, and Windows reserved device names on every segment.
pub fn normalize_page_slug(raw: &str) -> Result<String, OutlinerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OutlinerError::EmptySlug);
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    }) {
        return Err(OutlinerError::InvalidSlugChars);
    }
    if trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("//")
    {
        return Err(OutlinerError::InvalidSlugPath);
    }
    let normalized_ns = trimmed.replace("___", "/");
    let mut segments = Vec::new();
    for raw_seg in normalized_ns.split('/') {
        let seg = raw_seg.trim();
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains("..") {
            return Err(OutlinerError::InvalidSlugPath);
        }
        let stem = seg.split('.').next().unwrap_or(seg);
        let upper = stem.to_ascii_uppercase();
        let is_reserved = matches!(
            upper.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if is_reserved {
            return Err(OutlinerError::ReservedDeviceName(upper));
        }
        segments.push(seg.to_lowercase());
    }
    Ok(segments.join("/"))
}

/// Returns `true` only for safe `http://` and `https://` property URLs.
pub fn is_safe_property_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("https://") && trimmed.len() > "https://".len())
        || (lower.starts_with("http://") && trimmed.len() > "http://".len())
}

/// Parses a single `key:: value` property line if valid.
fn parse_property_line(trimmed: &str) -> Option<BlockProperty> {
    let (key_raw, val_raw) = trimmed.split_once("::")?;
    let key = key_raw.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    let value = val_raw.trim();
    let prop_type = infer_property_type(value);
    Some(BlockProperty {
        key: key.to_ascii_lowercase(),
        value: value.to_owned(),
        prop_type,
    })
}

fn infer_property_type(value: &str) -> PropertyType {
    if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") {
        return PropertyType::Bool;
    }
    if is_iso_date(value) {
        return PropertyType::Date;
    }
    if value.starts_with("[[") && value.ends_with("]]") {
        return PropertyType::Ref;
    }
    if is_safe_property_url(value) {
        return PropertyType::Url;
    }
    if !value.is_empty() && value.parse::<f64>().is_ok() {
        return PropertyType::Number;
    }
    PropertyType::Text
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn parse_priority(text: &str) -> Option<u8> {
    if text.starts_with("[#A]") {
        Some(1)
    } else if text.starts_with("[#B]") {
        Some(2)
    } else if text.starts_with("[#C]") {
        Some(3)
    } else {
        None
    }
}

fn leading_indent_cols(line: &str) -> (usize, u16) {
    let mut byte_idx = 0usize;
    let mut cols = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => {
                byte_idx += 1;
                cols += 1;
            }
            '\t' => {
                byte_idx += 1;
                cols += 2;
            }
            _ => break,
        }
    }
    (byte_idx, (cols / 2) as u16)
}

fn ymd_to_epoch_ns(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days.checked_mul(86_400_i64 * 1_000_000_000_i64)
}

fn parse_planning_timestamp(line: &str, keyword: &str) -> Option<i64> {
    let idx = line.find(keyword)?;
    let after = line[idx + keyword.len()..].trim_start();
    let date_part = after.strip_prefix('<')?;
    if date_part.len() < 10 {
        return None;
    }
    let b = date_part.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = date_part[0..4].parse().ok()?;
    let month: u32 = date_part[5..7].parse().ok()?;
    let day: u32 = date_part[8..10].parse().ok()?;
    let base_ns = ymd_to_epoch_ns(year, month, day)?;
    let close = date_part.find('>')?;
    let tail = &date_part[10..close];
    for tok in tail.split_whitespace() {
        let tb = tok.as_bytes();
        if tb.len() == 5
            && tb[2] == b':'
            && tb[0..2].iter().all(u8::is_ascii_digit)
            && tb[3..5].iter().all(u8::is_ascii_digit)
            && let (Ok(hh), Ok(mm)) = (tok[0..2].parse::<i64>(), tok[3..5].parse::<i64>())
            && hh < 24
            && mm < 60
        {
            return base_ns.checked_add((hh * 3600 + mm * 60) * 1_000_000_000);
        }
    }
    Some(base_ns)
}

fn parse_inline_and_links(text: &str) -> (Vec<InlineSpan>, Vec<OutlinerLink>) {
    let mut spans = Vec::new();
    let mut links = Vec::new();
    let mut plain = String::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    let flush_plain = |plain: &mut String, spans: &mut Vec<InlineSpan>| {
        if !plain.is_empty() {
            spans.push(InlineSpan::Text(std::mem::take(plain)));
        }
    };

    while i < bytes.len() {
        // Inline code MUST precede links, tags, embeds, and block refs so `` `[[x]]` `` is literal.
        if bytes[i] == b'`'
            && let Some(rel_end) = text[i + 1..].find('`')
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Code(text[i + 1..i + 1 + rel_end].to_owned()));
            i += 1 + rel_end + 1;
            continue;
        }
        // Markdown alias link pointing at a Logseq page: [label]([[Page]])
        if bytes[i] == b'['
            && !text[i..].starts_with("[[")
            && let Some(mid) = text[i + 1..].find("]([[")
            && let Some(end_rel) = text[i + 1 + mid + 4..].find("]])")
        {
            let target = &text[i + 1 + mid + 4..i + 1 + mid + 4 + end_rel];
            if !target.is_empty() {
                flush_plain(&mut plain, &mut spans);
                let kind = if target.to_ascii_lowercase().starts_with("plan/") {
                    OutlinerLinkKind::Plan
                } else {
                    OutlinerLinkKind::Page
                };
                links.push(OutlinerLink {
                    kind,
                    target: target.to_owned(),
                });
                spans.push(InlineSpan::WikiLink(target.to_owned()));
                i = i + 1 + mid + 4 + end_rel + 3;
                continue;
            }
        }
        // Markdown labeled external link: [label](https://...) or [label](http://...)
        if bytes[i] == b'['
            && !text[i..].starts_with("[[")
            && !(i > 0 && bytes[i - 1] == b'!')
            && let Some(mid) = text[i + 1..].find("](")
        {
            let label = &text[i + 1..i + 1 + mid];
            if !label.is_empty()
                && !label.contains(']')
                && !label.contains('\n')
                && let Some(end_rel) = text[i + 1 + mid + 2..].find(')')
            {
                let url = text[i + 1 + mid + 2..i + 1 + mid + 2 + end_rel].trim();
                if is_safe_property_url(url) && !url.contains(char::is_whitespace) {
                    flush_plain(&mut plain, &mut spans);
                    spans.push(InlineSpan::ExternalLink {
                        label: label.to_owned(),
                        url: url.to_owned(),
                    });
                    i = i + 1 + mid + 2 + end_rel + 1;
                    continue;
                }
            }
        }
        // Multi-word tag: #[[multi word tag]]
        if text[i..].starts_with("#[[")
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && let Some(rel_end) = text[i + 3..].find("]]")
        {
            let tag = &text[i + 3..i + 3 + rel_end];
            if !tag.is_empty() {
                flush_plain(&mut plain, &mut spans);
                links.push(OutlinerLink {
                    kind: OutlinerLinkKind::Tag,
                    target: tag.to_owned(),
                });
                spans.push(InlineSpan::Tag(tag.to_owned()));
                i += 3 + rel_end + 2;
                continue;
            }
        }
        if text[i..].starts_with("[[")
            && let Some(rel_end) = text[i + 2..].find("]]")
        {
            let target = &text[i + 2..i + 2 + rel_end];
            if !target.is_empty() {
                flush_plain(&mut plain, &mut spans);
                let kind = if target.to_ascii_lowercase().starts_with("plan/") {
                    OutlinerLinkKind::Plan
                } else {
                    OutlinerLinkKind::Page
                };
                links.push(OutlinerLink {
                    kind,
                    target: target.to_owned(),
                });
                spans.push(InlineSpan::WikiLink(target.to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
        }
        if text[i..].starts_with("((")
            && let Some(rel_end) = text[i + 2..].find("))")
        {
            let uuid = &text[i + 2..i + 2 + rel_end];
            if !uuid.is_empty() {
                flush_plain(&mut plain, &mut spans);
                links.push(OutlinerLink {
                    kind: OutlinerLinkKind::Block,
                    target: uuid.to_owned(),
                });
                spans.push(InlineSpan::BlockRef(uuid.to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
        }
        if text[i..].starts_with("{{")
            && let Some(rel_end) = text[i + 2..].find("}}")
        {
            let macro_body = text[i + 2..i + 2 + rel_end].trim();
            if let Some(arg) = macro_body.strip_prefix("embed-code ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::EmbedCode(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("embed-thread ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::EmbedThread(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("embed-terminal ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::EmbedTerminal(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("embed ") {
                let target = arg.trim();
                if let Some(page) = target.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
                    && !page.is_empty()
                {
                    flush_plain(&mut plain, &mut spans);
                    links.push(OutlinerLink {
                        kind: OutlinerLinkKind::Page,
                        target: page.to_owned(),
                    });
                    spans.push(InlineSpan::EmbedPage(page.to_owned()));
                    i += 2 + rel_end + 2;
                    continue;
                }
                if let Some(uuid) = target.strip_prefix("((").and_then(|s| s.strip_suffix("))"))
                    && !uuid.is_empty()
                {
                    flush_plain(&mut plain, &mut spans);
                    links.push(OutlinerLink {
                        kind: OutlinerLinkKind::Block,
                        target: uuid.to_owned(),
                    });
                    spans.push(InlineSpan::EmbedBlock(uuid.to_owned()));
                    i += 2 + rel_end + 2;
                    continue;
                }
            }
            if let Some(arg) = macro_body.strip_prefix("cloze ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Cloze(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
            if let Some(arg) = macro_body.strip_prefix("query ") {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Query(arg.trim().to_owned()));
                i += 2 + rel_end + 2;
                continue;
            }
        }
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) && i + 1 < bytes.len()
        {
            let rest = &text[i + 1..];
            let len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/')))
                .unwrap_or(rest.len());
            if len > 0 {
                let tag = &rest[..len];
                flush_plain(&mut plain, &mut spans);
                links.push(OutlinerLink {
                    kind: OutlinerLinkKind::Tag,
                    target: tag.to_owned(),
                });
                spans.push(InlineSpan::Tag(tag.to_owned()));
                i += 1 + len;
                continue;
            }
        }
        if text[i..].starts_with("==")
            && let Some(rel_end) = text[i + 2..].find("==")
            && rel_end > 0
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Highlight(
                text[i + 2..i + 2 + rel_end].to_owned(),
            ));
            i += 2 + rel_end + 2;
            continue;
        }
        if text[i..].starts_with("~~")
            && let Some(rel_end) = text[i + 2..].find("~~")
            && rel_end > 0
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Strike(text[i + 2..i + 2 + rel_end].to_owned()));
            i += 2 + rel_end + 2;
            continue;
        }
        if text[i..].starts_with("**")
            && let Some(rel_end) = text[i + 2..].find("**")
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Bold(text[i + 2..i + 2 + rel_end].to_owned()));
            i += 2 + rel_end + 2;
            continue;
        }
        if bytes[i] == b'*'
            && let Some(rel_end) = text[i + 1..].find('*')
            && rel_end > 0
        {
            flush_plain(&mut plain, &mut spans);
            spans.push(InlineSpan::Italic(text[i + 1..i + 1 + rel_end].to_owned()));
            i += 1 + rel_end + 1;
            continue;
        }
        if (text[i..].starts_with("https://") || text[i..].starts_with("http://"))
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            let rest = &text[i..];
            let len = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let url = &rest[..len];
            if is_safe_property_url(url) {
                flush_plain(&mut plain, &mut spans);
                spans.push(InlineSpan::Url(url.to_owned()));
                i += len;
                continue;
            }
        }
        if let Some(ch) = text[i..].chars().next() {
            plain.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    flush_plain(&mut plain, &mut spans);
    (spans, links)
}

/// Parses a Markdown document slice into a lossless dual-grammar [`BlockTree`].
pub fn parse_outliner(rel_path: &str, in_marked_vault: bool, text: &str) -> BlockTree {
    let grammar = detect_document_grammar(rel_path, in_marked_vault, text);
    if text.len() > MAX_OUTLINER_BYTES {
        return BlockTree {
            grammar,
            raw_fallback: true,
            page_properties: Vec::new(),
            blocks: Vec::new(),
        };
    }

    if grammar == DocumentGrammar::OrgOutliner {
        return parse_org_outliner(text);
    }

    let mut page_properties: Vec<BlockProperty> = Vec::new();
    let mut blocks: Vec<OutlinerBlock> = Vec::new();
    let mut stack: Vec<(u16, usize)> = Vec::new();
    let mut line_start_byte = 0usize;
    let mut in_fence = false;

    for (line_idx, raw_seg) in text.split_inclusive('\n').enumerate() {
        let content_no_nl = raw_seg
            .strip_suffix("\r\n")
            .or_else(|| raw_seg.strip_suffix('\n'))
            .unwrap_or(raw_seg);
        let seg_end = line_start_byte + raw_seg.len();
        let trimmed = content_no_nl.trim();

        match grammar {
            DocumentGrammar::BulletOutliner => {
                let is_fence_delim = trimmed.starts_with("```") || trimmed.starts_with("~~~");
                let (indent_bytes, depth) = leading_indent_cols(content_no_nl);
                let after_indent = &content_no_nl[indent_bytes..];
                if !in_fence
                    && let Some(rest) = after_indent
                        .strip_prefix("- ")
                        .or_else(|| after_indent.strip_prefix("* "))
                        .or_else(|| (after_indent == "-" || after_indent == "*").then_some(""))
                {
                    while stack.last().is_some_and(|(d, _)| *d >= depth) {
                        stack.pop();
                    }
                    let parent = stack.last().map(|(_, idx)| *idx);
                    let marker_bytes = after_indent.len() - rest.len();
                    let body_start = line_start_byte + indent_bytes + marker_bytes;
                    let body_end = line_start_byte + content_no_nl.len();

                    let (task_state, after_task) = match TaskMarker::parse_leading(rest) {
                        Some((marker, len)) => (Some(marker), rest[len..].trim_start()),
                        None => (None, rest),
                    };
                    let priority = parse_priority(after_task);
                    let scheduled_ns = parse_planning_timestamp(rest, "SCHEDULED:");
                    let deadline_ns = parse_planning_timestamp(rest, "DEADLINE:");
                    let (spans, links) = parse_inline_and_links(rest);

                    let idx = blocks.len();
                    blocks.push(OutlinerBlock {
                        byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                        content_range: ByteOffset(body_start as u64)..ByteOffset(body_end as u64),
                        line_start: line_idx,
                        line_end: line_idx,
                        depth,
                        parent,
                        explicit_uuid: None,
                        task_state,
                        priority,
                        scheduled_ns,
                        deadline_ns,
                        properties: Vec::new(),
                        links,
                        spans,
                    });
                    stack.push((depth, idx));
                    if rest.trim_start().starts_with("```") || rest.trim_start().starts_with("~~~")
                    {
                        in_fence = true;
                    }
                } else if !in_fence && let Some(prop) = parse_property_line(trimmed) {
                    if let Some(last) = blocks.last_mut() {
                        if prop.key == "id" && !prop.value.is_empty() {
                            last.explicit_uuid = Some(prop.value.clone());
                        }
                        if prop.key == "alias" || prop.key == "aliases" {
                            for alias in prop.value.split(',') {
                                let a = alias.trim();
                                if !a.is_empty() {
                                    last.links.push(OutlinerLink {
                                        kind: OutlinerLinkKind::Alias,
                                        target: a.to_owned(),
                                    });
                                }
                            }
                        }
                        last.properties.push(prop);
                        last.byte_range.end = ByteOffset(seg_end as u64);
                        last.line_end = line_idx;
                    } else {
                        page_properties.push(prop);
                    }
                } else if (in_fence || is_fence_delim || !trimmed.is_empty())
                    && let Some(last) = blocks.last_mut()
                {
                    if is_fence_delim {
                        in_fence = !in_fence;
                    }
                    last.byte_range.end = ByteOffset(seg_end as u64);
                    last.content_range.end =
                        ByteOffset((line_start_byte + content_no_nl.len()) as u64);
                    last.line_end = line_idx;
                    if !in_fence && !is_fence_delim {
                        if last.scheduled_ns.is_none() {
                            last.scheduled_ns = parse_planning_timestamp(trimmed, "SCHEDULED:");
                        }
                        if last.deadline_ns.is_none() {
                            last.deadline_ns = parse_planning_timestamp(trimmed, "DEADLINE:");
                        }
                        let (extra_spans, extra_links) = parse_inline_and_links(trimmed);
                        last.spans.extend(extra_spans);
                        for link in extra_links {
                            if !last.links.contains(&link) {
                                last.links.push(link);
                            }
                        }
                    }
                }
            }
            DocumentGrammar::OrgOutliner => {}
            DocumentGrammar::ProseSections => {
                if !trimmed.is_empty() {
                    let body_end = line_start_byte + content_no_nl.len();
                    let (spans, links) = parse_inline_and_links(content_no_nl);
                    let mut properties = Vec::new();
                    if let Some(prop) = parse_property_line(trimmed) {
                        properties.push(prop);
                    }
                    blocks.push(OutlinerBlock {
                        byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                        content_range: ByteOffset(line_start_byte as u64)
                            ..ByteOffset(body_end as u64),
                        line_start: line_idx,
                        line_end: line_idx,
                        depth: 0,
                        parent: None,
                        explicit_uuid: None,
                        task_state: None,
                        priority: None,
                        scheduled_ns: parse_planning_timestamp(trimmed, "SCHEDULED:"),
                        deadline_ns: parse_planning_timestamp(trimmed, "DEADLINE:"),
                        properties,
                        links,
                        spans,
                    });
                }
            }
        }

        line_start_byte = seg_end;
    }

    BlockTree {
        grammar,
        raw_fallback: false,
        page_properties,
        blocks,
    }
}

/// Parses an Org-mode document inside a marked vault passively with zero Babel code execution.
pub fn parse_org_outliner(text: &str) -> BlockTree {
    if text.len() > MAX_OUTLINER_BYTES {
        return BlockTree {
            grammar: DocumentGrammar::OrgOutliner,
            raw_fallback: true,
            page_properties: Vec::new(),
            blocks: Vec::new(),
        };
    }

    let mut page_properties: Vec<BlockProperty> = Vec::new();
    let mut blocks: Vec<OutlinerBlock> = Vec::new();
    let mut stack: Vec<(u16, usize)> = Vec::new();
    let mut line_start_byte = 0usize;
    let mut in_props_drawer = false;
    let mut in_src_block = false;

    for (line_idx, raw_seg) in text.split_inclusive('\n').enumerate() {
        let content_no_nl = raw_seg
            .strip_suffix("\r\n")
            .or_else(|| raw_seg.strip_suffix('\n'))
            .unwrap_or(raw_seg);
        let seg_end = line_start_byte + raw_seg.len();
        let trimmed = content_no_nl.trim();
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("#+BEGIN_SRC") {
            in_src_block = true;
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }
        if in_src_block {
            if upper.starts_with("#+END_SRC") {
                in_src_block = false;
            }
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }

        if upper == ":PROPERTIES:" {
            in_props_drawer = true;
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }
        if in_props_drawer {
            if upper == ":END:" {
                in_props_drawer = false;
            } else if let Some(rest) = trimmed.strip_prefix(':')
                && let Some((raw_k, raw_v)) = rest.split_once(':')
                && let Some(last) = blocks.last_mut()
            {
                let key = raw_k.trim().to_ascii_lowercase();
                let value = raw_v.trim().to_owned();
                if key == "id" && !value.is_empty() {
                    last.explicit_uuid = Some(value.clone());
                }
                if !key.is_empty() {
                    last.properties.push(BlockProperty {
                        key,
                        value,
                        prop_type: PropertyType::Text,
                    });
                }
            }
            if let Some(last) = blocks.last_mut() {
                last.byte_range.end = ByteOffset(seg_end as u64);
                last.line_end = line_idx;
            }
            line_start_byte = seg_end;
            continue;
        }

        let stars = content_no_nl.bytes().take_while(|&b| b == b'*').count();
        if (1..=16).contains(&stars) && content_no_nl.as_bytes().get(stars) == Some(&b' ') {
            let depth = u16::try_from(stars - 1).unwrap_or(0);
            while stack.last().is_some_and(|(d, _)| *d >= depth) {
                stack.pop();
            }
            let parent = stack.last().map(|(_, idx)| *idx);
            let body_start = line_start_byte + stars + 1;
            let body_end = line_start_byte + content_no_nl.len();
            let rest = &content_no_nl[stars + 1..];

            let (task_state, after_task) = match TaskMarker::parse_leading(rest) {
                Some((marker, len)) => (Some(marker), rest[len..].trim_start()),
                None => (None, rest),
            };
            let priority = parse_priority(after_task);
            let (mut spans, mut links) = parse_org_inline(rest);
            parse_org_tags(rest, &mut spans, &mut links);

            let idx = blocks.len();
            blocks.push(OutlinerBlock {
                byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                content_range: ByteOffset(body_start as u64)..ByteOffset(body_end as u64),
                line_start: line_idx,
                line_end: line_idx,
                depth,
                parent,
                explicit_uuid: None,
                task_state,
                priority,
                scheduled_ns: parse_planning_timestamp(rest, "SCHEDULED:"),
                deadline_ns: parse_planning_timestamp(rest, "DEADLINE:"),
                properties: Vec::new(),
                links,
                spans,
            });
            stack.push((depth, idx));
        } else if let Some(title_val) = trimmed
            .strip_prefix("#+TITLE:")
            .or_else(|| trimmed.strip_prefix("#+title:"))
        {
            let body_end = line_start_byte + content_no_nl.len();
            let value = title_val.trim().to_owned();
            page_properties.push(BlockProperty {
                key: "title".to_owned(),
                value: value.clone(),
                prop_type: PropertyType::Text,
            });
            blocks.push(OutlinerBlock {
                byte_range: ByteOffset(line_start_byte as u64)..ByteOffset(seg_end as u64),
                content_range: ByteOffset(line_start_byte as u64)..ByteOffset(body_end as u64),
                line_start: line_idx,
                line_end: line_idx,
                depth: 0,
                parent: None,
                explicit_uuid: None,
                task_state: None,
                priority: None,
                scheduled_ns: None,
                deadline_ns: None,
                properties: vec![BlockProperty {
                    key: "title".to_owned(),
                    value,
                    prop_type: PropertyType::Text,
                }],
                links: Vec::new(),
                spans: vec![InlineSpan::Text(content_no_nl.to_owned())],
            });
        } else if let Some(alias_val) = trimmed
            .strip_prefix("#+ALIAS:")
            .or_else(|| trimmed.strip_prefix("#+alias:"))
        {
            page_properties.push(BlockProperty {
                key: "alias".to_owned(),
                value: alias_val.trim().to_owned(),
                prop_type: PropertyType::Text,
            });
        } else if let Some(tag_val) = trimmed
            .strip_prefix("#+FILETAGS:")
            .or_else(|| trimmed.strip_prefix("#+filetags:"))
        {
            page_properties.push(BlockProperty {
                key: "tags".to_owned(),
                value: tag_val.trim().trim_matches(':').replace(':', ", "),
                prop_type: PropertyType::Text,
            });
        } else if !trimmed.is_empty()
            && let Some(last) = blocks.last_mut()
        {
            if last.scheduled_ns.is_none() {
                last.scheduled_ns = parse_planning_timestamp(trimmed, "SCHEDULED:");
            }
            if last.deadline_ns.is_none() {
                last.deadline_ns = parse_planning_timestamp(trimmed, "DEADLINE:");
            }
            let (extra_spans, extra_links) = parse_org_inline(content_no_nl);
            last.spans.extend(extra_spans);
            for l in extra_links {
                if !last.links.contains(&l) {
                    last.links.push(l);
                }
            }
            parse_org_tags(content_no_nl, &mut last.spans, &mut last.links);
            last.byte_range.end = ByteOffset(seg_end as u64);
            last.content_range.end = ByteOffset((line_start_byte + content_no_nl.len()) as u64);
            last.line_end = line_idx;
        }

        line_start_byte = seg_end;
    }

    BlockTree {
        grammar: DocumentGrammar::OrgOutliner,
        raw_fallback: false,
        page_properties,
        blocks,
    }
}

fn parse_org_inline(text: &str) -> (Vec<InlineSpan>, Vec<OutlinerLink>) {
    let mut spans = Vec::new();
    let mut links = Vec::new();
    let mut buf = String::new();
    let mut i = 0usize;

    let flush = |buf: &mut String, spans: &mut Vec<InlineSpan>, links: &mut Vec<OutlinerLink>| {
        if !buf.is_empty() {
            let chunk = std::mem::take(buf);
            let (s, l) = parse_inline_and_links(&chunk);
            spans.extend(s);
            for link in l {
                if !links.contains(&link) {
                    links.push(link);
                }
            }
        }
    };

    while i < text.len() {
        if text[i..].starts_with("[[")
            && let Some(close_rel) = text[i + 2..].find("]]")
        {
            let inner = &text[i + 2..i + 2 + close_rel];
            let (target_raw, label_opt) = match inner.split_once("][") {
                Some((t, l)) => (t.trim(), Some(l.trim()).filter(|s| !s.is_empty())),
                None => (inner.trim(), None),
            };
            flush(&mut buf, &mut spans, &mut links);
            if let Some(id) = target_raw.strip_prefix("id:") {
                let id_clean = id.trim();
                if !id_clean.is_empty() {
                    let link = OutlinerLink {
                        kind: OutlinerLinkKind::Block,
                        target: id_clean.to_owned(),
                    };
                    if !links.contains(&link) {
                        links.push(link);
                    }
                    spans.push(InlineSpan::BlockRef(id_clean.to_owned()));
                }
            } else if let Some(file_path) = target_raw.strip_prefix("file:") {
                let slug = file_path
                    .trim()
                    .rsplit('/')
                    .next()
                    .unwrap_or(file_path)
                    .trim_end_matches(".org")
                    .trim_end_matches(".md");
                if !slug.is_empty() {
                    let link = OutlinerLink {
                        kind: OutlinerLinkKind::Page,
                        target: slug.to_ascii_lowercase(),
                    };
                    if !links.contains(&link) {
                        links.push(link);
                    }
                    spans.push(InlineSpan::WikiLink(slug.to_owned()));
                }
            } else if is_safe_property_url(target_raw) {
                if let Some(label) = label_opt {
                    spans.push(InlineSpan::ExternalLink {
                        label: label.to_owned(),
                        url: target_raw.to_owned(),
                    });
                } else {
                    spans.push(InlineSpan::Url(target_raw.to_owned()));
                }
            } else if !target_raw.is_empty() {
                let link = OutlinerLink {
                    kind: OutlinerLinkKind::Page,
                    target: target_raw.to_ascii_lowercase(),
                };
                if !links.contains(&link) {
                    links.push(link);
                }
                spans.push(InlineSpan::WikiLink(target_raw.to_owned()));
            }
            i += 2 + close_rel + 2;
            continue;
        }
        if let Some(ch) = text[i..].chars().next() {
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    flush(&mut buf, &mut spans, &mut links);
    (spans, links)
}

fn parse_org_tags(text: &str, spans: &mut Vec<InlineSpan>, links: &mut Vec<OutlinerLink>) {
    let trimmed = text.trim_end();
    if let Some(last_ws) = trimmed.rfind(|c: char| c.is_whitespace()) {
        let tail = &trimmed[last_ws + 1..];
        if tail.len() >= 3 && tail.starts_with(':') && tail.ends_with(':') && !tail.contains(' ') {
            for tag in tail.trim_matches(':').split(':') {
                if !tag.is_empty()
                    && tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    let link = OutlinerLink {
                        kind: OutlinerLinkKind::Tag,
                        target: tag.to_ascii_lowercase(),
                    };
                    if !links.contains(&link) {
                        links.push(link);
                    }
                    spans.push(InlineSpan::Tag(tag.to_owned()));
                }
            }
        }
    }
}

/// Returns raw Markdown for focused/raw-mode blocks and styled spans for unfocused blocks.
pub fn live_preview_for_block<'a>(
    text: &'a str,
    block: &'a OutlinerBlock,
    is_focused: bool,
    raw_mode: bool,
) -> BlockPreview<'a> {
    if is_focused || raw_mode {
        let start = block.content_range.start.0 as usize;
        let end = (block.content_range.end.0 as usize).min(text.len());
        if start <= end && text.is_char_boundary(start) && text.is_char_boundary(end) {
            return BlockPreview::Raw(&text[start..end]);
        }
    }
    BlockPreview::Rendered(&block.spans)
}

/// Returns the exclusive block index of the subtree rooted at `block_idx`.
pub fn subtree_end_idx(tree: &BlockTree, block_idx: usize) -> usize {
    let Some(root) = tree.blocks.get(block_idx) else {
        return block_idx;
    };
    let mut end = block_idx + 1;
    while end < tree.blocks.len() && tree.blocks[end].depth > root.depth {
        end += 1;
    }
    end
}

fn subtree_byte_range(tree: &BlockTree, block_idx: usize) -> Option<(usize, usize)> {
    let start = tree.blocks.get(block_idx)?.byte_range.start.0 as usize;
    let end_idx = subtree_end_idx(tree, block_idx);
    let end = tree.blocks.get(end_idx - 1)?.byte_range.end.0 as usize;
    Some((start, end))
}

fn transform_lines_indent(slice: &str, add: bool) -> Option<String> {
    let mut out = String::with_capacity(slice.len() + if add { 16 } else { 0 });
    for seg in slice.split_inclusive('\n') {
        if add {
            if seg == "\n" || seg == "\r\n" {
                out.push_str(seg);
            } else {
                out.push_str("  ");
                out.push_str(seg);
            }
        } else if let Some(rest) = seg.strip_prefix("  ") {
            out.push_str(rest);
        } else if let Some(rest) = seg.strip_prefix('\t').or_else(|| seg.strip_prefix(' ')) {
            out.push_str(rest);
        } else {
            out.push_str(seg);
        }
    }
    if out == slice { None } else { Some(out) }
}

fn transform_org_headlines(slice: &str, demote: bool) -> Option<String> {
    let mut out = String::with_capacity(slice.len() + if demote { 8 } else { 0 });
    for seg in slice.split_inclusive('\n') {
        let stars = seg.bytes().take_while(|&b| b == b'*').count();
        if (1..=16).contains(&stars) && seg.as_bytes().get(stars) == Some(&b' ') {
            if demote {
                if stars >= 16 {
                    return None;
                }
                out.push('*');
                out.push_str(seg);
            } else if stars > 1 {
                out.push_str(&seg[1..]);
            } else {
                out.push_str(seg);
            }
        } else {
            out.push_str(seg);
        }
    }
    if out == slice { None } else { Some(out) }
}

/// Produces a minimal two-space indent [`TextEdit`] for a `BulletOutliner` block,
/// or demotes an `OrgOutliner` headline by one `*`.
pub fn indent_block_edit(tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.byte_range.start;
    match tree.grammar {
        DocumentGrammar::BulletOutliner => Some(TextEdit {
            range: start..start,
            replacement: String::from("  "),
        }),
        DocumentGrammar::OrgOutliner => {
            if usize::from(block.depth) + 1 >= 16 {
                return None;
            }
            Some(TextEdit {
                range: start..start,
                replacement: String::from("*"),
            })
        }
        DocumentGrammar::ProseSections => None,
    }
}

/// Produces a lossless indent [`TextEdit`] shifting a block and all descendants right by 2 spaces
/// (`BulletOutliner`) or demoting headlines by one `*` (`OrgOutliner`).
pub fn indent_subtree_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let (start, end) = subtree_byte_range(tree, block_idx)?;
    let slice = text.get(start..end)?;
    let replacement = match tree.grammar {
        DocumentGrammar::BulletOutliner => transform_lines_indent(slice, true)?,
        DocumentGrammar::OrgOutliner => transform_org_headlines(slice, true)?,
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Produces a minimal outdent [`TextEdit`] removing up to two leading spaces or one tab
/// (`BulletOutliner`), or promoting an `OrgOutliner` headline by one `*`.
pub fn outdent_block_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.byte_range.start.0 as usize;
    let slice = text.get(start..)?;
    let remove = match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            if slice.starts_with("  ") {
                2usize
            } else if slice.starts_with('\t') || slice.starts_with(' ') {
                1usize
            } else {
                return None;
            }
        }
        DocumentGrammar::OrgOutliner => {
            let stars = slice.bytes().take_while(|&b| b == b'*').count();
            if stars >= 2 && slice.as_bytes().get(stars) == Some(&b' ') {
                1usize
            } else {
                return None;
            }
        }
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset((start + remove) as u64),
        replacement: String::new(),
    })
}

/// Produces a lossless outdent [`TextEdit`] shifting a block and all descendants left by up to 2 spaces
/// (`BulletOutliner`) or promoting headlines by one `*` (`OrgOutliner`).
pub fn outdent_subtree_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let root = tree.blocks.get(block_idx)?;
    let (start, end) = subtree_byte_range(tree, block_idx)?;
    let slice = text.get(start..end)?;
    let replacement = match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            if !(slice.starts_with(' ') || slice.starts_with('\t')) && root.depth == 0 {
                return None;
            }
            transform_lines_indent(slice, false)?
        }
        DocumentGrammar::OrgOutliner => {
            if root.depth == 0 {
                return None;
            }
            transform_org_headlines(slice, false)?
        }
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Swaps a block subtree with the preceding sibling subtree at the same depth.
pub fn move_subtree_up_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let depth = tree.blocks.get(block_idx)?.depth;
    let mut prev_idx = block_idx;
    while prev_idx > 0 {
        prev_idx -= 1;
        let d = tree.blocks[prev_idx].depth;
        if d < depth {
            return None;
        }
        if d == depth {
            let (prev_start, prev_end) = subtree_byte_range(tree, prev_idx)?;
            let (cur_start, cur_end) = subtree_byte_range(tree, block_idx)?;
            let prev_slice = text.get(prev_start..prev_end)?;
            let cur_slice = text.get(cur_start..cur_end)?;
            let between = text.get(prev_end..cur_start)?;
            let mut replacement = String::with_capacity(cur_end - prev_start);
            if !cur_slice.ends_with('\n') && prev_slice.ends_with('\n') {
                replacement.push_str(cur_slice);
                replacement.push('\n');
                replacement.push_str(between);
                replacement.push_str(prev_slice.trim_end_matches('\n'));
            } else {
                replacement.push_str(cur_slice);
                replacement.push_str(between);
                replacement.push_str(prev_slice);
            }
            return Some(TextEdit {
                range: ByteOffset(prev_start as u64)..ByteOffset(cur_end as u64),
                replacement,
            });
        }
    }
    None
}

/// Swaps a block subtree with the following sibling subtree at the same depth.
pub fn move_subtree_down_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let depth = tree.blocks.get(block_idx)?.depth;
    let next_idx = subtree_end_idx(tree, block_idx);
    let next = tree.blocks.get(next_idx)?;
    if next.depth != depth {
        return None;
    }
    move_subtree_up_edit(text, tree, next_idx)
}

/// Inserts a new sibling bullet (`BulletOutliner`) or headline (`OrgOutliner`) after `block_idx`'s subtree.
pub fn insert_sibling_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    initial_body: &str,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let root = tree.blocks.get(block_idx)?;
    let (_, sub_end) = subtree_byte_range(tree, block_idx)?;
    let needs_leading_nl = sub_end > 0
        && !text
            .as_bytes()
            .get(sub_end - 1)
            .is_some_and(|b| *b == b'\n');
    let mut replacement = String::new();
    if needs_leading_nl {
        replacement.push('\n');
    }
    match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let lead_bytes = root.byte_range.start.0 as usize;
            let indent_len = text
                .get(lead_bytes..)
                .map(|s| s.bytes().take_while(|&b| b == b' ' || b == b'\t').count())
                .unwrap_or(0);
            let indent = text.get(lead_bytes..lead_bytes + indent_len).unwrap_or("");
            replacement.push_str(indent);
            replacement.push_str("- ");
        }
        DocumentGrammar::OrgOutliner => {
            let stars = (usize::from(root.depth) + 1).clamp(1, 16);
            for _ in 0..stars {
                replacement.push('*');
            }
            replacement.push(' ');
        }
        DocumentGrammar::ProseSections => return None,
    }
    replacement.push_str(initial_body);
    replacement.push('\n');
    Some(TextEdit {
        range: ByteOffset(sub_end as u64)..ByteOffset(sub_end as u64),
        replacement,
    })
}

/// Splits a focused bullet or Org headline body at `split_body_byte` into two siblings.
pub fn split_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    split_body_byte: usize,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    let body_start = block.content_range.start.0 as usize;
    let body_end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(body_start..body_end)?;
    let split = split_body_byte.min(body.len());
    if !body.is_char_boundary(split) {
        return None;
    }
    let tail = &body[split..];
    let replacement = match tree.grammar {
        DocumentGrammar::BulletOutliner => {
            let indent = "  ".repeat(usize::from(block.depth));
            format!("\n{indent}- {tail}")
        }
        DocumentGrammar::OrgOutliner => {
            let stars = "*".repeat((usize::from(block.depth) + 1).clamp(1, 16));
            format!("\n{stars} {tail}")
        }
        DocumentGrammar::ProseSections => return None,
    };
    Some(TextEdit {
        range: ByteOffset((body_start + split) as u64)..ByteOffset(body_end as u64),
        replacement,
    })
}

/// Merges `block_idx`'s first-line body into the end of the preceding block and removes the marker.
pub fn merge_with_previous_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) || block_idx == 0
    {
        return None;
    }
    let prev = tree.blocks.get(block_idx - 1)?;
    let cur = tree.blocks.get(block_idx)?;
    let prev_body_end = (prev.content_range.end.0 as usize).min(text.len());
    let cur_body_start = cur.content_range.start.0 as usize;
    let cur_body_end = (cur.content_range.end.0 as usize).min(text.len());
    let cur_byte_end = (cur.byte_range.end.0 as usize).min(text.len());
    let cur_body = text.get(cur_body_start..cur_body_end)?;
    if cur_body_end >= prev_body_end && cur_byte_end >= cur_body_end {
        let trailing = &text[cur_body_end..cur_byte_end];
        let keep_nl = trailing
            .strip_prefix("\r\n")
            .or_else(|| trailing.strip_prefix('\n'))
            .unwrap_or(trailing);
        let mut replacement = String::from(cur_body);
        if !keep_nl.is_empty() {
            replacement.push('\n');
            replacement.push_str(keep_nl.trim_end_matches('\n'));
        }
        let end_trim =
            usize::from(text.as_bytes().get(cur_byte_end.saturating_sub(1)) == Some(&b'\n'));
        return Some(TextEdit {
            range: ByteOffset(prev_body_end as u64)
                ..ByteOffset(cur_byte_end.saturating_sub(end_trim) as u64),
            replacement,
        });
    }
    None
}

/// Deletes a block and all its descendant blocks cleanly.
pub fn delete_subtree_edit(tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) {
        return None;
    }
    let (start, end) = subtree_byte_range(tree, block_idx)?;
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(end as u64),
        replacement: String::new(),
    })
}

/// Cycles a block's leading task marker (`TODO -> DOING -> DONE -> TODO`).
pub fn toggle_task_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let marker = block.task_state?;
    let start = block.content_range.start.0 as usize;
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    let (_, len) = TaskMarker::parse_leading(body)?;
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset((start + len) as u64),
        replacement: marker.next_cycle().as_keyword().to_owned(),
    })
}

/// Returns block indices declaring `collapsed:: true` in their block properties.
pub fn initial_collapsed_indices(tree: &BlockTree) -> std::collections::BTreeSet<usize> {
    let mut out = std::collections::BTreeSet::new();
    for (idx, block) in tree.blocks.iter().enumerate() {
        if block.properties.iter().any(|p| {
            p.key.eq_ignore_ascii_case("collapsed") && p.value.trim().eq_ignore_ascii_case("true")
        }) {
            out.insert(idx);
        }
    }
    out
}

/// Maps block-keyed view indices (folds, zoom) across one `TextEdit` reparse.
///
/// A block before the edit keeps its index. A block after the edit shifts by the
/// net byte change. A block inside the replaced span maps by its rank among the
/// blocks in that span, and drops when the new span holds fewer blocks. A caller
/// that reorders blocks (a subtree move) must map the indices itself instead.
pub fn remap_block_indices_after_edit(
    old_tree: &BlockTree,
    indices: &std::collections::BTreeSet<usize>,
    edit: &TextEdit,
    new_tree: &BlockTree,
) -> std::collections::BTreeSet<usize> {
    indices
        .iter()
        .filter_map(|&idx| remap_block_index_after_edit(old_tree, idx, edit, new_tree))
        .collect()
}

/// Maps one block index across a single `TextEdit` reparse.
///
/// Returns the new index, or `None` when the edit removed the block.
pub fn remap_block_index_after_edit(
    old_tree: &BlockTree,
    old_idx: usize,
    edit: &TextEdit,
    new_tree: &BlockTree,
) -> Option<usize> {
    let block = old_tree.blocks.get(old_idx)?;
    let old_start = block.byte_range.start.0 as usize;
    let edit_start = edit.range.start.0 as usize;
    let edit_end = edit.range.end.0 as usize;
    if edit_end < edit_start {
        return None;
    }
    let removed = edit_end - edit_start;
    let inserted = edit.replacement.len();

    if old_start < edit_start {
        return new_block_at_start(new_tree, old_start);
    }
    if old_start >= edit_end {
        return new_block_at_start(new_tree, old_start - removed + inserted);
    }

    // The block start sits inside the replaced span. The edit kept the order of the
    // blocks it rewrote, so map the block by its rank in the span. A shorter new
    // span drops the block.
    let span = |tree: &BlockTree, span_end: usize| -> Vec<usize> {
        (0..tree.blocks.len())
            .filter(|&idx| {
                (edit_start..span_end).contains(&(tree.blocks[idx].byte_range.start.0 as usize))
            })
            .collect()
    };
    let old_span = span(old_tree, edit_end);
    let new_span = span(new_tree, edit_start + inserted);
    let rank = old_span.iter().position(|&idx| idx == old_idx)?;
    new_span.get(rank).copied()
}

fn new_block_at_start(tree: &BlockTree, start: usize) -> Option<usize> {
    tree.blocks
        .iter()
        .position(|block| block.byte_range.start.0 as usize == start)
}

fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 30,
    }
}

fn ymd_to_civil_days(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_days_to_ymd(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + i64::from(m <= 2)) as i32, m as u32, d as u32)
}

fn weekday_abbrev_from_ymd(y: i32, m: u32, d: u32) -> &'static str {
    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days = ymd_to_civil_days(y, m, d);
    let idx = (days + 3).rem_euclid(7) as usize;
    NAMES[idx]
}

fn advance_ymd(y: i32, m: u32, d: u32, count: u32, unit: char) -> Option<(i32, u32, u32)> {
    match unit.to_ascii_lowercase() {
        'd' => Some(civil_days_to_ymd(
            ymd_to_civil_days(y, m, d).checked_add(i64::from(count))?,
        )),
        'w' => Some(civil_days_to_ymd(
            ymd_to_civil_days(y, m, d).checked_add(i64::from(count).checked_mul(7)?)?,
        )),
        'm' => {
            let total_m = (i64::from(y) * 12) + i64::from(m.saturating_sub(1)) + i64::from(count);
            let ny = i32::try_from(total_m.div_euclid(12)).ok()?;
            let nm = (total_m.rem_euclid(12) as u32) + 1;
            let nd = d.min(days_in_month(ny, nm));
            Some((ny, nm, nd))
        }
        'y' => {
            let ny = y.checked_add(i32::try_from(count).ok()?)?;
            let nd = d.min(days_in_month(ny, m));
            Some((ny, m, nd))
        }
        _ => None,
    }
}

fn parse_repeater_token(tok: &str) -> Option<(u32, char)> {
    let rest = tok
        .strip_prefix("++")
        .or_else(|| tok.strip_prefix(".+"))
        .or_else(|| tok.strip_prefix('+'))?;
    if rest.len() < 2 {
        return None;
    }
    let unit = rest.chars().last()?;
    if !matches!(unit.to_ascii_lowercase(), 'd' | 'w' | 'm' | 'y') {
        return None;
    }
    let num_str = &rest[..rest.len() - unit.len_utf8()];
    let count = num_str.parse::<u32>().ok()?;
    if !(1..=3650).contains(&count) {
        return None;
    }
    Some((count, unit))
}

fn advance_repeater_timestamps(block_slice: &str) -> Option<String> {
    let mut out = String::with_capacity(block_slice.len());
    let mut rest = block_slice;
    let mut changed = false;
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else {
            out.push_str(&rest[open..]);
            return changed.then_some(out);
        };
        let inside = &after[..close];
        let mut updated = None;
        if inside.len() >= 10 {
            let b = inside.as_bytes();
            if b[4] == b'-'
                && b[7] == b'-'
                && b[0..4].iter().all(u8::is_ascii_digit)
                && b[5..7].iter().all(u8::is_ascii_digit)
                && b[8..10].iter().all(u8::is_ascii_digit)
                && let (Ok(y), Ok(m), Ok(d)) = (
                    inside[0..4].parse::<i32>(),
                    inside[5..7].parse::<u32>(),
                    inside[8..10].parse::<u32>(),
                )
                && (1..=12).contains(&m)
                && (1..=31).contains(&d)
            {
                let tokens: Vec<&str> = inside.split_whitespace().collect();
                if let Some((count, unit)) =
                    tokens.iter().skip(1).find_map(|t| parse_repeater_token(t))
                    && let Some((ny, nm, nd)) = advance_ymd(y, m, d, count, unit)
                {
                    let new_dow = weekday_abbrev_from_ymd(ny, nm, nd);
                    let mut parts = Vec::with_capacity(tokens.len());
                    parts.push(format!("{ny:04}-{nm:02}-{nd:02}"));
                    for tok in tokens.iter().skip(1) {
                        if matches!(*tok, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun") {
                            parts.push(new_dow.to_owned());
                        } else {
                            parts.push((*tok).to_owned());
                        }
                    }
                    updated = Some(format!("<{}>", parts.join(" ")));
                }
            }
        }
        if let Some(new_ts) = updated {
            out.push_str(&new_ts);
            changed = true;
        } else {
            out.push('<');
            out.push_str(inside);
            out.push('>');
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// Adds or cycles a task keyword honoring `preferred_workflow` (`LATER`/`NOW` vs `TODO`/`DOING`).
///
/// When completing a task containing a repeating timestamp (`+1d`, `.+1w`, `++1m`, `+1y`),
/// advances the timestamp and resets the marker to `TODO` (or `LATER`).
pub fn toggle_task_with_workflow_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    prefer_later_now: bool,
) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.content_range.start.0 as usize;
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    if let Some((marker, len)) = TaskMarker::parse_leading(body) {
        let next = if prefer_later_now {
            match marker {
                TaskMarker::Later => TaskMarker::Now,
                TaskMarker::Now => TaskMarker::Done,
                TaskMarker::Done => TaskMarker::Later,
                other => other.next_cycle(),
            }
        } else {
            marker.next_cycle()
        };
        if next == TaskMarker::Done {
            let block_start = block.byte_range.start.0 as usize;
            let block_end = (block.byte_range.end.0 as usize).min(text.len());
            if let Some(full_block) = text.get(block_start..block_end)
                && let Some(mut advanced) = advance_repeater_timestamps(full_block)
            {
                let rel = start.saturating_sub(block_start);
                if rel + len <= advanced.len()
                    && advanced.is_char_boundary(rel)
                    && advanced.is_char_boundary(rel + len)
                {
                    let reset_kw = if prefer_later_now { "LATER" } else { "TODO" };
                    advanced.replace_range(rel..rel + len, reset_kw);
                    return Some(TextEdit {
                        range: ByteOffset(block_start as u64)..ByteOffset(block_end as u64),
                        replacement: advanced,
                    });
                }
            }
        }
        return Some(TextEdit {
            range: ByteOffset(start as u64)..ByteOffset((start + len) as u64),
            replacement: next.as_keyword().to_owned(),
        });
    }
    let prefix = if prefer_later_now { "LATER " } else { "TODO " };
    Some(TextEdit {
        range: ByteOffset(start as u64)..ByteOffset(start as u64),
        replacement: prefix.to_owned(),
    })
}

/// Cycles block priority (`None -> [#A] -> [#B] -> [#C] -> None`).
pub fn cycle_priority_edit(text: &str, tree: &BlockTree, block_idx: usize) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    let start = block.content_range.start.0 as usize;
    let end = (block.content_range.end.0 as usize).min(text.len());
    let body = text.get(start..end)?;
    let task_offset = match TaskMarker::parse_leading(body) {
        Some((_, len)) => {
            let ws = body[len..].len() - body[len..].trim_start().len();
            len + ws
        }
        None => 0,
    };
    let rest = &body[task_offset..];
    let prio_pos = start + task_offset;
    for (cur, next) in [
        ("[#A] ", "[#B] "),
        ("[#B] ", "[#C] "),
        ("[#C] ", ""),
        ("[#A]", "[#B]"),
        ("[#B]", "[#C]"),
        ("[#C]", ""),
    ] {
        if rest.starts_with(cur) {
            return Some(TextEdit {
                range: ByteOffset(prio_pos as u64)..ByteOffset((prio_pos + cur.len()) as u64),
                replacement: next.to_owned(),
            });
        }
    }
    Some(TextEdit {
        range: ByteOffset(prio_pos as u64)..ByteOffset(prio_pos as u64),
        replacement: "[#A] ".to_owned(),
    })
}

/// Inserts an indented `id:: <uuid_str>` property line under `block_idx` if missing.
pub fn ensure_block_uuid_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    uuid_str: &str,
) -> Option<TextEdit> {
    if tree.grammar != DocumentGrammar::BulletOutliner || uuid_str.trim().is_empty() {
        return None;
    }
    let block = tree.blocks.get(block_idx)?;
    if block.explicit_uuid.is_some() {
        return None;
    }
    let end = (block.byte_range.end.0 as usize).min(text.len());
    let indent = "  ".repeat(usize::from(block.depth) + 1);
    let needs_nl = end > 0 && text.as_bytes().get(end - 1) != Some(&b'\n');
    let mut replacement = String::new();
    if needs_nl {
        replacement.push('\n');
    }
    replacement.push_str(&indent);
    replacement.push_str("id:: ");
    replacement.push_str(uuid_str.trim());
    replacement.push('\n');
    Some(TextEdit {
        range: ByteOffset(end as u64)..ByteOffset(end as u64),
        replacement,
    })
}

/// Replaces only a block's editable body range without touching indentation or bullet syntax.
pub fn replace_block_body_edit(
    tree: &BlockTree,
    block_idx: usize,
    new_body: &str,
) -> Option<TextEdit> {
    let block = tree.blocks.get(block_idx)?;
    Some(TextEdit {
        range: block.content_range.clone(),
        replacement: new_body.to_owned(),
    })
}

/// Reusable Logseq block template parsed from `template:: <name>` properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlinerTemplate {
    pub name: String,
    pub include_parent: bool,
    /// `(relative_depth, body_text)` entries in DFS outline order.
    pub lines: Vec<(u16, String)>,
}

fn civil_ymd_from_unix_days_tpl(days: i64) -> (i32, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u32, d as u32)
}

fn unix_days_from_civil_tpl(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Extracts all `template:: <name>` subtrees from a parsed outliner document.
pub fn extract_templates(text: &str, tree: &BlockTree) -> Vec<OutlinerTemplate> {
    let mut out = Vec::new();
    for (idx, block) in tree.blocks.iter().enumerate() {
        let Some(name_prop) = block.properties.iter().find(|p| p.key == "template") else {
            continue;
        };
        let name = name_prop.value.trim();
        if name.is_empty() || name.chars().count() > 128 {
            continue;
        }
        let include_parent = !block
            .properties
            .iter()
            .find(|p| p.key == "template-including-parent")
            .is_some_and(|p| p.value.trim().eq_ignore_ascii_case("false"));
        let end = subtree_end_idx(tree, idx).min(idx.saturating_add(64));
        let base_depth = block.depth;
        let mut lines = Vec::new();
        for (cur_idx, cur) in tree.blocks.iter().enumerate().take(end).skip(idx) {
            if cur_idx == idx && !include_parent {
                continue;
            }
            let raw_rel = cur.depth.saturating_sub(base_depth);
            let rel_depth = if include_parent {
                raw_rel
            } else {
                raw_rel.saturating_sub(1)
            };
            let start = cur.content_range.start.0 as usize;
            let stop = (cur.content_range.end.0 as usize).min(text.len());
            let body = text.get(start..stop).unwrap_or("").trim().to_owned();
            lines.push((rel_depth, body));
        }
        if !lines.is_empty() {
            out.push(OutlinerTemplate {
                name: name.to_owned(),
                include_parent,
                lines,
            });
        }
    }
    out
}

/// Expands passive `<% today %>`, `<% tomorrow %>`, and `<% yesterday %>` placeholders.
pub fn expand_template_placeholders(body: &str, today_ymd: (i32, u32, u32)) -> String {
    let today_days = unix_days_from_civil_tpl(today_ymd.0, today_ymd.1, today_ymd.2);
    let fmt_day = |delta: i64| -> String {
        let (y, m, d) = civil_ymd_from_unix_days_tpl(today_days.saturating_add(delta));
        format!("[[{y:04}-{m:02}-{d:02}]]")
    };
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(open) = rest.find("<%") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("%>") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let token = after[..close].trim().to_ascii_lowercase();
        match token.as_str() {
            "today" => out.push_str(&fmt_day(0)),
            "tomorrow" => out.push_str(&fmt_day(1)),
            "yesterday" => out.push_str(&fmt_day(-1)),
            _ => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// Inserts an expanded [`OutlinerTemplate`] cleanly after `block_idx`'s subtree.
pub fn insert_template_after_block_edit(
    text: &str,
    tree: &BlockTree,
    block_idx: usize,
    template: &OutlinerTemplate,
    today_ymd: (i32, u32, u32),
) -> Option<TextEdit> {
    if !matches!(
        tree.grammar,
        DocumentGrammar::BulletOutliner | DocumentGrammar::OrgOutliner
    ) || template.lines.is_empty()
    {
        return None;
    }
    let root = tree.blocks.get(block_idx)?;
    let (_, sub_end) = subtree_byte_range(tree, block_idx)?;
    let base_depth = root.depth;
    let mut replacement = String::new();
    if sub_end > 0
        && !text
            .as_bytes()
            .get(sub_end - 1)
            .is_some_and(|b| *b == b'\n')
    {
        replacement.push('\n');
    }
    for (rel_depth, raw_body) in &template.lines {
        let expanded = expand_template_placeholders(raw_body, today_ymd);
        let depth = base_depth.saturating_add(*rel_depth);
        match tree.grammar {
            DocumentGrammar::BulletOutliner => {
                replacement.push_str(&"  ".repeat(usize::from(depth)));
                replacement.push_str("- ");
            }
            DocumentGrammar::OrgOutliner => {
                let stars = (usize::from(depth) + 1).clamp(1, 16);
                for _ in 0..stars {
                    replacement.push('*');
                }
                replacement.push(' ');
            }
            DocumentGrammar::ProseSections => return None,
        }
        replacement.push_str(&expanded);
        replacement.push('\n');
    }
    Some(TextEdit {
        range: ByteOffset(sub_end as u64)..ByteOffset(sub_end as u64),
        replacement,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::{RopeBuffer, TextBuffer};
    use proptest::prelude::*;

    #[test]
    fn bare_pages_outside_marked_vault_stays_prose_sections() {
        let doc = "- item one\n- item two\n";
        assert_eq!(
            detect_document_grammar("pages/index.md", false, doc),
            DocumentGrammar::ProseSections
        );
        let tree = parse_outliner("pages/index.md", false, doc);
        assert_eq!(tree.grammar, DocumentGrammar::ProseSections);
        assert!(indent_block_edit(&tree, 0).is_none());
    }

    #[test]
    fn sync_markers_and_plan_files_stay_prose_sections() {
        let sync_doc = "- bullet\n<!-- srx:sync:start:counts -->\n<!-- srx:sync:end:counts -->\n";
        assert_eq!(
            detect_document_grammar("pages/doc.md", true, sync_doc),
            DocumentGrammar::ProseSections
        );
        let plan_doc = "- task bullet\n";
        assert_eq!(
            detect_document_grammar("plan/tasks/t-01.md", true, plan_doc),
            DocumentGrammar::ProseSections
        );
    }

    #[test]
    fn bullet_outliner_parses_links_props_tasks_embeds_and_hierarchy() {
        let doc = "- TODO [#A] Review [[Architecture]] #design ((1111-2222)) {{embed-code src/lib.rs:10}} {{embed-thread thr-1}} {{embed-terminal build}}\n  id:: abc-123\n  owner:: sarvex\n  - Child note https://sharbh.dev\n";
        let tree = parse_outliner("journals/2026_12_26.md", true, doc);
        assert_eq!(tree.grammar, DocumentGrammar::BulletOutliner);
        assert!(!tree.raw_fallback);
        assert_eq!(tree.blocks.len(), 2);
        let b0 = &tree.blocks[0];
        assert_eq!(b0.depth, 0);
        assert_eq!(b0.parent, None);
        assert_eq!(b0.explicit_uuid.as_deref(), Some("abc-123"));
        assert_eq!(b0.task_state, Some(TaskMarker::Todo));
        assert_eq!(b0.priority, Some(1));
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Page && l.target == "Architecture")
        );
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Tag && l.target == "design")
        );
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Block && l.target == "1111-2222")
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::EmbedCode(v) if v == "src/lib.rs:10"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::EmbedThread(v) if v == "thr-1"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::EmbedTerminal(v) if v == "build"))
        );
        assert_eq!(tree.blocks[1].depth, 1);
        assert_eq!(tree.blocks[1].parent, Some(0));

        assert!(matches!(
            live_preview_for_block(doc, b0, true, false),
            BlockPreview::Raw(_)
        ));
        assert!(matches!(
            live_preview_for_block(doc, b0, false, false),
            BlockPreview::Rendered(_)
        ));
    }

    #[test]
    fn raw_fallback_triggers_above_600_kib() {
        let oversized = "- a\n".repeat((MAX_OUTLINER_BYTES / 4) + 16);
        assert!(oversized.len() > MAX_OUTLINER_BYTES);
        let tree = parse_outliner("journals/2026_12_26.md", true, &oversized);
        assert!(tree.raw_fallback);
        assert!(tree.blocks.is_empty());
    }

    #[test]
    fn slug_and_url_safety_guards_reject_traversal_reserved_and_unsafe_schemes() {
        assert_eq!(
            normalize_page_slug("My Note").ok().as_deref(),
            Some("my note")
        );
        assert_eq!(
            normalize_page_slug("Project/Design").ok().as_deref(),
            Some("project/design")
        );
        assert_eq!(
            normalize_page_slug("Project___Design").ok().as_deref(),
            Some("project/design")
        );
        assert!(normalize_page_slug("../etc/passwd").is_err());
        assert!(normalize_page_slug("/etc/passwd").is_err());
        assert!(normalize_page_slug("foo//bar").is_err());
        assert!(normalize_page_slug("foo/").is_err());
        assert!(normalize_page_slug("foo\\bar").is_err());
        assert!(normalize_page_slug("proj/CON").is_err());
        assert!(normalize_page_slug("CON").is_err());
        assert!(normalize_page_slug("nul.md").is_err());
        assert!(is_safe_property_url("https://sharbh.dev"));
        assert!(is_safe_property_url("http://localhost:3000"));
        assert!(!is_safe_property_url("javascript:alert(1)"));
        assert!(!is_safe_property_url("file:///etc/passwd"));
        assert!(!is_safe_property_url("data:text/html,hi"));
    }

    #[test]
    fn task_toggle_and_indent_outdent_produce_exact_edits() {
        let doc = "- TODO Ship core\n";
        let tree = parse_outliner("journals/2026_12_26.md", true, doc);
        let mut buf = RopeBuffer::from_str(doc);
        let Some(toggle) = toggle_task_edit(doc, &tree, 0) else {
            panic!("missing toggle edit");
        };
        assert!(buf.apply_batch(buf.rev(), &[toggle]).is_ok());
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
                .unwrap_or_default(),
            "- DOING Ship core\n"
        );

        let Some(indent) = indent_block_edit(&tree, 0) else {
            panic!("missing indent edit");
        };
        let mut buf2 = RopeBuffer::from_str(doc);
        assert!(buf2.apply_batch(buf2.rev(), &[indent]).is_ok());
        let indented = buf2
            .slice_utf8(ByteOffset(0)..buf2.len_bytes())
            .unwrap_or_default();
        assert_eq!(indented, "  - TODO Ship core\n");

        let tree2 = parse_outliner("journals/2026_12_26.md", true, &indented);
        let Some(outdent) = outdent_block_edit(&indented, &tree2, 0) else {
            panic!("missing outdent edit");
        };
        assert!(buf2.apply_batch(buf2.rev(), &[outdent]).is_ok());
        assert_eq!(
            buf2.slice_utf8(ByteOffset(0)..buf2.len_bytes())
                .unwrap_or_default(),
            doc
        );
    }

    proptest! {
        #[test]
        fn prose_body_replace_preserves_surrounding_lines(
            prefix in "[a-zA-Z0-9😀]{1,12}",
            body in "[a-zA-Z0-9 🚀]{1,24}",
            next in "[a-zA-Z0-9 ]{0,12}",
        ) {
            let doc = format!("{prefix}\n{next}\n");
            let tree = parse_outliner("README.md", false, &doc);
            if let Some(edit) = replace_block_body_edit(&tree, 0, &body) {
                let mut buf = RopeBuffer::from_str(&doc);
                prop_assert!(buf.apply_batch(buf.rev(), &[edit]).is_ok());
                let updated = buf
                    .slice_utf8(ByteOffset(0)..buf.len_bytes())
                    .unwrap_or_default();
                let expected_suffix = format!("\n{next}\n");
                prop_assert!(updated.contains(&body));
                prop_assert!(updated.ends_with(&expected_suffix));
            }
        }
    }

    #[test]
    fn org_outliner_parses_headlines_drawers_links_tags_and_passive_src() {
        let org = "#+TITLE: Architecture Notes\n* TODO [#A] Core Design :rust:arch:\n:PROPERTIES:\n:ID: org-uuid-1\n:OWNER: sarvex\n:END:\nSee [[file:specs/proto.org][Proto Spec]] and ((1111-2222)).\n#+BEGIN_SRC sh\nrm -rf / # never executed\n#+END_SRC\n** DONE Subtask\n";
        assert_eq!(
            detect_document_grammar("pages/arch.org", false, org),
            DocumentGrammar::ProseSections
        );
        let tree = parse_outliner("pages/arch.org", true, org);
        assert_eq!(tree.grammar, DocumentGrammar::OrgOutliner);
        assert!(!tree.raw_fallback);
        assert_eq!(tree.blocks.len(), 3);
        let h1 = &tree.blocks[1];
        assert_eq!(h1.depth, 0);
        assert_eq!(h1.task_state, Some(TaskMarker::Todo));
        assert_eq!(h1.priority, Some(1));
        assert_eq!(h1.explicit_uuid.as_deref(), Some("org-uuid-1"));
        assert!(
            h1.properties
                .iter()
                .any(|p| p.key == "owner" && p.value == "sarvex")
        );
        assert!(
            h1.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Tag && l.target == "rust")
        );
        assert!(
            h1.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Page && l.target == "proto")
        );
        let h2 = &tree.blocks[2];
        assert_eq!(h2.depth, 1);
        assert_eq!(h2.parent, Some(1));
        assert_eq!(h2.task_state, Some(TaskMarker::Done));

        let big = "* item\n".repeat((MAX_OUTLINER_BYTES / 7) + 16);
        let big_tree = parse_outliner("pages/big.org", true, &big);
        assert_eq!(big_tree.grammar, DocumentGrammar::OrgOutliner);
        assert!(big_tree.raw_fallback);
    }

    #[test]
    fn multiline_blocks_frontmatter_inline_code_precedence_and_planning_dates() {
        let doc = "title:: My Vault Page\nalias:: mvp, alpha\n- TODO Review [[Main]] SCHEDULED: <2026-12-28 Mon 09:30>\n  Continuation with [[Second]] and #real-tag and `[[NotALink]]` and `#not-a-tag`\n  ==hi== ~~gone~~ #[[Multi Word]] [lbl]([[Aliased]]) {{embed [[EmbP]]}} {{embed ((u-99))}} {{cloze ans}}\n  id:: block-1\n  - Child\n";
        let tree = parse_outliner("pages/mvp.md", true, doc);
        assert_eq!(tree.grammar, DocumentGrammar::BulletOutliner);
        assert_eq!(tree.page_properties.len(), 2);
        assert_eq!(tree.page_properties[0].key, "title");
        let b0 = &tree.blocks[0];
        assert_eq!(b0.explicit_uuid.as_deref(), Some("block-1"));
        assert!(b0.scheduled_ns.is_some());
        assert!(b0.due_ns().is_some());
        assert!(b0.links.iter().any(|l| l.target == "Main"));
        assert!(b0.links.iter().any(|l| l.target == "Second"));
        assert!(b0.links.iter().any(|l| l.target == "real-tag"));
        assert!(b0.links.iter().any(|l| l.target == "Multi Word"));
        assert!(b0.links.iter().any(|l| l.target == "Aliased"));
        assert!(b0.links.iter().any(|l| l.target == "EmbP"));
        assert!(
            b0.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Block && l.target == "u-99")
        );
        assert!(!b0.links.iter().any(|l| l.target == "NotALink"));
        assert!(!b0.links.iter().any(|l| l.target == "not-a-tag"));
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Highlight(v) if v == "hi"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Strike(v) if v == "gone"))
        );
        assert!(
            b0.spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Cloze(v) if v == "ans"))
        );
    }

    #[test]
    fn org_outliner_emits_no_bogus_file_brackets_link() {
        let org = "* TODO See [[file:specs/proto.org][Proto Spec]]\n";
        let tree = parse_outliner("pages/org.org", true, org);
        let h = &tree.blocks[0];
        assert!(
            h.links
                .iter()
                .any(|l| l.kind == OutlinerLinkKind::Page && l.target == "proto")
        );
        assert!(!h.links.iter().any(|l| l.target.contains("][")));
    }

    #[test]
    fn labeled_external_links_parse_safely_in_markdown_and_org() {
        let md = "- Read [Sharbh Docs](https://sharbh.dev) and [note] see [API](http://localhost:8080/api) not [bad](javascript:alert(1)) or [local](file:///etc/passwd) or ![img](https://example.com/a.png)\n";
        let tree = parse_outliner("journals/2026_12_28.md", true, md);
        let spans = &tree.blocks[0].spans;
        assert!(spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::ExternalLink { label, url }
                    if label == "Sharbh Docs" && url == "https://sharbh.dev"
            )
        }));
        assert!(spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::ExternalLink { label, url }
                    if label == "API" && url == "http://localhost:8080/api"
            )
        }));
        assert!(
            spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Text(t) if t.contains("[note] see ")))
        );
        assert!(
            !spans
                .iter()
                .any(|s| matches!(s, InlineSpan::ExternalLink { url, .. } if url.contains("javascript:") || url.contains("file:") || url.contains("a.png")))
        );
        assert!(!spans.iter().any(
            |s| matches!(s, InlineSpan::Url(u) if u.contains("javascript:") || u.contains("file:"))
        ));

        let org = "* See [[https://sharbh.dev][Sharbh Org]] and [[https://example.org]]\n";
        let org_tree = parse_outliner("pages/links.org", true, org);
        let org_spans = &org_tree.blocks[0].spans;
        assert!(org_spans.iter().any(|s| {
            matches!(
                s,
                InlineSpan::ExternalLink { label, url }
                    if label == "Sharbh Org" && url == "https://sharbh.dev"
            )
        }));
        assert!(
            org_spans
                .iter()
                .any(|s| matches!(s, InlineSpan::Url(u) if u == "https://example.org"))
        );
    }

    #[test]
    fn subtree_move_split_merge_priority_workflow_and_uuid_ops()
    -> Result<(), Box<dyn std::error::Error>> {
        let doc = "- First\n  - Child A\n- Second\n";
        let tree = parse_outliner("journals/2026_12_27.md", true, doc);
        let edit_down = move_subtree_down_edit(doc, &tree, 0).ok_or("move down")?;
        let mut buf = RopeBuffer::from_str(doc);
        buf.apply_batch(buf.rev(), &[edit_down])?;
        let moved = buf
            .slice_utf8(ByteOffset(0)..buf.len_bytes())
            .unwrap_or_default();
        assert_eq!(moved, "- Second\n- First\n  - Child A\n");

        let t2 = parse_outliner("journals/2026_12_27.md", true, "- alpha beta\n");
        let sp = split_block_edit("- alpha beta\n", &t2, 0, 6).ok_or("split")?;
        let mut b2 = RopeBuffer::from_str("- alpha beta\n");
        b2.apply_batch(b2.rev(), &[sp])?;
        assert_eq!(
            b2.slice_utf8(ByteOffset(0)..b2.len_bytes())
                .unwrap_or_default(),
            "- alpha \n- beta\n"
        );

        let wf = toggle_task_with_workflow_edit("- alpha beta\n", &t2, 0, true).ok_or("wf")?;
        let mut b3 = RopeBuffer::from_str("- alpha beta\n");
        b3.apply_batch(b3.rev(), &[wf])?;
        assert_eq!(
            b3.slice_utf8(ByteOffset(0)..b3.len_bytes())
                .unwrap_or_default(),
            "- LATER alpha beta\n"
        );

        let pr = cycle_priority_edit("- alpha beta\n", &t2, 0).ok_or("prio")?;
        let mut b4 = RopeBuffer::from_str("- alpha beta\n");
        b4.apply_batch(b4.rev(), &[pr])?;
        assert_eq!(
            b4.slice_utf8(ByteOffset(0)..b4.len_bytes())
                .unwrap_or_default(),
            "- [#A] alpha beta\n"
        );

        let uid = ensure_block_uuid_edit("- alpha beta\n", &t2, 0, "u-123").ok_or("uuid")?;
        let mut b5 = RopeBuffer::from_str("- alpha beta\n");
        b5.apply_batch(b5.rev(), &[uid])?;
        assert_eq!(
            b5.slice_utf8(ByteOffset(0)..b5.len_bytes())
                .unwrap_or_default(),
            "- alpha beta\n  id:: u-123\n"
        );
        Ok(())
    }

    #[test]
    fn org_outliner_structural_edits_demote_promote_split_merge_move_and_delete()
    -> Result<(), Box<dyn std::error::Error>> {
        let apply = |src: &str, edit: TextEdit| -> Result<String, Box<dyn std::error::Error>> {
            let mut b = RopeBuffer::from_str(src);
            b.apply_batch(b.rev(), &[edit])?;
            Ok(b.slice_utf8(ByteOffset(0)..b.len_bytes())
                .unwrap_or_default())
        };

        let doc = "* First\n:PROPERTIES:\n:ID: u-1\n:END:\n** Child A\n* Second\n";
        let tree = parse_outliner("pages/spec.org", true, doc);
        assert_eq!(tree.grammar, DocumentGrammar::OrgOutliner);

        let demoted = apply(doc, indent_subtree_edit(doc, &tree, 0).ok_or("demote")?)?;
        assert!(
            demoted.starts_with("** First\n:PROPERTIES:\n:ID: u-1\n:END:\n*** Child A\n* Second\n")
        );

        let dtree = parse_outliner("pages/spec.org", true, &demoted);
        let promoted = apply(
            &demoted,
            outdent_subtree_edit(&demoted, &dtree, 0).ok_or("promote")?,
        )?;
        assert_eq!(promoted, doc);
        assert!(outdent_subtree_edit(doc, &tree, 0).is_none());

        let moved = apply(
            doc,
            move_subtree_down_edit(doc, &tree, 0).ok_or("move down")?,
        )?;
        assert!(moved.starts_with("* Second\n* First\n"));

        let mtree = parse_outliner("pages/spec.org", true, &moved);
        let moved_back = apply(
            &moved,
            move_subtree_up_edit(&moved, &mtree, 1).ok_or("move up")?,
        )?;
        assert_eq!(moved_back, doc);

        let sib = apply(
            doc,
            insert_sibling_block_edit(doc, &tree, 0, "Middle").ok_or("sibling")?,
        )?;
        assert!(sib.contains("* Middle\n* Second\n"));

        let deleted = apply(doc, delete_subtree_edit(&tree, 0).ok_or("delete")?)?;
        assert_eq!(deleted, "* Second\n");

        let pair = "** alpha beta\n";
        let ptree = parse_outliner("pages/p.org", true, pair);
        let split = apply(pair, split_block_edit(pair, &ptree, 0, 6).ok_or("split")?)?;
        assert_eq!(split, "** alpha \n** beta\n");

        let stree = parse_outliner("pages/p.org", true, &split);
        let merged = apply(
            &split,
            merge_with_previous_block_edit(&split, &stree, 1).ok_or("merge")?,
        )?;
        assert_eq!(merged, "** alpha beta\n");

        // 16-star heading refuses further demotion.
        let deep = format!("{} Deep\n", "*".repeat(16));
        let deep_tree = parse_outliner("pages/deep.org", true, &deep);
        assert!(indent_block_edit(&deep_tree, 0).is_none());
        assert!(indent_subtree_edit(&deep, &deep_tree, 0).is_none());
        Ok(())
    }

    #[test]
    fn extract_and_insert_templates_md_and_org_with_date_placeholders() -> Result<(), &'static str>
    {
        let tpl_doc = "- Standup\n  template:: standup\n  template-including-parent:: false\n  - Yesterday <% yesterday %>\n  - Today <% today %>\n  - Tomorrow <% tomorrow %>\n- Full\n  template:: full\n  - Child\n";
        let tpl_tree = parse_outliner("pages/templates.md", true, tpl_doc);
        let tpls = extract_templates(tpl_doc, &tpl_tree);
        assert_eq!(tpls.len(), 2);
        assert!(!tpls[0].include_parent);
        assert_eq!(tpls[0].lines.len(), 3);
        assert!(tpls[1].include_parent);
        assert_eq!(tpls[1].lines.len(), 2);

        let target_md = "- Notes\n";
        let target_tree = parse_outliner("journals/2026_12_28.md", true, target_md);
        let edit_md =
            insert_template_after_block_edit(target_md, &target_tree, 0, &tpls[0], (2026, 12, 28))
                .ok_or("md template edit")?;
        let mut out_md = target_md.to_owned();
        out_md.replace_range(
            edit_md.range.start.0 as usize..edit_md.range.end.0 as usize,
            &edit_md.replacement,
        );
        assert!(out_md.contains("- Yesterday [[2026-12-27]]\n"));
        assert!(out_md.contains("- Today [[2026-12-28]]\n"));
        assert!(out_md.contains("- Tomorrow [[2026-12-29]]\n"));
        assert!(!out_md.contains("Standup"));

        let target_org = "* Notes\n";
        let org_tree = parse_outliner("journals/2026_12_28.org", true, target_org);
        let edit_org =
            insert_template_after_block_edit(target_org, &org_tree, 0, &tpls[1], (2026, 12, 28))
                .ok_or("org template edit")?;
        let mut out_org = target_org.to_owned();
        out_org.replace_range(
            edit_org.range.start.0 as usize..edit_org.range.end.0 as usize,
            &edit_org.replacement,
        );
        assert!(out_org.contains("* Full\n** Child\n"));
        Ok(())
    }

    #[test]
    fn canceled_us_spelling_parses_and_cycles() {
        let src = "- CANCELED Old task\n";
        let tree = parse_outliner("journals/2026_12_28.md", true, src);
        assert_eq!(tree.blocks.len(), 1);
        assert_eq!(tree.blocks[0].task_state, Some(TaskMarker::Cancelled));
        let edit = toggle_task_edit(src, &tree, 0)
            .unwrap_or_else(|| panic!("expected toggle edit for CANCELED"));
        let mut out = src.to_owned();
        out.replace_range(
            edit.range.start.0 as usize..edit.range.end.0 as usize,
            &edit.replacement,
        );
        assert_eq!(out, "- TODO Old task\n");
    }

    #[test]
    fn repeating_task_completion_advances_date_and_resets_marker() {
        let src = "- DOING Standup\n  SCHEDULED: <2026-12-28 Mon 09:00 +1w>\n";
        let tree = parse_outliner("journals/2026_12_28.md", true, src);
        let edit = toggle_task_with_workflow_edit(src, &tree, 0, false)
            .unwrap_or_else(|| panic!("expected repeating task edit"));
        let mut out = src.to_owned();
        out.replace_range(
            edit.range.start.0 as usize..edit.range.end.0 as usize,
            &edit.replacement,
        );
        assert_eq!(
            out,
            "- TODO Standup\n  SCHEDULED: <2027-01-04 Mon 09:00 +1w>\n"
        );

        let monthly = "- NOW Rent DEADLINE: <2026-01-31 Sat +1m>\n";
        let mtree = parse_outliner("journals/2026_01_31.md", true, monthly);
        let medit = toggle_task_with_workflow_edit(monthly, &mtree, 0, true)
            .unwrap_or_else(|| panic!("expected monthly repeating task edit"));
        let mut mout = monthly.to_owned();
        mout.replace_range(
            medit.range.start.0 as usize..medit.range.end.0 as usize,
            &medit.replacement,
        );
        assert_eq!(mout, "- LATER Rent DEADLINE: <2026-02-28 Sat +1m>\n");
    }

    #[test]
    fn initial_collapsed_indices_detects_collapsed_true_property() {
        let src = "- Parent\n  collapsed:: true\n  - Hidden\n- Open\n  collapsed:: false\n";
        let tree = parse_outliner("pages/fold.md", true, src);
        let collapsed = initial_collapsed_indices(&tree);
        assert!(collapsed.contains(&0));
        assert!(!collapsed.contains(&2));
    }

    #[test]
    fn remap_block_index_shifts_drops_and_reindents() {
        let src = "- Parent\n  - PChild\n- Target\n  - TChild\n- Last\n";
        let old_tree = parse_outliner("pages/fold.md", true, src);
        let collapsed = std::collections::BTreeSet::from([2usize]);

        // Delete the Parent subtree before Target. Target shifts to index 0.
        let delete =
            delete_subtree_edit(&old_tree, 0).unwrap_or_else(|| panic!("expected delete edit"));
        let mut deleted = src.to_owned();
        deleted.replace_range(
            delete.range.start.0 as usize..delete.range.end.0 as usize,
            &delete.replacement,
        );
        let new_tree = parse_outliner("pages/fold.md", true, &deleted);
        let mapped = remap_block_indices_after_edit(&old_tree, &collapsed, &delete, &new_tree);
        assert_eq!(mapped, std::collections::BTreeSet::from([0usize]));

        // Delete the collapsed Target subtree itself. The fold drops.
        let drop =
            delete_subtree_edit(&old_tree, 2).unwrap_or_else(|| panic!("expected delete edit"));
        let mut dropped = src.to_owned();
        dropped.replace_range(
            drop.range.start.0 as usize..drop.range.end.0 as usize,
            &drop.replacement,
        );
        let drop_tree = parse_outliner("pages/fold.md", true, &dropped);
        let after_drop = remap_block_indices_after_edit(&old_tree, &collapsed, &drop, &drop_tree);
        assert!(after_drop.is_empty());

        // Indent the Target subtree. The fold keeps its block by rank in the span.
        let indent = indent_subtree_edit(src, &old_tree, 2)
            .unwrap_or_else(|| panic!("expected indent edit"));
        let mut indented = src.to_owned();
        indented.replace_range(
            indent.range.start.0 as usize..indent.range.end.0 as usize,
            &indent.replacement,
        );
        let indent_tree = parse_outliner("pages/fold.md", true, &indented);
        let after_indent =
            remap_block_indices_after_edit(&old_tree, &collapsed, &indent, &indent_tree);
        assert_eq!(after_indent, std::collections::BTreeSet::from([2usize]));
    }
}
