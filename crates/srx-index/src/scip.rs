//! Pure-Rust bounded `SCIP` semantic symbol and cross-file call-graph extractor (`FF-017`).

use crate::overlay::{GitignoreMatcher, is_excluded_index_path};
use crate::store::is_bidi_override;
#[cfg(unix)]
use crate::store::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};
use crate::types::{GraphCompleteness, IndexError, MAX_GRAPH_TRAVERSAL_NODES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

/// Maximum source files scanned by [`scan_workspace_scip_documents`].
pub const MAX_SCIP_FILES_PER_WORKSPACE: usize = 4_096;
/// Maximum byte size accepted per source file (`512 KiB`).
pub const MAX_SCIP_FILE_BYTES: u64 = 512 * 1024;
/// Maximum symbols emitted per source file.
pub const MAX_SCIP_SYMBOLS_PER_FILE: usize = 512;
/// Maximum call/reference edges emitted per source file.
pub const MAX_SCIP_EDGES_PER_FILE: usize = 2_048;

/// Maximum normalized signature byte length preserved without truncation (`16 KiB`, `ADR-0040`).
pub const MAX_SCIP_SIGNATURE_BYTES: usize = 16 * 1024;
const MAX_SCIP_WALK_DEPTH: usize = 24;
const MAX_SCIP_WALK_DIRS: usize = 32_768;
const MAX_SCIP_WALK_ENTRIES: usize = 131_072;

/// Canonical symbol category recorded inside `scip_symbols`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScipSymbolKind {
    Function,
    Method,
    Struct,
    Trait,
    Module,
    Type,
    Constant,
}

impl ScipSymbolKind {
    /// Returns the canonical lowercase string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Trait => "trait",
            Self::Module => "module",
            Self::Type => "type",
            Self::Constant => "constant",
        }
    }

    /// Parses a stored label, defaulting unrecognized values to [`Self::Function`].
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.to_ascii_lowercase().as_str() {
            "method" => Self::Method,
            "struct" => Self::Struct,
            "trait" => Self::Trait,
            "module" => Self::Module,
            "type" => Self::Type,
            "constant" => Self::Constant,
            _ => Self::Function,
        }
    }
}

/// Extracted `SCIP` symbol definition with 1-based line number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScipSymbolDef {
    pub symbol_id: String,
    pub kind: ScipSymbolKind,
    pub file_id: String,
    pub line: u32,
    pub signature: String,
}

/// Directed `SCIP` call or implementation edge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScipCallEdge {
    pub from_symbol: String,
    pub to_symbol: String,
    pub edge_kind: String,
    pub weight: f32,
}

/// Extracted `SCIP` symbols and edges for one source file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScipDocument {
    pub file_id: String,
    pub language: String,
    pub symbols: Vec<ScipSymbolDef>,
    pub edges: Vec<ScipCallEdge>,
}

/// Summary returned after ingesting `SCIP` documents into `srx-index.db`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScipGraphSummary {
    pub files_indexed: usize,
    pub symbols_indexed: usize,
    pub edges_indexed: usize,
    pub completeness: GraphCompleteness,
}

fn detect_language(file_id: &str) -> Option<&'static str> {
    let lower = file_id.to_ascii_lowercase();
    if lower.ends_with(".rs") {
        Some("rust")
    } else if lower.ends_with(".ts") || lower.ends_with(".tsx") {
        Some("typescript")
    } else if lower.ends_with(".js") || lower.ends_with(".jsx") {
        Some("javascript")
    } else if lower.ends_with(".py") {
        Some("python")
    } else if lower.ends_with(".go") {
        Some("go")
    } else {
        None
    }
}

fn canonical_symbol_id(file_id: &str, name: &str) -> String {
    format!("scip:{file_id}#{name}")
}

fn short_name_of(symbol_id: &str) -> &str {
    symbol_id
        .rsplit_once('#')
        .map(|(_, name)| name)
        .unwrap_or(symbol_id)
}

/// Returns `true` when `file_id` matches one of the five supported SCIP source languages.
pub fn is_supported_scip_file(file_id: &str) -> bool {
    detect_language(file_id).is_some()
}

/// Default traversal depth cap for bounded reverse SCIP reachability queries (`RFC-A`).
pub const DEFAULT_REVERSE_MAX_DEPTH: usize = 16;
/// Default visited-node cap for bounded reverse SCIP reachability queries (`RFC-A`).
pub const DEFAULT_REVERSE_MAX_NODES: usize = 4_096;
/// Default wall-clock budget in milliseconds for reverse SCIP reachability queries (`RFC-A`).
pub const DEFAULT_REVERSE_TIMEOUT_MS: u64 = 500;

/// Bounds applied to reverse transitive SCIP caller traversal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseQueryLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub timeout_ms: u64,
}

impl Default for ReverseQueryLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_REVERSE_MAX_DEPTH,
            max_nodes: DEFAULT_REVERSE_MAX_NODES,
            timeout_ms: DEFAULT_REVERSE_TIMEOUT_MS,
        }
    }
}

/// Result returned by a bounded reverse transitive SCIP caller query (`RFC-A`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseReachabilityOutcome {
    pub reached_protected_roots: Vec<String>,
    pub call_chain: Vec<String>,
    pub completeness: srx_proto::GraphCompleteness,
    pub visited_nodes: usize,
    pub truncated: bool,
}

/// Returns `true` when `file_id` is a code/source file outside the supported SCIP language set.
///
/// Documentation and static asset files return `false` so `DocsOnly` edits can stay `Exact`.
pub fn is_unsupported_code_file(file_id: &str) -> bool {
    if is_supported_scip_file(file_id) {
        return false;
    }
    let lower = file_id.to_ascii_lowercase();
    !matches!(
        lower.rsplit('.').next(),
        Some(
            "md" | "markdown"
                | "txt"
                | "rst"
                | "adoc"
                | "svg"
                | "png"
                | "jpg"
                | "jpeg"
                | "webp"
                | "ico"
        )
    )
}

/// Maps `srx-index` [`GraphCompleteness`] and traversal flags to `srx_proto::GraphCompleteness`.
pub fn map_index_completeness_to_proto(
    base: GraphCompleteness,
    unsupported_lang: bool,
    truncated: bool,
) -> srx_proto::GraphCompleteness {
    if unsupported_lang {
        srx_proto::GraphCompleteness::UnsupportedLang
    } else if truncated {
        srx_proto::GraphCompleteness::Truncated
    } else {
        match base {
            GraphCompleteness::Complete => srx_proto::GraphCompleteness::Exact,
            GraphCompleteness::Partial | GraphCompleteness::Stale => {
                srx_proto::GraphCompleteness::Partial
            }
        }
    }
}

fn normalize_rel_path(path: &str) -> String {
    let mut normalized = path;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    normalized.to_ascii_lowercase()
}

fn matches_protected_root(file_id: &str, extra_protected_roots: &[String]) -> bool {
    if srx_policy::is_review_protected_path(file_id) {
        return true;
    }
    let file_norm = normalize_rel_path(file_id);
    extra_protected_roots.iter().any(|root| {
        let root_norm = normalize_rel_path(root.trim_end_matches('/'));
        !root_norm.is_empty()
            && (file_norm == root_norm
                || file_norm
                    .strip_prefix(&root_norm)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

fn file_id_from_symbol<'a>(
    symbol_id: &'a str,
    symbol_files: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    if let Some(file_id) = symbol_files.get(symbol_id) {
        return Some(file_id.as_str());
    }
    symbol_id
        .strip_prefix("scip:")
        .and_then(|rest| rest.split_once('#').map(|(file_id, _)| file_id))
}

fn reconstruct_call_chain(reached: &str, parent: &BTreeMap<String, String>) -> Vec<String> {
    let mut chain = vec![reached.to_owned()];
    let mut cur = reached;
    while let Some(prev) = parent.get(cur) {
        chain.push(prev.clone());
        cur = prev.as_str();
    }
    chain
}

/// Runs a bounded reverse transitive caller BFS over SCIP edges to detect protected-root reachability.
pub fn query_reverse_protected_reachability_in_graph(
    target_symbols: &[String],
    touched_files: &[String],
    extra_protected_roots: &[String],
    symbol_files: &BTreeMap<String, String>,
    edges: &[(String, String, String)],
    base_completeness: GraphCompleteness,
    limits: ReverseQueryLimits,
) -> ReverseReachabilityOutcome {
    let start = std::time::Instant::now();
    let mut reached_protected = BTreeSet::new();
    let mut unsupported_lang = false;
    let mut truncated = false;
    let mut missing_symbol = false;
    let mut call_chain = Vec::new();

    for file_id in touched_files {
        if is_unsupported_code_file(file_id) {
            unsupported_lang = true;
        }
        if matches_protected_root(file_id, extra_protected_roots) {
            reached_protected.insert(file_id.clone());
        }
    }

    let mut reverse_adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut known_symbols: BTreeSet<&str> = BTreeSet::new();
    for sym in symbol_files.keys() {
        known_symbols.insert(sym.as_str());
    }
    for (from_caller, to_callee, _) in edges {
        known_symbols.insert(from_caller.as_str());
        known_symbols.insert(to_callee.as_str());
        reverse_adj
            .entry(to_callee.as_str())
            .or_default()
            .insert(from_caller.as_str());
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut parent: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: std::collections::VecDeque<(String, usize)> = std::collections::VecDeque::new();

    for target in target_symbols {
        if target.trim().is_empty() {
            continue;
        }
        if !known_symbols.contains(target.as_str()) {
            missing_symbol = true;
            continue;
        }
        if visited.len() >= limits.max_nodes {
            truncated = true;
            break;
        }
        if visited.insert(target.clone()) {
            queue.push_back((target.clone(), 0));
        }
    }

    while let Some((sym, depth)) = queue.pop_front() {
        if limits.timeout_ms == 0 || start.elapsed().as_millis() >= u128::from(limits.timeout_ms) {
            truncated = true;
            break;
        }
        if let Some(file_id) = file_id_from_symbol(&sym, symbol_files) {
            if is_unsupported_code_file(file_id) {
                unsupported_lang = true;
            }
            if matches_protected_root(file_id, extra_protected_roots) {
                reached_protected.insert(file_id.to_owned());
                if call_chain.is_empty() {
                    call_chain = reconstruct_call_chain(&sym, &parent);
                }
            }
        }
        if let Some(callers) = reverse_adj.get(sym.as_str()) {
            for &caller in callers {
                if visited.contains(caller) {
                    continue;
                }
                if depth >= limits.max_depth || visited.len() >= limits.max_nodes {
                    truncated = true;
                    continue;
                }
                visited.insert(caller.to_owned());
                parent.insert(caller.to_owned(), sym.clone());
                queue.push_back((caller.to_owned(), depth + 1));
            }
        }
    }

    let effective_base = if missing_symbol && base_completeness == GraphCompleteness::Complete {
        GraphCompleteness::Partial
    } else {
        base_completeness
    };
    let completeness = map_index_completeness_to_proto(effective_base, unsupported_lang, truncated);

    ReverseReachabilityOutcome {
        reached_protected_roots: reached_protected.into_iter().collect(),
        call_chain,
        completeness,
        visited_nodes: visited.len(),
        truncated,
    }
}

/// Normalizes ASCII whitespace in a signature span without truncating below `16 KiB`.
///
/// Returns `(normalized, truncated)`.
pub fn normalize_signature_span(raw: &str) -> (String, bool) {
    let mut normalized = String::with_capacity(raw.len().min(MAX_SCIP_SIGNATURE_BYTES));
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                normalized.push(' ');
                prev_ws = true;
            }
        } else {
            normalized.push(ch);
            prev_ws = false;
        }
    }
    if normalized.len() <= MAX_SCIP_SIGNATURE_BYTES {
        return (normalized, false);
    }
    let mut end = MAX_SCIP_SIGNATURE_BYTES;
    while end > 0 && !normalized.is_char_boundary(end) {
        end -= 1;
    }
    normalized.truncate(end);
    (normalized, true)
}

fn trim_signature(line: &str) -> String {
    normalize_signature_span(line).0
}

fn take_ident(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    let end = trimmed
        .char_indices()
        .take_while(|(idx, ch)| {
            if *idx == 0 {
                ch.is_ascii_alphabetic() || *ch == '_'
            } else {
                ch.is_ascii_alphanumeric() || *ch == '_'
            }
        })
        .map(|(idx, ch)| idx + ch.len_utf8())
        .last()?;
    (end > 0).then_some(&trimmed[..end])
}

fn is_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "return"
            | "fn"
            | "func"
            | "function"
            | "def"
            | "class"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "mod"
            | "let"
            | "const"
            | "var"
            | "new"
            | "typeof"
            | "sizeof"
            | "await"
            | "async"
            | "catch"
            | "with"
            | "yield"
            | "import"
            | "from"
            | "export"
            | "pub"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "Vec"
            | "String"
            | "println"
            | "eprintln"
            | "format"
            | "assert"
            | "assert_eq"
            | "panic"
            | "print"
            | "len"
            | "range"
            | "super"
            | "self"
            | "Self"
            | "this"
            | "true"
            | "false"
            | "null"
            | "nil"
    )
}

fn extract_calls_from_line(cleaned: &str) -> Vec<String> {
    let bytes = cleaned.as_bytes();
    let mut callees = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &cleaned[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && !is_keyword(ident) && ident.len() >= 2 {
                // Skip Rust macro bangs already absent because bytes[j] == b'('.
                callees.push(ident.to_owned());
            }
        } else {
            i += 1;
        }
    }
    callees
}

fn parse_decl(trimmed: &str, language: &str) -> Option<(ScipSymbolKind, String, Option<String>)> {
    match language {
        "rust" => {
            let stripped = trimmed
                .strip_prefix("pub(crate) ")
                .or_else(|| trimmed.strip_prefix("pub(super) "))
                .or_else(|| trimmed.strip_prefix("pub "))
                .unwrap_or(trimmed);
            let stripped = stripped
                .strip_prefix("async ")
                .or_else(|| stripped.strip_prefix("unsafe "))
                .or_else(|| stripped.strip_prefix("const "))
                .unwrap_or(stripped);
            if let Some(rest) = stripped.strip_prefix("fn ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Function, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("struct ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Struct, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("enum ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Type, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("trait ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Trait, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("mod ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Module, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("type ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Type, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("impl ") {
                let rest = rest.trim_start();
                if let Some((trait_part, for_part)) = rest.split_once(" for ") {
                    let trait_name = take_ident(trait_part.trim_start_matches('<'))?;
                    let target_name = take_ident(for_part)?;
                    return Some((
                        ScipSymbolKind::Type,
                        target_name.to_owned(),
                        Some(trait_name.to_owned()),
                    ));
                }
            }
            None
        }
        "typescript" | "javascript" => {
            let stripped = trimmed
                .strip_prefix("export default ")
                .or_else(|| trimmed.strip_prefix("export "))
                .unwrap_or(trimmed);
            let stripped = stripped.strip_prefix("async ").unwrap_or(stripped);
            if let Some(rest) = stripped.strip_prefix("function ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Function, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("class ") {
                let name = take_ident(rest)?;
                let iface = rest
                    .split_once("implements ")
                    .and_then(|(_, r)| take_ident(r))
                    .map(str::to_owned);
                return Some((ScipSymbolKind::Struct, name.to_owned(), iface));
            }
            if let Some(rest) = stripped.strip_prefix("interface ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Trait, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("type ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Type, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("const ") {
                let name = take_ident(rest)?;
                if rest.contains("=>") {
                    return Some((ScipSymbolKind::Function, name.to_owned(), None));
                }
            }
            None
        }
        "python" => {
            let stripped = trimmed.strip_prefix("async ").unwrap_or(trimmed);
            if let Some(rest) = stripped.strip_prefix("def ") {
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Function, name.to_owned(), None));
            }
            if let Some(rest) = stripped.strip_prefix("class ") {
                let name = take_ident(rest)?;
                let base = rest
                    .split_once('(')
                    .and_then(|(_, r)| take_ident(r))
                    .map(str::to_owned);
                return Some((ScipSymbolKind::Struct, name.to_owned(), base));
            }
            None
        }
        "go" => {
            if let Some(rest) = trimmed.strip_prefix("func ") {
                let rest = rest.trim_start();
                if let Some(after_recv) = rest.strip_prefix('(') {
                    let (_, after_paren) = after_recv.split_once(')')?;
                    let name = take_ident(after_paren)?;
                    return Some((ScipSymbolKind::Method, name.to_owned(), None));
                }
                let name = take_ident(rest)?;
                return Some((ScipSymbolKind::Function, name.to_owned(), None));
            }
            if let Some(rest) = trimmed.strip_prefix("type ") {
                let name = take_ident(rest)?;
                let kind = if rest.contains(" interface") {
                    ScipSymbolKind::Trait
                } else if rest.contains(" struct") {
                    ScipSymbolKind::Struct
                } else {
                    ScipSymbolKind::Type
                };
                return Some((kind, name.to_owned(), None));
            }
            None
        }
        _ => None,
    }
}

/// Strips strings, line comments, and cross-line block comments/multi-line literals.
fn strip_code_line(
    line: &str,
    language: &str,
    block_comment_depth: &mut usize,
    in_multiline_quote: &mut Option<&'static str>,
) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        if let Some(delim) = *in_multiline_quote {
            if line[i..].starts_with(delim) {
                i += delim.len();
                *in_multiline_quote = None;
                out.push(' ');
                continue;
            }
            out.push(' ');
            i += line[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if *block_comment_depth > 0 {
            if language == "rust" && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*'
            {
                *block_comment_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_comment_depth -= 1;
                i += 2;
                out.push(' ');
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            out.push(' ');
            i += 1;
            continue;
        }
        if language == "python" {
            if b == b'#' {
                break;
            }
            if line[i..].starts_with("\"\"\"") {
                *in_multiline_quote = Some("\"\"\"");
                i += 3;
                out.push(' ');
                continue;
            }
            if line[i..].starts_with("'''") {
                *in_multiline_quote = Some("'''");
                i += 3;
                out.push(' ');
                continue;
            }
        } else {
            if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
                *block_comment_depth = 1;
                i += 2;
                continue;
            }
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            in_quote = Some(b);
            out.push(' ');
            i += 1;
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn line_indent(raw: &str) -> usize {
    raw.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn is_rust_impl_header(trimmed: &str) -> bool {
    let rest = trimmed.strip_prefix("unsafe ").unwrap_or(trimmed);
    rest.starts_with("impl ") || rest.starts_with("impl<")
}

/// Extracts bounded `SCIP` symbol definitions and call edges from one source file.
pub fn extract_scip_document(file_id: &str, source: &str) -> ScipDocument {
    let language = detect_language(file_id).unwrap_or("text");
    let mut symbols = Vec::new();
    let mut edges = Vec::new();
    let mut seen_symbols = BTreeSet::new();
    let mut seen_edges = BTreeSet::new();
    let mut current_fn: Option<String> = None;
    let mut block_comment_depth = 0usize;
    let mut in_multiline_quote: Option<&'static str> = None;
    let mut brace_depth = 0usize;
    let mut impl_scope_depth: Option<usize> = None;
    let mut fn_scope_depth: Option<usize> = None;
    let mut py_class_indent: Option<usize> = None;
    let mut py_fn_indent: Option<usize> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        let cleaned = strip_code_line(
            raw_line,
            language,
            &mut block_comment_depth,
            &mut in_multiline_quote,
        );
        let trimmed = cleaned.trim();
        let opens = cleaned.bytes().filter(|&b| b == b'{').count();
        let closes = cleaned.bytes().filter(|&b| b == b'}').count();
        let depth_before = brace_depth;
        let depth_after = brace_depth.saturating_add(opens).saturating_sub(closes);

        if trimmed.is_empty() {
            brace_depth = depth_after;
            if let Some(d) = fn_scope_depth
                && brace_depth <= d
            {
                current_fn = None;
                fn_scope_depth = None;
            }
            if let Some(d) = impl_scope_depth
                && brace_depth <= d
            {
                impl_scope_depth = None;
            }
            continue;
        }

        let indent = line_indent(raw_line);
        if language == "python" {
            if let Some(fi) = py_fn_indent
                && indent <= fi
            {
                current_fn = None;
                py_fn_indent = None;
            }
            if let Some(ci) = py_class_indent
                && indent <= ci
            {
                py_class_indent = None;
            }
        }

        let rust_impl_header = language == "rust" && is_rust_impl_header(trimmed);
        if let Some((kind, name, impl_target)) = parse_decl(trimmed, language) {
            let sym_id = canonical_symbol_id(file_id, &name);
            if let Some(target) = impl_target {
                if edges.len() < MAX_SCIP_EDGES_PER_FILE
                    && seen_edges.insert((sym_id.clone(), target.clone(), "implements".to_owned()))
                {
                    edges.push(ScipCallEdge {
                        from_symbol: sym_id.clone(),
                        to_symbol: target,
                        edge_kind: "implements".to_owned(),
                        weight: 1.0,
                    });
                }
                if rust_impl_header && opens > closes {
                    impl_scope_depth = Some(depth_before);
                }
            } else if symbols.len() < MAX_SCIP_SYMBOLS_PER_FILE
                && seen_symbols.insert(sym_id.clone())
            {
                let effective_kind = if (language == "rust"
                    && matches!(kind, ScipSymbolKind::Function)
                    && impl_scope_depth.is_some())
                    || (language == "python"
                        && matches!(kind, ScipSymbolKind::Function)
                        && py_class_indent.is_some_and(|ci| indent > ci))
                {
                    ScipSymbolKind::Method
                } else {
                    kind
                };
                symbols.push(ScipSymbolDef {
                    symbol_id: sym_id.clone(),
                    kind: effective_kind,
                    file_id: file_id.to_owned(),
                    line: line_no,
                    signature: trim_signature(raw_line),
                });
                if language == "python" && matches!(effective_kind, ScipSymbolKind::Struct) {
                    py_class_indent = Some(indent);
                }
                if matches!(
                    effective_kind,
                    ScipSymbolKind::Function | ScipSymbolKind::Method
                ) {
                    current_fn = Some(sym_id);
                    if language == "python" {
                        py_fn_indent = Some(indent);
                    } else {
                        fn_scope_depth = Some(depth_before);
                    }
                }
            }
            if let Some((_, body_after_brace)) = trimmed.split_once('{')
                && let Some(enclosing) = current_fn.as_deref()
            {
                let enclosing_short = short_name_of(enclosing);
                for callee in extract_calls_from_line(body_after_brace) {
                    if callee == enclosing_short || edges.len() >= MAX_SCIP_EDGES_PER_FILE {
                        continue;
                    }
                    if seen_edges.insert((enclosing.to_owned(), callee.clone(), "calls".to_owned()))
                    {
                        edges.push(ScipCallEdge {
                            from_symbol: enclosing.to_owned(),
                            to_symbol: callee,
                            edge_kind: "calls".to_owned(),
                            weight: 1.0,
                        });
                    }
                }
            }
            brace_depth = depth_after;
            if let Some(d) = fn_scope_depth
                && closes > 0
                && brace_depth <= d
            {
                current_fn = None;
                fn_scope_depth = None;
            }
            if let Some(d) = impl_scope_depth
                && closes > 0
                && brace_depth <= d
            {
                impl_scope_depth = None;
            }
            continue;
        }

        if rust_impl_header && opens > closes {
            impl_scope_depth = Some(depth_before);
        }

        if let Some(enclosing) = current_fn.as_deref() {
            let enclosing_short = short_name_of(enclosing);
            for callee in extract_calls_from_line(trimmed) {
                if callee == enclosing_short || edges.len() >= MAX_SCIP_EDGES_PER_FILE {
                    continue;
                }
                if seen_edges.insert((enclosing.to_owned(), callee.clone(), "calls".to_owned())) {
                    edges.push(ScipCallEdge {
                        from_symbol: enclosing.to_owned(),
                        to_symbol: callee,
                        edge_kind: "calls".to_owned(),
                        weight: 1.0,
                    });
                }
            }
        }
        brace_depth = depth_after;
        if let Some(d) = fn_scope_depth
            && closes > 0
            && brace_depth <= d
        {
            current_fn = None;
            fn_scope_depth = None;
        }
        if let Some(d) = impl_scope_depth
            && closes > 0
            && brace_depth <= d
        {
            impl_scope_depth = None;
        }
    }

    ScipDocument {
        file_id: file_id.to_owned(),
        language: language.to_owned(),
        symbols,
        edges,
    }
}

/// Resolves bare callee and trait names into canonical `scip:<file>#<symbol>` IDs across files.
pub fn resolve_cross_file_edges(docs: &[ScipDocument]) -> (Vec<ScipSymbolDef>, Vec<ScipCallEdge>) {
    let mut all_symbols: Vec<ScipSymbolDef> = Vec::new();
    let mut by_file_and_name: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    let mut global_by_name: BTreeMap<&str, &str> = BTreeMap::new();

    for doc in docs {
        for sym in &doc.symbols {
            if all_symbols.len() >= MAX_GRAPH_TRAVERSAL_NODES {
                break;
            }
            all_symbols.push(sym.clone());
        }
    }
    for sym in &all_symbols {
        let short = short_name_of(&sym.symbol_id);
        by_file_and_name
            .entry((sym.file_id.as_str(), short))
            .or_insert(sym.symbol_id.as_str());
        global_by_name
            .entry(short)
            .or_insert(sym.symbol_id.as_str());
    }

    let mut resolved_edges = Vec::new();
    let mut seen = BTreeSet::new();
    for doc in docs {
        for edge in &doc.edges {
            if resolved_edges.len() >= MAX_GRAPH_TRAVERSAL_NODES {
                break;
            }
            let target = if edge.to_symbol.starts_with("scip:") {
                edge.to_symbol.clone()
            } else if let Some(local) =
                by_file_and_name.get(&(doc.file_id.as_str(), edge.to_symbol.as_str()))
            {
                (*local).to_owned()
            } else if let Some(global) = global_by_name.get(edge.to_symbol.as_str()) {
                (*global).to_owned()
            } else {
                continue;
            };
            if target == edge.from_symbol {
                continue;
            }
            if seen.insert((
                edge.from_symbol.clone(),
                target.clone(),
                edge.edge_kind.clone(),
            )) {
                resolved_edges.push(ScipCallEdge {
                    from_symbol: edge.from_symbol.clone(),
                    to_symbol: target,
                    edge_kind: edge.edge_kind.clone(),
                    weight: edge.weight,
                });
            }
        }
    }

    (all_symbols, resolved_edges)
}

fn read_capped_source_file(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_SCIP_FILE_BYTES
    {
        return None;
    }
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
                .open(path)
                .ok()?
        }
        #[cfg(not(unix))]
        {
            fs::File::open(path).ok()?
        }
    };
    let open_meta = file.metadata().ok()?;
    if !open_meta.file_type().is_file() || open_meta.len() > MAX_SCIP_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
            return None;
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_SCIP_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_SCIP_FILE_BYTES || bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Walks a workspace root without following symlinks and extracts bounded `SCIP` documents.
///
/// Returns `(docs, truncated)`.
pub fn scan_workspace_scip_documents(root: &Path) -> Result<(Vec<ScipDocument>, bool), IndexError> {
    if root.as_os_str().is_empty()
        || root
            .to_string_lossy()
            .chars()
            .any(|c| c == '\0' || char::is_control(c) || is_bidi_override(c))
    {
        return Err(IndexError::InvalidInput(
            "workspace root must be non-empty and free of control or BiDi characters".to_owned(),
        ));
    }
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| IndexError::InvalidInput(format!("cannot stat workspace root: {e}")))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(IndexError::InvalidInput(
            "workspace root must be a regular non-symlink directory".to_owned(),
        ));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| IndexError::InvalidInput(format!("cannot canonicalize root: {e}")))?;
    let mut gitignore = GitignoreMatcher::load_root_gitignore(&canon_root);

    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(canon_root.clone(), 0)];
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut truncated = false;

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_SCIP_WALK_DEPTH {
            continue;
        }
        dirs_visited = dirs_visited.saturating_add(1);
        if dirs_visited > MAX_SCIP_WALK_DIRS {
            truncated = true;
            break;
        }
        // The root `.gitignore` is already loaded. A deeper directory adds its own
        // rules here, before its entries are tested.
        if depth > 0
            && let Ok(rel) = dir.strip_prefix(&canon_root)
        {
            let dir_rel = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !dir_rel.is_empty() {
                gitignore.add_dir_gitignore(&dir, &dir_rel);
            }
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<std::path::PathBuf> = Vec::new();
        for entry_res in entries {
            entries_visited = entries_visited.saturating_add(1);
            if entries_visited > MAX_SCIP_WALK_ENTRIES {
                truncated = true;
                break;
            }
            if let Ok(entry) = entry_res {
                children.push(entry.path());
            }
        }
        if truncated {
            break;
        }
        children.sort();
        for child in children {
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Ok(rel) = child.strip_prefix(&canon_root) else {
                continue;
            };
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if rel_str.is_empty()
                || is_excluded_index_path(&rel_str)
                || rel_str.split('/').any(|s| s.eq_ignore_ascii_case(".srx"))
            {
                continue;
            }
            let is_dir = meta.file_type().is_dir();
            if gitignore.is_ignored(&rel_str, is_dir) {
                continue;
            }
            if is_dir {
                stack.push((child, depth + 1));
            } else if meta.file_type().is_file() && detect_language(&rel_str).is_some() {
                if files.len() >= MAX_SCIP_FILES_PER_WORKSPACE {
                    truncated = true;
                    break;
                }
                files.push((rel_str, child));
            }
        }
        if truncated {
            break;
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut docs = Vec::with_capacity(files.len());
    for (rel_path, abs_path) in files {
        if let Some(source) = read_capped_source_file(&abs_path) {
            docs.push(extract_scip_document(&rel_path, &source));
        }
    }
    Ok((docs, truncated))
}

/// Maximum binary `.scip` protobuf payload accepted (`32 MiB`).
pub const MAX_BINARY_SCIP_BYTES: usize = 32 * 1024 * 1024;
const MAX_PROTO_DEPTH: usize = 16;

/// Decoded subset of a binary `scip.Index` protobuf artifact (`FF-017`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BinaryScipIndex {
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
    pub project_root: Option<String>,
    pub documents: Vec<ScipDocument>,
}

struct ProtoCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ProtoCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_varint(&mut self) -> Result<u64, IndexError> {
        let mut out = 0u64;
        for shift in (0..64).step_by(7) {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(IndexError::InvalidInput(
                    "truncated protobuf varint in SCIP index".to_owned(),
                ));
            };
            self.pos += 1;
            let payload = u64::from(b & 0x7f);
            if shift == 63 && payload > 1 {
                return Err(IndexError::InvalidInput(
                    "protobuf varint overflow in SCIP index".to_owned(),
                ));
            }
            out |= payload << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
        }
        Err(IndexError::InvalidInput(
            "protobuf varint exceeds 10 bytes in SCIP index".to_owned(),
        ))
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u8)>, IndexError> {
        if self.is_eof() {
            return Ok(None);
        }
        let raw = self.read_varint()?;
        let field = u32::try_from(raw >> 3)
            .map_err(|_| IndexError::InvalidInput("SCIP protobuf field id overflow".to_owned()))?;
        if field == 0 {
            return Err(IndexError::InvalidInput(
                "SCIP protobuf field number 0 is invalid".to_owned(),
            ));
        }
        let wire = (raw & 0x7) as u8;
        Ok(Some((field, wire)))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], IndexError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| IndexError::InvalidInput("SCIP protobuf length overflow".to_owned()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| IndexError::InvalidInput("SCIP protobuf slice overflow".to_owned()))?;
        if end > self.bytes.len() {
            return Err(IndexError::InvalidInput(
                "truncated length-delimited field in SCIP index".to_owned(),
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self) -> Result<String, IndexError> {
        let slice = self.read_bytes()?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| IndexError::InvalidInput("non-UTF-8 string in SCIP index".to_owned()))
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<(), IndexError> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let end = self.pos.checked_add(8).ok_or_else(|| {
                    IndexError::InvalidInput("SCIP fixed64 offset overflow".to_owned())
                })?;
                if end > self.bytes.len() {
                    return Err(IndexError::InvalidInput(
                        "truncated fixed64 in SCIP index".to_owned(),
                    ));
                }
                self.pos = end;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                let end = self.pos.checked_add(4).ok_or_else(|| {
                    IndexError::InvalidInput("SCIP fixed32 offset overflow".to_owned())
                })?;
                if end > self.bytes.len() {
                    return Err(IndexError::InvalidInput(
                        "truncated fixed32 in SCIP index".to_owned(),
                    ));
                }
                self.pos = end;
                Ok(())
            }
            other => Err(IndexError::InvalidInput(format!(
                "unsupported protobuf wire type {other} in SCIP index"
            ))),
        }
    }
}

fn map_scip_proto_kind(raw: u64) -> ScipSymbolKind {
    // Subset of scip.SymbolInformation.Kind enum values.
    match raw {
        17 | 18 | 19 | 26 | 27 | 31 | 32 | 33 | 34 | 36 | 43 | 44 | 45 => ScipSymbolKind::Method,
        29 | 35 | 49 | 50 => ScipSymbolKind::Struct,
        21 | 53 => ScipSymbolKind::Trait,
        28 | 30 | 38 => ScipSymbolKind::Module,
        7 | 11 | 54 | 55 => ScipSymbolKind::Type,
        8 | 12 | 47 => ScipSymbolKind::Constant,
        _ => ScipSymbolKind::Function,
    }
}

fn parse_scip_tool_info(bytes: &[u8]) -> Result<(Option<String>, Option<String>), IndexError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut name = None;
    let mut version = None;
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (1, 2) => name = Some(cur.read_string()?),
            (2, 2) => version = Some(cur.read_string()?),
            _ => cur.skip_field(wire)?,
        }
    }
    Ok((name, version))
}

struct RawScipMetadata {
    tool_name: Option<String>,
    tool_version: Option<String>,
    project_root: Option<String>,
}

fn parse_scip_metadata(bytes: &[u8]) -> Result<RawScipMetadata, IndexError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut tool_name = None;
    let mut tool_version = None;
    let mut project_root = None;
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (2, 2) => {
                let (n, v) = parse_scip_tool_info(cur.read_bytes()?)?;
                tool_name = n;
                tool_version = v;
            }
            (3, 2) => project_root = Some(cur.read_string()?),
            _ => cur.skip_field(wire)?,
        }
    }
    Ok(RawScipMetadata {
        tool_name,
        tool_version,
        project_root,
    })
}

fn parse_scip_occurrence(bytes: &[u8]) -> Result<(u32, String, u64), IndexError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut first_line: Option<u32> = None;
    let mut symbol = String::new();
    let mut roles = 0u64;
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (1, 0) => {
                let val = cur.read_varint()?;
                if first_line.is_none() {
                    first_line = Some(u32::try_from(val).unwrap_or(0));
                }
            }
            (1, 2) => {
                let mut packed = ProtoCursor::new(cur.read_bytes()?);
                while !packed.is_eof() {
                    let val = packed.read_varint()?;
                    if first_line.is_none() {
                        first_line = Some(u32::try_from(val).unwrap_or(0));
                    }
                }
            }
            (2, 2) => symbol = cur.read_string()?,
            (3, 0) => roles = cur.read_varint()?,
            _ => cur.skip_field(wire)?,
        }
    }
    Ok((first_line.unwrap_or(0).saturating_add(1), symbol, roles))
}

struct RawScipRel {
    symbol: String,
    is_implementation: bool,
}

fn parse_scip_relationship(bytes: &[u8]) -> Result<RawScipRel, IndexError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut symbol = String::new();
    let mut is_implementation = false;
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (1, 2) => symbol = cur.read_string()?,
            (3, 0) => is_implementation = cur.read_varint()? != 0,
            _ => cur.skip_field(wire)?,
        }
    }
    Ok(RawScipRel {
        symbol,
        is_implementation,
    })
}

struct RawScipSymInfo {
    symbol: String,
    kind: ScipSymbolKind,
    display_name: String,
    relationships: Vec<RawScipRel>,
}

fn parse_scip_symbol_info(bytes: &[u8]) -> Result<RawScipSymInfo, IndexError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut symbol = String::new();
    let mut kind = ScipSymbolKind::Function;
    let mut display_name = String::new();
    let mut relationships = Vec::new();
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (1, 2) => symbol = cur.read_string()?,
            (4, 2) => {
                if relationships.len() < MAX_SCIP_EDGES_PER_FILE {
                    relationships.push(parse_scip_relationship(cur.read_bytes()?)?);
                } else {
                    cur.skip_field(wire)?;
                }
            }
            (5, 0) => kind = map_scip_proto_kind(cur.read_varint()?),
            (6, 2) => display_name = cur.read_string()?,
            _ => cur.skip_field(wire)?,
        }
    }
    Ok(RawScipSymInfo {
        symbol,
        kind,
        display_name,
        relationships,
    })
}

fn validate_scip_relative_path(path: &str) -> Result<(), IndexError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(IndexError::InvalidInput(
            "SCIP document path is empty, absolute, or contains unsafe characters".to_owned(),
        ));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(IndexError::InvalidInput(
            "SCIP document path contains parent traversal".to_owned(),
        ));
    }
    if is_excluded_index_path(path) {
        return Err(IndexError::InvalidInput(format!(
            "SCIP document path '{path}' is excluded by index policy"
        )));
    }
    Ok(())
}

fn parse_scip_document(bytes: &[u8]) -> Result<ScipDocument, IndexError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut relative_path = String::new();
    let mut language = String::new();
    let mut def_lines: BTreeMap<String, u32> = BTreeMap::new();
    let mut refs: Vec<(u32, String)> = Vec::new();
    let mut sym_infos: Vec<RawScipSymInfo> = Vec::new();
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (1, 2) => relative_path = cur.read_string()?,
            (2, 2) => {
                let (line, sym, roles) = parse_scip_occurrence(cur.read_bytes()?)?;
                if !sym.is_empty() {
                    if roles & 0x1 != 0 {
                        def_lines.entry(sym).or_insert(line);
                    } else if refs.len() < MAX_SCIP_EDGES_PER_FILE {
                        refs.push((line, sym));
                    }
                }
            }
            (3, 2) => {
                if sym_infos.len() < MAX_SCIP_SYMBOLS_PER_FILE {
                    sym_infos.push(parse_scip_symbol_info(cur.read_bytes()?)?);
                } else {
                    cur.skip_field(wire)?;
                }
            }
            (4, 2) => language = cur.read_string()?,
            _ => cur.skip_field(wire)?,
        }
    }
    validate_scip_relative_path(&relative_path)?;
    if language.is_empty() {
        language = detect_language(&relative_path)
            .unwrap_or("unknown")
            .to_owned();
    }
    let mut info_map: BTreeMap<String, &RawScipSymInfo> = BTreeMap::new();
    for info in &sym_infos {
        if !info.symbol.is_empty() {
            info_map.insert(info.symbol.clone(), info);
        }
    }
    let mut symbols = Vec::new();
    let mut edges = Vec::new();
    for (sym, line) in &def_lines {
        if symbols.len() >= MAX_SCIP_SYMBOLS_PER_FILE {
            break;
        }
        let (kind, sig) = match info_map.get(sym) {
            Some(info) if !info.display_name.is_empty() => {
                (info.kind, trim_signature(&info.display_name))
            }
            Some(info) => (info.kind, trim_signature(sym)),
            None => (ScipSymbolKind::Function, trim_signature(sym)),
        };
        symbols.push(ScipSymbolDef {
            symbol_id: sym.clone(),
            kind,
            file_id: relative_path.clone(),
            line: *line,
            signature: sig,
        });
    }
    for info in &sym_infos {
        for rel in &info.relationships {
            if edges.len() >= MAX_SCIP_EDGES_PER_FILE {
                break;
            }
            if !rel.symbol.is_empty() {
                edges.push(ScipCallEdge {
                    from_symbol: info.symbol.clone(),
                    to_symbol: rel.symbol.clone(),
                    edge_kind: if rel.is_implementation {
                        "implements".to_owned()
                    } else {
                        "references".to_owned()
                    },
                    weight: 1.0,
                });
            }
        }
    }
    if let Some(first_def) = def_lines.keys().next() {
        for (_, target) in refs {
            if edges.len() >= MAX_SCIP_EDGES_PER_FILE {
                break;
            }
            if target != *first_def {
                edges.push(ScipCallEdge {
                    from_symbol: first_def.clone(),
                    to_symbol: target,
                    edge_kind: "references".to_owned(),
                    weight: 0.75,
                });
            }
        }
    }
    Ok(ScipDocument {
        file_id: relative_path,
        language,
        symbols,
        edges,
    })
}

/// Decodes a binary `scip.Index` protobuf payload in pure Rust with zero `protoc` dependency.
pub fn decode_binary_scip_index(bytes: &[u8]) -> Result<BinaryScipIndex, IndexError> {
    let _ = MAX_PROTO_DEPTH;
    if bytes.is_empty() || bytes.len() > MAX_BINARY_SCIP_BYTES {
        return Err(IndexError::InvalidInput(
            "binary SCIP payload must be 1..=32 MiB".to_owned(),
        ));
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut tool_name = None;
    let mut tool_version = None;
    let mut project_root = None;
    let mut documents = Vec::new();
    while let Some((field, wire)) = cur.read_tag()? {
        match (field, wire) {
            (1, 2) => {
                let meta = parse_scip_metadata(cur.read_bytes()?)?;
                tool_name = meta.tool_name;
                tool_version = meta.tool_version;
                project_root = meta.project_root;
            }
            (2, 2) => {
                if documents.len() >= MAX_SCIP_FILES_PER_WORKSPACE {
                    cur.skip_field(wire)?;
                } else {
                    documents.push(parse_scip_document(cur.read_bytes()?)?);
                }
            }
            _ => cur.skip_field(wire)?,
        }
    }
    Ok(BinaryScipIndex {
        tool_name,
        tool_version,
        project_root,
        documents,
    })
}

/// Per-file normalized export signature hashes for `O(changed_exports)` Tier 1 conflict checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportSignatureSnapshot {
    pub file_id: String,
    pub hashes: BTreeMap<String, [u8; 32]>,
    pub completeness: srx_proto::GraphCompleteness,
}

pub(crate) fn hash_export_signature(
    kind: ScipSymbolKind,
    symbol_id: &str,
    signature: &str,
) -> ([u8; 32], bool) {
    let (norm, truncated) = normalize_signature_span(signature);
    let mut h = blake3::Hasher::new();
    h.update(kind.as_str().as_bytes());
    h.update(&[0]);
    h.update(symbol_id.as_bytes());
    h.update(&[0]);
    h.update(norm.as_bytes());
    (*h.finalize().as_bytes(), truncated)
}

/// Computes non-truncated normalized export signature hashes for one source file.
pub fn export_signature_hashes(file_id: &str, source: &str) -> ExportSignatureSnapshot {
    if detect_language(file_id).is_none() {
        return ExportSignatureSnapshot {
            file_id: file_id.to_owned(),
            hashes: BTreeMap::new(),
            completeness: srx_proto::GraphCompleteness::UnsupportedLang,
        };
    }
    let doc = extract_scip_document(file_id, source);
    let mut hashes = BTreeMap::new();
    let mut any_truncated = doc.symbols.len() >= MAX_SCIP_SYMBOLS_PER_FILE;
    for sym in &doc.symbols {
        let (digest, truncated) = hash_export_signature(sym.kind, &sym.symbol_id, &sym.signature);
        if truncated {
            any_truncated = true;
        }
        hashes.insert(sym.symbol_id.clone(), digest);
    }
    let completeness = if any_truncated {
        srx_proto::GraphCompleteness::Truncated
    } else {
        srx_proto::GraphCompleteness::Exact
    };
    ExportSignatureSnapshot {
        file_id: file_id.to_owned(),
        hashes,
        completeness,
    }
}

fn worse_completeness(
    a: srx_proto::GraphCompleteness,
    b: srx_proto::GraphCompleteness,
) -> srx_proto::GraphCompleteness {
    use srx_proto::GraphCompleteness as G;
    let rank = |g| match g {
        G::Exact => 0u8,
        G::Partial => 1,
        G::Truncated => 2,
        G::UnsupportedLang => 3,
    };
    if rank(a) >= rank(b) { a } else { b }
}

fn tier1_conflict_id(wt_a: &str, wt_b: &str, symbol_key: &str) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"tier1\0");
    h.update(wt_a.as_bytes());
    h.update(&[0]);
    h.update(wt_b.as_bytes());
    h.update(&[0]);
    h.update(symbol_key.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&h.finalize().as_bytes()[..16]);
    id
}

/// Diffs normalized export signature hashes between two peer worktrees (`O(changed_exports)`).
pub fn diff_peer_worktree_exports(
    worktree_a: &str,
    exports_a: &[ExportSignatureSnapshot],
    worktree_b: &str,
    exports_b: &[ExportSignatureSnapshot],
) -> Vec<srx_proto::SemanticConflict> {
    let map_a: BTreeMap<&str, &ExportSignatureSnapshot> =
        exports_a.iter().map(|s| (s.file_id.as_str(), s)).collect();
    let map_b: BTreeMap<&str, &ExportSignatureSnapshot> =
        exports_b.iter().map(|s| (s.file_id.as_str(), s)).collect();

    let mut conflicts = Vec::new();
    for (file_id, snap_a) in &map_a {
        let Some(snap_b) = map_b.get(file_id) else {
            continue;
        };
        let completeness = worse_completeness(snap_a.completeness, snap_b.completeness);
        let mut seen = BTreeSet::new();
        for (sym_id, hash_a) in &snap_a.hashes {
            seen.insert(sym_id.as_str());
            match snap_b.hashes.get(sym_id) {
                Some(hash_b) if hash_b == hash_a => {}
                _ => conflicts.push(srx_proto::SemanticConflict {
                    conflict_id: tier1_conflict_id(worktree_a, worktree_b, sym_id),
                    worktree_a: worktree_a.to_owned(),
                    worktree_b: worktree_b.to_owned(),
                    tier: srx_proto::ConflictTier::Tier1Scip,
                    symbol_key: sym_id.clone(),
                    severity: srx_proto::ConflictSeverity::Warn,
                    completeness,
                    resolved_ns: None,
                }),
            }
        }
        for sym_id in snap_b.hashes.keys() {
            if seen.contains(sym_id.as_str()) {
                continue;
            }
            conflicts.push(srx_proto::SemanticConflict {
                conflict_id: tier1_conflict_id(worktree_a, worktree_b, sym_id),
                worktree_a: worktree_a.to_owned(),
                worktree_b: worktree_b.to_owned(),
                tier: srx_proto::ConflictTier::Tier1Scip,
                symbol_key: sym_id.clone(),
                severity: srx_proto::ConflictSeverity::Warn,
                completeness,
                resolved_ns: None,
            });
        }
    }
    conflicts
}

#[cfg(test)]
mod binary_scip_tests {
    use super::*;

    fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn push_len(buf: &mut Vec<u8>, field: u32, payload: &[u8]) {
        push_varint(buf, u64::from((field << 3) | 2));
        push_varint(buf, payload.len() as u64);
        buf.extend_from_slice(payload);
    }

    fn push_varint_field(buf: &mut Vec<u8>, field: u32, v: u64) {
        push_varint(buf, u64::from(field << 3));
        push_varint(buf, v);
    }

    #[test]
    fn decodes_valid_binary_scip_index_with_packed_range_and_relationships()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut tool = Vec::new();
        push_len(&mut tool, 1, b"rust-analyzer");
        push_len(&mut tool, 2, b"0.4.0");
        let mut meta = Vec::new();
        push_len(&mut meta, 2, &tool);
        push_len(&mut meta, 3, b"file:///repo");

        let mut packed_range = Vec::new();
        for n in [9u64, 0, 12] {
            push_varint(&mut packed_range, n);
        }
        let mut def_occ = Vec::new();
        push_len(&mut def_occ, 1, &packed_range);
        push_len(&mut def_occ, 2, b"scip:src/lib.rs#run");
        push_varint_field(&mut def_occ, 3, 1);

        let mut rel = Vec::new();
        push_len(&mut rel, 1, b"scip:src/trait.rs#Runner");
        push_varint_field(&mut rel, 3, 1);

        let mut sym_info = Vec::new();
        push_len(&mut sym_info, 1, b"scip:src/lib.rs#run");
        push_len(&mut sym_info, 4, &rel);
        push_varint_field(&mut sym_info, 5, 26); // Method
        push_len(&mut sym_info, 6, b"fn run()");

        let mut doc = Vec::new();
        push_len(&mut doc, 1, b"src/lib.rs");
        push_len(&mut doc, 2, &def_occ);
        push_len(&mut doc, 3, &sym_info);
        push_len(&mut doc, 4, b"rust");
        // Unknown fixed32 field (field 99, wire 5) should be skipped cleanly.
        push_varint(&mut doc, u64::from((99u32 << 3) | 5));
        doc.extend_from_slice(&[1, 2, 3, 4]);

        let mut index = Vec::new();
        push_len(&mut index, 1, &meta);
        push_len(&mut index, 2, &doc);

        let decoded = decode_binary_scip_index(&index)?;
        assert_eq!(decoded.tool_name.as_deref(), Some("rust-analyzer"));
        assert_eq!(decoded.tool_version.as_deref(), Some("0.4.0"));
        assert_eq!(decoded.project_root.as_deref(), Some("file:///repo"));
        assert_eq!(decoded.documents.len(), 1);
        let d = &decoded.documents[0];
        assert_eq!(d.file_id, "src/lib.rs");
        assert_eq!(d.language, "rust");
        assert_eq!(d.symbols.len(), 1);
        assert_eq!(d.symbols[0].line, 10);
        assert_eq!(d.symbols[0].kind, ScipSymbolKind::Method);
        assert_eq!(d.symbols[0].signature, "fn run()");
        assert_eq!(d.edges.len(), 1);
        assert_eq!(d.edges[0].edge_kind, "implements");
        assert_eq!(d.edges[0].to_symbol, "scip:src/trait.rs#Runner");
        Ok(())
    }

    #[test]
    fn rejects_empty_traversal_env_bidi_truncated_and_bad_wire_types() {
        assert!(decode_binary_scip_index(&[]).is_err());
        assert!(decode_binary_scip_index(&[0x08, 0x80]).is_err());
        assert!(decode_binary_scip_index(&[0x0b]).is_err()); // wire type 3

        for bad_path in ["../secret.rs", "/etc/passwd", ".env", "src/\u{202E}a.rs"] {
            let mut doc = Vec::new();
            push_len(&mut doc, 1, bad_path.as_bytes());
            let mut index = Vec::new();
            push_len(&mut index, 2, &doc);
            assert!(
                decode_binary_scip_index(&index).is_err(),
                "expected rejection for path {bad_path:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_workspace_scip_documents_extracts_regular_files() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-index-scip-scan-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(dir.join("src")) {
            panic!("mkdir failed: {e}");
        }
        if let Err(e) = fs::write(dir.join("src/lib.rs"), b"pub fn hello() {}\n") {
            panic!("write failed: {e}");
        }
        let (docs, truncated) = match scan_workspace_scip_documents(&dir) {
            Ok(res) => res,
            Err(e) => panic!("scan failed: {e}"),
        };
        assert!(!truncated);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].file_id, "src/lib.rs");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scip_ignores_block_comments_and_tracks_brace_and_python_scopes() {
        let rust_src = "\
/*
fn fake() {
    evil_call();
}
*/
pub fn free_fn() {
    helper();
}
top_level_noise();

impl Foo {
  fn two_space_method(&self) {
    inner_a();
  }
\tfn tab_method(&self) {
\t\tinner_b();
\t}
}
pub fn after_impl() {}
";
        let doc = extract_scip_document("src/lib.rs", rust_src);
        let names: Vec<(&str, ScipSymbolKind)> = doc
            .symbols
            .iter()
            .map(|s| (short_name_of(&s.symbol_id), s.kind))
            .collect();
        assert!(!names.iter().any(|(n, _)| *n == "fake"));
        assert!(names.contains(&("free_fn", ScipSymbolKind::Function)));
        assert!(names.contains(&("two_space_method", ScipSymbolKind::Method)));
        assert!(names.contains(&("tab_method", ScipSymbolKind::Method)));
        assert!(names.contains(&("after_impl", ScipSymbolKind::Function)));
        assert!(!doc.edges.iter().any(|e| e.to_symbol == "evil_call"));
        assert!(!doc.edges.iter().any(|e| e.to_symbol == "top_level_noise"));

        let py_src = "\
class Worker:
    def run(self):
        \"\"\"
        def fake_py():
            bad_py()
        \"\"\"
        work()

def top_fn():
    other()
";
        let py_doc = extract_scip_document("app/worker.py", py_src);
        let py_names: Vec<(&str, ScipSymbolKind)> = py_doc
            .symbols
            .iter()
            .map(|s| (short_name_of(&s.symbol_id), s.kind))
            .collect();
        assert!(py_names.contains(&("run", ScipSymbolKind::Method)));
        assert!(py_names.contains(&("top_fn", ScipSymbolKind::Function)));
        assert!(!py_names.iter().any(|(n, _)| *n == "fake_py"));
        assert!(!py_doc.edges.iter().any(|e| e.to_symbol == "bad_py"));
    }

    #[test]
    fn reverse_reachability_detects_protected_root_cycles_limits_and_languages() {
        let mut sym_files = BTreeMap::new();
        sym_files.insert(
            "scip:crates/app/src/a.rs#target".to_owned(),
            "crates/app/src/a.rs".to_owned(),
        );
        sym_files.insert(
            "scip:crates/app/src/b.rs#mid".to_owned(),
            "crates/app/src/b.rs".to_owned(),
        );
        sym_files.insert(
            "scip:crates/srx-policy/src/engine.rs#eval".to_owned(),
            "crates/srx-policy/src/engine.rs".to_owned(),
        );
        let edges = vec![
            (
                "scip:crates/app/src/b.rs#mid".to_owned(),
                "scip:crates/app/src/a.rs#target".to_owned(),
                "calls".to_owned(),
            ),
            (
                "scip:crates/srx-policy/src/engine.rs#eval".to_owned(),
                "scip:crates/app/src/b.rs#mid".to_owned(),
                "calls".to_owned(),
            ),
        ];

        let outcome = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#target".to_owned()],
            &["crates/app/src/a.rs".to_owned()],
            &[],
            &sym_files,
            &edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits::default(),
        );
        assert_eq!(outcome.completeness, srx_proto::GraphCompleteness::Exact);
        assert_eq!(
            outcome.reached_protected_roots,
            vec!["crates/srx-policy/src/engine.rs".to_owned()]
        );
        assert_eq!(outcome.call_chain.len(), 3);
        assert!(!outcome.truncated);

        // Cycle terminates cleanly.
        let cyclic_edges = vec![
            (
                "scip:crates/app/src/a.rs#x".to_owned(),
                "scip:crates/app/src/b.rs#y".to_owned(),
                "calls".to_owned(),
            ),
            (
                "scip:crates/app/src/b.rs#y".to_owned(),
                "scip:crates/app/src/a.rs#x".to_owned(),
                "calls".to_owned(),
            ),
        ];
        let mut cyc_files = BTreeMap::new();
        cyc_files.insert(
            "scip:crates/app/src/a.rs#x".to_owned(),
            "crates/app/src/a.rs".to_owned(),
        );
        cyc_files.insert(
            "scip:crates/app/src/b.rs#y".to_owned(),
            "crates/app/src/b.rs".to_owned(),
        );
        let cyc = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#x".to_owned()],
            &[],
            &[],
            &cyc_files,
            &cyclic_edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits::default(),
        );
        assert_eq!(cyc.completeness, srx_proto::GraphCompleteness::Exact);
        assert_eq!(cyc.visited_nodes, 2);
        assert!(cyc.reached_protected_roots.is_empty());

        // Depth cap triggers Truncated.
        let depth_cap = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#target".to_owned()],
            &[],
            &[],
            &sym_files,
            &edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits {
                max_depth: 1,
                max_nodes: 100,
                timeout_ms: 500,
            },
        );
        assert_eq!(
            depth_cap.completeness,
            srx_proto::GraphCompleteness::Truncated
        );
        assert!(depth_cap.truncated);

        // Node cap triggers Truncated.
        let node_cap = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#target".to_owned()],
            &[],
            &[],
            &sym_files,
            &edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits {
                max_depth: 16,
                max_nodes: 2,
                timeout_ms: 500,
            },
        );
        assert_eq!(
            node_cap.completeness,
            srx_proto::GraphCompleteness::Truncated
        );

        // Zero timeout fails closed to Truncated.
        let timed_out = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#target".to_owned()],
            &[],
            &[],
            &sym_files,
            &edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits {
                max_depth: 16,
                max_nodes: 100,
                timeout_ms: 0,
            },
        );
        assert_eq!(
            timed_out.completeness,
            srx_proto::GraphCompleteness::Truncated
        );

        // Unsupported source file returns UnsupportedLang; docs (.md) stays Exact.
        let c_file = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#x".to_owned()],
            &["native/helper.c".to_owned()],
            &[],
            &cyc_files,
            &cyclic_edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits::default(),
        );
        assert_eq!(
            c_file.completeness,
            srx_proto::GraphCompleteness::UnsupportedLang
        );

        let md_file = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/a.rs#x".to_owned()],
            &["docs/guide.md".to_owned()],
            &[],
            &cyc_files,
            &cyclic_edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits::default(),
        );
        assert_eq!(md_file.completeness, srx_proto::GraphCompleteness::Exact);

        // Unindexed symbol fails closed to Partial (V-IDX-06).
        let missing = query_reverse_protected_reachability_in_graph(
            &["scip:crates/app/src/missing.rs#ghost".to_owned()],
            &[],
            &[],
            &cyc_files,
            &cyclic_edges,
            GraphCompleteness::Complete,
            ReverseQueryLimits::default(),
        );
        assert_eq!(missing.completeness, srx_proto::GraphCompleteness::Partial);
    }
}
