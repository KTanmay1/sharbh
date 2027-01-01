//! Native `tree-sitter` grammars for the 16-language registry: highlight, fold, and outline.
//!
//! The `grammars` feature gates this module, so binaries without an editor link no parser tables.
//! Each call parses the whole source again; incremental reparse is not implemented.

use crate::offsets::ByteOffset;
use crate::session::LARGE_FILE_FALLBACK_BYTES;
use crate::tokens::{TokenQuality, TokenSpan, scope_id_for_name};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::OnceLock;
use tree_sitter::{Node, Parser, Query, QueryCursor, StreamingIterator, Tree};

/// Maximum highlight spans, fold regions, and outline entries returned for one source.
const MAX_TOKENS: usize = 262_144;
const MAX_FOLDS: usize = crate::folding::MAX_FOLD_RANGES;
const MAX_SYMBOLS: usize = 4_096;
const MAX_SYMBOL_NAME_CHARS: usize = 80;

/// Failure to analyze a source file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyntaxError {
    #[error("source of {bytes} bytes exceeds the {max_bytes} byte parse limit")]
    TooLarge { bytes: usize, max_bytes: u64 },
    #[error("grammar setup failed: {0}")]
    Grammar(String),
    #[error("parser returned no tree")]
    Parse,
}

/// One named definition or heading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlineSymbol {
    pub name: String,
    /// Zero-based line of the definition.
    pub line: u64,
}

/// Highlight spans, foldable regions, and outline of one source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyntaxAnalysis {
    /// Sorted spans with no overlaps, at [`TokenQuality::TreeSitter`].
    pub tokens: Vec<TokenSpan>,
    /// Zero-based `(start_line, end_line)` pairs sorted by start line, one per start line.
    pub folds: Vec<(u64, u64)>,
    pub outline: Vec<OutlineSymbol>,
    /// `true` when the tree holds error or missing nodes.
    pub has_errors: bool,
}

/// A compiled-in grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grammar {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
    C,
    Cpp,
    Json,
    Toml,
    Yaml,
    Markdown,
    Html,
    Css,
    Shell,
    Sql,
    Zig,
}

impl Grammar {
    /// Selects the grammar from the file extension of `path`.
    ///
    /// Covers every extension of the `srx-index` language registry. SCSS uses the CSS grammar and
    /// Zsh uses the Bash grammar, so dialect-only syntax parses with errors.
    pub fn for_path(path: &str) -> Option<Self> {
        let extension = std::path::Path::new(path).extension()?.to_str()?;
        Some(match extension.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "ts" | "mts" | "cts" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "py" | "pyi" => Self::Python,
            "go" => Self::Go,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => Self::Cpp,
            "json" | "jsonc" => Self::Json,
            "toml" => Self::Toml,
            "yaml" | "yml" => Self::Yaml,
            "md" | "markdown" => Self::Markdown,
            "html" | "htm" => Self::Html,
            "css" | "scss" => Self::Css,
            "sh" | "bash" | "zsh" => Self::Shell,
            "sql" => Self::Sql,
            "zig" => Self::Zig,
            _ => return None,
        })
    }

    fn language(self) -> tree_sitter::Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::Json => tree_sitter_json::LANGUAGE.into(),
            Self::Toml => tree_sitter_toml_ng::LANGUAGE.into(),
            Self::Yaml => tree_sitter_yaml::LANGUAGE.into(),
            Self::Markdown => tree_sitter_md::LANGUAGE.into(),
            Self::Html => tree_sitter_html::LANGUAGE.into(),
            Self::Css => tree_sitter_css::LANGUAGE.into(),
            Self::Shell => tree_sitter_bash::LANGUAGE.into(),
            Self::Sql => tree_sitter_sequel::LANGUAGE.into(),
            Self::Zig => tree_sitter_zig::LANGUAGE.into(),
        }
    }

    /// Highlight query sources; later patterns override earlier ones for the same node.
    fn highlight_queries(self) -> &'static [&'static str] {
        use tree_sitter_javascript::{HIGHLIGHT_QUERY as JS, JSX_HIGHLIGHT_QUERY as JSX};
        use tree_sitter_typescript::HIGHLIGHTS_QUERY as TS;
        match self {
            Self::Rust => &[tree_sitter_rust::HIGHLIGHTS_QUERY],
            Self::TypeScript => &[JS, TS],
            Self::Tsx => &[JS, JSX, TS],
            Self::JavaScript => &[JS, JSX],
            Self::Python => &[tree_sitter_python::HIGHLIGHTS_QUERY],
            Self::Go => &[tree_sitter_go::HIGHLIGHTS_QUERY],
            Self::C => &[tree_sitter_c::HIGHLIGHT_QUERY],
            Self::Cpp => &[
                tree_sitter_c::HIGHLIGHT_QUERY,
                tree_sitter_cpp::HIGHLIGHT_QUERY,
            ],
            Self::Json => &[tree_sitter_json::HIGHLIGHTS_QUERY],
            Self::Toml => &[tree_sitter_toml_ng::HIGHLIGHTS_QUERY],
            Self::Yaml => &[tree_sitter_yaml::HIGHLIGHTS_QUERY],
            Self::Markdown => &[tree_sitter_md::HIGHLIGHT_QUERY_BLOCK],
            Self::Html => &[tree_sitter_html::HIGHLIGHTS_QUERY],
            Self::Css => &[tree_sitter_css::HIGHLIGHTS_QUERY],
            Self::Shell => &[tree_sitter_bash::HIGHLIGHT_QUERY],
            Self::Sql => &[tree_sitter_sequel::HIGHLIGHTS_QUERY],
            Self::Zig => &[tree_sitter_zig::HIGHLIGHTS_QUERY],
        }
    }

    fn query(self) -> Result<&'static Query, SyntaxError> {
        static QUERIES: [OnceLock<Result<Query, String>>; 17] = [const { OnceLock::new() }; 17];
        QUERIES[self as usize]
            .get_or_init(|| {
                Query::new(&self.language(), &self.highlight_queries().join("\n"))
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| SyntaxError::Grammar(e.clone()))
    }

    /// Node kinds whose multi-line extent is a fold region.
    fn fold_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &[
                "arguments",
                "array_expression",
                "block",
                "block_comment",
                "declaration_list",
                "enum_item",
                "enum_variant_list",
                "field_declaration_list",
                "function_item",
                "impl_item",
                "macro_definition",
                "match_block",
                "match_expression",
                "mod_item",
                "parameters",
                "struct_expression",
                "struct_item",
                "token_tree",
                "trait_item",
                "union_item",
                "use_list",
            ],
            Self::TypeScript | Self::Tsx | Self::JavaScript => &[
                "abstract_class_declaration",
                "arguments",
                "array",
                "class_body",
                "class_declaration",
                "comment",
                "enum_declaration",
                "export_clause",
                "formal_parameters",
                "function_declaration",
                "generator_function_declaration",
                "interface_body",
                "interface_declaration",
                "jsx_element",
                "lexical_declaration",
                "method_definition",
                "named_imports",
                "object",
                "object_type",
                "statement_block",
                "switch_body",
                "template_string",
                "type_alias_declaration",
            ],
            Self::Python => &[
                "argument_list",
                "case_clause",
                "class_definition",
                "decorated_definition",
                "dictionary",
                "elif_clause",
                "else_clause",
                "except_clause",
                "finally_clause",
                "for_statement",
                "function_definition",
                "if_statement",
                "import_from_statement",
                "list",
                "match_statement",
                "parameters",
                "set",
                "string",
                "try_statement",
                "tuple",
                "while_statement",
                "with_statement",
            ],
            Self::Go => &[
                "argument_list",
                "block",
                "comment",
                "const_declaration",
                "expression_case",
                "expression_switch_statement",
                "field_declaration_list",
                "func_literal",
                "function_declaration",
                "import_spec_list",
                "interface_type",
                "literal_value",
                "method_declaration",
                "parameter_list",
                "select_statement",
                "struct_type",
                "type_declaration",
                "type_switch_statement",
                "var_declaration",
            ],
            Self::C | Self::Cpp => &[
                "argument_list",
                "class_specifier",
                "comment",
                "compound_statement",
                "declaration_list",
                "enum_specifier",
                "enumerator_list",
                "field_declaration_list",
                "function_definition",
                "initializer_list",
                "lambda_expression",
                "namespace_definition",
                "parameter_list",
                "preproc_if",
                "preproc_ifdef",
                "struct_specifier",
                "template_declaration",
                "try_statement",
                "union_specifier",
            ],
            Self::Json => &["array", "comment", "object"],
            Self::Toml => &[
                "array",
                "inline_table",
                "string",
                "table",
                "table_array_element",
            ],
            Self::Yaml => &[
                "block_mapping_pair",
                "block_scalar",
                "block_sequence_item",
                "flow_mapping",
                "flow_sequence",
            ],
            Self::Markdown => &[
                "block_quote",
                "fenced_code_block",
                "list",
                "list_item",
                "pipe_table",
                "section",
            ],
            Self::Html => &["comment", "element", "script_element", "style_element"],
            Self::Css => &[
                "block",
                "comment",
                "keyframes_statement",
                "media_statement",
                "rule_set",
                "supports_statement",
            ],
            Self::Shell => &[
                "c_style_for_statement",
                "case_item",
                "case_statement",
                "compound_statement",
                "for_statement",
                "function_definition",
                "heredoc_body",
                "if_statement",
                "subshell",
                "while_statement",
            ],
            Self::Sql => &[
                "case",
                "column_definitions",
                "create_table",
                "cte",
                "statement",
                "subquery",
            ],
            Self::Zig => &[
                "block",
                "enum_declaration",
                "for_statement",
                "function_declaration",
                "if_statement",
                "initializer_list",
                "struct_declaration",
                "switch_expression",
                "test_declaration",
                "union_declaration",
                "variable_declaration",
                "while_statement",
            ],
        }
    }

    /// Name of the definition that `node` declares, if it declares one.
    fn symbol_name<'s>(self, node: Node<'_>, source: &'s str) -> Option<SymbolName<'s>> {
        let text = |n: Node<'_>| source.get(n.byte_range());
        let field = |name: &str| node.child_by_field_name(name).and_then(text);
        let kind = node.kind();
        let name = match self {
            Self::Rust => match kind {
                "const_item"
                | "enum_item"
                | "function_item"
                | "function_signature_item"
                | "macro_definition"
                | "mod_item"
                | "static_item"
                | "struct_item"
                | "trait_item"
                | "type_item"
                | "union_item" => field("name"),
                _ => None,
            },
            Self::TypeScript | Self::Tsx | Self::JavaScript => match kind {
                "abstract_class_declaration"
                | "class_declaration"
                | "enum_declaration"
                | "function_declaration"
                | "generator_function_declaration"
                | "interface_declaration"
                | "method_definition"
                | "type_alias_declaration" => field("name"),
                "variable_declarator" => node
                    .child_by_field_name("value")
                    .filter(|v| matches!(v.kind(), "arrow_function" | "function_expression"))
                    .and_then(|_| field("name")),
                _ => None,
            },
            Self::Python => match kind {
                "class_definition" | "function_definition" => field("name"),
                _ => None,
            },
            Self::Go => match kind {
                "function_declaration" | "method_declaration" | "type_spec" => field("name"),
                _ => None,
            },
            Self::C | Self::Cpp => match kind {
                "class_specifier" | "enum_specifier" | "struct_specifier" | "union_specifier" => {
                    node.child_by_field_name("body").and_then(|_| field("name"))
                }
                "namespace_definition" => field("name"),
                "function_definition" => declarator_name(node).and_then(text),
                _ => None,
            },
            Self::Json => (kind == "pair" && ancestor_is(node, 2, "document"))
                .then(|| field("key"))
                .flatten()
                .map(|k| k.trim_matches('"')),
            Self::Toml => matches!(kind, "table" | "table_array_element")
                .then(|| child_of_kind(node, &["bare_key", "dotted_key", "quoted_key"]))
                .flatten()
                .and_then(text),
            Self::Yaml => (kind == "block_mapping_pair" && ancestor_is(node, 3, "document"))
                .then(|| field("key"))
                .flatten(),
            Self::Markdown => matches!(kind, "atx_heading" | "setext_heading")
                .then(|| field("heading_content"))
                .flatten(),
            Self::Html => {
                return html_id(node, source).map(|id| SymbolName {
                    prefix: "#",
                    name: id,
                });
            }
            Self::Css => (kind == "rule_set")
                .then(|| child_of_kind(node, &["selectors"]))
                .flatten()
                .and_then(text),
            Self::Shell => (kind == "function_definition")
                .then(|| field("name"))
                .flatten(),
            Self::Sql => matches!(
                kind,
                "create_function"
                    | "create_materialized_view"
                    | "create_table"
                    | "create_type"
                    | "create_view"
            )
            .then(|| child_of_kind(node, &["object_reference"]))
            .flatten()
            .and_then(text),
            Self::Zig => match kind {
                "function_declaration" => field("name"),
                "variable_declaration" => child_of_kind(
                    node,
                    &[
                        "enum_declaration",
                        "struct_declaration",
                        "union_declaration",
                    ],
                )
                .and_then(|_| child_of_kind(node, &["identifier"]))
                .and_then(text),
                _ => None,
            },
        };
        name.map(|name| SymbolName { prefix: "", name })
    }
}

struct SymbolName<'s> {
    prefix: &'static str,
    name: &'s str,
}

fn child_of_kind<'t>(node: Node<'t>, kinds: &[&str]) -> Option<Node<'t>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|c| kinds.contains(&c.kind()))
}

/// `true` when the ancestor `levels` steps above `node` has `kind`.
fn ancestor_is(node: Node<'_>, levels: usize, kind: &str) -> bool {
    let mut current = node.parent();
    for _ in 0..levels - 1 {
        current = current.and_then(|n| n.parent());
    }
    current.is_some_and(|n| n.kind() == kind)
}

fn declarator_name(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.child_by_field_name("declarator")?;
    for _ in 0..16 {
        if matches!(
            current.kind(),
            "destructor_name"
                | "field_identifier"
                | "identifier"
                | "operator_name"
                | "qualified_identifier"
        ) {
            return Some(current);
        }
        current = current
            .child_by_field_name("declarator")
            .or_else(|| current.named_child(0))?;
    }
    None
}

fn html_id<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    if node.kind() != "element" {
        return None;
    }
    let tag = child_of_kind(node, &["self_closing_tag", "start_tag"])?;
    let mut cursor = tag.walk();
    tag.named_children(&mut cursor)
        .filter(|a| a.kind() == "attribute")
        .find_map(|attribute| {
            let name = child_of_kind(attribute, &["attribute_name"])?;
            if !source.get(name.byte_range())?.eq_ignore_ascii_case("id") {
                return None;
            }
            let value = child_of_kind(attribute, &["attribute_value", "quoted_attribute_value"])?;
            let raw = source.get(value.byte_range())?;
            Some(raw.trim_matches(['"', '\'']))
        })
}

/// Maps a highlight capture name to a scope id; `0` drops the capture.
fn scope_for_capture(capture: &str) -> u16 {
    let alias = match capture {
        "text.title" | "markup.heading" => "keyword",
        "text.literal" | "text.uri" | "markup.raw" => "string",
        "text.reference" => "variable",
        _ => match capture.split('.').next().unwrap_or(capture) {
            "conditional" | "exception" | "include" | "repeat" | "storageclass" | "tag" => {
                "keyword"
            }
            "character" | "escape" => "string",
            "constructor" | "module" | "namespace" => "type",
            "field" | "property" => "variable",
            "delimiter" => "punctuation",
            "define" | "preproc" => "macro",
            _ => capture,
        },
    };
    scope_id_for_name(alias)
}

/// Parses `source` and returns only its outline; indexers skip the highlight queries.
pub fn outline(grammar: Grammar, source: &str) -> Result<Vec<OutlineSymbol>, SyntaxError> {
    let tree = parse_source(grammar, source)?;
    Ok(walk(grammar, &tree, source).1)
}

fn parse_source(grammar: Grammar, source: &str) -> Result<Tree, SyntaxError> {
    if source.len() as u64 > LARGE_FILE_FALLBACK_BYTES {
        return Err(SyntaxError::TooLarge {
            bytes: source.len(),
            max_bytes: LARGE_FILE_FALLBACK_BYTES,
        });
    }
    parse(&grammar.language(), source, &[])
}

/// Parses `source` and returns its highlight spans, fold regions, and outline.
pub fn analyze(grammar: Grammar, source: &str) -> Result<SyntaxAnalysis, SyntaxError> {
    let tree = parse_source(grammar, source)?;
    let mut captures = Vec::new();
    collect_captures(grammar.query()?, &tree, source, &mut captures);
    if grammar == Grammar::Markdown {
        highlight_markdown_inline(&tree, source, &mut captures)?;
    }
    let (folds, outline) = walk(grammar, &tree, source);
    Ok(SyntaxAnalysis {
        tokens: flatten(captures),
        folds,
        outline,
        has_errors: tree.root_node().has_error(),
    })
}

fn parse(
    language: &tree_sitter::Language,
    source: &str,
    ranges: &[tree_sitter::Range],
) -> Result<Tree, SyntaxError> {
    let mut parser = Parser::new();
    parser
        .set_language(language)
        .map_err(|e| SyntaxError::Grammar(e.to_string()))?;
    parser
        .set_included_ranges(ranges)
        .map_err(|e| SyntaxError::Grammar(e.to_string()))?;
    parser.parse(source, None).ok_or(SyntaxError::Parse)
}

struct Capture {
    range: Range<usize>,
    pattern: usize,
    scope_id: u16,
}

fn collect_captures(query: &Query, tree: &Tree, source: &str, out: &mut Vec<Capture>) {
    let scopes: Vec<u16> = query
        .capture_names()
        .iter()
        .map(|name| scope_for_capture(name))
        .collect();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, tree.root_node(), source.as_bytes());
    while let Some(found) = matches.next() {
        for capture in found.captures {
            if out.len() >= MAX_TOKENS {
                return;
            }
            let scope_id = scopes.get(capture.index as usize).copied().unwrap_or(0);
            let range = capture.node.byte_range();
            if scope_id != 0 && !range.is_empty() {
                out.push(Capture {
                    range,
                    pattern: found.pattern_index,
                    scope_id,
                });
            }
        }
    }
}

/// The Markdown block grammar leaves `inline` nodes opaque; parse them with the inline grammar.
fn highlight_markdown_inline(
    tree: &Tree,
    source: &str,
    out: &mut Vec<Capture>,
) -> Result<(), SyntaxError> {
    static QUERY: OnceLock<Result<Query, String>> = OnceLock::new();
    let mut ranges = Vec::new();
    visit(tree, |node| {
        if node.kind() == "inline" && !node.byte_range().is_empty() {
            ranges.push(node.range());
        }
    });
    if ranges.is_empty() {
        return Ok(());
    }
    let language: tree_sitter::Language = tree_sitter_md::INLINE_LANGUAGE.into();
    let query = QUERY
        .get_or_init(|| {
            Query::new(&language, tree_sitter_md::HIGHLIGHT_QUERY_INLINE).map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| SyntaxError::Grammar(e.clone()))?;
    let inline = parse(&language, source, &ranges)?;
    collect_captures(query, &inline, source, out);
    Ok(())
}

/// Resolves nested captures to sorted spans with no overlaps; inner nodes override outer ones.
fn flatten(mut captures: Vec<Capture>) -> Vec<TokenSpan> {
    captures.sort_by(|a, b| {
        a.range
            .start
            .cmp(&b.range.start)
            .then_with(|| b.range.end.cmp(&a.range.end))
            .then_with(|| b.pattern.cmp(&a.pattern))
    });
    // The highest pattern index sorts first, so it wins for an identical range.
    captures.dedup_by(|later, first| later.range == first.range);

    let mut out = Vec::with_capacity(captures.len());
    let mut emit = |start: usize, end: usize, scope_id: u16| {
        if start < end {
            out.push(TokenSpan {
                range: ByteOffset(start as u64)..ByteOffset(end as u64),
                scope_id,
                quality: TokenQuality::TreeSitter,
            });
        }
    };
    let mut open: Vec<(usize, u16)> = Vec::new();
    let mut at = 0usize;
    for capture in captures {
        while let Some(&(end, scope_id)) = open.last() {
            if end > capture.range.start {
                break;
            }
            emit(at, end, scope_id);
            at = at.max(end);
            open.pop();
        }
        if let Some(&(_, scope_id)) = open.last() {
            emit(at, capture.range.start, scope_id);
        }
        at = at.max(capture.range.start);
        open.push((capture.range.end, capture.scope_id));
    }
    while let Some((end, scope_id)) = open.pop() {
        emit(at, end, scope_id);
        at = at.max(end);
    }
    out
}

/// Pre-order traversal without recursion, so deeply nested input cannot exhaust the stack.
fn visit<'t>(tree: &'t Tree, mut each: impl FnMut(Node<'t>)) {
    let mut cursor = tree.walk();
    loop {
        each(cursor.node());
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

fn walk(grammar: Grammar, tree: &Tree, source: &str) -> (Vec<(u64, u64)>, Vec<OutlineSymbol>) {
    let lines: Vec<&str> = source.split('\n').collect();
    let kinds = grammar.fold_kinds();
    let mut folds: BTreeMap<usize, usize> = BTreeMap::new();
    let mut outline = Vec::new();
    visit(tree, |node| {
        if !node.is_named() {
            return;
        }
        let start = node.start_position().row;
        let end_position = node.end_position();
        let mut end = end_position.row;
        if end > start && kinds.contains(&node.kind()) {
            if end_position.column == 0 {
                end -= 1;
            }
            while end > start && lines.get(end).is_none_or(|l| l.trim().is_empty()) {
                end -= 1;
            }
            if end > start && (folds.len() < MAX_FOLDS || folds.contains_key(&start)) {
                let longest = folds.entry(start).or_insert(end);
                *longest = (*longest).max(end);
            }
        }
        if outline.len() < MAX_SYMBOLS
            && let Some(symbol) = grammar.symbol_name(node, source)
        {
            let first_line = symbol.name.lines().next().unwrap_or_default().trim();
            if !first_line.is_empty() {
                outline.push(OutlineSymbol {
                    name: symbol
                        .prefix
                        .chars()
                        .chain(first_line.chars())
                        .take(MAX_SYMBOL_NAME_CHARS)
                        .collect(),
                    line: start as u64,
                });
            }
        }
    });
    let folds = folds
        .into_iter()
        .map(|(start, end)| (start as u64, end as u64))
        .collect();
    (folds, outline)
}
