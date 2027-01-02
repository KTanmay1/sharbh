//! Pure-Rust LaTeX math AST, parser, Unicode renderer, and inline Markdown splitter.
//!
//! Enforces [`crate::markdown::sanitize_latex_expr`] before parsing so blocked TeX
//! primitives, unsafe URLs, and deep brace nesting fail closed before layout.

use crate::markdown::{
    MAX_LATEX_NESTING_DEPTH, MarkdownError, is_unsafe_invisible_or_bidi, sanitize_latex_expr,
    strip_ansi_escapes,
};
use serde::{Deserialize, Serialize};

/// Structured math AST node produced by [`parse_latex_math`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MathNode {
    Text(String),
    Symbol(String),
    Frac {
        num: Vec<MathNode>,
        den: Vec<MathNode>,
    },
    Sqrt {
        index: Option<Vec<MathNode>>,
        body: Vec<MathNode>,
    },
    Script {
        base: Vec<MathNode>,
        sub: Option<Vec<MathNode>>,
        sup: Option<Vec<MathNode>>,
    },
    Matrix {
        rows: Vec<Vec<Vec<MathNode>>>,
        left_delim: String,
        right_delim: String,
    },
}

/// Sanitized LaTeX expression paired with its AST and Unicode typography rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedLatexMath {
    pub source: String,
    pub unicode: String,
    pub nodes: Vec<MathNode>,
}

/// One segment emitted when splitting inline Markdown text around safe LaTeX spans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InlineMarkdownSegment {
    Text(String),
    InlineMath(RenderedLatexMath),
    BlockedMath(String),
}

/// Parses and validates a LaTeX math expression into a structured AST and Unicode rendering.
pub fn parse_latex_math(expr: &str) -> Result<RenderedLatexMath, MarkdownError> {
    let sanitized = sanitize_latex_expr(expr)?;
    let no_ansi = strip_ansi_escapes(&sanitized);
    let source: String = no_ansi
        .chars()
        .filter(|ch| !is_unsafe_invisible_or_bidi(*ch))
        .collect();
    let mut parser = MathParser::new(&source);
    let nodes = parser.parse_sequence(0, &[])?;
    let unicode = render_math_nodes_unicode(&nodes);
    Ok(RenderedLatexMath {
        source,
        unicode,
        nodes,
    })
}

/// Validates and renders a LaTeX math expression directly to Unicode math typography.
pub fn render_latex_unicode(expr: &str) -> Result<String, MarkdownError> {
    Ok(parse_latex_math(expr)?.unicode)
}

/// Splits inline Markdown text into plain text, inline math (`$...$` and `\(...\)`), and
/// blocked-math segments while preserving inline code spans and currency literals.
pub fn split_inline_markdown_math(text: &str) -> Vec<InlineMarkdownSegment> {
    let mut segments = Vec::new();
    let mut plain = String::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    let flush_plain = |plain: &mut String, segments: &mut Vec<InlineMarkdownSegment>| {
        if !plain.is_empty() {
            segments.push(InlineMarkdownSegment::Text(std::mem::take(plain)));
        }
    };

    while i < bytes.len() {
        // Preserve inline code spans verbatim (single or multi-backtick).
        if bytes[i] == b'`' && !is_escaped_at(bytes, i) {
            let fence_len = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            if let Some(close_idx) = find_closing_backticks(bytes, i + fence_len, fence_len) {
                plain.push_str(&text[i..close_idx + fence_len]);
                i = close_idx + fence_len;
                continue;
            }
            plain.push_str(&text[i..i + fence_len]);
            i += fence_len;
            continue;
        }

        // Inline LaTeX: \( ... \)
        if bytes[i] == b'\\'
            && bytes.get(i + 1) == Some(&b'(')
            && !is_escaped_at(bytes, i)
            && let Some(end_idx) = find_unescaped_paren_close(bytes, i + 2)
        {
            let expr = &text[i + 2..end_idx];
            if !expr.trim().is_empty() {
                flush_plain(&mut plain, &mut segments);
                segments.push(eval_inline_segment(expr));
                i = end_idx + 2;
                continue;
            }
        }

        // Inline LaTeX: $ ... $ (ignore $$ display delimiters and currency literals).
        if bytes[i] == b'$' && !is_escaped_at(bytes, i) {
            if bytes.get(i + 1) == Some(&b'$') {
                plain.push_str("$$");
                i += 2;
                continue;
            }
            if let Some(end_idx) = find_unescaped_single_dollar(bytes, i + 1) {
                let expr = &text[i + 1..end_idx];
                if is_plausible_inline_dollar_math(expr) {
                    flush_plain(&mut plain, &mut segments);
                    segments.push(eval_inline_segment(expr));
                    i = end_idx + 1;
                    continue;
                }
            }
        }

        if let Some(ch) = text[i..].chars().next() {
            plain.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    flush_plain(&mut plain, &mut segments);
    segments
}

/// Renders a slice of [`MathNode`]s into compact Unicode math typography.
pub fn render_math_nodes_unicode(nodes: &[MathNode]) -> String {
    let mut out = String::new();
    for node in nodes {
        match node {
            MathNode::Text(s) | MathNode::Symbol(s) => out.push_str(s),
            MathNode::Frac { num, den } => {
                let n = render_math_nodes_unicode(num);
                let d = render_math_nodes_unicode(den);
                push_grouped_for_frac(&mut out, &n);
                out.push('/');
                push_grouped_for_frac(&mut out, &d);
            }
            MathNode::Sqrt { index, body } => {
                let inner = render_math_nodes_unicode(body);
                match index.as_deref() {
                    Some(idx_nodes) => {
                        let idx_str = render_math_nodes_unicode(idx_nodes).trim().to_owned();
                        if idx_str == "3" {
                            out.push('∛');
                        } else if idx_str == "4" {
                            out.push('∜');
                        } else {
                            push_script_text(&mut out, &idx_str, true);
                            out.push('√');
                        }
                    }
                    None => out.push('√'),
                }
                if needs_parens_for_radical(&inner) {
                    out.push('(');
                    out.push_str(&inner);
                    out.push(')');
                } else {
                    out.push_str(&inner);
                }
            }
            MathNode::Script { base, sub, sup } => {
                let base_str = render_math_nodes_unicode(base);
                out.push_str(&base_str);
                if let Some(sub_nodes) = sub {
                    let s = render_math_nodes_unicode(sub_nodes);
                    push_script_text(&mut out, &s, false);
                }
                if let Some(sup_nodes) = sup {
                    let s = render_math_nodes_unicode(sup_nodes);
                    push_script_text(&mut out, &s, true);
                }
            }
            MathNode::Matrix {
                rows,
                left_delim,
                right_delim,
            } => {
                out.push_str(left_delim);
                for (r_idx, row) in rows.iter().enumerate() {
                    if r_idx > 0 {
                        out.push_str("; ");
                    }
                    for (c_idx, cell) in row.iter().enumerate() {
                        if c_idx > 0 {
                            out.push_str(", ");
                        }
                        out.push_str(render_math_nodes_unicode(cell).trim());
                    }
                }
                out.push_str(right_delim);
            }
        }
    }
    collapse_spaces(out.trim())
}

fn eval_inline_segment(expr: &str) -> InlineMarkdownSegment {
    match parse_latex_math(expr) {
        Ok(rendered) => InlineMarkdownSegment::InlineMath(rendered),
        Err(err) => InlineMarkdownSegment::BlockedMath(err.to_string()),
    }
}

pub(crate) fn is_escaped_at(bytes: &[u8], idx: usize) -> bool {
    let mut backslashes = 0usize;
    let mut j = idx;
    while j > 0 && bytes[j - 1] == b'\\' {
        backslashes += 1;
        j -= 1;
    }
    backslashes % 2 == 1
}

fn find_closing_backticks(bytes: &[u8], start: usize, fence_len: usize) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'`' {
            let run = bytes[j..].iter().take_while(|&&b| b == b'`').count();
            if run == fence_len {
                return Some(j);
            }
            j += run;
            continue;
        }
        j += 1;
    }
    None
}

fn find_unescaped_paren_close(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start;
    while j + 1 < bytes.len() {
        if bytes[j] == b'\\' && bytes[j + 1] == b')' && !is_escaped_at(bytes, j) {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn find_unescaped_single_dollar(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'$' && !is_escaped_at(bytes, j) && bytes.get(j + 1) != Some(&b'$') {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// Guards `$...$` spans against common currency literals (`$10-$20`, `$5 + $6`).
pub(crate) fn is_plausible_inline_dollar_math(expr: &str) -> bool {
    let Some(first) = expr.chars().next() else {
        return false;
    };
    let Some(last) = expr.chars().next_back() else {
        return false;
    };
    if first.is_whitespace() || last.is_whitespace() || expr.contains('\n') {
        return false;
    }
    // Reject currency spans like "$10-$20" or "$5 + $6" where the span opens with digits
    // followed by separator/currency punctuation and no LaTeX or algebraic markers.
    if first.is_ascii_digit() {
        let has_math_marker = expr.chars().any(|c| {
            c.is_ascii_alphabetic() || matches!(c, '\\' | '^' | '_' | '=' | '<' | '>' | '{' | '}')
        });
        if !has_math_marker {
            return false;
        }
    }
    true
}

fn push_grouped_for_frac(out: &mut String, part: &str) {
    let trimmed = part.trim();
    let needs_parens = trimmed
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '+' | '-'));
    if needs_parens {
        out.push('(');
        out.push_str(trimmed);
        out.push(')');
    } else {
        out.push_str(trimmed);
    }
}

fn needs_parens_for_radical(inner: &str) -> bool {
    let trimmed = inner.trim();
    trimmed.chars().count() > 1
        && trimmed
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '+' | '-' | '/'))
}

fn push_script_text(out: &mut String, raw: &str, superscript: bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let converted: Option<String> = trimmed
        .chars()
        .map(|ch| {
            if superscript {
                to_superscript(ch)
            } else {
                to_subscript(ch)
            }
        })
        .collect();
    if let Some(mapped) = converted {
        out.push_str(&mapped);
    } else {
        out.push(if superscript { '^' } else { '_' });
        if trimmed.chars().count() > 1 {
            out.push('(');
            out.push_str(trimmed);
            out.push(')');
        } else {
            out.push_str(trimmed);
        }
    }
}

fn to_superscript(ch: char) -> Option<char> {
    match ch {
        '0' => Some('⁰'),
        '1' => Some('¹'),
        '2' => Some('²'),
        '3' => Some('³'),
        '4' => Some('⁴'),
        '5' => Some('⁵'),
        '6' => Some('⁶'),
        '7' => Some('⁷'),
        '8' => Some('⁸'),
        '9' => Some('⁹'),
        '+' => Some('⁺'),
        '-' => Some('⁻'),
        '=' => Some('⁼'),
        '(' => Some('⁽'),
        ')' => Some('⁾'),
        'a' => Some('ᵃ'),
        'b' => Some('ᵇ'),
        'c' => Some('ᶜ'),
        'd' => Some('ᵈ'),
        'e' => Some('ᵉ'),
        'f' => Some('ᶠ'),
        'g' => Some('ᵍ'),
        'h' => Some('ʰ'),
        'i' => Some('ⁱ'),
        'j' => Some('ʲ'),
        'k' => Some('ᵏ'),
        'l' => Some('ˡ'),
        'm' => Some('ᵐ'),
        'n' => Some('ⁿ'),
        'o' => Some('ᵒ'),
        'p' => Some('ᵖ'),
        'r' => Some('ʳ'),
        's' => Some('ˢ'),
        't' => Some('ᵗ'),
        'u' => Some('ᵘ'),
        'v' => Some('ᵛ'),
        'w' => Some('ʷ'),
        'x' => Some('ˣ'),
        'y' => Some('ʸ'),
        'z' => Some('ᶻ'),
        _ => None,
    }
}

fn to_subscript(ch: char) -> Option<char> {
    match ch {
        '0' => Some('₀'),
        '1' => Some('₁'),
        '2' => Some('₂'),
        '3' => Some('₃'),
        '4' => Some('₄'),
        '5' => Some('₅'),
        '6' => Some('₆'),
        '7' => Some('₇'),
        '8' => Some('₈'),
        '9' => Some('₉'),
        '+' => Some('₊'),
        '-' => Some('₋'),
        '=' => Some('₌'),
        '(' => Some('₍'),
        ')' => Some('₎'),
        'a' => Some('ₐ'),
        'e' => Some('ₑ'),
        'h' => Some('ₕ'),
        'i' => Some('ᵢ'),
        'j' => Some('ⱼ'),
        'k' => Some('ₖ'),
        'l' => Some('ₗ'),
        'm' => Some('ₘ'),
        'n' => Some('ₙ'),
        'o' => Some('ₒ'),
        'p' => Some('ₚ'),
        'r' => Some('ᵣ'),
        's' => Some('ₛ'),
        't' => Some('ₜ'),
        'u' => Some('ᵤ'),
        'v' => Some('ᵥ'),
        'x' => Some('ₓ'),
        _ => None,
    }
}

fn collapse_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

struct MathParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> MathParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn peek_char(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek_char() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn check_depth(depth: usize) -> Result<(), MarkdownError> {
        if depth > MAX_LATEX_NESTING_DEPTH {
            return Err(MarkdownError::LatexNestingExceeded);
        }
        Ok(())
    }

    fn parse_sequence(
        &mut self,
        depth: usize,
        stop_tokens: &[&str],
    ) -> Result<Vec<MathNode>, MarkdownError> {
        Self::check_depth(depth)?;
        let mut nodes = Vec::new();
        while self.pos < self.input.len() {
            let rest = self.rest();
            if stop_tokens.iter().any(|tok| rest.starts_with(tok)) {
                break;
            }
            let Some(ch) = self.peek_char() else {
                break;
            };
            if ch == '}' && stop_tokens.contains(&"}") {
                break;
            }
            if ch == ']' && stop_tokens.contains(&"]") {
                break;
            }
            if ch == '^' || ch == '_' {
                let is_sup = ch == '^';
                let _ = self.next_char();
                let arg = self.parse_atom(depth + 1)?;
                attach_script(&mut nodes, arg, is_sup);
                continue;
            }
            if ch.is_whitespace() {
                self.skip_ws();
                if !nodes.is_empty() && !matches!(nodes.last(), Some(MathNode::Text(s)) if s == " ")
                {
                    nodes.push(MathNode::Text(" ".to_owned()));
                }
                continue;
            }
            if ch == '{' {
                let group = self.parse_group(depth + 1)?;
                nodes.extend(group);
                continue;
            }
            if ch == '\\' {
                let parsed = self.parse_command(depth + 1)?;
                nodes.extend(parsed);
                continue;
            }
            let _ = self.next_char();
            let mut text = String::new();
            text.push(ch);
            while let Some(next) = self.peek_char() {
                if next.is_whitespace()
                    || matches!(next, '{' | '}' | '\\' | '^' | '_' | '&')
                    || (next == ']' && stop_tokens.contains(&"]"))
                {
                    break;
                }
                text.push(next);
                self.pos += next.len_utf8();
            }
            nodes.push(MathNode::Text(text));
        }
        trim_edge_spaces(&mut nodes);
        Ok(nodes)
    }

    fn parse_group(&mut self, depth: usize) -> Result<Vec<MathNode>, MarkdownError> {
        Self::check_depth(depth)?;
        if self.peek_char() == Some('{') {
            let _ = self.next_char();
            let inner = self.parse_sequence(depth, &["}"])?;
            if self.peek_char() == Some('}') {
                let _ = self.next_char();
            }
            Ok(inner)
        } else {
            self.parse_atom(depth)
        }
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Vec<MathNode>, MarkdownError> {
        Self::check_depth(depth)?;
        self.skip_ws();
        match self.peek_char() {
            Some('{') => self.parse_group(depth + 1),
            Some('\\') => self.parse_command(depth + 1),
            Some(ch) => {
                let _ = self.next_char();
                Ok(vec![MathNode::Text(ch.to_string())])
            }
            None => Ok(Vec::new()),
        }
    }

    fn parse_command(&mut self, depth: usize) -> Result<Vec<MathNode>, MarkdownError> {
        Self::check_depth(depth)?;
        if self.next_char() != Some('\\') {
            return Ok(Vec::new());
        }
        let Some(first) = self.peek_char() else {
            return Ok(Vec::new());
        };
        if !first.is_ascii_alphabetic() {
            let _ = self.next_char();
            return Ok(match first {
                '$' => vec![MathNode::Text("$".to_owned())],
                '%' => vec![MathNode::Text("%".to_owned())],
                '_' => vec![MathNode::Text("_".to_owned())],
                '{' => vec![MathNode::Text("{".to_owned())],
                '}' => vec![MathNode::Text("}".to_owned())],
                '&' => vec![MathNode::Text("&".to_owned())],
                '#' => vec![MathNode::Text("#".to_owned())],
                ',' | ':' | ';' | ' ' => vec![MathNode::Text(" ".to_owned())],
                '!' => Vec::new(),
                '|' => vec![MathNode::Symbol("‖".to_owned())],
                '\\' => vec![MathNode::Text(" ".to_owned())],
                other => vec![MathNode::Text(other.to_string())],
            });
        }

        let start = self.pos;
        while let Some(ch) = self.peek_char() {
            if ch.is_ascii_alphabetic() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        let cmd = &self.input[start..self.pos];

        match cmd {
            "frac" | "dfrac" | "tfrac" => {
                self.skip_ws();
                let num = self.parse_atom(depth + 1)?;
                self.skip_ws();
                let den = self.parse_atom(depth + 1)?;
                Ok(vec![MathNode::Frac { num, den }])
            }
            "sqrt" => {
                self.skip_ws();
                let index = if self.peek_char() == Some('[') {
                    let _ = self.next_char();
                    let idx_nodes = self.parse_sequence(depth + 1, &["]"])?;
                    if self.peek_char() == Some(']') {
                        let _ = self.next_char();
                    }
                    Some(idx_nodes)
                } else {
                    None
                };
                self.skip_ws();
                let body = self.parse_atom(depth + 1)?;
                Ok(vec![MathNode::Sqrt { index, body }])
            }
            "begin" => self.parse_environment(depth + 1),
            "end" => {
                // Consume orphan \end{...} gracefully.
                self.skip_ws();
                let _ = self.parse_group(depth + 1)?;
                Ok(Vec::new())
            }
            "left" | "right" => {
                self.skip_ws();
                let delim = self.parse_delimiter();
                if delim.is_empty() {
                    Ok(Vec::new())
                } else {
                    Ok(vec![MathNode::Symbol(delim)])
                }
            }
            "text" | "mathrm" | "mathbf" | "mathit" | "mathsf" | "texttt" | "operatorname"
            | "mathcal" => {
                self.skip_ws();
                self.parse_group(depth + 1)
            }
            "mathbb" => {
                self.skip_ws();
                let inner = self.parse_atom(depth + 1)?;
                let key = render_math_nodes_unicode(&inner);
                let mapped = map_blackboard_bold(&key);
                Ok(vec![MathNode::Symbol(mapped)])
            }
            "hat" => self.apply_combining_accent(depth + 1, '\u{0302}'),
            "bar" | "overline" => self.apply_combining_accent(depth + 1, '\u{0304}'),
            "vec" => self.apply_combining_accent(depth + 1, '\u{20D7}'),
            "tilde" => self.apply_combining_accent(depth + 1, '\u{0303}'),
            "dot" => self.apply_combining_accent(depth + 1, '\u{0307}'),
            "quad" | "qquad" => Ok(vec![MathNode::Text(" ".to_owned())]),
            _ => {
                if let Some(sym) = map_latex_symbol(cmd) {
                    Ok(vec![MathNode::Symbol(sym.to_owned())])
                } else if let Some(func) = map_latex_function(cmd) {
                    Ok(vec![MathNode::Text(func.to_owned())])
                } else {
                    Ok(vec![MathNode::Text(format!("\\{cmd}"))])
                }
            }
        }
    }

    fn apply_combining_accent(
        &mut self,
        depth: usize,
        combining: char,
    ) -> Result<Vec<MathNode>, MarkdownError> {
        self.skip_ws();
        let inner = self.parse_atom(depth)?;
        let mut rendered = render_math_nodes_unicode(&inner);
        rendered.push(combining);
        Ok(vec![MathNode::Symbol(rendered)])
    }

    fn parse_delimiter(&mut self) -> String {
        match self.peek_char() {
            Some('.') => {
                let _ = self.next_char();
                String::new()
            }
            Some('\\') => {
                let _ = self.next_char();
                match self.next_char() {
                    Some('{') => "{".to_owned(),
                    Some('}') => "}".to_owned(),
                    Some('|') => "‖".to_owned(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                }
            }
            Some(ch) => {
                let _ = self.next_char();
                ch.to_string()
            }
            None => String::new(),
        }
    }

    fn parse_environment(&mut self, depth: usize) -> Result<Vec<MathNode>, MarkdownError> {
        Self::check_depth(depth)?;
        self.skip_ws();
        let name_nodes = self.parse_group(depth + 1)?;
        let env_name = render_math_nodes_unicode(&name_nodes);
        let end_marker = format!("\\end{{{env_name}}}");
        let (left_delim, right_delim) = matrix_delimiters(&env_name);

        let mut body_raw = String::new();
        let mut found_end = false;
        while self.pos < self.input.len() {
            if self.rest().starts_with(&end_marker) {
                self.pos += end_marker.len();
                found_end = true;
                break;
            }
            if let Some(ch) = self.next_char() {
                body_raw.push(ch);
            }
        }

        if matches!(
            env_name.as_str(),
            "matrix" | "pmatrix" | "bmatrix" | "Bmatrix" | "vmatrix" | "Vmatrix"
        ) {
            let mut rows = Vec::new();
            for raw_row in split_matrix_rows(&body_raw) {
                let trimmed_row = raw_row.trim();
                if trimmed_row.is_empty() {
                    continue;
                }
                let mut cells = Vec::new();
                for raw_cell in trimmed_row.split('&') {
                    let mut cell_parser = MathParser::new(raw_cell.trim());
                    cells.push(cell_parser.parse_sequence(depth + 1, &[])?);
                }
                rows.push(cells);
            }
            Ok(vec![MathNode::Matrix {
                rows,
                left_delim: left_delim.to_owned(),
                right_delim: right_delim.to_owned(),
            }])
        } else {
            let mut inner_parser = MathParser::new(body_raw.trim());
            let mut inner = inner_parser.parse_sequence(depth + 1, &[])?;
            if !found_end {
                inner.push(MathNode::Text(String::new()));
            }
            Ok(inner)
        }
    }
}

fn attach_script(nodes: &mut Vec<MathNode>, arg: Vec<MathNode>, is_sup: bool) {
    if let Some(MathNode::Script { sub, sup, .. }) = nodes.last_mut() {
        if is_sup && sup.is_none() {
            *sup = Some(arg);
            return;
        }
        if !is_sup && sub.is_none() {
            *sub = Some(arg);
            return;
        }
    }
    let base = match nodes.pop() {
        Some(prev) => vec![prev],
        None => Vec::new(),
    };
    let (sub, sup) = if is_sup {
        (None, Some(arg))
    } else {
        (Some(arg), None)
    };
    nodes.push(MathNode::Script { base, sub, sup });
}

fn trim_edge_spaces(nodes: &mut Vec<MathNode>) {
    while matches!(nodes.first(), Some(MathNode::Text(s)) if s.trim().is_empty()) {
        nodes.remove(0);
    }
    while matches!(nodes.last(), Some(MathNode::Text(s)) if s.trim().is_empty()) {
        let _ = nodes.pop();
    }
}

fn split_matrix_rows(body: &str) -> Vec<&str> {
    let mut rows = Vec::new();
    let mut start = 0usize;
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
            rows.push(&body[start..i]);
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    rows.push(&body[start..]);
    rows
}

fn matrix_delimiters(env: &str) -> (&'static str, &'static str) {
    match env {
        "pmatrix" => ("(", ")"),
        "bmatrix" => ("[", "]"),
        "Bmatrix" => ("{", "}"),
        "vmatrix" => ("|", "|"),
        "Vmatrix" => ("‖", "‖"),
        _ => ("[", "]"),
    }
}

fn map_blackboard_bold(key: &str) -> String {
    match key.trim() {
        "R" => "ℝ".to_owned(),
        "N" => "ℕ".to_owned(),
        "Z" => "ℤ".to_owned(),
        "Q" => "ℚ".to_owned(),
        "C" => "ℂ".to_owned(),
        "P" => "ℙ".to_owned(),
        "E" => "𝔼".to_owned(),
        "H" => "ℍ".to_owned(),
        "F" => "𝔽".to_owned(),
        other => other.to_owned(),
    }
}

fn map_latex_symbol(cmd: &str) -> Option<&'static str> {
    match cmd {
        // Lowercase Greek
        "alpha" => Some("α"),
        "beta" => Some("β"),
        "gamma" => Some("γ"),
        "delta" => Some("δ"),
        "epsilon" => Some("ϵ"),
        "varepsilon" => Some("ε"),
        "zeta" => Some("ζ"),
        "eta" => Some("η"),
        "theta" => Some("θ"),
        "vartheta" => Some("ϑ"),
        "iota" => Some("ι"),
        "kappa" => Some("κ"),
        "lambda" => Some("λ"),
        "mu" => Some("μ"),
        "nu" => Some("ν"),
        "xi" => Some("ξ"),
        "omicron" => Some("ο"),
        "pi" => Some("π"),
        "varpi" => Some("ϖ"),
        "rho" => Some("ρ"),
        "varrho" => Some("ϱ"),
        "sigma" => Some("σ"),
        "varsigma" => Some("ς"),
        "tau" => Some("τ"),
        "upsilon" => Some("υ"),
        "phi" => Some("ϕ"),
        "varphi" => Some("φ"),
        "chi" => Some("χ"),
        "psi" => Some("ψ"),
        "omega" => Some("ω"),
        // Uppercase Greek
        "Gamma" => Some("Γ"),
        "Delta" => Some("Δ"),
        "Theta" => Some("Θ"),
        "Lambda" => Some("Λ"),
        "Xi" => Some("Ξ"),
        "Pi" => Some("Π"),
        "Sigma" => Some("Σ"),
        "Upsilon" => Some("Υ"),
        "Phi" => Some("Φ"),
        "Psi" => Some("Ψ"),
        "Omega" => Some("Ω"),
        // Operators, calculus, relations, arrows, logic, sets
        "sum" => Some("∑"),
        "prod" => Some("∏"),
        "int" => Some("∫"),
        "iint" => Some("∬"),
        "iiint" => Some("∭"),
        "oint" => Some("∮"),
        "infty" => Some("∞"),
        "partial" => Some("∂"),
        "nabla" => Some("∇"),
        "times" => Some("×"),
        "div" => Some("÷"),
        "pm" => Some("±"),
        "mp" => Some("∓"),
        "cdot" => Some("·"),
        "cdots" => Some("⋯"),
        "ldots" | "dots" => Some("…"),
        "leq" | "le" => Some("≤"),
        "geq" | "ge" => Some("≥"),
        "neq" | "ne" => Some("≠"),
        "approx" => Some("≈"),
        "equiv" => Some("≡"),
        "sim" => Some("∼"),
        "simeq" => Some("≃"),
        "cong" => Some("≅"),
        "propto" => Some("∝"),
        "ll" => Some("≪"),
        "gg" => Some("≫"),
        "forall" => Some("∀"),
        "exists" => Some("∃"),
        "neg" | "lnot" => Some("¬"),
        "land" | "wedge" => Some("∧"),
        "lor" | "vee" => Some("∨"),
        "in" => Some("∈"),
        "notin" => Some("∉"),
        "subset" => Some("⊂"),
        "subseteq" => Some("⊆"),
        "supset" => Some("⊃"),
        "supseteq" => Some("⊇"),
        "cup" => Some("∪"),
        "cap" => Some("∩"),
        "emptyset" | "varnothing" => Some("∅"),
        "to" | "rightarrow" => Some("→"),
        "leftarrow" | "gets" => Some("←"),
        "leftrightarrow" => Some("↔"),
        "Rightarrow" | "implies" => Some("⇒"),
        "Leftarrow" => Some("⇐"),
        "Leftrightarrow" | "iff" => Some("⇔"),
        "mapsto" => Some("↦"),
        "uparrow" => Some("↑"),
        "downarrow" => Some("↓"),
        "circ" => Some("∘"),
        "bullet" => Some("•"),
        "star" => Some("⋆"),
        "oplus" => Some("⊕"),
        "otimes" => Some("⊗"),
        "perp" => Some("⊥"),
        "parallel" => Some("∥"),
        "angle" => Some("∠"),
        "degree" => Some("°"),
        "prime" => Some("′"),
        "hbar" => Some("ℏ"),
        "ell" => Some("ℓ"),
        "Re" => Some("ℜ"),
        "Im" => Some("ℑ"),
        "aleph" => Some("ℵ"),
        "therefore" => Some("∴"),
        "because" => Some("∵"),
        "mid" => Some("∣"),
        _ => None,
    }
}

fn map_latex_function(cmd: &str) -> Option<&'static str> {
    match cmd {
        "sin" => Some("sin"),
        "cos" => Some("cos"),
        "tan" => Some("tan"),
        "log" => Some("log"),
        "ln" => Some("ln"),
        "exp" => Some("exp"),
        "lim" => Some("lim"),
        "max" => Some("max"),
        "min" => Some("min"),
        "det" => Some("det"),
        "gcd" => Some("gcd"),
        "arg" => Some("arg"),
        "deg" => Some("deg"),
        "ker" => Some("ker"),
        "dim" => Some("dim"),
        "Pr" => Some("Pr"),
        "sup" => Some("sup"),
        "inf" => Some("inf"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_greek_fractions_roots_scripts_and_blackboard_bold() {
        let frac = parse_latex_math(r"\frac{\pi^2}{6}");
        assert!(frac.is_ok(), "frac failed: {frac:?}");
        if let Ok(rendered) = frac {
            assert_eq!(rendered.unicode, "π²/6");
            assert!(matches!(
                rendered.nodes.first(),
                Some(MathNode::Frac { .. })
            ));
        }

        let root = parse_latex_math(r"\sqrt[3]{x^2 + y^2}");
        assert!(root.is_ok(), "root failed: {root:?}");
        if let Ok(rendered) = root {
            assert_eq!(rendered.unicode, "∛(x² + y²)");
            assert!(matches!(
                rendered.nodes.first(),
                Some(MathNode::Sqrt { .. })
            ));
        }

        let sum = parse_latex_math(r"\sum_{i=1}^{n} \frac{1}{i^2} = \frac{\pi^2}{6}");
        assert!(sum.is_ok(), "sum failed: {sum:?}");
        if let Ok(rendered) = sum {
            assert!(rendered.unicode.contains('∑'), "got {}", rendered.unicode);
            assert!(rendered.unicode.contains('π'), "got {}", rendered.unicode);
            assert!(rendered.unicode.contains("i²"), "got {}", rendered.unicode);
        }

        let bb = parse_latex_math(r"\forall x \in \mathbb{R}, \alpha + \beta \leq \gamma");
        assert!(bb.is_ok(), "bb failed: {bb:?}");
        if let Ok(rendered) = bb {
            assert!(rendered.unicode.contains('∀'));
            assert!(rendered.unicode.contains('∈'));
            assert!(rendered.unicode.contains('ℝ'));
            assert!(rendered.unicode.contains('α'));
            assert!(rendered.unicode.contains('β'));
            assert!(rendered.unicode.contains('≤'));
            assert!(rendered.unicode.contains('γ'));
        }
    }

    #[test]
    fn parses_matrix_and_combines_scripts() {
        let mat = parse_latex_math(r"\begin{pmatrix} a & b \\ c & d \end{pmatrix}");
        assert!(mat.is_ok(), "matrix failed: {mat:?}");
        if let Ok(rendered) = mat {
            assert_eq!(rendered.unicode, "(a, b; c, d)");
            assert!(matches!(
                rendered.nodes.first(),
                Some(MathNode::Matrix { left_delim, right_delim, rows })
                    if left_delim == "(" && right_delim == ")" && rows.len() == 2
            ));
        }

        let script = parse_latex_math(r"x^2_i");
        assert!(script.is_ok(), "script failed: {script:?}");
        if let Ok(rendered) = script {
            assert_eq!(rendered.unicode, "xᵢ²");
            assert!(matches!(
                rendered.nodes.first(),
                Some(MathNode::Script {
                    sub: Some(_),
                    sup: Some(_),
                    ..
                })
            ));
        }
    }

    #[test]
    fn split_inline_math_guards_currency_and_code_spans() {
        let text = "Use $E = mc^2$, \\(x_i^2\\), `$not_math$`, cost $100 and $10-$20, plus $\\write18{id}$.";
        let segs = split_inline_markdown_math(text);
        let inline_unicodes: Vec<&str> = segs
            .iter()
            .filter_map(|s| match s {
                InlineMarkdownSegment::InlineMath(m) => Some(m.unicode.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(inline_unicodes, vec!["E = mc²", "xᵢ²"]);

        let plain_joined: String = segs
            .iter()
            .filter_map(|s| match s {
                InlineMarkdownSegment::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert!(plain_joined.contains("`$not_math$`"));
        assert!(plain_joined.contains("$100"));
        assert!(plain_joined.contains("$10-$20"));

        assert!(
            segs.iter()
                .any(|s| matches!(s, InlineMarkdownSegment::BlockedMath(_))),
            "blocked TeX command must emit BlockedMath segment"
        );
    }

    #[test]
    fn rejects_blocked_tex_and_excessive_nesting() {
        assert!(parse_latex_math(r"\write18{rm -rf /}").is_err());
        assert!(parse_latex_math(r"\input{/etc/passwd}").is_err());
        let deep = format!(
            "{}x{}",
            "{".repeat(MAX_LATEX_NESTING_DEPTH + 1),
            "}".repeat(MAX_LATEX_NESTING_DEPTH + 1)
        );
        assert!(matches!(
            parse_latex_math(&deep),
            Err(MarkdownError::LatexNestingExceeded)
        ));
    }
}
