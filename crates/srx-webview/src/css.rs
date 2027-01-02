//! First-party CSS subset tokenizer and cascade (`ADR-0057`).
//!
//! Track A refuses `cssparser`, `lightningcss`, and Stylo. This module parses a
//! bounded selector and declaration subset without those crates.

use crate::html::{HtmlDocument, HtmlElement, HtmlNodeKind};
use crate::types::WebviewError;

/// Maximum CSS rules accepted from author stylesheets and `<style>` blocks.
pub const MAX_CSS_RULES: usize = 4_096;
/// Maximum bytes accepted in one stylesheet.
pub const MAX_CSS_BYTES: usize = 256 * 1024;

/// Computed box style for one element.
#[derive(Clone, Debug, PartialEq)]
pub struct ComputedStyle {
    pub display: DisplayKind,
    pub flex_direction: FlexDirectionKind,
    pub width_px: Option<f32>,
    pub height_px: Option<f32>,
    pub margin_px: f32,
    pub padding_px: f32,
    pub gap_px: f32,
    pub font_size_px: f32,
    pub color: [u8; 4],
    pub background: [u8; 4],
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: DisplayKind::Inline,
            flex_direction: FlexDirectionKind::Row,
            width_px: None,
            height_px: None,
            margin_px: 0.0,
            padding_px: 0.0,
            gap_px: 0.0,
            font_size_px: 16.0,
            color: [0x11, 0x11, 0x11, 0xff],
            background: [0, 0, 0, 0],
        }
    }
}

/// Subset of CSS `display` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayKind {
    None,
    Block,
    Inline,
    Flex,
}

/// Subset of CSS `flex-direction` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlexDirectionKind {
    Row,
    Column,
}

#[derive(Clone, Debug)]
struct Selector {
    parts: Vec<SimpleSelector>,
}

#[derive(Clone, Debug)]
struct SimpleSelector {
    tag: Option<String>,
    id: Option<String>,
    class: Option<String>,
}

#[derive(Clone, Debug)]
struct Rule {
    selectors: Vec<Selector>,
    decls: Vec<(String, String)>,
    specificity: u32,
}

/// Parsed author stylesheet plus UA defaults.
#[derive(Clone, Debug, Default)]
pub struct StyleSheet {
    rules: Vec<Rule>,
}

fn ua_sheet() -> StyleSheet {
    let src = "\
html,body,div,p,h1,h2,h3,h4,h5,h6,ul,ol,li,header,footer,nav,section,article,main,form,table,tr,blockquote,pre{display:block}\
head,script,style,meta,link,title,noscript{display:none}\
body{margin:8px;background-color:#ffffff;color:#111111}\
h1{font-size:32px;margin:8px}\
h2{font-size:24px;margin:8px}\
h3{font-size:20px;margin:6px}\
p,li{margin:4px}\
a{color:#0000ee}\
";
    parse_stylesheet(src).unwrap_or_default()
}

fn skip_ws_and_comments(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        return i;
    }
}

fn parse_simple(raw: &str) -> Option<SimpleSelector> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return Some(SimpleSelector {
            tag: None,
            id: None,
            class: None,
        });
    }
    let mut tag = None;
    let mut id = None;
    let mut class = None;
    let mut rest = raw;
    if let Some(stripped) = rest.strip_prefix('#') {
        id = Some(stripped.to_ascii_lowercase());
        return Some(SimpleSelector { tag, id, class });
    }
    if let Some(stripped) = rest.strip_prefix('.') {
        class = Some(stripped.to_ascii_lowercase());
        return Some(SimpleSelector { tag, id, class });
    }
    let split_at = rest.find(['#', '.']).unwrap_or(rest.len());
    if split_at > 0 {
        tag = Some(rest[..split_at].to_ascii_lowercase());
        rest = &rest[split_at..];
    }
    if let Some(stripped) = rest.strip_prefix('#') {
        let end = stripped.find('.').unwrap_or(stripped.len());
        id = Some(stripped[..end].to_ascii_lowercase());
        rest = &stripped[end..];
    }
    if let Some(stripped) = rest.strip_prefix('.') {
        class = Some(stripped.to_ascii_lowercase());
    }
    Some(SimpleSelector { tag, id, class })
}

fn parse_selector(raw: &str) -> Option<Selector> {
    let parts: Vec<SimpleSelector> = raw
        .split_ascii_whitespace()
        .filter_map(parse_simple)
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(Selector { parts })
    }
}

fn specificity(selector: &Selector) -> u32 {
    let mut score = 0u32;
    for part in &selector.parts {
        if part.id.is_some() {
            score = score.saturating_add(100);
        }
        if part.class.is_some() {
            score = score.saturating_add(10);
        }
        if part.tag.is_some() {
            score = score.saturating_add(1);
        }
    }
    score
}

fn parse_decls(raw: &str) -> Vec<(String, String)> {
    raw.split(';')
        .filter_map(|decl| {
            let (name, value) = decl.split_once(':')?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_ascii_lowercase();
            if name.is_empty() || value.is_empty() {
                None
            } else {
                Some((name, value))
            }
        })
        .collect()
}

/// Parses one CSS stylesheet into a bounded rule list.
pub fn parse_stylesheet(src: &str) -> Result<StyleSheet, WebviewError> {
    if src.len() > MAX_CSS_BYTES {
        return Err(WebviewError::HtmlRejected(format!(
            "CSS stylesheet size {} exceeds {MAX_CSS_BYTES}",
            src.len()
        )));
    }
    let mut rules = Vec::new();
    let mut i = 0usize;
    while i < src.len() {
        i = skip_ws_and_comments(src, i);
        if i >= src.len() {
            break;
        }
        let Some(rel_open) = src[i..].find('{') else {
            break;
        };
        let open = i + rel_open;
        let selectors_raw = src[i..open].trim();
        let Some(rel_close) = src[open + 1..].find('}') else {
            break;
        };
        let close = open + 1 + rel_close;
        let decls = parse_decls(&src[open + 1..close]);
        let selectors: Vec<Selector> = selectors_raw
            .split(',')
            .filter_map(parse_selector)
            .collect();
        if !selectors.is_empty() && !decls.is_empty() {
            if rules.len() >= MAX_CSS_RULES {
                return Err(WebviewError::HtmlRejected(format!(
                    "CSS rule count exceeds {MAX_CSS_RULES}"
                )));
            }
            let spec = selectors.iter().map(specificity).max().unwrap_or(0);
            rules.push(Rule {
                selectors,
                decls,
                specificity: spec,
            });
        }
        i = close + 1;
    }
    Ok(StyleSheet { rules })
}

fn collect_author_css(doc: &HtmlDocument) -> Result<String, WebviewError> {
    let mut out = String::new();
    fn walk(doc: &HtmlDocument, id: usize, out: &mut String) -> Result<(), WebviewError> {
        if let Some(el) = doc.element(id)
            && el.name == "style"
        {
            for child in doc.children(id) {
                if let Some(HtmlNodeKind::Text(text)) = doc.node(*child).map(|n| &n.kind) {
                    if out.len().saturating_add(text.len()) > MAX_CSS_BYTES {
                        return Err(WebviewError::HtmlRejected(
                            "author CSS exceeds byte cap".to_owned(),
                        ));
                    }
                    out.push_str(text);
                    out.push('\n');
                }
            }
        }
        for child in doc.children(id) {
            walk(doc, *child, out)?;
        }
        Ok(())
    }
    walk(doc, doc.document, &mut out)?;
    Ok(out)
}

fn matches_simple(el: &HtmlElement, sel: &SimpleSelector) -> bool {
    if let Some(tag) = &sel.tag
        && el.name != *tag
    {
        return false;
    }
    if let Some(id) = &sel.id
        && el.id() != Some(id.as_str())
    {
        return false;
    }
    if let Some(class) = &sel.class
        && !el.class_list().any(|have| have.eq_ignore_ascii_case(class))
    {
        return false;
    }
    true
}

fn matches_selector(doc: &HtmlDocument, node_id: usize, selector: &Selector) -> bool {
    let Some(el) = doc.element(node_id) else {
        return false;
    };
    let Some((last, prefix)) = selector.parts.split_last() else {
        return false;
    };
    if !matches_simple(el, last) {
        return false;
    }
    let mut ancestor = doc.node(node_id).and_then(|n| n.parent);
    for part in prefix.iter().rev() {
        let mut matched = false;
        while let Some(id) = ancestor {
            if let Some(candidate) = doc.element(id)
                && matches_simple(candidate, part)
            {
                matched = true;
                ancestor = doc.node(id).and_then(|n| n.parent);
                break;
            }
            ancestor = doc.node(id).and_then(|n| n.parent);
        }
        if !matched {
            return false;
        }
    }
    true
}

fn parse_px(raw: &str) -> Option<f32> {
    let raw = raw.trim();
    if let Some(num) = raw.strip_suffix("px") {
        return num.trim().parse::<f32>().ok();
    }
    raw.parse::<f32>().ok()
}

fn parse_color(raw: &str) -> Option<[u8; 4]> {
    let raw = raw.trim();
    match raw {
        "black" => Some([0, 0, 0, 255]),
        "white" => Some([255, 255, 255, 255]),
        "red" => Some([255, 0, 0, 255]),
        "green" => Some([0, 128, 0, 255]),
        "blue" => Some([0, 0, 255, 255]),
        "transparent" => Some([0, 0, 0, 0]),
        _ => {
            let hex = raw.strip_prefix('#')?;
            match hex.len() {
                3 => {
                    let r = u8::from_str_radix(&hex[0..1].repeat(2), 16).ok()?;
                    let g = u8::from_str_radix(&hex[1..2].repeat(2), 16).ok()?;
                    let b = u8::from_str_radix(&hex[2..3].repeat(2), 16).ok()?;
                    Some([r, g, b, 255])
                }
                6 => {
                    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                    Some([r, g, b, 255])
                }
                _ => None,
            }
        }
    }
}

fn apply_decls(style: &mut ComputedStyle, decls: &[(String, String)]) {
    for (name, value) in decls {
        match name.as_str() {
            "display" => {
                style.display = match value.as_str() {
                    "none" => DisplayKind::None,
                    "flex" => DisplayKind::Flex,
                    "inline" | "inline-block" => DisplayKind::Inline,
                    _ => DisplayKind::Block,
                };
            }
            "flex-direction" => {
                style.flex_direction = if value == "column" {
                    FlexDirectionKind::Column
                } else {
                    FlexDirectionKind::Row
                };
            }
            "width" => style.width_px = parse_px(value),
            "height" => style.height_px = parse_px(value),
            "margin" => {
                if let Some(px) = parse_px(value.split_ascii_whitespace().next().unwrap_or(value)) {
                    style.margin_px = px.max(0.0);
                }
            }
            "padding" => {
                if let Some(px) = parse_px(value.split_ascii_whitespace().next().unwrap_or(value)) {
                    style.padding_px = px.max(0.0);
                }
            }
            "gap" => {
                if let Some(px) = parse_px(value) {
                    style.gap_px = px.max(0.0);
                }
            }
            "font-size" => {
                if let Some(px) = parse_px(value) {
                    style.font_size_px = px.clamp(8.0, 72.0);
                }
            }
            "color" => {
                if let Some(color) = parse_color(value) {
                    style.color = color;
                }
            }
            "background" | "background-color" => {
                if let Some(color) = parse_color(value) {
                    style.background = color;
                }
            }
            _ => {}
        }
    }
}

fn cascade_for(doc: &HtmlDocument, node_id: usize, sheets: &[&StyleSheet]) -> ComputedStyle {
    let mut style = ComputedStyle::default();
    if let Some(el) = doc.element(node_id) {
        if matches!(
            el.name.as_str(),
            "html"
                | "body"
                | "div"
                | "p"
                | "h1"
                | "h2"
                | "h3"
                | "h4"
                | "h5"
                | "h6"
                | "ul"
                | "ol"
                | "li"
                | "header"
                | "footer"
                | "nav"
                | "section"
                | "article"
                | "main"
                | "form"
                | "table"
                | "tr"
                | "blockquote"
                | "pre"
        ) {
            style.display = DisplayKind::Block;
            style.flex_direction = FlexDirectionKind::Column;
        }
        if matches!(
            el.name.as_str(),
            "head" | "script" | "style" | "meta" | "link" | "title" | "noscript"
        ) {
            style.display = DisplayKind::None;
        }
    }
    let mut matched: Vec<(u32, &[(String, String)])> = Vec::new();
    for sheet in sheets {
        for rule in &sheet.rules {
            if rule
                .selectors
                .iter()
                .any(|sel| matches_selector(doc, node_id, sel))
            {
                matched.push((rule.specificity, rule.decls.as_slice()));
            }
        }
    }
    matched.sort_by_key(|(spec, _)| *spec);
    for (_, decls) in matched {
        apply_decls(&mut style, decls);
    }
    if let Some(el) = doc.element(node_id)
        && let Some(inline) = el.attr("style")
    {
        apply_decls(&mut style, &parse_decls(inline));
    }
    if style.display == DisplayKind::Block {
        style.flex_direction = FlexDirectionKind::Column;
    }
    style
}

/// Computes styles for every element in `doc`.
pub fn compute_styles(doc: &HtmlDocument) -> Result<Vec<ComputedStyle>, WebviewError> {
    let ua = ua_sheet();
    let author_src = collect_author_css(doc)?;
    let author = parse_stylesheet(&author_src)?;
    let mut styles = vec![ComputedStyle::default(); doc.nodes.len()];
    for (id, node) in doc.nodes.iter().enumerate() {
        if matches!(node.kind, HtmlNodeKind::Element(_)) {
            styles[id] = cascade_for(doc, id, &[&ua, &author]);
        }
    }
    Ok(styles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse_html_document;

    #[test]
    fn author_rule_overrides_ua_color() {
        let html = b"<html><head><style>p { color: #ff0000; display: block }</style></head><body><p id='x'>Hi</p></body></html>";
        let doc = parse_html_document(html).unwrap_or_else(|e| panic!("parse: {e}"));
        let styles = compute_styles(&doc).unwrap_or_else(|e| panic!("css: {e}"));
        let p = doc
            .nodes
            .iter()
            .enumerate()
            .find(|(_, n)| matches!(&n.kind, HtmlNodeKind::Element(el) if el.name == "p"))
            .map(|(id, _)| id)
            .unwrap_or_else(|| panic!("missing p"));
        assert_eq!(styles[p].color, [255, 0, 0, 255]);
        assert_eq!(styles[p].display, DisplayKind::Block);
    }
}
