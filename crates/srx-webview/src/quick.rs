//! CSS-only Html load path: parse, layout, extract, `@eN` snapshot, PNG (`ADR-0057`).
//!
//! Fetch stays on the SSRF-guarded outbound path. This module accepts already-fetched bytes.
//! JavaScript stays off. Outputs are `TrustRank::UntrustedExternal`.

use crate::TrustRank;
use crate::html::{HtmlDocument, HtmlNodeKind, parse_html_document};
use crate::layout::layout_html_document;
use crate::paint::screenshot_html_layout;
use crate::profile::MAX_SNAPSHOT_REFS;
use crate::types::{ElementRef, MAX_ACCESSIBLE_NAME_BYTES, WebviewError};

/// Maximum UTF-8 bytes retained in one text extract.
pub const MAX_HTML_EXTRACT_BYTES: usize = 256 * 1024;

/// One CSS-only Html page result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlPage {
    pub title: String,
    pub extract: String,
    pub refs: Vec<ElementRef>,
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub trust_rank: TrustRank,
}

fn skip_extract_tag(name: &str) -> bool {
    matches!(
        name,
        "script" | "style" | "head" | "noscript" | "template" | "meta" | "link"
    )
}

fn push_extract(out: &mut String, text: &str) {
    let trimmed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&trimmed);
}

fn extract_text(doc: &HtmlDocument) -> Result<String, WebviewError> {
    fn walk(doc: &HtmlDocument, id: usize, out: &mut String) -> Result<(), WebviewError> {
        if let Some(el) = doc.element(id)
            && skip_extract_tag(&el.name)
        {
            return Ok(());
        }
        if let Some(HtmlNodeKind::Text(text)) = doc.node(id).map(|n| &n.kind) {
            if text.chars().any(crate::is_invisible_format) {
                return Err(WebviewError::HtmlRejected(
                    "text extract contains invisible format characters".to_owned(),
                ));
            }
            push_extract(out, text);
            if out.len() > MAX_HTML_EXTRACT_BYTES {
                return Err(WebviewError::HtmlRejected(format!(
                    "text extract exceeds {MAX_HTML_EXTRACT_BYTES} bytes"
                )));
            }
        }
        for child in doc.children(id) {
            walk(doc, *child, out)?;
        }
        Ok(())
    }
    let mut out = String::new();
    walk(doc, doc.document, &mut out)?;
    Ok(out)
}

fn role_for(name: &str) -> &'static str {
    match name {
        "a" => "link",
        "button" => "button",
        "input" => "textbox",
        "textarea" => "textbox",
        "select" => "combobox",
        "img" => "img",
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => "heading",
        "p" => "paragraph",
        "li" => "listitem",
        "nav" => "navigation",
        _ => "generic",
    }
}

fn accessible_name(doc: &HtmlDocument, id: usize) -> String {
    if let Some(el) = doc.element(id)
        && let Some(label) = el
            .attr("aria-label")
            .or_else(|| el.attr("alt"))
            .or_else(|| el.attr("title"))
    {
        return clip_name(label);
    }
    let mut text = String::new();
    fn walk(doc: &HtmlDocument, id: usize, text: &mut String) {
        if let Some(HtmlNodeKind::Text(value)) = doc.node(id).map(|n| &n.kind) {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(value.trim());
        }
        for child in doc.children(id) {
            walk(doc, *child, text);
        }
    }
    walk(doc, id, &mut text);
    clip_name(&text)
}

fn clip_name(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= MAX_ACCESSIBLE_NAME_BYTES {
        return collapsed;
    }
    let mut end = MAX_ACCESSIBLE_NAME_BYTES;
    while end > 0 && !collapsed.is_char_boundary(end) {
        end -= 1;
    }
    collapsed[..end].to_owned()
}

fn snapshot_refs(doc: &HtmlDocument, epoch: u64) -> Vec<ElementRef> {
    let mut refs = Vec::new();
    fn walk(doc: &HtmlDocument, id: usize, epoch: u64, refs: &mut Vec<ElementRef>) {
        if refs.len() >= MAX_SNAPSHOT_REFS {
            return;
        }
        if let Some(el) = doc.element(id) {
            let interactive = matches!(
                el.name.as_str(),
                "a" | "button" | "input" | "textarea" | "select" | "img" | "h1" | "h2" | "h3" | "p"
            );
            if interactive {
                let name = accessible_name(doc, id);
                refs.push(ElementRef {
                    handle: format!("@e{}", refs.len() + 1),
                    frame_epoch: epoch,
                    role: role_for(&el.name).to_owned(),
                    accessible_name: name,
                });
            }
        }
        for child in doc.children(id) {
            walk(doc, *child, epoch, refs);
        }
    }
    walk(doc, doc.document, epoch, &mut refs);
    refs
}

/// Parses, lays out, extracts, snapshots, and screenshots one HTML document.
///
/// JavaScript stays off. The caller must already have fetched `html` through
/// the single outbound path.
pub fn load_html_page(
    html: &[u8],
    width: u32,
    height: u32,
    frame_epoch: u64,
) -> Result<HtmlPage, WebviewError> {
    let doc = parse_html_document(html)?;
    let extract = extract_text(&doc)?;
    let refs = snapshot_refs(&doc, frame_epoch);
    let layout = layout_html_document(&doc, width, height)?;
    let shot = screenshot_html_layout(&layout)?;
    Ok(HtmlPage {
        title: doc.title,
        extract,
        refs,
        png: shot.png,
        width,
        height,
        trust_rank: TrustRank::UntrustedExternal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_page_extracts_text_refs_and_png() {
        let html = b"<html><head><title>Guide</title></head><body><h1>Hello</h1><p>World</p><a href='/next'>Next</a><script>alert(1)</script></body></html>";
        let page = load_html_page(html, 320, 240, 7).unwrap_or_else(|e| panic!("load: {e}"));
        assert_eq!(page.title, "Guide");
        assert!(page.extract.contains("Hello"));
        assert!(page.extract.contains("World"));
        assert!(!page.extract.contains("alert"));
        assert!(
            page.refs.iter().any(
                |r| r.role == "link" && r.handle == "@e3" || r.accessible_name.contains("Next")
            )
        );
        assert!(page.png.starts_with(&[0x89, b'P', b'N', b'G']));
        assert_eq!(page.trust_rank, TrustRank::UntrustedExternal);
        assert!(page.refs.iter().all(|r| r.frame_epoch == 7));
    }
}
