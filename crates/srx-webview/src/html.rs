//! Bounded `html5ever` parse into a first-party arena DOM (`ADR-0057`).
//!
//! Layer 0 stays free of `srx-*` crates. JavaScript stays off. `markup5ever_rcdom`
//! is a test DOM and is not the production tree.

use crate::types::WebviewError;
use html5ever::driver::{ParseOpts, parse_document};
use html5ever::interface::{ElemName, ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::TendrilSink;
use html5ever::{Attribute, LocalName, Namespace, QualName};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Maximum accepted HTML document size (`8 MiB`).
pub const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;
/// Maximum DOM nodes accepted after parse.
pub const MAX_DOM_NODES: usize = 50_000;
/// Maximum attributes retained per element.
const MAX_ATTRS_PER_ELEMENT: usize = 64;
/// Maximum UTF-8 bytes retained in one text or attribute value.
const MAX_TEXT_BYTES: usize = 64 * 1024;

/// One parsed HTML document held in a bounded arena.
#[derive(Clone, Debug)]
pub struct HtmlDocument {
    pub(crate) nodes: Vec<HtmlNode>,
    pub(crate) document: usize,
    pub title: String,
}

/// One node in the first-party HTML arena.
#[derive(Clone, Debug)]
pub(crate) struct HtmlNode {
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub kind: HtmlNodeKind,
}

/// Arena node payload.
#[derive(Clone, Debug)]
pub(crate) enum HtmlNodeKind {
    Document,
    Doctype,
    Comment,
    ProcessingInstruction,
    Text(String),
    Element(HtmlElement),
}

/// Parsed element with bounded attributes.
#[derive(Clone, Debug)]
pub(crate) struct HtmlElement {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub template_contents: Option<usize>,
}

impl HtmlElement {
    pub(crate) fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn class_list(&self) -> impl Iterator<Item = &str> {
        self.attr("class").unwrap_or("").split_ascii_whitespace()
    }

    pub(crate) fn id(&self) -> Option<&str> {
        self.attr("id")
    }
}

impl HtmlDocument {
    pub(crate) fn node(&self, id: usize) -> Option<&HtmlNode> {
        self.nodes.get(id)
    }

    pub(crate) fn element(&self, id: usize) -> Option<&HtmlElement> {
        match self.nodes.get(id).map(|n| &n.kind) {
            Some(HtmlNodeKind::Element(el)) => Some(el),
            _ => None,
        }
    }

    /// Walks in-order children of `id`.
    pub(crate) fn children(&self, id: usize) -> &[usize] {
        self.nodes
            .get(id)
            .map(|n| n.children.as_slice())
            .unwrap_or(&[])
    }
}

#[derive(Clone, Debug)]
struct Handle(Rc<RefCell<SinkNode>>);

#[derive(Debug)]
struct SinkNode {
    parent: Option<Handle>,
    children: Vec<Handle>,
    kind: SinkKind,
}

#[derive(Debug)]
enum SinkKind {
    Document,
    Doctype,
    Comment,
    ProcessingInstruction,
    Text(String),
    Element {
        name: QualName,
        attrs: Vec<(String, String)>,
        template_contents: Option<Handle>,
    },
}

#[derive(Debug)]
struct OwnedName {
    ns: Namespace,
    local: LocalName,
}

impl ElemName for OwnedName {
    fn ns(&self) -> &Namespace {
        &self.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.local
    }
}

struct HtmlSink {
    next_id: Cell<usize>,
    overflow: Cell<bool>,
    quirks: Cell<QuirksMode>,
    document: Handle,
}

impl HtmlSink {
    fn new() -> Self {
        let document = Handle(Rc::new(RefCell::new(SinkNode {
            parent: None,
            children: Vec::new(),
            kind: SinkKind::Document,
        })));
        Self {
            next_id: Cell::new(1),
            overflow: Cell::new(false),
            quirks: Cell::new(QuirksMode::NoQuirks),
            document,
        }
    }

    fn alloc(&self, kind: SinkKind) -> Handle {
        if self.next_id.get() >= MAX_DOM_NODES {
            self.overflow.set(true);
        }
        let next = self.next_id.get();
        self.next_id.set(next.saturating_add(1));
        Handle(Rc::new(RefCell::new(SinkNode {
            parent: None,
            children: Vec::new(),
            kind,
        })))
    }
}

fn local_lower(name: &LocalName) -> String {
    name.to_ascii_lowercase().to_string()
}

fn clip_text(raw: &str) -> String {
    if raw.len() <= MAX_TEXT_BYTES {
        return raw.to_owned();
    }
    let mut end = MAX_TEXT_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

fn attrs_from(attrs: Vec<Attribute>) -> Vec<(String, String)> {
    attrs
        .into_iter()
        .take(MAX_ATTRS_PER_ELEMENT)
        .map(|attr| {
            (
                local_lower(&attr.name.local),
                clip_text(attr.value.as_ref()),
            )
        })
        .collect()
}

fn same_handle(a: &Handle, b: &Handle) -> bool {
    Rc::ptr_eq(&a.0, &b.0)
}

fn detach(target: &Handle) {
    let parent = target.0.borrow().parent.clone();
    if let Some(parent) = parent {
        parent
            .0
            .borrow_mut()
            .children
            .retain(|child| !same_handle(child, target));
        target.0.borrow_mut().parent = None;
    }
}

fn append_child(parent: &Handle, child: NodeOrText<Handle>) {
    match child {
        NodeOrText::AppendNode(node) => {
            detach(&node);
            node.0.borrow_mut().parent = Some(parent.clone());
            parent.0.borrow_mut().children.push(node);
        }
        NodeOrText::AppendText(text) => {
            let parent_mut = parent.0.borrow_mut();
            if let Some(last) = parent_mut.children.last() {
                let mut last_mut = last.0.borrow_mut();
                if let SinkKind::Text(existing) = &mut last_mut.kind {
                    existing.push_str(&clip_text(text.as_ref()));
                    if existing.len() > MAX_TEXT_BYTES {
                        *existing = clip_text(existing);
                    }
                    return;
                }
            }
            drop(parent_mut);
            let node = Handle(Rc::new(RefCell::new(SinkNode {
                parent: Some(parent.clone()),
                children: Vec::new(),
                kind: SinkKind::Text(clip_text(text.as_ref())),
            })));
            parent.0.borrow_mut().children.push(node);
        }
    }
}

fn insert_before(sibling: &Handle, new_node: NodeOrText<Handle>) {
    let parent = sibling.0.borrow().parent.clone();
    let Some(parent) = parent else {
        return;
    };
    match new_node {
        NodeOrText::AppendNode(node) => {
            detach(&node);
            node.0.borrow_mut().parent = Some(parent.clone());
            let mut parent_mut = parent.0.borrow_mut();
            let idx = parent_mut
                .children
                .iter()
                .position(|child| same_handle(child, sibling))
                .unwrap_or(parent_mut.children.len());
            if idx > 0 {
                let prev = parent_mut.children[idx - 1].clone();
                drop(parent_mut);
                let merge = {
                    let prev_ref = prev.0.borrow();
                    matches!(prev_ref.kind, SinkKind::Text(_))
                        && matches!(node.0.borrow().kind, SinkKind::Text(_))
                };
                if merge {
                    if let (SinkKind::Text(dst), SinkKind::Text(src)) =
                        (&mut prev.0.borrow_mut().kind, &node.0.borrow().kind)
                    {
                        dst.push_str(src);
                        *dst = clip_text(dst);
                    }
                    return;
                }
                parent.0.borrow_mut().children.insert(idx, node);
                return;
            }
            parent_mut.children.insert(idx, node);
        }
        NodeOrText::AppendText(text) => {
            let parent_mut = parent.0.borrow_mut();
            let idx = parent_mut
                .children
                .iter()
                .position(|child| same_handle(child, sibling))
                .unwrap_or(parent_mut.children.len());
            if idx > 0 {
                let prev = parent_mut.children[idx - 1].clone();
                drop(parent_mut);
                if let SinkKind::Text(existing) = &mut prev.0.borrow_mut().kind {
                    existing.push_str(&clip_text(text.as_ref()));
                    *existing = clip_text(existing);
                    return;
                }
            } else {
                drop(parent_mut);
            }
            if let SinkKind::Text(existing) = &mut sibling.0.borrow_mut().kind {
                let mut merged = clip_text(text.as_ref());
                merged.push_str(existing);
                *existing = clip_text(&merged);
                return;
            }
            let node = Handle(Rc::new(RefCell::new(SinkNode {
                parent: Some(parent.clone()),
                children: Vec::new(),
                kind: SinkKind::Text(clip_text(text.as_ref())),
            })));
            parent.0.borrow_mut().children.insert(idx, node);
        }
    }
}

impl TreeSink for HtmlSink {
    type Handle = Handle;
    type Output = Self;
    type ElemName<'a> = OwnedName;

    fn finish(self) -> Self::Output {
        self
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> Self::Handle {
        self.document.clone()
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        match &target.0.borrow().kind {
            SinkKind::Element { name, .. } => OwnedName {
                ns: name.ns.clone(),
                local: name.local.clone(),
            },
            _ => OwnedName {
                ns: Namespace::from(""),
                local: LocalName::from(""),
            },
        }
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        _flags: ElementFlags,
    ) -> Self::Handle {
        let is_template = AsRef::<str>::as_ref(&name.local) == "template";
        let handle = self.alloc(SinkKind::Element {
            name,
            attrs: attrs_from(attrs),
            template_contents: None,
        });
        if is_template {
            let contents = self.alloc(SinkKind::Document);
            if let SinkKind::Element {
                template_contents, ..
            } = &mut handle.0.borrow_mut().kind
            {
                *template_contents = Some(contents);
            }
        }
        handle
    }

    fn create_comment(
        &self,
        _text: html5ever::tendril::Tendril<html5ever::tendril::fmt::UTF8>,
    ) -> Self::Handle {
        self.alloc(SinkKind::Comment)
    }

    fn create_pi(
        &self,
        _target: html5ever::tendril::Tendril<html5ever::tendril::fmt::UTF8>,
        _data: html5ever::tendril::Tendril<html5ever::tendril::fmt::UTF8>,
    ) -> Self::Handle {
        self.alloc(SinkKind::ProcessingInstruction)
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        append_child(parent, child);
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        if element.0.borrow().parent.is_some() {
            insert_before(element, child);
        } else {
            append_child(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: html5ever::tendril::Tendril<html5ever::tendril::fmt::UTF8>,
        _public_id: html5ever::tendril::Tendril<html5ever::tendril::fmt::UTF8>,
        _system_id: html5ever::tendril::Tendril<html5ever::tendril::fmt::UTF8>,
    ) {
        let doctype = self.alloc(SinkKind::Doctype);
        append_child(&self.document, NodeOrText::AppendNode(doctype));
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        match &target.0.borrow().kind {
            SinkKind::Element {
                template_contents: Some(contents),
                ..
            } => contents.clone(),
            _ => target.clone(),
        }
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        same_handle(x, y)
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.quirks.set(mode);
    }

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        insert_before(sibling, new_node);
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        let mut node = target.0.borrow_mut();
        if let SinkKind::Element {
            attrs: existing, ..
        } = &mut node.kind
        {
            for attr in attrs {
                if existing.len() >= MAX_ATTRS_PER_ELEMENT {
                    break;
                }
                let name = local_lower(&attr.name.local);
                if existing.iter().any(|(have, _)| have == &name) {
                    continue;
                }
                existing.push((name, clip_text(attr.value.as_ref())));
            }
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        detach(target);
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        let children = std::mem::take(&mut node.0.borrow_mut().children);
        for child in children {
            child.0.borrow_mut().parent = Some(new_parent.clone());
            new_parent.0.borrow_mut().children.push(child);
        }
    }
}

fn freeze_handle(
    handle: &Handle,
    parent: Option<usize>,
    out: &mut Vec<HtmlNode>,
) -> Result<usize, WebviewError> {
    if out.len() >= MAX_DOM_NODES {
        return Err(WebviewError::HtmlRejected(format!(
            "DOM node count exceeds {MAX_DOM_NODES}"
        )));
    }
    let borrowed = handle.0.borrow();
    let kind = match &borrowed.kind {
        SinkKind::Document => HtmlNodeKind::Document,
        SinkKind::Doctype => HtmlNodeKind::Doctype,
        SinkKind::Comment => HtmlNodeKind::Comment,
        SinkKind::ProcessingInstruction => HtmlNodeKind::ProcessingInstruction,
        SinkKind::Text(text) => HtmlNodeKind::Text(text.clone()),
        SinkKind::Element {
            name,
            attrs,
            template_contents: _,
        } => HtmlNodeKind::Element(HtmlElement {
            name: local_lower(&name.local),
            attrs: attrs.clone(),
            template_contents: None,
        }),
    };
    let children_handles = borrowed.children.clone();
    let template = match &borrowed.kind {
        SinkKind::Element {
            template_contents, ..
        } => template_contents.clone(),
        _ => None,
    };
    drop(borrowed);
    let id = out.len();
    out.push(HtmlNode {
        parent,
        children: Vec::new(),
        kind,
    });
    let mut children = Vec::with_capacity(children_handles.len());
    for child in children_handles {
        children.push(freeze_handle(&child, Some(id), out)?);
    }
    out[id].children = children;
    if let Some(contents) = template {
        let contents_id = freeze_handle(&contents, Some(id), out)?;
        if let HtmlNodeKind::Element(el) = &mut out[id].kind {
            el.template_contents = Some(contents_id);
        }
    }
    Ok(id)
}

fn collect_title(doc: &HtmlDocument) -> String {
    fn walk(doc: &HtmlDocument, id: usize, found: &mut Option<String>) {
        if found.is_some() {
            return;
        }
        if let Some(el) = doc.element(id)
            && el.name == "title"
        {
            let mut text = String::new();
            for child in doc.children(id) {
                if let Some(HtmlNodeKind::Text(value)) = doc.node(*child).map(|n| &n.kind) {
                    text.push_str(value);
                }
            }
            *found = Some(text.trim().to_owned());
            return;
        }
        for child in doc.children(id) {
            walk(doc, *child, found);
        }
    }
    let mut found = None;
    walk(doc, doc.document, &mut found);
    found.unwrap_or_default()
}

/// Parses one UTF-8 HTML document into a bounded first-party arena.
pub fn parse_html_document(bytes: &[u8]) -> Result<HtmlDocument, WebviewError> {
    if bytes.len() > MAX_HTML_BYTES {
        return Err(WebviewError::HtmlRejected(format!(
            "HTML document size {} exceeds {MAX_HTML_BYTES}",
            bytes.len()
        )));
    }
    let html = std::str::from_utf8(bytes)
        .map_err(|_| WebviewError::HtmlRejected("HTML document is not valid UTF-8".to_owned()))?;
    if html.as_bytes().contains(&0) {
        return Err(WebviewError::HtmlRejected(
            "HTML document contains an embedded NUL byte".to_owned(),
        ));
    }
    let sink = parse_document(HtmlSink::new(), ParseOpts::default()).one(html);
    if sink.overflow.get() || sink.next_id.get() > MAX_DOM_NODES {
        return Err(WebviewError::HtmlRejected(format!(
            "DOM node count exceeds {MAX_DOM_NODES}"
        )));
    }
    let mut nodes = Vec::new();
    let document = freeze_handle(&sink.document, None, &mut nodes)?;
    let mut doc = HtmlDocument {
        nodes,
        document,
        title: String::new(),
    };
    doc.title = collect_title(&doc);
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_article_collects_title_and_text_nodes() {
        let html = b"<!doctype html><html><head><title>Docs</title></head><body><h1>Hello</h1><p>World</p></body></html>";
        let doc = parse_html_document(html).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(doc.title, "Docs");
        assert!(doc.nodes.len() > 4);
        assert!(doc.nodes.len() <= MAX_DOM_NODES);
    }

    #[test]
    fn rejects_oversized_and_non_utf8_documents() {
        let big = vec![b'a'; MAX_HTML_BYTES + 1];
        assert!(matches!(
            parse_html_document(&big),
            Err(WebviewError::HtmlRejected(_))
        ));
        assert!(matches!(
            parse_html_document(&[0xff, 0xfe, 0xfd]),
            Err(WebviewError::HtmlRejected(_))
        ));
    }
}
