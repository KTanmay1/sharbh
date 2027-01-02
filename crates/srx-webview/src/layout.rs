//! Html box layout through `taffy` without the `parse` feature (`ADR-0057`).

use crate::css::{ComputedStyle, DisplayKind, FlexDirectionKind, compute_styles};
use crate::html::{HtmlDocument, HtmlNodeKind};
use crate::text::measure_text;
use crate::types::WebviewError;
use taffy::prelude::*;

/// Maximum Html viewport width or height in pixels.
pub const MAX_HTML_VIEWPORT_DIM: u32 = 4096;
/// Maximum RGBA bytes for one Html screenshot (`64 MiB`).
pub const MAX_HTML_RGBA_BYTES: usize = 64 * 1024 * 1024;

/// One laid-out box in absolute viewport coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutBox {
    pub node_id: usize,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub color: [u8; 4],
    pub background: [u8; 4],
    pub font_size_px: f32,
    pub text: Option<String>,
}

/// Laid-out Html page.
#[derive(Clone, Debug, PartialEq)]
pub struct HtmlLayout {
    pub width: u32,
    pub height: u32,
    pub boxes: Vec<LayoutBox>,
}

fn taffy_style(style: &ComputedStyle) -> Style {
    let display = match style.display {
        DisplayKind::None => Display::None,
        DisplayKind::Block => Display::Block,
        DisplayKind::Flex => Display::Flex,
        DisplayKind::Inline => Display::Flex,
    };
    let flex_direction = match style.flex_direction {
        FlexDirectionKind::Column => FlexDirection::Column,
        FlexDirectionKind::Row => FlexDirection::Row,
    };
    Style {
        display,
        flex_direction,
        size: Size {
            width: style.width_px.map(length).unwrap_or_else(auto),
            height: style.height_px.map(length).unwrap_or_else(auto),
        },
        margin: Rect {
            left: length(style.margin_px),
            right: length(style.margin_px),
            top: length(style.margin_px),
            bottom: length(style.margin_px),
        },
        padding: Rect {
            left: length(style.padding_px),
            right: length(style.padding_px),
            top: length(style.padding_px),
            bottom: length(style.padding_px),
        },
        gap: Size {
            width: length(style.gap_px),
            height: length(style.gap_px),
        },
        ..Default::default()
    }
}

fn hidden_by_ancestor(doc: &HtmlDocument, styles: &[ComputedStyle], mut id: usize) -> bool {
    loop {
        if styles
            .get(id)
            .is_some_and(|s| s.display == DisplayKind::None)
        {
            return true;
        }
        match doc.node(id).and_then(|n| n.parent) {
            Some(parent) => id = parent,
            None => return false,
        }
    }
}

fn build_taffy(
    tree: &mut TaffyTree<usize>,
    doc: &HtmlDocument,
    styles: &[ComputedStyle],
    id: usize,
) -> Result<Option<NodeId>, WebviewError> {
    let node = doc
        .node(id)
        .ok_or_else(|| WebviewError::HtmlRejected("layout walked a missing node".to_owned()))?;
    match &node.kind {
        HtmlNodeKind::Comment | HtmlNodeKind::Doctype | HtmlNodeKind::ProcessingInstruction => {
            Ok(None)
        }
        HtmlNodeKind::Text(text) => {
            if text.trim().is_empty() {
                return Ok(None);
            }
            if hidden_by_ancestor(doc, styles, id) {
                return Ok(None);
            }
            let font = doc
                .node(id)
                .and_then(|n| n.parent)
                .and_then(|p| styles.get(p))
                .map(|s| s.font_size_px)
                .unwrap_or(16.0);
            let (w, h) = measure_text(text, font);
            let leaf = tree
                .new_leaf_with_context(
                    Style {
                        size: Size {
                            width: length(w),
                            height: length(h),
                        },
                        ..Default::default()
                    },
                    id,
                )
                .map_err(|e| WebviewError::HtmlRejected(format!("taffy leaf failed: {e}")))?;
            Ok(Some(leaf))
        }
        HtmlNodeKind::Document | HtmlNodeKind::Element(_) => {
            if hidden_by_ancestor(doc, styles, id) {
                return Ok(None);
            }
            let style = styles.get(id).cloned().unwrap_or_default();
            let mut children = Vec::new();
            for child in &node.children {
                if let Some(built) = build_taffy(tree, doc, styles, *child)? {
                    children.push(built);
                }
            }
            let taffy_id = if children.is_empty() {
                tree.new_leaf_with_context(taffy_style(&style), id)
            } else {
                tree.new_with_children(taffy_style(&style), &children)
                    .and_then(|nid| {
                        tree.set_node_context(nid, Some(id))?;
                        Ok(nid)
                    })
            }
            .map_err(|e| WebviewError::HtmlRejected(format!("taffy node failed: {e}")))?;
            Ok(Some(taffy_id))
        }
    }
}

fn collect_boxes(
    tree: &TaffyTree<usize>,
    doc: &HtmlDocument,
    styles: &[ComputedStyle],
    node: NodeId,
    origin_x: f32,
    origin_y: f32,
    out: &mut Vec<LayoutBox>,
) -> Result<(), WebviewError> {
    let layout = tree
        .layout(node)
        .map_err(|e| WebviewError::HtmlRejected(format!("taffy layout missing: {e}")))?;
    let x = origin_x + layout.location.x;
    let y = origin_y + layout.location.y;
    if let Some(node_id) = tree.get_node_context(node).copied() {
        let style = styles.get(node_id).cloned().unwrap_or_default();
        let text = match doc.node(node_id).map(|n| &n.kind) {
            Some(HtmlNodeKind::Text(value)) => Some(value.clone()),
            _ => None,
        };
        let color = doc
            .node(node_id)
            .and_then(|n| n.parent)
            .and_then(|p| styles.get(p))
            .map(|s| s.color)
            .unwrap_or(style.color);
        out.push(LayoutBox {
            node_id,
            x,
            y,
            width: layout.size.width,
            height: layout.size.height,
            color,
            background: style.background,
            font_size_px: style.font_size_px,
            text,
        });
    }
    let children = tree
        .children(node)
        .map_err(|e| WebviewError::HtmlRejected(format!("taffy children failed: {e}")))?;
    for child in children {
        collect_boxes(tree, doc, styles, child, x, y, out)?;
    }
    Ok(())
}

fn validate_viewport(width: u32, height: u32) -> Result<(), WebviewError> {
    if width == 0 || height == 0 || width > MAX_HTML_VIEWPORT_DIM || height > MAX_HTML_VIEWPORT_DIM
    {
        return Err(WebviewError::HtmlRejected(format!(
            "viewport {width}x{height} is outside 1..={MAX_HTML_VIEWPORT_DIM}"
        )));
    }
    let rgba = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    if rgba > MAX_HTML_RGBA_BYTES {
        return Err(WebviewError::HtmlRejected(format!(
            "viewport RGBA size {rgba} exceeds {MAX_HTML_RGBA_BYTES}"
        )));
    }
    Ok(())
}

/// Lays out `doc` into absolute boxes for `width` × `height`.
pub fn layout_html_document(
    doc: &HtmlDocument,
    width: u32,
    height: u32,
) -> Result<HtmlLayout, WebviewError> {
    validate_viewport(width, height)?;
    let styles = compute_styles(doc)?;
    let mut tree: TaffyTree<usize> = TaffyTree::new();
    let root = build_taffy(&mut tree, doc, &styles, doc.document)?
        .ok_or_else(|| WebviewError::HtmlRejected("document produced no layout root".to_owned()))?;
    tree.compute_layout(
        root,
        Size {
            width: AvailableSpace::Definite(width as f32),
            height: AvailableSpace::Definite(height as f32),
        },
    )
    .map_err(|e| WebviewError::HtmlRejected(format!("taffy compute failed: {e}")))?;
    let mut boxes = Vec::new();
    collect_boxes(&tree, doc, &styles, root, 0.0, 0.0, &mut boxes)?;
    Ok(HtmlLayout {
        width,
        height,
        boxes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse_html_document;

    #[test]
    fn layout_places_heading_inside_viewport() {
        let html = b"<html><body><h1>Title</h1><p>Body</p></body></html>";
        let doc = parse_html_document(html).unwrap_or_else(|e| panic!("parse: {e}"));
        let layout = layout_html_document(&doc, 320, 240).unwrap_or_else(|e| panic!("layout: {e}"));
        assert_eq!(layout.width, 320);
        assert!(
            layout
                .boxes
                .iter()
                .any(|b| b.text.as_deref() == Some("Title"))
        );
        assert!(
            layout
                .boxes
                .iter()
                .all(|b| b.width >= 0.0 && b.height >= 0.0)
        );
    }

    #[test]
    fn rejects_zero_viewport() {
        let doc = parse_html_document(b"<p>x</p>").unwrap_or_else(|e| panic!("parse: {e}"));
        assert!(layout_html_document(&doc, 0, 100).is_err());
    }
}
