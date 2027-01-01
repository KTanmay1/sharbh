//! Bounded branching undo/redo tree with transaction grouping (`FF-150`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean (caller supplies `timestamp_ms`).

use crate::buffer::{BufferError, MultiCursorState, RopeBuffer, TextBuffer, TextEdit};
use crate::offsets::ByteOffset;
use std::collections::BTreeMap;

/// Maximum number of edit transactions retained inside one [`UndoTree`].
pub const MAX_UNDO_NODES: usize = 4_096;
/// Maximum aggregate deleted/inserted byte footprint retained across undo history (`16 MiB`).
pub const MAX_UNDO_BYTES: usize = 16 * 1024 * 1024;
/// Default coalescing window for consecutive single-character typing edits.
pub const DEFAULT_COALESCE_WINDOW_MS: u64 = 1_000;
/// Maximum byte length allowed inside a single coalesced forward or inverse edit.
pub const MAX_COALESCED_EDIT_BYTES: usize = 4_096;

/// Single reversible edit transaction in an [`UndoTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditTransaction {
    pub id: u64,
    pub parent: Option<u64>,
    pub label: String,
    pub forward: Vec<TextEdit>,
    pub inverse: Vec<TextEdit>,
    pub cursors_before: MultiCursorState,
    pub cursors_after: MultiCursorState,
    pub timestamp_ms: u64,
    pub coalesceable: bool,
}

impl EditTransaction {
    /// Returns the approximate deleted/inserted byte footprint of this transaction.
    pub fn byte_footprint(&self) -> usize {
        let fwd: usize = self.forward.iter().map(|e| e.replacement.len()).sum();
        let inv: usize = self.inverse.iter().map(|e| e.replacement.len()).sum();
        fwd.saturating_add(inv).saturating_add(self.label.len())
    }
}

#[derive(Debug, Clone)]
struct UndoNode {
    tx: EditTransaction,
    children: Vec<u64>,
    active_child: Option<usize>,
}

/// Computes the exact inverse edit batch against `buf` before applying `forward`.
///
/// Sorts a copy of `forward` and records replaced slices in post-edit byte coordinates
/// so applying `inverse` reverts `buf` byte-for-byte.
pub fn compute_inverse_edits(
    buf: &RopeBuffer,
    forward: &[TextEdit],
) -> Result<Vec<TextEdit>, BufferError> {
    let mut ordered: Vec<&TextEdit> = forward.iter().collect();
    ordered.sort_by_key(|e| (e.range.start.0, e.range.end.0));

    let mut inverse: Vec<TextEdit> = Vec::with_capacity(ordered.len());
    let mut shift: i128 = 0;
    let mut prev_end: Option<u64> = None;

    for edit in ordered {
        if edit.range.start > edit.range.end {
            return Err(BufferError::OutOfBounds {
                requested: edit.range.start.0,
                len: edit.range.end.0,
            });
        }
        if let Some(pe) = prev_end
            && pe > edit.range.start.0
        {
            return Err(BufferError::OverlappingEdits);
        }
        prev_end = Some(edit.range.end.0);
        let removed_text = buf.slice_utf8(edit.range.clone())?;
        let old_len = edit.range.end.0.saturating_sub(edit.range.start.0) as i128;
        let new_len = edit.replacement.len() as i128;
        let inv_start_i128 = (edit.range.start.0 as i128).saturating_add(shift);
        let inv_end_i128 = inv_start_i128.saturating_add(new_len);
        let inv_start = u64::try_from(inv_start_i128.max(0)).unwrap_or(0);
        let inv_end = u64::try_from(inv_end_i128.max(0)).unwrap_or(0);
        if let Some(last) = inverse.last_mut()
            && last.range.end == ByteOffset(inv_start)
        {
            last.range.end = ByteOffset(inv_end);
            last.replacement.push_str(&removed_text);
        } else {
            inverse.push(TextEdit {
                range: ByteOffset(inv_start)..ByteOffset(inv_end),
                replacement: removed_text,
            });
        }
        shift = shift.saturating_add(new_len).saturating_sub(old_len);
    }

    Ok(inverse)
}

/// Bounded branching undo/redo tree supporting transaction coalescing and branch switches.
#[derive(Debug, Clone)]
pub struct UndoTree {
    nodes: BTreeMap<u64, UndoNode>,
    root_children: Vec<u64>,
    root_active_child: Option<usize>,
    current: Option<u64>,
    saved_at: Option<u64>,
    next_id: u64,
    coalesce_window_ms: u64,
    max_nodes: usize,
    max_bytes: usize,
    total_bytes: usize,
    group_open: bool,
}

impl Default for UndoTree {
    fn default() -> Self {
        Self::new()
    }
}

impl UndoTree {
    /// Creates an empty undo tree using [`DEFAULT_COALESCE_WINDOW_MS`], [`MAX_UNDO_NODES`], and [`MAX_UNDO_BYTES`].
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            root_children: Vec::new(),
            root_active_child: None,
            current: None,
            saved_at: None,
            next_id: 1,
            coalesce_window_ms: DEFAULT_COALESCE_WINDOW_MS,
            max_nodes: MAX_UNDO_NODES,
            max_bytes: MAX_UNDO_BYTES,
            total_bytes: 0,
            group_open: false,
        }
    }

    /// Creates an undo tree capped at `max_bytes` (clamped to `1..=MAX_UNDO_BYTES`).
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.clamp(1, MAX_UNDO_BYTES),
            ..Self::new()
        }
    }

    /// Returns aggregate deleted/inserted bytes currently retained across all undo nodes.
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Creates an undo tree with custom coalescing window and node cap (clamped to `1..=MAX_UNDO_NODES`).
    pub fn with_limits(coalesce_window_ms: u64, max_nodes: usize) -> Self {
        Self {
            coalesce_window_ms,
            max_nodes: max_nodes.clamp(1, MAX_UNDO_NODES),
            ..Self::new()
        }
    }

    /// Returns the number of transactions currently stored.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the ID of the current transaction, or `None` at the root buffer state.
    pub const fn current_id(&self) -> Option<u64> {
        self.current
    }

    /// Returns `true` when the active transaction matches the last saved checkpoint.
    pub const fn is_at_saved_checkpoint(&self) -> bool {
        match (self.current, self.saved_at) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// Marks the current transaction as saved on disk.
    pub fn mark_saved(&mut self) {
        self.saved_at = self.current;
        self.group_open = false;
    }

    /// Closes the active typing coalescing group so the next edit starts a new node.
    pub fn flush_group(&mut self) {
        self.group_open = false;
    }

    /// Returns child transaction IDs branching from `parent` (`None` = root).
    pub fn children_of(&self, parent: Option<u64>) -> Vec<u64> {
        match parent {
            None => self.root_children.clone(),
            Some(id) => self
                .nodes
                .get(&id)
                .map(|n| n.children.clone())
                .unwrap_or_default(),
        }
    }

    /// Returns a reference to transaction `id` when present.
    pub fn get(&self, id: u64) -> Option<&EditTransaction> {
        self.nodes.get(&id).map(|n| &n.tx)
    }

    /// Records an edit transaction that has already been applied (given `inverse`).
    ///
    /// Returns the transaction ID owning this edit (reused when coalesced).
    #[allow(clippy::too_many_arguments)]
    pub fn record_edit(
        &mut self,
        label: impl Into<String>,
        forward: Vec<TextEdit>,
        inverse: Vec<TextEdit>,
        cursors_before: MultiCursorState,
        cursors_after: MultiCursorState,
        timestamp_ms: u64,
        coalesceable: bool,
    ) -> u64 {
        if coalesceable
            && self.group_open
            && forward.len() == 1
            && inverse.len() == 1
            && let Some(cur_id) = self.current
            && let Some(node) = self.nodes.get_mut(&cur_id)
            && node.tx.coalesceable
            && node.children.is_empty()
            && self.saved_at != Some(cur_id)
            && timestamp_ms >= node.tx.timestamp_ms
            && timestamp_ms.saturating_sub(node.tx.timestamp_ms) <= self.coalesce_window_ms
            && can_coalesce_single_edit(&node.tx.forward, &node.tx.inverse, &forward, &inverse)
        {
            let old_fp = node.tx.byte_footprint();
            merge_single_edit(
                &mut node.tx.forward[0],
                &mut node.tx.inverse[0],
                &forward[0],
                &inverse[0],
            );
            let new_fp = node.tx.byte_footprint();
            self.total_bytes = self
                .total_bytes
                .saturating_sub(old_fp)
                .saturating_add(new_fp);
            node.tx.cursors_after = cursors_after;
            node.tx.timestamp_ms = timestamp_ms;
            self.evict_oldest_if_over_cap();
            return cur_id;
        }

        let id = self.allocate_node_id();
        let parent = self.current;
        let tx = EditTransaction {
            id,
            parent,
            label: label.into(),
            forward,
            inverse,
            cursors_before,
            cursors_after,
            timestamp_ms,
            coalesceable,
        };
        let node_bytes = tx.byte_footprint();
        let node = UndoNode {
            tx,
            children: Vec::new(),
            active_child: None,
        };
        self.nodes.insert(id, node);
        self.total_bytes = self.total_bytes.saturating_add(node_bytes);
        match parent {
            None => {
                let idx = self.root_children.len();
                self.root_children.push(id);
                self.root_active_child = Some(idx);
            }
            Some(pid) => {
                if let Some(pnode) = self.nodes.get_mut(&pid) {
                    let idx = pnode.children.len();
                    pnode.children.push(id);
                    pnode.active_child = Some(idx);
                }
            }
        }
        self.current = Some(id);
        self.group_open = coalesceable;
        self.evict_oldest_if_over_cap();
        id
    }

    /// Applies `edits` to `buf`, computes exact inverses, and records the transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_and_record(
        &mut self,
        buf: &mut RopeBuffer,
        label: impl Into<String>,
        edits: Vec<TextEdit>,
        cursors_before: MultiCursorState,
        cursors_after: MultiCursorState,
        timestamp_ms: u64,
        coalesceable: bool,
    ) -> Result<u64, BufferError> {
        let inverse = compute_inverse_edits(buf, &edits)?;
        let rev = buf.rev();
        buf.apply_batch(rev, &edits)?;
        Ok(self.record_edit(
            label,
            edits,
            inverse,
            cursors_before,
            cursors_after,
            timestamp_ms,
            coalesceable,
        ))
    }

    /// Undoes the current transaction, returning the restored cursor state when undone.
    pub fn undo(&mut self, buf: &mut RopeBuffer) -> Result<Option<MultiCursorState>, BufferError> {
        let Some(cur_id) = self.current else {
            return Ok(None);
        };
        let Some(node) = self.nodes.get(&cur_id) else {
            self.current = None;
            return Ok(None);
        };
        let inverse = node.tx.inverse.clone();
        let parent = node.tx.parent;
        let cursors_before = node.tx.cursors_before.clone();
        let rev = buf.rev();
        buf.apply_batch(rev, &inverse)?;
        self.current = parent;
        self.group_open = false;
        Ok(Some(cursors_before))
    }

    /// Redoes the active child branch of the current node, returning restored cursors.
    pub fn redo(&mut self, buf: &mut RopeBuffer) -> Result<Option<MultiCursorState>, BufferError> {
        let next_id = match self.current {
            None => self
                .root_active_child
                .and_then(|i| self.root_children.get(i).copied())
                .or_else(|| self.root_children.last().copied()),
            Some(cur_id) => {
                let Some(node) = self.nodes.get(&cur_id) else {
                    return Ok(None);
                };
                node.active_child
                    .and_then(|i| node.children.get(i).copied())
                    .or_else(|| node.children.last().copied())
            }
        };
        let Some(child_id) = next_id else {
            return Ok(None);
        };
        let Some(child_node) = self.nodes.get(&child_id) else {
            return Ok(None);
        };
        let forward = child_node.tx.forward.clone();
        let cursors_after = child_node.tx.cursors_after.clone();
        let rev = buf.rev();
        buf.apply_batch(rev, &forward)?;
        self.current = Some(child_id);
        self.group_open = false;
        Ok(Some(cursors_after))
    }

    /// Selects a specific redo child index at the current node without applying it yet.
    pub fn switch_branch(&mut self, child_index: usize) -> bool {
        match self.current {
            None => {
                if child_index < self.root_children.len() {
                    self.root_active_child = Some(child_index);
                    true
                } else {
                    false
                }
            }
            Some(cur_id) => {
                if let Some(node) = self.nodes.get_mut(&cur_id)
                    && child_index < node.children.len()
                {
                    node.active_child = Some(child_index);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Returns the active redo child index at the current node, if any.
    pub fn active_branch_index(&self) -> Option<usize> {
        match self.current {
            None => self.root_active_child,
            Some(id) => self.nodes.get(&id).and_then(|n| n.active_child),
        }
    }

    /// Returns the number of direct redo branches at the current node.
    pub fn branch_count_at_current(&self) -> usize {
        self.children_of(self.current).len()
    }

    /// Selects `child_index` at the current node and reapplies that branch.
    pub fn redo_branch(
        &mut self,
        buf: &mut RopeBuffer,
        child_index: usize,
    ) -> Result<Option<MultiCursorState>, BufferError> {
        if !self.switch_branch(child_index) {
            return Ok(None);
        }
        self.redo(buf)
    }

    fn allocate_node_id(&mut self) -> u64 {
        let mut candidate = self.next_id.max(1);
        while self.nodes.contains_key(&candidate) {
            candidate = candidate.wrapping_add(1).max(1);
        }
        self.next_id = candidate.wrapping_add(1).max(1);
        candidate
    }

    /// Restores `buf` to any node in the tree (`None` for the initial root) across branches.
    pub fn restore_node(
        &mut self,
        buf: &mut RopeBuffer,
        target_id: Option<u64>,
    ) -> Result<Option<MultiCursorState>, BufferError> {
        if target_id == self.current {
            return Ok(None);
        }
        if let Some(tid) = target_id
            && !self.nodes.contains_key(&tid)
        {
            return Ok(None);
        }

        let chain_from_root = |start: Option<u64>| -> Vec<u64> {
            let mut chain = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            let mut cursor = start;
            let limit = self.nodes.len().saturating_add(1);
            for _ in 0..limit {
                let Some(id) = cursor else {
                    break;
                };
                if !seen.insert(id) {
                    break;
                }
                chain.push(id);
                cursor = self.nodes.get(&id).and_then(|n| n.tx.parent);
            }
            chain.reverse();
            chain
        };

        let cur_chain = chain_from_root(self.current);
        let target_chain = chain_from_root(target_id);
        let common_len = cur_chain
            .iter()
            .zip(target_chain.iter())
            .take_while(|(a, b)| a == b)
            .count();

        // Pre-validate reachability before mutating buffer or active cursor.
        if cur_chain[common_len..]
            .iter()
            .any(|id| !self.nodes.contains_key(id))
        {
            return Ok(None);
        }
        let mut expected_parent = common_len.checked_sub(1).map(|i| cur_chain[i]);
        for &next_id in &target_chain[common_len..] {
            if !self.nodes.contains_key(&next_id)
                || !self.children_of(expected_parent).contains(&next_id)
            {
                return Ok(None);
            }
            expected_parent = Some(next_id);
        }

        let mut last_cursors = None;
        for _ in common_len..cur_chain.len() {
            if let Some(cursors) = self.undo(buf)? {
                last_cursors = Some(cursors);
            }
        }
        for &next_id in &target_chain[common_len..] {
            let children = self.children_of(self.current);
            let Some(idx) = children.iter().position(|&id| id == next_id) else {
                break;
            };
            self.switch_branch(idx);
            if let Some(cursors) = self.redo(buf)? {
                last_cursors = Some(cursors);
            }
        }
        Ok(last_cursors)
    }

    /// Returns `true` when `undo()` has a transaction to revert.
    pub fn can_undo(&self) -> bool {
        self.current.is_some()
    }

    /// Returns `true` when `redo()` has a child transaction on the active branch.
    pub fn can_redo(&self) -> bool {
        match self.current {
            None => !self.root_children.is_empty(),
            Some(id) => self.nodes.get(&id).is_some_and(|n| !n.children.is_empty()),
        }
    }

    fn evict_oldest_if_over_cap(&mut self) {
        while self.nodes.len() > self.max_nodes || self.total_bytes > self.max_bytes {
            let Some(oldest_id) = self
                .nodes
                .keys()
                .copied()
                .find(|&id| self.current != Some(id))
            else {
                break;
            };
            let Some(removed) = self.nodes.remove(&oldest_id) else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(removed.tx.byte_footprint());
            // Reparent surviving children to the nearest surviving parent so tree structure stays valid.
            let surviving_parent = removed.tx.parent.filter(|pid| self.nodes.contains_key(pid));
            if let Some(pid) = surviving_parent {
                for &cid in &removed.children {
                    if let Some(cnode) = self.nodes.get_mut(&cid) {
                        cnode.tx.parent = Some(pid);
                    }
                }
                if let Some(pnode) = self.nodes.get_mut(&pid) {
                    let prev_active_id = pnode
                        .active_child
                        .and_then(|i| pnode.children.get(i).copied())
                        .filter(|&id| id != oldest_id);
                    pnode.children.retain(|&c| c != oldest_id);
                    for cid in removed.children {
                        if !pnode.children.contains(&cid) {
                            pnode.children.push(cid);
                        }
                    }
                    pnode.active_child = prev_active_id
                        .and_then(|aid| pnode.children.iter().position(|&c| c == aid))
                        .or_else(|| {
                            if pnode.children.is_empty() {
                                None
                            } else {
                                Some(pnode.children.len() - 1)
                            }
                        });
                }
            } else {
                let prev_active_id = self
                    .root_active_child
                    .and_then(|i| self.root_children.get(i).copied())
                    .filter(|&id| id != oldest_id);
                self.root_children.retain(|&c| c != oldest_id);
                for cid in removed.children {
                    if let Some(cnode) = self.nodes.get_mut(&cid) {
                        cnode.tx.parent = None;
                    }
                    if !self.root_children.contains(&cid) {
                        self.root_children.push(cid);
                    }
                }
                self.root_active_child = prev_active_id
                    .and_then(|aid| self.root_children.iter().position(|&c| c == aid))
                    .or_else(|| {
                        if self.root_children.is_empty() {
                            None
                        } else {
                            Some(self.root_children.len() - 1)
                        }
                    });
            }
            if self.saved_at == Some(oldest_id) {
                self.saved_at = None;
            }
        }
    }
}

fn can_coalesce_single_edit(
    prev_fwd: &[TextEdit],
    prev_inv: &[TextEdit],
    next_fwd: &[TextEdit],
    next_inv: &[TextEdit],
) -> bool {
    if prev_fwd.len() != 1 || prev_inv.len() != 1 || next_fwd.len() != 1 || next_inv.len() != 1 {
        return false;
    }
    let pf = &prev_fwd[0];
    let pi = &prev_inv[0];
    let nf = &next_fwd[0];
    let ni = &next_inv[0];
    if pf.replacement.len().saturating_add(nf.replacement.len()) > MAX_COALESCED_EDIT_BYTES
        || pi.replacement.len().saturating_add(ni.replacement.len()) > MAX_COALESCED_EDIT_BYTES
    {
        return false;
    }
    // Append-only contiguous typing (e.g., 'a' then 'b' at end of 'a').
    let is_append = pf.range.start == pf.range.end
        && nf.range.start == nf.range.end
        && !pf.replacement.is_empty()
        && pi.replacement.is_empty()
        && ni.replacement.is_empty()
        && !pf.replacement.contains('\n')
        && !nf.replacement.contains('\n')
        && nf.replacement.chars().count() == 1
        && nf.range.start.0 == pf.range.start.0.saturating_add(pf.replacement.len() as u64);
    // Backspace-only contiguous deletion.
    let is_backspace = pf.replacement.is_empty()
        && nf.replacement.is_empty()
        && pf.range.start < pf.range.end
        && pi.range.start == pi.range.end
        && ni.range.start == ni.range.end
        && !pi.replacement.is_empty()
        && !ni.replacement.is_empty()
        && nf.range.end.0 == pf.range.start.0
        && nf.range.start.0 < nf.range.end.0;
    is_append || is_backspace
}

fn merge_single_edit(
    prev_fwd: &mut TextEdit,
    prev_inv: &mut TextEdit,
    next_fwd: &TextEdit,
    next_inv: &TextEdit,
) {
    if prev_fwd.range.start == prev_fwd.range.end && next_fwd.range.start == next_fwd.range.end {
        prev_fwd.replacement.push_str(&next_fwd.replacement);
        prev_inv.range.end = ByteOffset(
            prev_inv
                .range
                .end
                .0
                .saturating_add(next_fwd.replacement.len() as u64),
        );
    } else if prev_fwd.replacement.is_empty() && next_fwd.replacement.is_empty() {
        prev_fwd.range.start = next_fwd.range.start;
        let mut combined = next_inv.replacement.clone();
        combined.push_str(&prev_inv.replacement);
        prev_inv.replacement = combined;
        prev_inv.range.start = next_inv.range.start;
        prev_inv.range.end = next_inv.range.start;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::CursorSelection;
    use crate::offsets::CharOffset;

    #[test]
    fn undo_merges_touching_deletions_without_overlapping_point_error() -> Result<(), BufferError> {
        let orig = "z beta z\ngamma alpha\n";
        let mut buf = RopeBuffer::from_str(orig);
        let mut tree = UndoTree::default();
        let before = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let after = before.clone();
        let edits = vec![
            TextEdit {
                range: ByteOffset(0)..ByteOffset(8),
                replacement: String::new(),
            },
            TextEdit {
                range: ByteOffset(9)..ByteOffset(20),
                replacement: String::new(),
            },
            TextEdit {
                range: ByteOffset(20)..ByteOffset(21),
                replacement: String::new(),
            },
        ];
        tree.apply_and_record(&mut buf, "editor.backspace", edits, before, after, 1, false)?;
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, "\n");
        let restored = tree.undo(&mut buf)?;
        assert!(restored.is_some());
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, orig);
        Ok(())
    }

    #[test]
    fn eviction_preserves_surviving_parent_and_blocks_noop_coalescing_750()
    -> Result<(), BufferError> {
        let cur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));

        // Build surviving-parent scenario: p(10) -> mid(5) -> leaf(12), current = Some(10).
        let mut t2 = UndoTree::with_limits(1_000, 2);
        t2.nodes.insert(
            10,
            UndoNode {
                tx: EditTransaction {
                    id: 10,
                    parent: None,
                    label: "p".to_owned(),
                    forward: vec![],
                    inverse: vec![],
                    cursors_before: cur.clone(),
                    cursors_after: cur.clone(),
                    timestamp_ms: 1,
                    coalesceable: false,
                },
                children: vec![5],
                active_child: Some(0),
            },
        );
        t2.nodes.insert(
            5,
            UndoNode {
                tx: EditTransaction {
                    id: 5,
                    parent: Some(10),
                    label: "mid".to_owned(),
                    forward: vec![],
                    inverse: vec![],
                    cursors_before: cur.clone(),
                    cursors_after: cur.clone(),
                    timestamp_ms: 2,
                    coalesceable: false,
                },
                children: vec![12],
                active_child: Some(0),
            },
        );
        t2.nodes.insert(
            12,
            UndoNode {
                tx: EditTransaction {
                    id: 12,
                    parent: Some(5),
                    label: "leaf".to_owned(),
                    forward: vec![],
                    inverse: vec![],
                    cursors_before: cur.clone(),
                    cursors_after: cur.clone(),
                    timestamp_ms: 3,
                    coalesceable: false,
                },
                children: vec![],
                active_child: None,
            },
        );
        t2.root_children = vec![10];
        t2.root_active_child = Some(0);
        t2.current = Some(10);
        t2.evict_oldest_if_over_cap();
        assert!(t2.get(5).is_none());
        let Some(leaf_node) = t2.get(12) else {
            panic!("leaf should survive");
        };
        assert_eq!(leaf_node.parent, Some(10));
        assert!(t2.children_of(Some(10)).contains(&12));
        assert!(!t2.children_of(None).contains(&12));

        // No-op edit must not coalesce with subsequent insert or backspace.
        let mut buf2 = RopeBuffer::from_str("abcde");
        let mut tree2 = UndoTree::new();
        let noop_id = tree2.apply_and_record(
            &mut buf2,
            "noop",
            vec![TextEdit {
                range: ByteOffset(5)..ByteOffset(5),
                replacement: String::new(),
            }],
            cur.clone(),
            cur.clone(),
            10,
            true,
        )?;
        let bs_id = tree2.apply_and_record(
            &mut buf2,
            "bs",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(5),
                replacement: String::new(),
            }],
            cur.clone(),
            cur.clone(),
            20,
            true,
        )?;
        assert_ne!(noop_id, bs_id);

        let noop2 = tree2.apply_and_record(
            &mut buf2,
            "noop2",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: String::new(),
            }],
            cur.clone(),
            cur.clone(),
            30,
            true,
        )?;
        let ins_id = tree2.apply_and_record(
            &mut buf2,
            "ins",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: "z".to_owned(),
            }],
            cur.clone(),
            cur,
            40,
            true,
        )?;
        assert_ne!(noop2, ins_id);
        Ok(())
    }

    #[test]
    fn undo_tree_restore_node_jumps_across_branches_and_root() -> Result<(), BufferError> {
        let mut buf = RopeBuffer::from_str("base");
        let mut tree = UndoTree::new();
        let c0 = MultiCursorState::new(CursorSelection::caret(CharOffset(4)));
        let c1 = MultiCursorState::new(CursorSelection::caret(CharOffset(6)));
        let c2 = MultiCursorState::new(CursorSelection::caret(CharOffset(8)));

        let id_shared = tree.apply_and_record(
            &mut buf,
            "shared",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: "-s".to_owned(),
            }],
            c0.clone(),
            c1.clone(),
            10,
            false,
        )?;
        let id_branch_a = tree.apply_and_record(
            &mut buf,
            "branch-a",
            vec![TextEdit {
                range: ByteOffset(6)..ByteOffset(6),
                replacement: "-a".to_owned(),
            }],
            c1.clone(),
            c2.clone(),
            20,
            false,
        )?;
        let _ = tree.undo(&mut buf)?;
        let id_branch_b = tree.apply_and_record(
            &mut buf,
            "branch-b",
            vec![TextEdit {
                range: ByteOffset(6)..ByteOffset(6),
                replacement: "-b".to_owned(),
            }],
            c1.clone(),
            c2.clone(),
            30,
            false,
        )?;
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, "base-s-b");
        assert_eq!(
            tree.children_of(Some(id_shared)),
            vec![id_branch_a, id_branch_b]
        );

        // Branch B -> Branch A.
        let restored = tree.restore_node(&mut buf, Some(id_branch_a))?;
        assert_eq!(restored, Some(c2.clone()));
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, "base-s-a");

        // Branch A -> Branch B.
        let restored = tree.restore_node(&mut buf, Some(id_branch_b))?;
        assert_eq!(restored, Some(c2));
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, "base-s-b");

        // Branch B -> Root (None).
        let restored = tree.restore_node(&mut buf, None)?;
        assert_eq!(restored, Some(c0));
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, "base");
        assert_eq!(tree.branch_count_at_current(), 1);
        Ok(())
    }

    #[test]
    fn eviction_preserves_surviving_active_branch_and_id_allocation_avoids_u64_max_collision()
    -> Result<(), BufferError> {
        let mut buf = RopeBuffer::from_str("root");
        let c0 = MultiCursorState::new(CursorSelection::caret(CharOffset(4)));
        let c1 = MultiCursorState::new(CursorSelection::caret(CharOffset(6)));
        let c2 = MultiCursorState::new(CursorSelection::caret(CharOffset(8)));
        let mut tree = UndoTree::with_limits(1_000, 2);
        let id1 = tree.apply_and_record(
            &mut buf,
            "b1",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: "-1".to_owned(),
            }],
            c0.clone(),
            c1.clone(),
            10,
            false,
        )?;
        tree.undo(&mut buf)?;
        let id2 = tree.apply_and_record(
            &mut buf,
            "b2",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: "-2".to_owned(),
            }],
            c0,
            c1.clone(),
            20,
            false,
        )?;
        assert!(tree.children_of(None).contains(&id1));
        assert!(tree.children_of(None).contains(&id2));
        // Evicting id1 when recording id3 under id2 must leave id2 as the surviving active root child.
        let id3 = tree.apply_and_record(
            &mut buf,
            "b2-child",
            vec![TextEdit {
                range: ByteOffset(6)..ByteOffset(6),
                replacement: "-3".to_owned(),
            }],
            c1,
            c2,
            30,
            false,
        )?;
        assert_eq!(tree.node_count(), 2);
        assert_eq!(tree.children_of(None), vec![id2]);
        assert_eq!(tree.root_active_child, Some(0));
        assert_eq!(tree.current_id(), Some(id3));

        // Wraparound around u64::MAX must allocate distinct non-colliding IDs.
        let mut wrap_buf = RopeBuffer::from_str("x");
        let mut wrap_tree = UndoTree::new();
        wrap_tree.next_id = u64::MAX;
        let w_c0 = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let w_c1 = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        let w_c2 = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        let w1 = wrap_tree.apply_and_record(
            &mut wrap_buf,
            "w1",
            vec![TextEdit {
                range: ByteOffset(1)..ByteOffset(1),
                replacement: "a".to_owned(),
            }],
            w_c0.clone(),
            w_c1.clone(),
            10,
            false,
        )?;
        let w2 = wrap_tree.apply_and_record(
            &mut wrap_buf,
            "w2",
            vec![TextEdit {
                range: ByteOffset(2)..ByteOffset(2),
                replacement: "b".to_owned(),
            }],
            w_c1,
            w_c2,
            20,
            false,
        )?;
        assert_eq!(w1, u64::MAX);
        assert_eq!(w2, 1);
        assert_eq!(wrap_tree.node_count(), 2);
        assert_eq!(wrap_tree.restore_node(&mut wrap_buf, None)?, Some(w_c0));
        assert_eq!(
            wrap_buf.slice_utf8(ByteOffset(0)..wrap_buf.len_bytes())?,
            "x"
        );
        Ok(())
    }
}
