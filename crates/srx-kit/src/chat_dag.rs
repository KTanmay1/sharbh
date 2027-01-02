//! Canonical pure Layer 0 chat DAG reducer (`design/apps.md` §3, `ADR-0056`).
//!
//! Converges streaming turns, fork edges, rewind cursors, replay-ring sequence checks, explicit
//! per-node [`TrustLevel`] taint, `4,096 B` CAS-spill hooks, and [`IncrementalMarkdownDoc`] into
//! one `wasm32`-clean reducer shared by `srx-ui`, `srx-tui`, `srx-web`, and `srx-mobile`.

use crate::hooks::{
    EgressGuard, EngineClock, EngineDiagEvent, EngineTelemetrySink, SecretRedactor,
    strip_bidi_controls,
};
use crate::markdown::{IncrementalMarkdownDoc, MarkdownBlock, SyntaxSpan, ToolRowStatus};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Inline tool-output byte threshold above which outputs spill to CAS (`design/apps.md` §2–§3).
pub const CHAT_CAS_SPILL_THRESHOLD_BYTES: usize = 4_096;

/// Event replay ring capacity matching `srxd`'s `256`-event replay ring (`design/apps.md` §3).
pub const CHAT_REPLAY_RING_CAPACITY: usize = 256;

/// Default frame node cap when projecting the active lineage.
pub const DEFAULT_CHAT_MAX_NODES_PER_FRAME: u32 = 256;

/// Default frame budget in microseconds for layout projections.
pub const DEFAULT_CHAT_MAX_FRAME_US: u32 = 8_000;

/// Explicit per-node trust classification carried outside `M` so `M = ()` across FFI never erases
/// `UntrustedExternal` taint (`design/apps.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    UntrustedExternal = 0,
    WorkspaceAuthored = 1,
    VerifiedLocal = 2,
}

impl TrustLevel {
    /// Returns the more restrictive of two trust levels.
    #[must_use]
    pub const fn min_trust(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

#[cfg(feature = "kit-shell")]
impl From<srx_proto::TrustRank> for TrustLevel {
    fn from(rank: srx_proto::TrustRank) -> Self {
        match rank {
            srx_proto::TrustRank::UntrustedExternal | srx_proto::TrustRank::ToolOutput => {
                Self::UntrustedExternal
            }
            srx_proto::TrustRank::RepoUnverified => Self::WorkspaceAuthored,
            srx_proto::TrustRank::VerifiedArtifact | srx_proto::TrustRank::OperatorSigned => {
                Self::VerifiedLocal
            }
        }
    }
}

/// Frame projection budget enforced by [`ConversationDag::project_active_blocks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatLayoutBudget {
    pub max_nodes_per_frame: u32,
    pub max_frame_us: u32,
}

impl Default for ChatLayoutBudget {
    fn default() -> Self {
        Self {
            max_nodes_per_frame: DEFAULT_CHAT_MAX_NODES_PER_FRAME,
            max_frame_us: DEFAULT_CHAT_MAX_FRAME_US,
        }
    }
}

#[cfg(feature = "kit-shell")]
impl From<crate::types::StreamLayoutBudget> for ChatLayoutBudget {
    fn from(budget: crate::types::StreamLayoutBudget) -> Self {
        Self {
            max_nodes_per_frame: budget.max_nodes_per_frame.max(1),
            max_frame_us: budget.max_frame_us.max(1),
        }
    }
}

/// Error returned when applying an invalid or out-of-order [`ChatEnvelope`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChatDagError {
    #[error("stale or duplicate chat envelope seq {seq} (last_seq {last_seq})")]
    DuplicateOrStaleSeq { seq: u64, last_seq: u64 },
    #[error("unknown turn id {turn_id:#x}")]
    UnknownTurn { turn_id: u128 },
    #[error("unknown node id {node_id:#x}")]
    UnknownNode { node_id: u128 },
    #[error("duplicate node id {node_id:#x}")]
    DuplicateNode { node_id: u128 },
}

/// Discriminator for a [`ChatNode`] inside [`ConversationDag`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatNodeKind {
    Turn,
    ToolCall {
        call_id: u128,
        name: String,
        status: ToolRowStatus,
        spill_digest: Option<[u8; 32]>,
        total_bytes: u64,
    },
}

/// Serializable node snapshot used by [`ChatInputEvent::SnapshotReplace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatNodeSnapshot<M> {
    pub id: u128,
    pub parent_id: Option<u128>,
    pub trust: TrustLevel,
    pub kind: ChatNodeKind,
    pub meta: M,
    pub text: String,
    pub reasoning: String,
    pub cancelled: bool,
    pub completed: bool,
    pub created_at_ns: u64,
}

/// Append-only node stored inside [`ConversationDag`].
#[derive(Debug, Clone)]
pub struct ChatNode<M> {
    pub id: u128,
    pub parent_id: Option<u128>,
    pub trust: TrustLevel,
    pub kind: ChatNodeKind,
    pub meta: M,
    pub text: String,
    pub reasoning: String,
    pub cancelled: bool,
    pub completed: bool,
    pub created_at_ns: u64,
    pub doc: IncrementalMarkdownDoc,
}

impl<M: Clone> ChatNode<M> {
    /// Captures a serializable snapshot of this node.
    #[must_use]
    pub fn snapshot(&self) -> ChatNodeSnapshot<M> {
        ChatNodeSnapshot {
            id: self.id,
            parent_id: self.parent_id,
            trust: self.trust,
            kind: self.kind.clone(),
            meta: self.meta.clone(),
            text: self.text.clone(),
            reasoning: self.reasoning.clone(),
            cancelled: self.cancelled,
            completed: self.completed,
            created_at_ns: self.created_at_ns,
        }
    }
}

/// Sequenced envelope matching `srxd`'s `256`-event replay ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatEnvelope<M> {
    pub seq: u64,
    pub event: ChatInputEvent<M>,
}

/// Canonical chat reducer input events (`design/apps.md` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatInputEvent<M> {
    TurnStart {
        turn_id: u128,
        parent_id: Option<u128>,
        trust: TrustLevel,
        meta: M,
    },
    TextDelta {
        turn_id: u128,
        chunk: String,
    },
    ReasoningDelta {
        turn_id: u128,
        chunk: String,
    },
    ToolCall {
        turn_id: u128,
        call_id: u128,
        name: String,
        trust: TrustLevel,
        summary: String,
    },
    ToolOutputSpillRef {
        turn_id: u128,
        call_id: u128,
        trust: TrustLevel,
        digest: [u8; 32],
        preview: String,
    },
    SnapshotReplace {
        last_seq: u64,
        nodes: Vec<ChatNodeSnapshot<M>>,
    },
    TurnEnd {
        turn_id: u128,
    },
    Cancel {
        turn_id: u128,
    },
    RewindTo {
        node_id: u128,
    },
}

/// Result returned by [`CasSpillSink::spill`] when a tool output exceeds `4,096 B`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasSpillRecord {
    pub digest: [u8; 32],
    pub preview: String,
    pub total_bytes: u64,
}

/// Host-supplied CAS spill sink for oversized tool outputs (`> 4,096 B`).
pub trait CasSpillSink: Send + Sync {
    fn spill(&self, turn_id: u128, call_id: u128, redacted_payload: &str) -> CasSpillRecord;
}

/// Deterministic Layer 0 fallback spill sink with UTF-8-safe preview truncation.
#[derive(Debug, Default, Clone, Copy)]
pub struct TruncatingCasSpillSink;

impl CasSpillSink for TruncatingCasSpillSink {
    fn spill(&self, _turn_id: u128, _call_id: u128, redacted_payload: &str) -> CasSpillRecord {
        let digest = deterministic_digest_32(redacted_payload.as_bytes());
        let mut end = redacted_payload.len().min(CHAT_CAS_SPILL_THRESHOLD_BYTES);
        while end > 0 && !redacted_payload.is_char_boundary(end) {
            end -= 1;
        }
        CasSpillRecord {
            digest,
            preview: redacted_payload[..end].to_owned(),
            total_bytes: u64::try_from(redacted_payload.len()).unwrap_or(u64::MAX),
        }
    }
}

fn deterministic_digest_32(bytes: &[u8]) -> [u8; 32] {
    let seeds: [u64; 4] = [
        0xcbf2_9ce4_8422_2325,
        0x8422_2325_cbf2_9ce4,
        0x9e37_79b9_7f4a_7c15,
        0xbf58_476d_1ce4_e5b9,
    ];
    let mut out = [0u8; 32];
    for (lane, &seed) in seeds.iter().enumerate() {
        let mut h = seed;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let start = lane * 8;
        out[start..start + 8].copy_from_slice(&h.to_le_bytes());
    }
    out
}

/// One projected block paired with its originating node id and explicit [`TrustLevel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatProjectionItem {
    pub node_id: u128,
    pub trust: TrustLevel,
    pub block: MarkdownBlock,
}

fn format_hex_u128(id: u128) -> String {
    format!("{id:032x}")
}

fn format_digest_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Canonical append-only conversation DAG reducer (`design/apps.md` §3).
#[derive(Debug, Clone)]
pub struct ConversationDag<M> {
    nodes: Vec<ChatNode<M>>,
    index_by_id: BTreeMap<u128, usize>,
    children: BTreeMap<u128, Vec<u128>>,
    active_tip: Option<u128>,
    last_seq: u64,
    worktree_root: String,
    budget: ChatLayoutBudget,
    redacted_count: u64,
    spilled_count: u64,
}

impl<M> ConversationDag<M> {
    /// Creates an empty conversation DAG scoped to `worktree_root`.
    #[must_use]
    pub fn new(worktree_root: impl Into<String>, budget: ChatLayoutBudget) -> Self {
        Self {
            nodes: Vec::new(),
            index_by_id: BTreeMap::new(),
            children: BTreeMap::new(),
            active_tip: None,
            last_seq: 0,
            worktree_root: worktree_root.into(),
            budget,
            redacted_count: 0,
            spilled_count: 0,
        }
    }

    /// Returns the last accepted envelope sequence number.
    #[must_use]
    pub const fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Returns the active lineage tip node id, if any.
    #[must_use]
    pub const fn active_tip(&self) -> Option<u128> {
        self.active_tip
    }

    /// Returns the total number of stored nodes across all branches.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the cumulative count of redactions applied by this reducer.
    #[must_use]
    pub const fn redacted_count(&self) -> u64 {
        self.redacted_count
    }

    /// Returns the cumulative count of CAS spills applied by this reducer.
    #[must_use]
    pub const fn spilled_count(&self) -> u64 {
        self.spilled_count
    }

    /// Looks up a node by UUIDv7 `id`.
    #[must_use]
    pub fn node(&self, id: u128) -> Option<&ChatNode<M>> {
        self.index_by_id
            .get(&id)
            .and_then(|&idx| self.nodes.get(idx))
    }

    /// Returns child/fork node ids branching directly from `node_id`.
    #[must_use]
    pub fn forks_of(&self, node_id: u128) -> &[u128] {
        self.children.get(&node_id).map_or(&[], Vec::as_slice)
    }

    /// Returns the ordered root-to-tip lineage for `active_tip`.
    #[must_use]
    pub fn active_lineage(&self) -> Vec<&ChatNode<M>> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cursor = self.active_tip;
        while let Some(id) = cursor {
            if !visited.insert(id) {
                break;
            }
            let Some(node) = self.node(id) else {
                break;
            };
            chain.push(node);
            cursor = node.parent_id;
        }
        chain.reverse();
        chain
    }

    /// Projects active lineage blocks bounded by [`ChatLayoutBudget::max_nodes_per_frame`].
    #[must_use]
    pub fn project_active_blocks(&self) -> Vec<ChatProjectionItem> {
        let cap = usize::try_from(self.budget.max_nodes_per_frame).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        for node in self.active_lineage() {
            if out.len() >= cap {
                break;
            }
            for i in 0..node.doc.block_count() {
                if out.len() >= cap {
                    break;
                }
                if let Some(block) = node.doc.block_at(i) {
                    out.push(ChatProjectionItem {
                        node_id: node.id,
                        trust: node.trust,
                        block: block.clone(),
                    });
                }
            }
        }
        out
    }

    fn scrub(&mut self, input: &str, redactor: &dyn SecretRedactor) -> String {
        let outcome = redactor.redact(input);
        self.redacted_count = self
            .redacted_count
            .saturating_add(u64::try_from(outcome.redactions).unwrap_or(u64::MAX));
        strip_bidi_controls(&outcome.redacted)
    }

    /// Applies one sequenced [`ChatEnvelope`] with default no-op syntax highlighting.
    pub fn apply(
        &mut self,
        envelope: ChatEnvelope<M>,
        clock: &dyn EngineClock,
        redactor: &dyn SecretRedactor,
        egress_guard: Option<&dyn EgressGuard>,
        telemetry: &dyn EngineTelemetrySink,
    ) -> Result<(), ChatDagError> {
        let mut no_highlight = |_path: &str, _line: &str| Vec::new();
        self.apply_with_highlighter(
            envelope,
            clock,
            redactor,
            egress_guard,
            telemetry,
            &mut no_highlight,
        )
    }

    /// Applies one sequenced [`ChatEnvelope`] using a pluggable syntax highlighter callback.
    pub fn apply_with_highlighter<F>(
        &mut self,
        envelope: ChatEnvelope<M>,
        clock: &dyn EngineClock,
        redactor: &dyn SecretRedactor,
        egress_guard: Option<&dyn EgressGuard>,
        telemetry: &dyn EngineTelemetrySink,
        highlight: &mut F,
    ) -> Result<(), ChatDagError>
    where
        F: FnMut(&str, &str) -> Vec<SyntaxSpan>,
    {
        if matches!(envelope.event, ChatInputEvent::SnapshotReplace { .. }) {
            let ChatInputEvent::SnapshotReplace { last_seq, nodes } = envelope.event else {
                return Ok(());
            };
            self.nodes.clear();
            self.index_by_id.clear();
            self.children.clear();
            self.active_tip = None;
            for snap in nodes {
                if self.index_by_id.contains_key(&snap.id) {
                    continue;
                }
                let clean_text = self.scrub(&snap.text, redactor);
                let clean_reasoning = self.scrub(&snap.reasoning, redactor);
                let mut doc = IncrementalMarkdownDoc::new(self.worktree_root.clone());
                if !clean_reasoning.is_empty() {
                    let _ = doc.push_thinking("Thinking", clean_reasoning.clone());
                }
                if !clean_text.is_empty() {
                    let _ = doc.feed_chunk_with_highlighter(&clean_text, egress_guard, highlight);
                }
                if snap.completed || snap.cancelled {
                    doc.seal_turn();
                }
                let id = snap.id;
                let parent_id = snap.parent_id;
                let idx = self.nodes.len();
                self.nodes.push(ChatNode {
                    id,
                    parent_id,
                    trust: snap.trust,
                    kind: snap.kind,
                    meta: snap.meta,
                    text: clean_text,
                    reasoning: clean_reasoning,
                    cancelled: snap.cancelled,
                    completed: snap.completed,
                    created_at_ns: snap.created_at_ns,
                    doc,
                });
                self.index_by_id.insert(id, idx);
                if let Some(pid) = parent_id {
                    self.children.entry(pid).or_default().push(id);
                }
                self.active_tip = Some(id);
            }
            self.last_seq = last_seq;
            telemetry.record_metric("srx_chat_dag_snapshot_nodes", self.nodes.len() as u64);
            telemetry.record_event(EngineDiagEvent {
                component: "srx-kit::chat_dag",
                code: "snapshot_replace",
                detail: format!("last_seq={last_seq} nodes={}", self.nodes.len()),
            });
            return Ok(());
        }

        if envelope.seq <= self.last_seq {
            return Err(ChatDagError::DuplicateOrStaleSeq {
                seq: envelope.seq,
                last_seq: self.last_seq,
            });
        }
        let now_ns = clock.now_ns();

        match envelope.event {
            ChatInputEvent::TurnStart {
                turn_id,
                parent_id,
                trust,
                meta,
            } => {
                if self.index_by_id.contains_key(&turn_id) {
                    return Err(ChatDagError::DuplicateNode { node_id: turn_id });
                }
                if let Some(pid) = parent_id
                    && !self.index_by_id.contains_key(&pid)
                {
                    return Err(ChatDagError::UnknownNode { node_id: pid });
                }
                let idx = self.nodes.len();
                self.nodes.push(ChatNode {
                    id: turn_id,
                    parent_id,
                    trust,
                    kind: ChatNodeKind::Turn,
                    meta,
                    text: String::new(),
                    reasoning: String::new(),
                    cancelled: false,
                    completed: false,
                    created_at_ns: now_ns,
                    doc: IncrementalMarkdownDoc::new(self.worktree_root.clone()),
                });
                self.index_by_id.insert(turn_id, idx);
                if let Some(pid) = parent_id {
                    self.children.entry(pid).or_default().push(turn_id);
                }
                self.active_tip = Some(turn_id);
                telemetry.record_metric("srx_chat_dag_nodes", self.nodes.len() as u64);
            }
            ChatInputEvent::TextDelta { turn_id, chunk } => {
                let clean = self.scrub(&chunk, redactor);
                let Some(&idx) = self.index_by_id.get(&turn_id) else {
                    return Err(ChatDagError::UnknownTurn { turn_id });
                };
                if let Some(node) = self.nodes.get_mut(idx) {
                    node.text.push_str(&clean);
                    let _ = node
                        .doc
                        .feed_chunk_with_highlighter(&clean, egress_guard, highlight);
                }
            }
            ChatInputEvent::ReasoningDelta { turn_id, chunk } => {
                let clean = self.scrub(&chunk, redactor);
                let Some(&idx) = self.index_by_id.get(&turn_id) else {
                    return Err(ChatDagError::UnknownTurn { turn_id });
                };
                if let Some(node) = self.nodes.get_mut(idx) {
                    node.reasoning.push_str(&clean);
                    let _ = node.doc.push_thinking("Thinking", clean);
                }
            }
            ChatInputEvent::ToolCall {
                turn_id,
                call_id,
                name,
                trust,
                summary,
            } => {
                let clean_name = self.scrub(&name, redactor);
                let clean_summary = self.scrub(&summary, redactor);
                let Some(&idx) = self.index_by_id.get(&turn_id) else {
                    return Err(ChatDagError::UnknownTurn { turn_id });
                };
                if let Some(node) = self.nodes.get_mut(idx) {
                    // Propagate lower trust monotonically onto the turn node so M=() never hides taint.
                    node.trust = node.trust.min_trust(trust);
                    let tid = format_hex_u128(turn_id);
                    let cid = format_hex_u128(call_id);
                    let title = if clean_summary.is_empty() {
                        clean_name
                    } else {
                        format!("{clean_name}: {clean_summary}")
                    };
                    let _ = node.doc.upsert_tool_start(tid, cid, title);
                }
            }
            ChatInputEvent::ToolOutputSpillRef {
                turn_id,
                call_id,
                trust,
                digest,
                preview,
            } => {
                let clean_preview = self.scrub(&preview, redactor);
                let Some(&idx) = self.index_by_id.get(&turn_id) else {
                    return Err(ChatDagError::UnknownTurn { turn_id });
                };
                if let Some(node) = self.nodes.get_mut(idx) {
                    node.trust = node.trust.min_trust(trust);
                    let tid = format_hex_u128(turn_id);
                    let cid = format_hex_u128(call_id);
                    let total_bytes = u64::try_from(clean_preview.len()).unwrap_or(u64::MAX);
                    let digest_hex = format_digest_hex(&digest);
                    let _ = node.doc.set_tool_output_for_call(
                        tid,
                        cid,
                        clean_preview,
                        Some(digest_hex),
                        total_bytes,
                    );
                }
            }
            ChatInputEvent::TurnEnd { turn_id } => {
                let Some(&idx) = self.index_by_id.get(&turn_id) else {
                    return Err(ChatDagError::UnknownTurn { turn_id });
                };
                if let Some(node) = self.nodes.get_mut(idx) {
                    node.completed = true;
                    let tid = format_hex_u128(turn_id);
                    let _ = node.doc.finalize_completed_turn(&tid);
                    node.doc.seal_turn();
                }
            }
            ChatInputEvent::Cancel { turn_id } => {
                let Some(&idx) = self.index_by_id.get(&turn_id) else {
                    return Err(ChatDagError::UnknownTurn { turn_id });
                };
                if let Some(node) = self.nodes.get_mut(idx) {
                    node.cancelled = true;
                    let tid = format_hex_u128(turn_id);
                    let _ = node.doc.stop_turn_tool_rows(&tid);
                    node.doc.seal_turn();
                }
            }
            ChatInputEvent::RewindTo { node_id } => {
                if !self.index_by_id.contains_key(&node_id) {
                    return Err(ChatDagError::UnknownNode { node_id });
                }
                self.active_tip = Some(node_id);
                telemetry.record_event(EngineDiagEvent {
                    component: "srx-kit::chat_dag",
                    code: "rewind_to",
                    detail: format!("node_id={node_id:#x}"),
                });
            }
            ChatInputEvent::SnapshotReplace { .. } => {}
        }

        self.last_seq = envelope.seq;
        Ok(())
    }

    /// Redacts `raw_output`, invokes `spill_sink` when byte length exceeds
    /// [`CHAT_CAS_SPILL_THRESHOLD_BYTES`] (`4,096 B`), and applies [`ChatInputEvent::ToolOutputSpillRef`]
    /// or inline output. Returns `Ok(true)` when spilled to CAS.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_tool_output(
        &mut self,
        seq: u64,
        turn_id: u128,
        call_id: u128,
        trust: TrustLevel,
        raw_output: &str,
        spill_sink: &dyn CasSpillSink,
        clock: &dyn EngineClock,
        redactor: &dyn SecretRedactor,
        telemetry: &dyn EngineTelemetrySink,
    ) -> Result<bool, ChatDagError> {
        if seq <= self.last_seq {
            return Err(ChatDagError::DuplicateOrStaleSeq {
                seq,
                last_seq: self.last_seq,
            });
        }
        let redacted = self.scrub(raw_output, redactor);
        if redacted.len() > CHAT_CAS_SPILL_THRESHOLD_BYTES {
            let record = spill_sink.spill(turn_id, call_id, &redacted);
            self.spilled_count = self.spilled_count.saturating_add(1);
            telemetry.record_metric("srx_chat_dag_cas_spills", self.spilled_count);
            self.apply(
                ChatEnvelope {
                    seq,
                    event: ChatInputEvent::ToolOutputSpillRef {
                        turn_id,
                        call_id,
                        trust,
                        digest: record.digest,
                        preview: record.preview,
                    },
                },
                clock,
                redactor,
                None,
                telemetry,
            )?;
            return Ok(true);
        }

        let Some(&idx) = self.index_by_id.get(&turn_id) else {
            return Err(ChatDagError::UnknownTurn { turn_id });
        };
        if let Some(node) = self.nodes.get_mut(idx) {
            node.trust = node.trust.min_trust(trust);
            let tid = format_hex_u128(turn_id);
            let cid = format_hex_u128(call_id);
            let total_bytes = u64::try_from(redacted.len()).unwrap_or(u64::MAX);
            let _ = node
                .doc
                .set_tool_output_for_call(tid, cid, redacted, None, total_bytes);
        }
        self.last_seq = seq;
        Ok(false)
    }
}
