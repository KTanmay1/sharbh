//! `#![no_std]` + `alloc` surface projections for A2A tasks, AG-UI stream events,
//! and Sharbh LSP diagnostics shared across `srx-tui`, `srx-ui`, and `srx-web` (`ADR-0035`).

use crate::TrustRank;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};

/// Maximum A2A task summaries retained per surface state snapshot.
pub const MAX_SURFACE_A2A_TASKS: usize = 64;
/// Maximum AG-UI events retained per surface state snapshot.
pub const MAX_SURFACE_AG_UI_EVENTS: usize = 128;
/// Maximum LSP diagnostic entries retained per surface state snapshot.
pub const MAX_SURFACE_LSP_DIAGS: usize = 256;
/// Maximum UTF-8 bytes retained for a single protocol text summary/message field.
pub const MAX_PROTOCOL_TEXT_BYTES: usize = 512;

/// Fetch the current sanitized [`ProtocolSurfaceState`] snapshot from `srxd` (`0x0360`).
pub const CMD_PROTOCOL_SURFACE_GET: u16 = 0x0360;
/// Ingest one sanitized A2A task, AG-UI event, or LSP diagnostic into `srxd` (`0x0361`).
pub const CMD_PROTOCOL_SURFACE_INGEST: u16 = 0x0361;
/// Remove projected LSP diagnostics matching a URI from `srxd` (`0x0362`).
pub const CMD_PROTOCOL_SURFACE_CLEAR_LSP: u16 = 0x0362;
/// Enqueue a Cedar, ACP, MCP elicitation, or MCP sampling interaction into `srxd` (`0x0363`).
pub const CMD_INTERACTION_ENQUEUE: u16 = 0x0363;
/// List unified human interaction queue entries and active grant count from `srxd` (`0x0364`).
pub const CMD_INTERACTION_LIST: u16 = 0x0364;
/// Decide a pending human interaction queue entry in `srxd` (`0x0365`).
pub const CMD_INTERACTION_DECIDE: u16 = 0x0365;

/// Maximum entries retained in the unified human interaction queue.
pub const MAX_INTERACTION_QUEUE_ITEMS: usize = 64;
/// Maximum session-scoped `allow_always` grants retained by `srxd`.
pub const MAX_ALLOW_ALWAYS_GRANTS: usize = 128;
/// Maximum UTF-8 bytes retained for a provenance agent or MCP server name.
pub const MAX_PROVENANCE_NAME_BYTES: usize = 64;
/// Maximum UTF-8 bytes retained for an interaction decision JSON answer.
pub const MAX_INTERACTION_ANSWER_BYTES: usize = 4096;

/// Part C Sharbh JSON-RPC error code: policy denied (`ADR-0035`).
pub const JSONRPC_ERR_POLICY_DENIED: i32 = -32001;
/// Part C Sharbh JSON-RPC error code: human approval or receipt required (`ADR-0035`).
pub const JSONRPC_ERR_APPROVAL_REQUIRED: i32 = -32002;
/// Part C Sharbh JSON-RPC error code: `srxd` daemon unavailable (`ADR-0035`).
pub const JSONRPC_ERR_DAEMON_UNAVAILABLE: i32 = -32003;
/// Part C Sharbh JSON-RPC error code: blocked by `AirgapLocal` egress policy (`ADR-0035`).
pub const JSONRPC_ERR_AIRGAP_BLOCKED: i32 = -32004;

/// Maximum actions included inside a projected MCP App fallback menu or sheet.
pub const MAX_MCP_APP_FALLBACK_ITEMS: usize = 16;

/// Classifies a daemon or policy error string into Part C JSON-RPC error codes
/// (`-32001` policy, `-32002` approval, `-32003` daemon, `-32004` airgap).
#[must_use]
pub fn classify_jsonrpc_error_code(err: &str) -> i32 {
    let lower = err.to_ascii_lowercase();
    if lower.contains("airgap")
        || (lower.contains("egress")
            && (lower.contains("block") || lower.contains("denied") || lower.contains("forbid")))
    {
        JSONRPC_ERR_AIRGAP_BLOCKED
    } else if lower.contains("approval")
        || lower.contains("receipt")
        || lower.contains("elicitation")
        || lower.contains("consent")
    {
        JSONRPC_ERR_APPROVAL_REQUIRED
    } else if lower.contains("policy")
        || lower.contains("cedar")
        || lower.contains("forbid")
        || lower.contains("denied")
        || lower.contains("unauthorized")
    {
        JSONRPC_ERR_POLICY_DENIED
    } else if lower.contains("daemon")
        || lower.contains("srxd")
        || lower.contains("socket")
        || lower.contains("connect")
        || lower.contains("offline")
        || lower.contains("unreachable")
        || lower.contains("no such file")
        || lower.contains("not running")
    {
        JSONRPC_ERR_DAEMON_UNAVAILABLE
    } else {
        -32602
    }
}

fn sanitize_protocol_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if crate::is_invisible_or_control(ch) {
            continue;
        }
        let needed = ch.len_utf8();
        if out.len().saturating_add(needed) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Lifecycle state projected for an external A2A `v1.0` task.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
pub enum A2aTaskStatus {
    Submitted = 0,
    Working = 1,
    InputRequired = 2,
    Completed = 3,
    Failed = 4,
    Canceled = 5,
}

impl A2aTaskStatus {
    /// Returns a stable lowercase display label for UI surfaces.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Working => "working",
            Self::InputRequired => "input-required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
        }
    }
}

/// Sanitized A2A task summary projected onto TUI, desktop UI, and web surfaces.
///
/// Remote A2A payloads are always clamped to [`TrustRank::UntrustedExternal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aTaskSummary {
    pub id: String,
    pub context_id: String,
    pub status: A2aTaskStatus,
    pub trust_rank: TrustRank,
    pub summary: String,
}

/// Compact `#![no_std]` projection of an `AG-UI` SSE lifecycle event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgUiSurfaceEvent {
    RunStarted {
        thread_id: String,
        run_id: String,
    },
    RunFinished {
        thread_id: String,
        run_id: String,
    },
    RunError {
        message: String,
        code: Option<String>,
    },
    TextDelta {
        message_id: String,
        delta: String,
    },
    ToolCallStart {
        tool_call_id: String,
        tool_call_name: String,
    },
    ToolCallEnd {
        tool_call_id: String,
    },
}

/// Compact `#![no_std]` diagnostic emitted by `SharbhLspServer` or external LSP workers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspDiagSummary {
    pub uri: String,
    pub line: u32,
    pub character: u32,
    pub severity: u8,
    pub code: Option<String>,
    pub message: String,
}

/// Bounded multi-surface state holding sanitized A2A, AG-UI, and LSP protocol updates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSurfaceState {
    pub a2a_tasks: Vec<A2aTaskSummary>,
    pub ag_ui_events: Vec<AgUiSurfaceEvent>,
    pub lsp_diags: Vec<LspDiagSummary>,
}

impl ProtocolSurfaceState {
    /// Sanitizes, trust-clamps to `UntrustedExternal`, and upserts an A2A task summary.
    pub fn apply_a2a_task(&mut self, task: A2aTaskSummary) {
        let _ = self.apply_a2a_task_counted(task);
    }

    /// Upserts an A2A task summary and returns `true` if an older task was evicted.
    pub fn apply_a2a_task_counted(&mut self, mut task: A2aTaskSummary) -> bool {
        task.id = sanitize_protocol_text(&task.id, 128);
        task.context_id = sanitize_protocol_text(&task.context_id, 128);
        task.summary = sanitize_protocol_text(&task.summary, MAX_PROTOCOL_TEXT_BYTES);
        task.trust_rank = TrustRank::UntrustedExternal;
        if let Some(existing) = self.a2a_tasks.iter_mut().find(|t| t.id == task.id) {
            *existing = task;
            return false;
        }
        let evicted = self.a2a_tasks.len() >= MAX_SURFACE_A2A_TASKS;
        if evicted {
            self.a2a_tasks.remove(0);
        }
        self.a2a_tasks.push(task);
        evicted
    }

    /// Sanitizes and appends an AG-UI surface event within [`MAX_SURFACE_AG_UI_EVENTS`].
    pub fn apply_ag_ui_event(&mut self, event: AgUiSurfaceEvent) {
        let _ = self.apply_ag_ui_event_counted(event);
    }

    /// Appends an AG-UI surface event and returns `true` if an older event was evicted.
    pub fn apply_ag_ui_event_counted(&mut self, event: AgUiSurfaceEvent) -> bool {
        let clean = match event {
            AgUiSurfaceEvent::RunStarted { thread_id, run_id } => AgUiSurfaceEvent::RunStarted {
                thread_id: sanitize_protocol_text(&thread_id, 128),
                run_id: sanitize_protocol_text(&run_id, 128),
            },
            AgUiSurfaceEvent::RunFinished { thread_id, run_id } => AgUiSurfaceEvent::RunFinished {
                thread_id: sanitize_protocol_text(&thread_id, 128),
                run_id: sanitize_protocol_text(&run_id, 128),
            },
            AgUiSurfaceEvent::RunError { message, code } => AgUiSurfaceEvent::RunError {
                message: sanitize_protocol_text(&message, MAX_PROTOCOL_TEXT_BYTES),
                code: code.map(|c| sanitize_protocol_text(&c, 64)),
            },
            AgUiSurfaceEvent::TextDelta { message_id, delta } => AgUiSurfaceEvent::TextDelta {
                message_id: sanitize_protocol_text(&message_id, 128),
                delta: sanitize_protocol_text(&delta, MAX_PROTOCOL_TEXT_BYTES),
            },
            AgUiSurfaceEvent::ToolCallStart {
                tool_call_id,
                tool_call_name,
            } => AgUiSurfaceEvent::ToolCallStart {
                tool_call_id: sanitize_protocol_text(&tool_call_id, 128),
                tool_call_name: sanitize_protocol_text(&tool_call_name, 128),
            },
            AgUiSurfaceEvent::ToolCallEnd { tool_call_id } => AgUiSurfaceEvent::ToolCallEnd {
                tool_call_id: sanitize_protocol_text(&tool_call_id, 128),
            },
        };
        let evicted = self.ag_ui_events.len() >= MAX_SURFACE_AG_UI_EVENTS;
        if evicted {
            self.ag_ui_events.remove(0);
        }
        self.ag_ui_events.push(clean);
        evicted
    }

    /// Sanitizes and appends an LSP diagnostic within [`MAX_SURFACE_LSP_DIAGS`].
    pub fn apply_lsp_diag(&mut self, diag: LspDiagSummary) {
        let _ = self.apply_lsp_diag_counted(diag);
    }

    /// Appends an LSP diagnostic and returns `true` if an older diagnostic was evicted.
    pub fn apply_lsp_diag_counted(&mut self, mut diag: LspDiagSummary) -> bool {
        diag.uri = sanitize_protocol_text(&diag.uri, MAX_PROTOCOL_TEXT_BYTES);
        diag.severity = diag.severity.clamp(1, 4);
        diag.code = diag.code.map(|c| sanitize_protocol_text(&c, 64));
        diag.message = sanitize_protocol_text(&diag.message, MAX_PROTOCOL_TEXT_BYTES);
        let evicted = self.lsp_diags.len() >= MAX_SURFACE_LSP_DIAGS;
        if evicted {
            self.lsp_diags.remove(0);
        }
        self.lsp_diags.push(diag);
        evicted
    }

    /// Removes all projected LSP diagnostics matching `uri`.
    pub fn clear_lsp_uri(&mut self, uri: &str) {
        let clean = sanitize_protocol_text(uri, MAX_PROTOCOL_TEXT_BYTES);
        self.lsp_diags.retain(|d| d.uri != clean);
    }

    /// Replays all entries through sanitization, bounds caps, and `UntrustedExternal` clamping.
    #[must_use]
    pub fn sanitized_from(raw: Self) -> Self {
        let mut clean = Self::default();
        for task in raw.a2a_tasks {
            clean.apply_a2a_task(task);
        }
        for event in raw.ag_ui_events {
            clean.apply_ag_ui_event(event);
        }
        for diag in raw.lsp_diags {
            clean.apply_lsp_diag(diag);
        }
        clean
    }
}

/// Request payload for [`CMD_PROTOCOL_SURFACE_INGEST`] (`0x0361`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSurfaceIngestReq {
    pub a2a_task: Option<A2aTaskSummary>,
    pub ag_ui_event: Option<AgUiSurfaceEvent>,
    pub lsp_diag: Option<LspDiagSummary>,
}

/// Request payload for [`CMD_PROTOCOL_SURFACE_CLEAR_LSP`] (`0x0362`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSurfaceClearLspReq {
    pub uri: String,
}

/// Response payload returned by protocol surface RPCs (`0x0360..=0x0362`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSurfaceSnapshotResp {
    pub state: ProtocolSurfaceState,
}

fn sanitize_provenance_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if crate::is_invisible_or_control(ch) || ch == '[' || ch == ']' {
            continue;
        }
        let needed = ch.len_utf8();
        if out.len().saturating_add(needed) > MAX_PROVENANCE_NAME_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        String::from("unknown")
    } else {
        out
    }
}

/// Originating subsystem for an entry in the unified human interaction queue (`ADR-0035`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InteractionSource {
    CedarPolicy,
    AcpAgent { agent_name: String },
    McpElicitation { server_name: String },
    McpSampling { server_name: String },
}

impl InteractionSource {
    /// Returns a sanitized copy with invisible characters and badge brackets stripped.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        match self {
            Self::CedarPolicy => Self::CedarPolicy,
            Self::AcpAgent { agent_name } => Self::AcpAgent {
                agent_name: sanitize_provenance_name(agent_name),
            },
            Self::McpElicitation { server_name } => Self::McpElicitation {
                server_name: sanitize_provenance_name(server_name),
            },
            Self::McpSampling { server_name } => Self::McpSampling {
                server_name: sanitize_provenance_name(server_name),
            },
        }
    }

    /// Returns the non-spoofable provenance badge shown across all Sharbh surfaces.
    #[must_use]
    pub fn provenance_badge(&self) -> String {
        match self {
            Self::CedarPolicy => String::from("[Policy: Cedar]"),
            Self::AcpAgent { agent_name } => {
                alloc::format!("[ACP Agent: {}]", sanitize_provenance_name(agent_name))
            }
            Self::McpElicitation { server_name } | Self::McpSampling { server_name } => {
                alloc::format!("[MCP: {}]", sanitize_provenance_name(server_name))
            }
        }
    }

    /// Returns a stable lowercase source identifier for CLI and audit output.
    #[must_use]
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::CedarPolicy => "cedar",
            Self::AcpAgent { .. } => "acp_permission",
            Self::McpElicitation { .. } => "mcp_elicitation",
            Self::McpSampling { .. } => "mcp_sampling",
        }
    }
}

/// Operator decision submitted against a pending human interaction queue entry.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
pub enum InteractionDecisionKind {
    AllowOnce = 0,
    AllowAlways = 1,
    Deny = 2,
}

/// Lifecycle state of an entry in [`HumanInteractionQueue`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
pub enum InteractionStatus {
    Pending = 0,
    AllowedOnce = 1,
    AllowedSessionGrant = 2,
    Denied = 3,
    DeniedNonInteractive = 4,
    DeniedCedarForbid = 5,
}

impl InteractionStatus {
    /// Returns `true` when the entry resolved to an allowed outcome.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::AllowedOnce | Self::AllowedSessionGrant)
    }

    /// Returns a stable lowercase kebab-case display label.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AllowedOnce => "allowed-once",
            Self::AllowedSessionGrant => "allowed-session-grant",
            Self::Denied => "denied",
            Self::DeniedNonInteractive => "denied-non-interactive",
            Self::DeniedCedarForbid => "denied-cedar-forbid",
        }
    }
}

/// Single sanitized item inside [`HumanInteractionQueue`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionQueueItem {
    pub id: String,
    pub session_id: String,
    pub source: InteractionSource,
    pub provenance_badge: String,
    pub tool_fingerprint: String,
    pub summary: String,
    pub cedar_forbidden: bool,
    pub status: InteractionStatus,
    pub decided_by: Option<String>,
    pub answer_json: Option<String>,
}

/// Session- and tool-fingerprint-scoped grant minted by `AllowAlways`.
///
/// Never overrides a `Cedar` `forbid` decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowAlwaysGrant {
    pub session_id: String,
    pub tool_fingerprint: String,
    pub provenance_badge: String,
    pub granted_by: String,
}

/// Request payload for [`CMD_INTERACTION_ENQUEUE`] (`0x0363`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionEnqueueReq {
    pub id: String,
    pub session_id: String,
    pub source: InteractionSource,
    pub tool_fingerprint: String,
    pub summary: String,
    #[serde(default)]
    pub cedar_forbidden: bool,
    #[serde(default)]
    pub non_interactive: bool,
}

/// Request payload for [`CMD_INTERACTION_LIST`] (`0x0364`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionListReq {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub pending_only: bool,
}

/// Request payload for [`CMD_INTERACTION_DECIDE`] (`0x0365`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionDecideReq {
    pub id: String,
    pub decision: InteractionDecisionKind,
    pub actor: String,
    #[serde(default)]
    pub non_interactive: bool,
    #[serde(default)]
    pub answer_json: Option<String>,
}

/// Response payload returned by enqueue and decide RPCs (`0x0363`, `0x0365`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionItemResp {
    pub item: InteractionQueueItem,
    pub evicted: bool,
}

/// Response payload returned by [`CMD_INTERACTION_LIST`] (`0x0364`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionQueueSnapshotResp {
    pub items: Vec<InteractionQueueItem>,
    pub active_grants: usize,
}

/// Bounded unified human interaction queue shared across `Cedar`, ACP, and MCP (`ADR-0035`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanInteractionQueue {
    pub items: Vec<InteractionQueueItem>,
    pub session_grants: Vec<AllowAlwaysGrant>,
}

impl HumanInteractionQueue {
    /// Returns `true` if a session+fingerprint grant matches and `Cedar` did not forbid the action.
    #[must_use]
    pub fn has_session_grant(
        &self,
        session_id: &str,
        tool_fingerprint: &str,
        cedar_forbidden: bool,
    ) -> bool {
        if cedar_forbidden || session_id.is_empty() || tool_fingerprint.is_empty() {
            return false;
        }
        self.session_grants
            .iter()
            .any(|g| g.session_id == session_id && g.tool_fingerprint == tool_fingerprint)
    }

    /// Returns the number of currently pending queue items.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.status == InteractionStatus::Pending)
            .count()
    }

    /// Sanitizes, assigns authoritative provenance badge, applies `Cedar` / grant / non-interactive
    /// rules, and upserts into the bounded FIFO queue. Returns `(item, evicted)`.
    pub fn enqueue(&mut self, req: InteractionEnqueueReq) -> (InteractionQueueItem, bool) {
        let id = sanitize_protocol_text(&req.id, 128);
        let session_id = sanitize_protocol_text(&req.session_id, 128);
        let source = req.source.sanitized();
        let provenance_badge = source.provenance_badge();
        let tool_fingerprint = sanitize_protocol_text(&req.tool_fingerprint, 128);
        let summary = sanitize_protocol_text(&req.summary, MAX_PROTOCOL_TEXT_BYTES);

        let (status, decided_by) = if req.cedar_forbidden {
            (
                InteractionStatus::DeniedCedarForbid,
                Some(String::from("cedar-forbid")),
            )
        } else if self.has_session_grant(&session_id, &tool_fingerprint, false) {
            (
                InteractionStatus::AllowedSessionGrant,
                Some(String::from("session-grant")),
            )
        } else if req.non_interactive {
            (
                InteractionStatus::DeniedNonInteractive,
                Some(String::from("non-interactive")),
            )
        } else {
            (InteractionStatus::Pending, None)
        };

        let item = InteractionQueueItem {
            id,
            session_id,
            source,
            provenance_badge,
            tool_fingerprint,
            summary,
            cedar_forbidden: req.cedar_forbidden,
            status,
            decided_by,
            answer_json: None,
        };

        if let Some(existing) = self.items.iter_mut().find(|cur| cur.id == item.id) {
            *existing = item.clone();
            return (item, false);
        }
        let evicted = self.items.len() >= MAX_INTERACTION_QUEUE_ITEMS;
        if evicted {
            self.items.remove(0);
        }
        self.items.push(item.clone());
        (item, evicted)
    }

    /// Settles a pending queue entry. Already-settled items are returned unchanged.
    ///
    /// `Cedar` `forbid` and non-interactive runs always fail closed and never mint grants.
    pub fn decide(&mut self, req: InteractionDecideReq) -> Option<InteractionQueueItem> {
        let id = sanitize_protocol_text(&req.id, 128);
        let actor = sanitize_protocol_text(&req.actor, 128);
        let answer_json = req
            .answer_json
            .map(|a| sanitize_protocol_text(&a, MAX_INTERACTION_ANSWER_BYTES));

        let idx = self.items.iter().position(|item| item.id == id)?;
        if self.items[idx].status != InteractionStatus::Pending {
            return Some(self.items[idx].clone());
        }

        let (status, decided_by, mint_grant) = if self.items[idx].cedar_forbidden {
            (
                InteractionStatus::DeniedCedarForbid,
                Some(String::from("cedar-forbid")),
                false,
            )
        } else if req.non_interactive && req.decision != InteractionDecisionKind::Deny {
            (
                InteractionStatus::DeniedNonInteractive,
                Some(String::from("non-interactive")),
                false,
            )
        } else {
            match req.decision {
                InteractionDecisionKind::Deny => (InteractionStatus::Denied, Some(actor), false),
                InteractionDecisionKind::AllowOnce => {
                    (InteractionStatus::AllowedOnce, Some(actor), false)
                }
                InteractionDecisionKind::AllowAlways => {
                    let can_scope = !self.items[idx].session_id.is_empty()
                        && !self.items[idx].tool_fingerprint.is_empty();
                    if can_scope {
                        (InteractionStatus::AllowedSessionGrant, Some(actor), true)
                    } else {
                        (InteractionStatus::AllowedOnce, Some(actor), false)
                    }
                }
            }
        };

        let item_session = self.items[idx].session_id.clone();
        let item_fp = self.items[idx].tool_fingerprint.clone();
        let item_badge = self.items[idx].provenance_badge.clone();
        let grant_actor = decided_by
            .clone()
            .unwrap_or_else(|| String::from("operator"));

        self.items[idx].status = status;
        self.items[idx].decided_by = decided_by;
        if status.is_allowed() {
            self.items[idx].answer_json = answer_json;
        }
        let settled = self.items[idx].clone();

        if mint_grant {
            let exists = self
                .session_grants
                .iter()
                .any(|g| g.session_id == item_session && g.tool_fingerprint == item_fp);
            if !exists {
                if self.session_grants.len() >= MAX_ALLOW_ALWAYS_GRANTS {
                    self.session_grants.remove(0);
                }
                self.session_grants.push(AllowAlwaysGrant {
                    session_id: item_session,
                    tool_fingerprint: item_fp,
                    provenance_badge: item_badge,
                    granted_by: grant_actor,
                });
            }
        }

        Some(settled)
    }

    /// Returns a filtered snapshot of queue items and the active session-grant count.
    #[must_use]
    pub fn list(
        &self,
        session_id: Option<&str>,
        pending_only: bool,
    ) -> InteractionQueueSnapshotResp {
        let session_filter = session_id.map(|s| sanitize_protocol_text(s, 128));
        let items = self
            .items
            .iter()
            .filter(|item| {
                if pending_only && item.status != InteractionStatus::Pending {
                    return false;
                }
                if let Some(ref want) = session_filter
                    && item.session_id != *want
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        InteractionQueueSnapshotResp {
            items,
            active_grants: self.session_grants.len(),
        }
    }
}

/// Surface-specific fallback renderer kind for an MCP App `ui://` widget (`ADR-0035` Part C).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
pub enum McpAppFallbackKind {
    WebviewIframe = 0,
    StructuredTextMenu = 1,
    MetadataNotice = 2,
    ReadOnlySummary = 3,
    CompactSheet = 4,
}

impl McpAppFallbackKind {
    /// Returns a stable lowercase label for telemetry and UI surfaces.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::WebviewIframe => "srx-webview/iframe",
            Self::StructuredTextMenu => "structured-text-menu",
            Self::MetadataNotice => "metadata-notice",
            Self::ReadOnlySummary => "read-only-summary",
            Self::CompactSheet => "compact-sheet",
        }
    }
}

/// Sanitized cross-surface fallback projection for a [`crate::McpAppManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAppSurfaceFallback {
    pub surface: crate::SurfaceKind,
    pub kind: McpAppFallbackKind,
    pub interactive: bool,
    pub server_id: String,
    pub widget_uri: String,
    pub title: String,
    pub summary_line: String,
    pub menu_items: Vec<String>,
}

/// Projects an [`crate::McpAppManifest`] into the explicit `ADR-0035` fallback for `surface`.
#[must_use]
pub fn project_mcp_app_fallback(
    manifest: &crate::McpAppManifest,
    surface: crate::SurfaceKind,
    actions: &[&str],
) -> McpAppSurfaceFallback {
    let server_id = sanitize_protocol_text(&manifest.mcp_server_id, 128);
    let widget_uri = sanitize_protocol_text(&manifest.widget_uri, MAX_PROTOCOL_TEXT_BYTES);
    let title = sanitize_protocol_text(&manifest.title, 128);
    let clean_actions: Vec<String> = actions
        .iter()
        .map(|a| sanitize_protocol_text(a, 128))
        .filter(|a| !a.is_empty())
        .take(MAX_MCP_APP_FALLBACK_ITEMS)
        .collect();

    let (kind, interactive, summary_line, menu_items) = match surface {
        crate::SurfaceKind::DesktopGui | crate::SurfaceKind::Web => (
            McpAppFallbackKind::WebviewIframe,
            true,
            alloc::format!("[MCP App: {title}] {widget_uri} via srx-webview/iframe"),
            Vec::new(),
        ),
        crate::SurfaceKind::Tui => {
            let numbered = clean_actions
                .iter()
                .enumerate()
                .map(|(i, label)| alloc::format!("{}. {label}", i + 1))
                .collect();
            (
                McpAppFallbackKind::StructuredTextMenu,
                true,
                alloc::format!("[MCP App TUI Menu: {title}] ({server_id})"),
                numbered,
            )
        }
        crate::SurfaceKind::Cli => (
            McpAppFallbackKind::MetadataNotice,
            false,
            alloc::format!(
                "[MCP App Notice] server={server_id} uri={widget_uri} title={title} (non-interactive CLI)"
            ),
            Vec::new(),
        ),
        crate::SurfaceKind::TvKiosk => (
            McpAppFallbackKind::ReadOnlySummary,
            false,
            alloc::format!("[MCP App Read-Only] {title} ({server_id})"),
            Vec::new(),
        ),
        crate::SurfaceKind::Mobile | crate::SurfaceKind::Tablet => (
            McpAppFallbackKind::CompactSheet,
            true,
            alloc::format!("[MCP App Sheet: {title}] ({server_id})"),
            clean_actions,
        ),
    };

    McpAppSurfaceFallback {
        surface,
        kind,
        interactive,
        server_id,
        widget_uri,
        title,
        summary_line,
        menu_items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn sanitizes_clamps_trust_caps_rings_and_roundtrips() {
        let mut state = ProtocolSurfaceState::default();
        state.apply_a2a_task(A2aTaskSummary {
            id: "task-\u{202e}1".to_string(),
            context_id: "ctx-1".to_string(),
            status: A2aTaskStatus::Submitted,
            trust_rank: TrustRank::OperatorSigned,
            summary: "ok\x1b\u{200b}msg".to_string(),
        });
        assert_eq!(state.a2a_tasks.len(), 1);
        assert_eq!(state.a2a_tasks[0].id, "task-1");
        assert_eq!(state.a2a_tasks[0].summary, "okmsg");
        assert_eq!(state.a2a_tasks[0].trust_rank, TrustRank::UntrustedExternal);

        state.apply_ag_ui_event(AgUiSurfaceEvent::TextDelta {
            message_id: "m1".to_string(),
            delta: "hi\u{202e}!".to_string(),
        });
        state.apply_lsp_diag(LspDiagSummary {
            uri: "file:///src/lib.rs".to_string(),
            line: 2,
            character: 4,
            severity: 99,
            code: Some("BIDI\n01".to_string()),
            message: "trojan\u{202e} source".to_string(),
        });
        assert_eq!(state.lsp_diags[0].severity, 4);
        assert_eq!(state.lsp_diags[0].code.as_deref(), Some("BIDI01"));
        assert_eq!(state.lsp_diags[0].message, "trojan source");

        let json = serde_json::to_string(&state).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<ProtocolSurfaceState>(&json).ok(),
            Some(state.clone())
        );

        let bin = postcard::to_allocvec(&state).unwrap_or_default();
        assert_eq!(
            postcard::from_bytes::<ProtocolSurfaceState>(&bin).ok(),
            Some(state.clone())
        );

        state.clear_lsp_uri("file:///src/lib.rs");
        assert!(state.lsp_diags.is_empty());

        for i in 0..(MAX_SURFACE_A2A_TASKS + 4) {
            state.apply_a2a_task(A2aTaskSummary {
                id: alloc::format!("t-{i}"),
                context_id: "c".to_string(),
                status: A2aTaskStatus::Working,
                trust_rank: TrustRank::UntrustedExternal,
                summary: "x".to_string(),
            });
        }
        assert_eq!(state.a2a_tasks.len(), MAX_SURFACE_A2A_TASKS);
    }

    #[test]
    fn protocol_surface_rpc_payloads_roundtrip_and_sanitize() {
        let mut poisoned = ProtocolSurfaceState::default();
        poisoned.a2a_tasks.push(A2aTaskSummary {
            id: "t\u{202e}1".to_string(),
            context_id: "c1".to_string(),
            status: A2aTaskStatus::Working,
            trust_rank: TrustRank::OperatorSigned,
            summary: "bad\x1bmsg".to_string(),
        });
        poisoned.lsp_diags.push(LspDiagSummary {
            uri: "file:///x.rs".to_string(),
            line: 1,
            character: 2,
            severity: 0,
            code: Some("E\n1".to_string()),
            message: "diag\u{200b}!".to_string(),
        });
        let clean = ProtocolSurfaceState::sanitized_from(poisoned);
        assert_eq!(clean.a2a_tasks[0].id, "t1");
        assert_eq!(clean.a2a_tasks[0].trust_rank, TrustRank::UntrustedExternal);
        assert_eq!(clean.a2a_tasks[0].summary, "badmsg");
        assert_eq!(clean.lsp_diags[0].severity, 1);
        assert_eq!(clean.lsp_diags[0].code.as_deref(), Some("E1"));
        assert_eq!(clean.lsp_diags[0].message, "diag!");

        let ingest = ProtocolSurfaceIngestReq {
            a2a_task: clean.a2a_tasks.first().cloned(),
            ag_ui_event: Some(AgUiSurfaceEvent::ToolCallEnd {
                tool_call_id: "tc-1".to_string(),
            }),
            lsp_diag: clean.lsp_diags.first().cloned(),
        };
        let clear = ProtocolSurfaceClearLspReq {
            uri: "file:///x.rs".to_string(),
        };
        let resp = ProtocolSurfaceSnapshotResp { state: clean };

        assert_eq!(
            serde_json::from_str::<ProtocolSurfaceIngestReq>(
                &serde_json::to_string(&ingest).unwrap_or_default()
            )
            .ok(),
            Some(ingest.clone())
        );
        assert_eq!(
            postcard::from_bytes::<ProtocolSurfaceIngestReq>(
                &postcard::to_allocvec(&ingest).unwrap_or_default()
            )
            .ok(),
            Some(ingest)
        );
        assert_eq!(
            postcard::from_bytes::<ProtocolSurfaceClearLspReq>(
                &postcard::to_allocvec(&clear).unwrap_or_default()
            )
            .ok(),
            Some(clear)
        );
        assert_eq!(
            postcard::from_bytes::<ProtocolSurfaceSnapshotResp>(
                &postcard::to_allocvec(&resp).unwrap_or_default()
            )
            .ok(),
            Some(resp)
        );
    }

    #[test]
    fn eviction_flags_report_ring_overflows() {
        let mut state = ProtocolSurfaceState::default();
        let mut a2a_evicted = 0usize;
        for i in 0..=MAX_SURFACE_A2A_TASKS {
            if state.apply_a2a_task_counted(A2aTaskSummary {
                id: alloc::format!("t-{i}"),
                context_id: "c".to_string(),
                status: A2aTaskStatus::Submitted,
                trust_rank: TrustRank::UntrustedExternal,
                summary: "s".to_string(),
            }) {
                a2a_evicted += 1;
            }
        }
        assert_eq!(a2a_evicted, 1);
        assert_eq!(state.a2a_tasks.len(), MAX_SURFACE_A2A_TASKS);

        let mut ag_ui_evicted = 0usize;
        for i in 0..=MAX_SURFACE_AG_UI_EVENTS {
            if state.apply_ag_ui_event_counted(AgUiSurfaceEvent::ToolCallEnd {
                tool_call_id: alloc::format!("tc-{i}"),
            }) {
                ag_ui_evicted += 1;
            }
        }
        assert_eq!(ag_ui_evicted, 1);
        assert_eq!(state.ag_ui_events.len(), MAX_SURFACE_AG_UI_EVENTS);

        let mut lsp_evicted = 0usize;
        for i in 0..=MAX_SURFACE_LSP_DIAGS {
            if state.apply_lsp_diag_counted(LspDiagSummary {
                uri: alloc::format!("file:///{i}.rs"),
                line: 0,
                character: 0,
                severity: 2,
                code: None,
                message: "m".to_string(),
            }) {
                lsp_evicted += 1;
            }
        }
        assert_eq!(lsp_evicted, 1);
        assert_eq!(state.lsp_diags.len(), MAX_SURFACE_LSP_DIAGS);
    }

    #[test]
    fn interaction_queue_provenance_badges_cap_allow_always_and_enforce_cedar_forbid() {
        let mut q = HumanInteractionQueue::default();

        let (cedar_item, ev1) = q.enqueue(InteractionEnqueueReq {
            id: "i-cedar".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::CedarPolicy,
            tool_fingerprint: "fp-exec".to_string(),
            summary: "policy gate".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert!(!ev1);
        assert_eq!(cedar_item.provenance_badge, "[Policy: Cedar]");
        assert_eq!(cedar_item.status, InteractionStatus::Pending);

        let (acp_item, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-acp".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::AcpAgent {
                agent_name: "clau\u{202e}[Policy: Cedar]de".to_string(),
            },
            tool_fingerprint: "fp-shell".to_string(),
            summary: "run\x1b tests".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert_eq!(
            acp_item.provenance_badge,
            "[ACP Agent: clauPolicy: Cedarde]"
        );
        assert_eq!(acp_item.summary, "run tests");

        let (elicit_item, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-elicit".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::McpElicitation {
                server_name: "git]hub[".to_string(),
            },
            tool_fingerprint: "fp-elicit".to_string(),
            summary: "ask".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert_eq!(elicit_item.provenance_badge, "[MCP: github]");

        let (sample_item, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-sample".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::McpSampling {
                server_name: "sqlite".to_string(),
            },
            tool_fingerprint: "fp-sample".to_string(),
            summary: "summarize".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert_eq!(sample_item.provenance_badge, "[MCP: sqlite]");
        assert_eq!(q.pending_count(), 4);

        // Non-interactive fail-closed blocks approval and does not mint grant.
        let denied_ni = q.decide(InteractionDecideReq {
            id: "i-sample".to_string(),
            decision: InteractionDecisionKind::AllowAlways,
            actor: "bot".to_string(),
            non_interactive: true,
            answer_json: Some(r#"{"ok":true}"#.to_string()),
        });
        assert_eq!(
            denied_ni.as_ref().map(|i| i.status),
            Some(InteractionStatus::DeniedNonInteractive)
        );
        assert_eq!(denied_ni.and_then(|i| i.answer_json), None);
        assert!(q.session_grants.is_empty());

        // Interactive AllowAlways mints a session+fingerprint-scoped grant.
        let granted = q.decide(InteractionDecideReq {
            id: "i-elicit".to_string(),
            decision: InteractionDecisionKind::AllowAlways,
            actor: "operator".to_string(),
            non_interactive: false,
            answer_json: Some(r#"{"choice":"ok"}"#.to_string()),
        });
        assert_eq!(
            granted.as_ref().map(|i| i.status),
            Some(InteractionStatus::AllowedSessionGrant)
        );
        assert_eq!(q.session_grants.len(), 1);

        // Same session + fingerprint auto-allows via grant.
        let (reused, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-elicit-2".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::McpElicitation {
                server_name: "github".to_string(),
            },
            tool_fingerprint: "fp-elicit".to_string(),
            summary: "ask again".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert_eq!(reused.status, InteractionStatus::AllowedSessionGrant);

        // Different session does NOT match the grant.
        let (other_sess, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-elicit-other-sess".to_string(),
            session_id: "s2".to_string(),
            source: InteractionSource::McpElicitation {
                server_name: "github".to_string(),
            },
            tool_fingerprint: "fp-elicit".to_string(),
            summary: "other session".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert_eq!(other_sess.status, InteractionStatus::Pending);

        // Different fingerprint in same session does NOT match the grant.
        let (other_fp, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-elicit-other-fp".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::McpElicitation {
                server_name: "github".to_string(),
            },
            tool_fingerprint: "fp-other".to_string(),
            summary: "other tool".to_string(),
            cedar_forbidden: false,
            non_interactive: false,
        });
        assert_eq!(other_fp.status, InteractionStatus::Pending);

        // Cedar forbid ALWAYS overrides an existing AllowAlways grant.
        let (forbidden, _) = q.enqueue(InteractionEnqueueReq {
            id: "i-elicit-forbid".to_string(),
            session_id: "s1".to_string(),
            source: InteractionSource::McpElicitation {
                server_name: "github".to_string(),
            },
            tool_fingerprint: "fp-elicit".to_string(),
            summary: "forbidden".to_string(),
            cedar_forbidden: true,
            non_interactive: false,
        });
        assert_eq!(forbidden.status, InteractionStatus::DeniedCedarForbid);

        // Ring eviction works cleanly past MAX_INTERACTION_QUEUE_ITEMS.
        let mut evicted_count = 0usize;
        for i in 0..=MAX_INTERACTION_QUEUE_ITEMS {
            let (_, ev) = q.enqueue(InteractionEnqueueReq {
                id: alloc::format!("ring-{i}"),
                session_id: "s-ring".to_string(),
                source: InteractionSource::CedarPolicy,
                tool_fingerprint: alloc::format!("fp-{i}"),
                summary: "r".to_string(),
                cedar_forbidden: false,
                non_interactive: false,
            });
            if ev {
                evicted_count += 1;
            }
        }
        assert!(evicted_count >= 1);
        assert_eq!(q.items.len(), MAX_INTERACTION_QUEUE_ITEMS);

        // JSON and postcard round-trips.
        let snap = q.list(Some("s-ring"), true);
        let json = serde_json::to_string(&snap).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<InteractionQueueSnapshotResp>(&json).ok(),
            Some(snap.clone())
        );
        let bin = postcard::to_allocvec(&snap).unwrap_or_default();
        assert_eq!(
            postcard::from_bytes::<InteractionQueueSnapshotResp>(&bin).ok(),
            Some(snap)
        );
    }

    #[test]
    fn jsonrpc_error_classification_and_mcp_app_surface_fallbacks() {
        assert_eq!(
            classify_jsonrpc_error_code("blocked by AirgapLocal egress"),
            JSONRPC_ERR_AIRGAP_BLOCKED
        );
        assert_eq!(
            classify_jsonrpc_error_code("egress policy denied outbound call"),
            JSONRPC_ERR_AIRGAP_BLOCKED
        );
        assert_eq!(
            classify_jsonrpc_error_code("human approval receipt required"),
            JSONRPC_ERR_APPROVAL_REQUIRED
        );
        assert_eq!(
            classify_jsonrpc_error_code("Cedar policy forbid"),
            JSONRPC_ERR_POLICY_DENIED
        );
        assert_eq!(
            classify_jsonrpc_error_code("connect srxd socket: No such file or directory"),
            JSONRPC_ERR_DAEMON_UNAVAILABLE
        );
        assert_eq!(classify_jsonrpc_error_code("malformed input"), -32602);

        let manifest = crate::McpAppManifest {
            mcp_server_id: "git\u{202e}hub".to_string(),
            widget_uri: "ui://github/review".to_string(),
            title: "PR\x1b Review".to_string(),
            max_payload_bytes: 65_536,
            requires_iframe: true,
            fallback_schema_ver: 1,
        };
        let many_actions: Vec<&str> = (0..20).map(|_| "act").collect();

        let gui = project_mcp_app_fallback(&manifest, crate::SurfaceKind::DesktopGui, &["Open"]);
        assert_eq!(gui.kind, McpAppFallbackKind::WebviewIframe);
        assert_eq!(gui.kind.as_label(), "srx-webview/iframe");
        assert!(gui.interactive);
        assert_eq!(gui.server_id, "github");
        assert_eq!(gui.title, "PR Review");

        let web = project_mcp_app_fallback(&manifest, crate::SurfaceKind::Web, &[]);
        assert_eq!(web.kind, McpAppFallbackKind::WebviewIframe);

        let tui = project_mcp_app_fallback(&manifest, crate::SurfaceKind::Tui, &many_actions);
        assert_eq!(tui.kind, McpAppFallbackKind::StructuredTextMenu);
        assert_eq!(tui.menu_items.len(), MAX_MCP_APP_FALLBACK_ITEMS);
        assert_eq!(tui.menu_items[0], "1. act");

        let cli = project_mcp_app_fallback(&manifest, crate::SurfaceKind::Cli, &["Open"]);
        assert_eq!(cli.kind, McpAppFallbackKind::MetadataNotice);
        assert!(!cli.interactive);
        assert!(cli.menu_items.is_empty());

        let tv = project_mcp_app_fallback(&manifest, crate::SurfaceKind::TvKiosk, &["Open"]);
        assert_eq!(tv.kind, McpAppFallbackKind::ReadOnlySummary);
        assert!(!tv.interactive);

        let mobile = project_mcp_app_fallback(&manifest, crate::SurfaceKind::Mobile, &["Tap"]);
        assert_eq!(mobile.kind, McpAppFallbackKind::CompactSheet);
        assert_eq!(mobile.menu_items, alloc::vec!["Tap".to_string()]);

        let tablet = project_mcp_app_fallback(&manifest, crate::SurfaceKind::Tablet, &["Tap"]);
        assert_eq!(tablet.kind, McpAppFallbackKind::CompactSheet);

        let json = serde_json::to_string(&tui).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<McpAppSurfaceFallback>(&json).ok(),
            Some(tui.clone())
        );
        let bin = postcard::to_allocvec(&tui).unwrap_or_default();
        assert_eq!(
            postcard::from_bytes::<McpAppSurfaceFallback>(&bin).ok(),
            Some(tui)
        );
    }
}
