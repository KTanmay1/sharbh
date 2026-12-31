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
}
