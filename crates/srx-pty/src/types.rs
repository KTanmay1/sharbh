//! Normative `srx-pty` types, constants, and `CMD_*` opcodes aligned with `specs/pty.md`.

#[cfg(feature = "mux")]
use serde::{Deserialize, Serialize};
pub use shankh::types::*;
#[cfg(feature = "mux")]
pub use srx_proto::{
    ByteOffset, ChildExitStatus, ContentDigest, IdempotencyKey, PackedCell, PackedViewportFrameV1,
    ProtoVersion, SeqId, SessionId, SessionManifest, Sha384Digest, SocketOwnershipProbe,
    VtBackendKind, WorkspaceGroupId,
};
#[cfg(feature = "mux")]
use thiserror::Error;

/// Normative `srx-pty` RPC command kinds (`RpcEnvelope::kind`).
#[cfg(feature = "mux")]
pub const CMD_HELLO: u16 = 0x0001;
#[cfg(feature = "mux")]
pub const CMD_LIST_MANIFESTS: u16 = 0x0002;
#[cfg(feature = "mux")]
pub const CMD_ATTACH: u16 = 0x0003;
#[cfg(feature = "mux")]
pub const CMD_FENCED_WRITE: u16 = 0x0004;
#[cfg(feature = "mux")]
pub const CMD_PREPARE_HANDOVER: u16 = 0x0005;
#[cfg(feature = "mux")]
pub const CMD_COMMIT_HANDOVER: u16 = 0x0006;
#[cfg(feature = "mux")]
pub const CMD_ABORT_HANDOVER: u16 = 0x0007;
#[cfg(feature = "mux")]
pub const CMD_RESIZE: u16 = 0x0008;
#[cfg(feature = "mux")]
pub const CMD_KILL_GROUP: u16 = 0x0009;
#[cfg(feature = "mux")]
pub const CMD_OPEN_VIEWPORT_SHM: u16 = 0x000A;
#[cfg(feature = "mux")]
pub const CMD_REBIND_VIEWPORT_SHM: u16 = 0x000B;
#[cfg(feature = "mux")]
pub const CMD_ADOPT_HANDOVER: u16 = 0x000C;

/// Owned screen snapshot safe to send across threads and `AccessKit` buffers.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VtSnapshot {
    pub seq_id: SeqId,
    pub size: GridSize,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub alt_screen: bool,
    pub visible_lines: Vec<String>,
    pub truncated_before: Option<ByteOffset>,
}

/// Result of feeding one bounded slice of PTY bytes into a VT engine.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseOutcome {
    pub bytes_consumed: usize,
    pub dirty_rows: Vec<u16>,
    pub sync_frame_active: bool,
    pub osc_events: Vec<OscEvent>,
    pub title_update: Option<String>,
    pub truncated_osc_count: u64,
}

/// Semantic prompt and command boundary markers (`OSC 133` / `OSC 633`).
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mark", rename_all = "snake_case", deny_unknown_fields)]
pub enum Osc133Mark {
    PromptStart,
    CommandStart,
    CommandExecuted,
    CommandFinished { exit_code: Option<i32> },
}

/// Agent lifecycle state emitted via `OSC 7501` or hook receiver.
#[cfg(feature = "mux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Idle,
    Running,
    WaitingApproval,
    WaitingInput,
    Blocked,
    Completed,
    Failed,
}

/// Parsed, length-capped OSC event emitted by the VT actor.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OscEvent {
    Prompt133 {
        seq_id: SeqId,
        mark: Osc133Mark,
        command_offset: ByteOffset,
    },
    Status7501 {
        seq_id: SeqId,
        state: AgentState,
        detail: Option<String>,
    },
    Resume7577 {
        seq_id: SeqId,
        token_verified: bool,
        resume_id: String,
    },
    WorkingDir7 {
        seq_id: SeqId,
        path: String,
    },
    Notification99 {
        seq_id: SeqId,
        title: String,
        body: String,
    },
}

/// Live shim binary upgrade payload sent during `prepareHandover`.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoverFrame {
    pub session_id: SessionId,
    pub proto_version: ProtoVersion,
    pub last_seq_id: SeqId,
    pub grid_size: GridSize,
    pub vt_state_len: u32,
    pub vt_state_sha256: [u8; 32],
    pub pending_output_tail: Vec<u8>,
}

/// Foreground-pgid fenced write request (`CMD_FENCED_WRITE`).
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FencedWriteRequest {
    pub session_id: SessionId,
    pub expected_fg_pgid: u32,
    pub expected_seq_id: SeqId,
    pub idempotency_key: IdempotencyKey,
    pub payload: Vec<u8>,
}

/// Outcome of a `CMD_FENCED_WRITE` operation.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum FencedWriteOutcome {
    Written {
        bytes: usize,
    },
    FenceMismatch {
        actual_fg_pgid: u32,
        actual_seq_id: SeqId,
    },
    PasswordPromptActive,
    SessionClosed {
        exit_status: (u8, i32),
    },
    BackpressureLimit,
}

/// Platform-specific PTY creation and supervised child reaping trait.
#[cfg(feature = "mux")]
pub trait PtySupervisor: Send + Sync + 'static {
    fn probe_socket_ownership(&self, probe: &SocketOwnershipProbe) -> Result<(), PtyError>;
    fn terminate_group(
        &self,
        session_id: SessionId,
        grace_ms: u64,
    ) -> Result<ChildExitStatus, PtyError>;
    fn foreground_pgid(&self, session_id: SessionId) -> Result<u32, PtyError>;
}

/// Remote SSH context passed when splitting a pane or opening a tab.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSplitContext {
    pub remote_host: String,
    pub remote_port: u16,
    pub remote_cwd: String,
    pub ssh_domain_id: String,
}

/// Backing store for a read-only scrollback-to-editor handoff.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScrollbackBacking {
    SealedCas { digest: Sha384Digest },
    TempFd { mode_octal: u16 },
}

/// Read-only scrollback snapshot opened inside `srx-editor`.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrollbackEditorHandoff {
    pub session_id: SessionId,
    pub snapshot_seq_id: SeqId,
    pub start_offset: ByteOffset,
    pub end_offset: ByteOffset,
    pub content_digest: ContentDigest,
    pub backing: ScrollbackBacking,
    pub read_only: bool,
    pub pin_live_viewport: bool,
}

/// Source signal for interactive stdin prompt detection.
#[cfg(feature = "mux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinWaitSource {
    Osc7501WaitingInput,
    PtyWaitChannel,
}

/// Structured card payload for a stalled interactive stdin prompt.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdinWaitPrompt {
    pub session_id: SessionId,
    pub seq_id: SeqId,
    pub detected_ns: i64,
    pub source: StdinWaitSource,
    pub prompt_excerpt: String,
    pub suggested_choices: Vec<String>,
}

/// Summary row displayed by `srx ps`.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSummary {
    pub session_id: SessionId,
    pub pid: u32,
    pub state: AgentState,
    pub last_seq_id: SeqId,
    pub hibernated: bool,
}

/// Structured error codes returned across `srx-pty` IPC.
#[cfg(feature = "mux")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Error)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum PtyError {
    #[error("protocol major mismatch: daemon={daemon:?}, shim={shim:?}")]
    ProtocolMajorMismatch {
        daemon: ProtoVersion,
        shim: ProtoVersion,
    },
    #[error("protocol minor skew exceeds N-1 window: daemon={daemon:?}, shim={shim:?}")]
    ProtocolSkewRejected {
        daemon: ProtoVersion,
        shim: ProtoVersion,
    },
    #[error("reconnect secret authentication failed")]
    ReconnectAuthFailed,
    #[error("handover payload exceeds 4 MiB cap: {bytes} bytes")]
    HandoverTooLarge { bytes: usize },
    #[error("socket link probe failed: {reason}")]
    SocketLinkUnsupported { reason: String },
    #[error("VT backend error: {reason}")]
    VtFailure { reason: String },
    #[error("PTY session not found")]
    SessionNotFound,
    #[error("controller lease required for write or resize")]
    ObserverReadOnly,
}
