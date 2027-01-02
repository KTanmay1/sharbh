#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure in-memory control-plane contracts, RFC 8785 JCS, config resolver, and `PlanEngine`.

mod audit;
mod breaker;
mod broker;
pub mod collab;
mod config;
mod dag;
pub mod design;
mod discovery;
mod experiment;
mod grants;
mod jcs;
mod lease;
pub mod mcp_wire;
mod mdm;
mod plan;
pub mod plugin;
pub mod replay_outbox;
mod report;
pub mod shader_interop;
mod shader_path;
mod swarm;
mod sync_queue;
mod t3_import;
mod tasks;
mod usage_rollup;

pub(crate) use srx_proto::{is_bidi_override, is_invisible_format};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

// Canonical shared contracts re-exported from srx-proto and srx-policy.
pub use srx_policy::{
    LinearSecretMatcher, MAX_JSON_DEPTH, PolicyEngine, PolicyVerdict, ReportPolicyError,
    SecretMatcher, parse_json_no_duplicate_keys,
};
pub use srx_proto::{
    ApprovalReceipt, AutonomyMode, ByteOffset, ChangeId, CharOffset, ConfigLayer, ConflictPolicy,
    ContentDigest, DonorProfile, EgressTier, IdempotencyKey, IncidentAlert, LeaseOrigin,
    MeshPrivateScope, OfflineMutationKind, Oid, ProximityPosture, RepoHashAlgo, ReportDraft,
    ReportKind, ReportReceipt, ReportSymptomKind, ReportValidationResult, SandboxTier, SessionId,
    SessionTierOverride, Sha256Digest, Sha384Digest, SpanId, SurfaceKind, TraceContext, TraceId,
    TrustRank, Utf16UnitOffset,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaskId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CampaignId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LeaseId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkerId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckpointId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutboxSeq(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Generation(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MicroUsd(pub u64);

pub use audit::*;
pub use breaker::*;
pub use broker::*;
pub use config::*;
pub use dag::*;
pub use discovery::*;
pub use experiment::*;
pub use grants::*;
pub use jcs::{MAX_JCS_DEPTH, canonicalize_json_str, to_jcs};
pub use lease::*;
pub use mcp_wire::{
    JSONRPC_ERR_REVERSE_RPC_DENIED, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    MAX_JSON_NESTING_DEPTH, MAX_JSONRPC_FRAME_BYTES, MCP_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_LATEST, McpControlMethod, McpMethod, McpReverseRpcPolicy,
    McpServerReverseMethod, McpServerSpec, McpToolEntry, McpWorkerCallReq, McpWorkerCallResp,
    McpWorkerProbeReq, McpWorkerProbeResp, REDACTED_ENCODED_SECRET, ToolStub, estimate_tokens,
    evaluate_server_reverse_rpc, is_blocked_mcp_env_key, negotiate_mcp_protocol_version,
};
pub use mdm::*;
pub use plan::*;
pub use plugin::*;
pub use report::*;
pub use shader_path::*;
pub use swarm::*;
pub use sync_queue::*;
pub use t3_import::*;
pub use tasks::*;
pub use usage_rollup::*;
