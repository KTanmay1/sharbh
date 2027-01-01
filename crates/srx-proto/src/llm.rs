//! Shared `#![no_std]` local-first LLM inference DTOs, enums, and deterministic worker IDs.

use crate::{ContentDigest, EgressTier};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical LLM provider wire protocol shared across `srx-llm`, `srx-agent`, and `srxd` (`ADR-0035`).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum WireProtocol {
    /// Legacy Sharbh loopback JSON protocol (`/v1/complete`).
    #[default]
    SrxLoopback = 0,
    /// OpenAI Chat Completions JSON and SSE protocol (`/v1/chat/completions`).
    OpenAiChat = 1,
    /// OpenAI Responses API JSON and SSE protocol (`/v1/responses`).
    OpenAiResponses = 2,
    /// Anthropic Messages JSON and SSE protocol (`/v1/messages`).
    AnthropicMessages = 3,
    /// Google Gemini `streamGenerateContent` protocol.
    GoogleGemini = 4,
    /// AWS Bedrock Converse protocol.
    AwsBedrockConverse = 5,
}

impl WireProtocol {
    /// Returns the default HTTP request path for this protocol.
    pub const fn default_path(self) -> &'static str {
        match self {
            Self::SrxLoopback => "/v1/complete",
            Self::OpenAiChat => "/v1/chat/completions",
            Self::OpenAiResponses => "/v1/responses",
            Self::AnthropicMessages => "/v1/messages",
            Self::GoogleGemini => "/v1beta/models/generateContent",
            Self::AwsBedrockConverse => "/converse",
        }
    }

    /// Returns the canonical kebab-case slug for this protocol.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SrxLoopback => "srx-loopback",
            Self::OpenAiChat => "openai-chat",
            Self::OpenAiResponses => "openai-responses",
            Self::AnthropicMessages => "anthropic-messages",
            Self::GoogleGemini => "google-gemini",
            Self::AwsBedrockConverse => "aws-bedrock-converse",
        }
    }

    /// Parses a CLI or config protocol slug.
    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "srx" | "raw" | "srx-raw" | "loopback" | "srx-loopback" => Some(Self::SrxLoopback),
            "openai" | "openai-chat" | "openai_chat" | "chat" => Some(Self::OpenAiChat),
            "openai-responses" | "openai_responses" | "responses" | "opencode-zen-responses" => {
                Some(Self::OpenAiResponses)
            }
            "anthropic" | "anthropic-messages" | "anthropic_messages" | "messages" => {
                Some(Self::AnthropicMessages)
            }
            "google" | "gemini" | "google-gemini" | "google_gemini" => Some(Self::GoogleGemini),
            "bedrock" | "aws-bedrock" | "aws-bedrock-converse" | "converse" => {
                Some(Self::AwsBedrockConverse)
            }
            _ => None,
        }
    }
}

/// Domain-separation prefix for canonical deterministic LLM account IDs.
pub const ACCOUNT_ID_DOMAIN: &[u8] = b"srx.llm.account.v1\0";

/// Derives the canonical deterministic 16-byte `account_id` from `(provider, handle_label)`.
pub fn canonical_account_id(provider: &str, handle_label: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(ACCOUNT_ID_DOMAIN);
    hasher.update(provider.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(handle_label.trim().as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// Returns a non-PII 12-hex-character fingerprint safe for telemetry, relay, mobile, and logs.
pub fn account_fingerprint(account_id: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(12);
    for &b in &account_id[..6] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns `true` for the canonical invisible-format table (`ADR-0034`) plus variation
/// selectors `U+FE00..=U+FE0F`.
fn is_invisible_or_bidi(c: char) -> bool {
    crate::unicode::is_invisible_format(c) || matches!(c, '\u{FE00}'..='\u{FE0F}')
}

/// Scrubs a raw account label to prevent leaking emails or credentials over wire or telemetry.
pub fn scrub_handle_label(raw: &str, account_id: [u8; 16]) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_or_bidi(*c))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.contains('@') || looks_like_secret_label(trimmed) {
        return format!("acct-{}", account_fingerprint(account_id));
    }
    if trimmed.len() <= 64 {
        return trimmed.into();
    }
    let mut end = 64usize;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].into()
}

fn looks_like_secret_label(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("-----begin") {
        return true;
    }
    const SECRET_PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "rk_live_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "hf_",
        "npm_",
        "pypi-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "aiza",
        "akia",
        "bearer ",
    ];
    for token in lower
        .split(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '/' | ',' | ';' | '"' | '\''))
    {
        if SECRET_PREFIXES.iter().any(|p| token.starts_with(p)) {
            return true;
        }
        if token.starts_with("eyj") && token.contains('.') && token.len() >= 20 {
            return true;
        }
    }
    SECRET_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Deterministic `WorkerId` bytes for `srx-llm-local` (`0x0194_0000_0000_7000_8000_0000_0000_0001`).
pub const WORKER_ID_LLM_LOCAL_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0001u128.to_be_bytes();

/// Deterministic `WorkerId` bytes for `llama-server` (`0x0194_0000_0000_7000_8000_0000_0000_0002`).
pub const WORKER_ID_LLAMA_SERVER_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0002u128.to_be_bytes();

/// Deterministic `WorkerId` bytes for `srx-llm serve` (`0x0194_0000_0000_7000_8000_0000_0000_0003`).
pub const WORKER_ID_LLM_SERVE_BYTES: [u8; 16] =
    0x0194_0000_0000_7000_8000_0000_0000_0003u128.to_be_bytes();

/// Opaque credential pool account handle with redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct AccountHandle(pub String);

impl fmt::Debug for AccountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountHandle([REDACTED])")
    }
}

/// Ordered BLAKE3 prefix/blob digest with redacted `Debug`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct BlobDigest(pub ContentDigest);

impl PartialOrd for BlobDigest {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BlobDigest {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.0.cmp(&other.0.0)
    }
}

impl fmt::Debug for BlobDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobDigest([REDACTED])")
    }
}

/// Prompt-cache retention policy.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum CacheRetention {
    Default = 0,
    None = 1,
}

/// Reason a prompt prefix cache miss occurred.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum CacheMissReason {
    PrefixChanged = 0,
    CacheRetentionNone = 1,
    AccountRotated = 2,
    TtlExpired = 3,
    ProviderEvicted = 4,
    UpstreamHostChanged = 5,
}

/// Billing class assigned to one routed model candidate (`ADR-0014`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum BillingClass {
    LocalFree = 0,
    QuotaPack = 1,
    MeteredPayg = 2,
    ByokDirect = 3,
}

/// Honest Zero-Data-Retention (`ZDR`) assurance tier for a route (`ADR-0014`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ZdrAssurance {
    ContractualDpaPinned = 0,
    SelfReportedAggregator = 1,
    Unverified = 2,
}

/// Rolling rate-limit or subscription quota window classification (`ADR-0014`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum QuotaWindowKind {
    Burst = 0,
    Rolling5h = 1,
    Rolling7d = 2,
    Rolling30d = 3,
}

/// Task intent driving local-first model routing.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum ModelIntent {
    Quick = 0,
    Standard = 1,
    Deep = 2,
    Verify = 3,
    LocalPrivate = 4,
    EditPredict = 5,
}

/// Host memory pressure classification shared across `srx-kernel`, `srx-store`, and `srxd`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum PressureLevel {
    Nominal = 0,
    Elevated = 1,
    Critical = 2,
}

/// Lifecycle state of a `resource_grants` lease row.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
)]
#[repr(u8)]
pub enum LeaseState {
    Active = 0,
    Revoking = 1,
    Released = 2,
}

/// Configured local inference backend mode (`[llm] engine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmEngineMode {
    Interop,
    LocalInfer,
}

/// Configured local KV-cache quantization mode (`[llm] kv_quant`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LlmKvQuant {
    #[default]
    #[serde(rename = "f16")]
    F16,
    #[serde(rename = "q8_0")]
    Q8_0,
    #[serde(rename = "q4_0")]
    Q4_0,
}

impl LlmKvQuant {
    /// Canonical lowercase CLI and config token (`f16`, `q8_0`, or `q4_0`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F16 => "f16",
            Self::Q8_0 => "q8_0",
            Self::Q4_0 => "q4_0",
        }
    }
}

/// Configured routing profile for `ModelIntent::Standard` under `InternetRelay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardProfile {
    LocalOnly,
    Hybrid,
}

/// OS memory-pressure sample fed to `classify_pressure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPressureSample {
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub psi_some_avg10_bps: u16,
    pub cgroup_current_bytes: Option<u64>,
}

/// Wire DTO for `CMD_LEASE_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequestDto {
    pub holder_id: [u8; 16],
    pub task_id: Option<[u8; 16]>,
    pub priority: u8,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub ttl_ns: i64,
    pub parent_grant_id: Option<[u8; 16]>,
    pub enqueued_ns: i64,
    pub pid: Option<u32>,
    pub single_gpu_cap: bool,
}

/// Wire DTO for a granted resource lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrantDto {
    pub grant_id: [u8; 16],
    pub holder_id: [u8; 16],
    pub effective_priority: u8,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub parent_grant_id: Option<[u8; 16]>,
    pub expires_ns: i64,
    pub soft_unload_sent_ns: Option<i64>,
    pub granted_ns: i64,
    pub pid: Option<u32>,
    pub state: LeaseState,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Token usage and cost record carried on terminal `StreamChunk` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmUsage {
    pub input_tokens: u32,
    pub cached_input_tokens: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_creation_input_tokens: u32,
    pub output_tokens: u32,
    pub cache_miss_reason: Option<CacheMissReason>,
    pub estimated_usd_micros: u64,
}

/// Source of reported token usage for an inference stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSource {
    ProviderExact,
    EstimatedOnCancel,
}

/// Terminal reason reported when an inference stream completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    ToolUse,
    Length,
    Cancelled,
    Error,
}

/// Canonical incremental event emitted by `LlmTransport::stream_events()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamEvent {
    Delta(StreamChunk),
    Usage(LlmUsage, UsageSource),
    Done(FinishReason),
}

/// Severity level for `LlmDiagSink` messages emitted by local LLM workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LlmDiagLevel {
    Warn,
    Error,
}

/// Zero-dependency diagnostic sink avoiding `srx-telemetry` coupling in `srx-llm`.
pub trait LlmDiagSink: Send + Sync {
    fn emit(&self, level: LlmDiagLevel, component: &'static str, message: &str);
}

/// No-op diagnostic sink for tests and headless callers.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullDiagSink;

impl LlmDiagSink for NullDiagSink {
    fn emit(&self, _level: LlmDiagLevel, _component: &'static str, _message: &str) {}
}

/// Incremental streaming completion chunk returned by `LlmTransport::stream()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamChunk {
    pub seq: u64,
    pub text_delta: String,
    pub done: bool,
    pub usage: Option<LlmUsage>,
}

/// Request payload for `CMD_LLM_SPEND` (`0x0380`): one `spend_reservations` transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum LlmSpendRequest {
    /// Writes the row. `srx-llm` sends this before it dispatches a provider call.
    Reserve {
        leg_id: String,
        request_id: String,
        target_id: String,
        session_id: Option<[u8; 16]>,
        reserved_micro_usd: u64,
        expires_ns: i64,
    },
    /// Records the final cost of a reserved leg.
    Settle {
        leg_id: String,
        settled_micro_usd: u64,
        settled_estimated: bool,
    },
    /// Cancels a reserved leg without a charge.
    Release { leg_id: String },
}

/// Wire DTO for `CMD_LLM_INFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmInferRequest {
    pub req_id: u64,
    pub session: [u8; 16],
    pub intent: ModelIntent,
    pub model_id: String,
    pub prompt: String,
    pub max_tokens: u32,
    pub grammar_json: Option<String>,
    pub cache_retention: CacheRetention,
    pub egress_tier: EgressTier,
    pub upstream_host: Option<String>,
    pub upstream_scheme: Option<String>,
    /// Base64url-encoded UTF-8 JSON for `DeclassificationReceipt`.
    pub declassification_receipt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ctx: Option<[u8; 24]>,
}

/// Wire DTO for one streamed inference chunk on `CMD_LLM_INFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmInferChunk {
    pub req_id: u64,
    pub chunk: StreamChunk,
}

/// Wire DTO for `CMD_LLM_STATUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmStatusResponse {
    pub mode: String,
    pub local_infer: bool,
    pub active_engine: Option<String>,
    pub resident_model_sha256: Option<String>,
    pub pressure_level: Option<PressureLevel>,
    pub active_grants: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_cache_bytes: Option<u64>,
}

/// Wire DTO for `CMD_LLM_ROUTE_EXPLAIN` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteExplainRequest {
    pub intent: ModelIntent,
    pub egress_tier: EgressTier,
}

/// Wire DTO for `CMD_LLM_ROUTE_EXPLAIN` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteExplainResponse {
    pub decision: String,
    pub reason: String,
}

/// Wire DTO for `CMD_LLM_MODEL_IMPORT` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelImportRequest {
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_from_staging: Option<String>,
}

/// Wire DTO for `CMD_LLM_MODEL_IMPORT` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelImportResponse {
    pub sha256: String,
    pub bytes: u64,
    pub estimated_mib: u32,
}

/// Wire DTO for `CMD_LLM_RESET_QUARANTINE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetQuarantineRequest {
    pub worker_id: Option<[u8; 16]>,
    pub account_id: Option<[u8; 16]>,
}

/// Wire DTO for `CMD_LLM_ROLLBACK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    pub target: LlmEngineMode,
}

/// Wire DTO for `CMD_LLM_DOCTOR_LOCAL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorLocalResponse {
    pub total_mib: u64,
    pub available_mib: u64,
    pub discovered_engines: Vec<String>,
    pub cas_model_count: u32,
}

/// Wire DTO returned by `CMD_SUP_SPAWN_LLAMA` with redacted `api_key` in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnLlamaResp {
    pub endpoint_url: Option<String>,
    pub uds_path: Option<String>,
    pub api_key: Option<String>,
}

impl fmt::Debug for SpawnLlamaResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpawnLlamaResp")
            .field("endpoint_url", &self.endpoint_url)
            .field("uds_path", &self.uds_path)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Wire DTO for `CMD_WORKER_HEADROOM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadroomReport {
    pub metal_recommended_mib: u32,
    pub used_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_quant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_cache_bytes: Option<u64>,
}

/// Structured error payload carried on `FrameFlags::ERROR` frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
}

/// Audit DTO for `AuditCategory::PolicyDecision` route decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDecisionDto {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub intent: String,
    pub egress_tier: String,
    pub engine_kind: String,
    pub model_sha256: Option<String>,
    pub reason: String,
}

/// Audit DTO for `AuditCategory::WorkerHealth` crash events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerHealthDto {
    pub worker_id: [u8; 16],
    pub reason: String,
}

/// Audit DTO for `compute_receipts` inference telemetry rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeReceiptDto {
    pub receipt_id: [u8; 16],
    pub idempotency_key: [u8; 16],
    pub request_digest: [u8; 32],
    pub change_id: [u8; 16],
    pub target_id: String,
    pub input_digest: [u8; 32],
    pub duration_ms: u64,
    pub llm_ms: u64,
    pub cost_micro_usd: u64,
    pub ext_jcs: String,
    pub created_ns: i64,
}

/// One rolling-window quota status entry returned by `CMD_QUOTA_SUMMARY` (`0x032C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaWindowStatusDto {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub window_kind: String,
    pub billing_class: String,
    pub trust_ring: String,
    pub source: String,
    pub draining: bool,
    pub limit_requests: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_at_ns: Option<i64>,
    pub staleness_ms: u64,
    pub updated_ns: i64,
}

/// Response payload for `CMD_QUOTA_SUMMARY` (`0x032C`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSummaryResp {
    pub quota_revision: u64,
    pub active_provider: Option<String>,
    pub active_account_fp: Option<String>,
    pub quarantined_accounts: u32,
    pub draining_accounts: u32,
    pub windows: Vec<QuotaWindowStatusDto>,
}

/// Non-PII credential pool account status returned by `CMD_POOL_STATUS` (`0x032D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolAccountStatusDto {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub trust_ring: String,
    pub status: String,
    pub draining: bool,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub weight: u32,
    pub token_epoch: u64,
    pub cooldown_until_ns: Option<i64>,
    pub updated_ns: i64,
}

/// Active per-session account override (`pin_thread` or `next_turn`) returned in [`PoolStatusResp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolSessionOverrideDto {
    pub session_id: String,
    pub provider: String,
    pub account_fp: String,
    pub scope: String,
}

/// Response payload for `CMD_POOL_STATUS` (`0x032D`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolStatusResp {
    pub quota_revision: u64,
    pub accounts: Vec<PoolAccountStatusDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_overrides: Vec<PoolSessionOverrideDto>,
}

/// Request payload for `CMD_POOL_ACTION` (`0x032E`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolActionReq {
    pub action: String,
    pub provider: String,
    pub account_fp: String,
    #[serde(default)]
    pub trust_ring: Option<String>,
    #[serde(default)]
    pub expected_token_epoch: Option<u64>,
    #[serde(default)]
    pub surface_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Response payload for `CMD_POOL_ACTION` (`0x032E`, `CapFlags::QUOTA_POOL_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolActionResp {
    pub ok: bool,
    pub action: String,
    pub account_fp: String,
    pub token_epoch: u64,
    pub quota_revision: u64,
    pub detail: String,
}

/// Hydrated account slot sent from `srxd` to `srx-llm serve` on `CMD_LLM_POOL_HYDRATE` (`0x032F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmPoolHydrateAccountDto {
    pub account_id: [u8; 16],
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub trust_ring: String,
    pub status: String,
    pub draining: bool,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub retry_wall_ms: u64,
    pub cooldown_until_ns: Option<i64>,
    pub weight: u32,
    pub token_epoch: u64,
    pub updated_ns: i64,
}

/// Response payload for `CMD_LLM_POOL_HYDRATE` (`0x032F`, `SocketPlane::Worker | Admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmPoolHydrateResp {
    pub pool_epoch: u64,
    pub accounts: Vec<LlmPoolHydrateAccountDto>,
    pub quotas: Vec<QuotaWindowStatusDto>,
}

/// Formats a positive nanosecond delta into a compact human-readable duration.
#[must_use]
pub fn format_quota_duration_remaining(target_ns: i64, now_ns: i64) -> Option<String> {
    let delta_ns = target_ns.checked_sub(now_ns)?;
    if delta_ns <= 0 {
        return None;
    }
    let total_secs = (delta_ns / 1_000_000_000).max(1);
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        Some(format!("{days}d {hours}h"))
    } else if hours > 0 {
        Some(format!("{hours}h {mins}m"))
    } else if mins > 0 {
        Some(format!("{mins}m {secs}s"))
    } else {
        Some(format!("{secs}s"))
    }
}

/// Returns `true` when `window` carries a reset timestamp at or before `now_ns`.
#[must_use]
pub fn is_quota_window_expired(window: &QuotaWindowStatusDto, now_ns: i64) -> bool {
    window
        .reset_at_ns
        .is_some_and(|reset_at_ns| reset_at_ns <= now_ns)
}

/// Returns `true` when a quota window has zero remaining capacity and has not yet reset.
#[must_use]
pub fn is_quota_window_actively_exhausted(w: &QuotaWindowStatusDto, now_ns: i64) -> bool {
    if is_quota_window_expired(w, now_ns) {
        return false;
    }
    matches!((w.remaining_requests, w.limit_requests), (Some(0), Some(lim)) if lim > 0)
        || matches!((w.remaining_tokens, w.limit_tokens), (Some(0), Some(lim)) if lim > 0)
}

/// Returns `true` when an account in `"cooldown"` has a reset timestamp at or before `now_ns`.
#[must_use]
pub fn is_pool_account_cooldown_expired(
    status: &str,
    cooldown_until_ns: Option<i64>,
    now_ns: i64,
) -> bool {
    status == "cooldown" && cooldown_until_ns.is_some_and(|cd| cd <= now_ns)
}

/// Returns the effective status string from raw `(status, cooldown_until_ns)` fields.
#[must_use]
pub fn effective_pool_account_status_raw(
    status: &str,
    cooldown_until_ns: Option<i64>,
    now_ns: i64,
) -> &str {
    if is_pool_account_cooldown_expired(status, cooldown_until_ns, now_ns) {
        "healthy"
    } else if matches!(status, "healthy" | "active")
        && cooldown_until_ns.is_some_and(|cd| cd > now_ns)
    {
        "cooldown"
    } else {
        status
    }
}

/// Returns the effective status string for a [`PoolAccountStatusDto`] at `now_ns`.
#[must_use]
pub fn effective_pool_account_status(acct: &PoolAccountStatusDto, now_ns: i64) -> &str {
    effective_pool_account_status_raw(&acct.status, acct.cooldown_until_ns, now_ns)
}

/// Builds a canonical exhaustion summary when no credential pool account is currently available.
///
/// Accounts match windows strictly by `(account_fp, provider)`. Expired zero-remaining windows
/// (`reset_at_ns <= now_ns`) do not trigger exhaustion, elapsed cooldowns (`cooldown_until_ns <=
/// now_ns`) recover to `healthy`, healthy accounts with future cooldowns count as `cooldown`, and
/// manual-only accounts (`quarantined`, `reauth_required`, `auth_expired`, `draining`) do not
/// contribute misleading reset ETAs.
#[must_use]
pub fn format_pool_exhaustion_summary(
    pool: &PoolStatusResp,
    summary: Option<&QuotaSummaryResp>,
    now_ns: i64,
) -> Option<String> {
    if pool.accounts.is_empty() {
        return None;
    }
    let mut quarantined = 0usize;
    let mut cooldown = 0usize;
    let mut reauth = 0usize;
    let mut draining = 0usize;
    let mut exhausted = 0usize;
    let mut earliest_ns: Option<i64> = None;

    for acct in &pool.accounts {
        let acct_windows: Vec<_> = summary
            .map(|s| {
                s.windows
                    .iter()
                    .filter(|w| w.account_fp == acct.account_fp && w.provider == acct.provider)
                    .collect()
            })
            .unwrap_or_default();
        let any_window_exhausted = acct_windows
            .iter()
            .any(|w| is_quota_window_actively_exhausted(w, now_ns));
        let eff_status = effective_pool_account_status(acct, now_ns);

        if matches!(eff_status, "active" | "healthy") && !acct.draining && !any_window_exhausted {
            return None;
        }
        let manual_only = match eff_status {
            "quarantined" => {
                quarantined += 1;
                true
            }
            "reauth_required" | "auth_expired" => {
                reauth += 1;
                true
            }
            "cooldown" => {
                cooldown += 1;
                false
            }
            _ if acct.draining => {
                draining += 1;
                true
            }
            _ => {
                exhausted += 1;
                false
            }
        };
        if !manual_only {
            let mut acct_recovery_ns: Option<i64> = None;
            if let Some(cd) = acct.cooldown_until_ns
                && cd > now_ns
            {
                acct_recovery_ns = Some(acct_recovery_ns.map_or(cd, |cur| cur.max(cd)));
            }
            for w in &acct_windows {
                if is_quota_window_actively_exhausted(w, now_ns)
                    && let Some(reset) = w.reset_at_ns
                    && reset > now_ns
                {
                    acct_recovery_ns = Some(acct_recovery_ns.map_or(reset, |cur| cur.max(reset)));
                }
            }
            if let Some(rec) = acct_recovery_ns {
                earliest_ns = Some(earliest_ns.map_or(rec, |cur| cur.min(rec)));
            }
        }
    }

    let mut parts = Vec::new();
    if cooldown > 0 {
        parts.push(format!("{cooldown} cooldown"));
    }
    if quarantined > 0 {
        parts.push(format!("{quarantined} quarantined"));
    }
    if reauth > 0 {
        parts.push(format!("{reauth} re-auth"));
    }
    if draining > 0 {
        parts.push(format!("{draining} draining"));
    }
    if exhausted > 0 {
        parts.push(format!("{exhausted} exhausted"));
    }
    let breakdown = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let eta_suffix = earliest_ns
        .and_then(|t| format_quota_duration_remaining(t, now_ns))
        .map(|eta| format!(" · earliest reset in {eta}"))
        .unwrap_or_default();
    Some(format!(
        "All {} accounts unavailable{breakdown}{eta_suffix}",
        pool.accounts.len()
    ))
}

/// Selects the highest-priority quota window for display across surfaces.
///
/// Ranks windows by active `(account_fp, provider)` match, measurable capacity presence
/// (preventing empty `'burst'` placeholder rows from shadowing real measured windows),
/// window kind preference (`rolling_5h` > `rolling_7d` > `rolling_30d` > `burst`), and newest `updated_ns`.
#[must_use]
pub fn select_active_quota_window(summary: &QuotaSummaryResp) -> Option<&QuotaWindowStatusDto> {
    let active_fp = summary
        .active_account_fp
        .as_deref()
        .filter(|s| !s.is_empty());
    let active_prov = summary.active_provider.as_deref().filter(|s| !s.is_empty());
    summary.windows.iter().max_by_key(|w| {
        let acct_rank: u8 = match (active_fp, active_prov) {
            (Some(fp), Some(prov)) if w.account_fp == fp && w.provider == prov => 2,
            (Some(fp), _) if w.account_fp == fp => 1,
            _ => 0,
        };
        let has_capacity = w.remaining_requests.is_some()
            || w.remaining_tokens.is_some()
            || w.limit_requests.is_some_and(|l| l > 0)
            || w.limit_tokens.is_some_and(|l| l > 0);
        let kind_rank: u8 = match w.window_kind.as_str() {
            "rolling_5h" => 3,
            "rolling_7d" => 2,
            "rolling_30d" => 1,
            _ => 0,
        };
        (acct_rank, has_capacity, kind_rank, w.updated_ns)
    })
}

#[cfg(test)]
mod quota_pool_tests {
    use super::*;
    use crate::version::{CapFlags, rpc_kind};

    #[test]
    fn quota_pool_cap_opcodes_and_dtos_roundtrip() {
        assert_eq!(CapFlags::QUOTA_POOL_V1.bits(), 1u64 << 28);
        assert_eq!(rpc_kind::CMD_QUOTA_SUMMARY, 0x032C);
        assert_eq!(rpc_kind::CMD_POOL_STATUS, 0x032D);
        assert_eq!(rpc_kind::CMD_POOL_ACTION, 0x032E);
        assert_eq!(rpc_kind::CMD_LLM_POOL_HYDRATE, 0x032F);

        let dto = QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("openai".into()),
            active_account_fp: Some("a1b2c3d4e5f6".into()),
            quarantined_accounts: 1,
            draining_accounts: 1,
            windows: alloc::vec![QuotaWindowStatusDto {
                account_fp: "a1b2c3d4e5f6".into(),
                provider: "openai".into(),
                handle_label: "work".into(),
                window_kind: "rolling_7d".into(),
                billing_class: "quota_pack".into(),
                trust_ring: "org_zdr".into(),
                source: "official_header".into(),
                draining: true,
                limit_requests: Some(100),
                remaining_requests: Some(42),
                limit_tokens: Some(100_000),
                remaining_tokens: Some(50_000),
                reset_at_ns: Some(9_999),
                staleness_ms: 12,
                updated_ns: 9_000,
            }],
        };
        let bytes = postcard::to_allocvec(&dto).unwrap_or_else(|e| panic!("encode: {e}"));
        let back: QuotaSummaryResp =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(back, dto);
    }
}

#[cfg(test)]
mod llm_label_tests {
    use super::*;

    #[test]
    fn scrub_handle_label_blocks_invisible_and_embedded_secret_bypasses() {
        let id = canonical_account_id("openai", "work");
        let expected = format!("acct-{}", account_fingerprint(id));

        assert_eq!(scrub_handle_label("work-primary", id), "work-primary");
        assert_eq!(
            scrub_handle_label("  work\u{202E}\u{E0041}-primary  ", id),
            "work-primary"
        );
        assert_eq!(
            scrub_handle_label("work\u{00AD}\u{2062}\u{206A}\u{3164}\u{FFF9}-primary", id),
            "work-primary"
        );
        assert_eq!(
            scrub_handle_label("s\u{200B}k-proj-1234567890", id),
            expected
        );
        assert_eq!(
            scrub_handle_label("g\u{00AD}hp_1234567890abcdef", id),
            expected
        );
        assert_eq!(
            scrub_handle_label("prod:ghp_1234567890abcdef", id),
            expected
        );
        assert_eq!(scrub_handle_label("key=sk-ant-1234567890", id), expected);
        assert_eq!(scrub_handle_label("hf_1234567890abcdef", id), expected);
        assert_eq!(
            scrub_handle_label("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", id),
            expected
        );
        assert_eq!(
            scrub_handle_label("-----BEGIN PRIVATE KEY-----", id),
            expected
        );
    }
}

#[cfg(test)]
mod pool_exhaustion_tests {
    use super::*;

    fn mk_acct(
        fp: &str,
        provider: &str,
        status: &str,
        draining: bool,
        cooldown_until_ns: Option<i64>,
    ) -> PoolAccountStatusDto {
        PoolAccountStatusDto {
            account_fp: fp.into(),
            provider: provider.into(),
            handle_label: "work".into(),
            auth_kind: "oauth".into(),
            trust_ring: "org_zdr".into(),
            status: status.into(),
            draining,
            reason_code: None,
            consecutive_faults: 0,
            weight: 100,
            token_epoch: 1,
            cooldown_until_ns,
            updated_ns: 1_000,
        }
    }

    fn mk_win(
        fp: &str,
        provider: &str,
        rem_req: Option<u64>,
        lim_req: Option<u64>,
        reset_at_ns: Option<i64>,
    ) -> QuotaWindowStatusDto {
        QuotaWindowStatusDto {
            account_fp: fp.into(),
            provider: provider.into(),
            handle_label: "work".into(),
            window_kind: "rolling_5h".into(),
            billing_class: "quota_pack".into(),
            trust_ring: "org_zdr".into(),
            source: "official_header".into(),
            draining: false,
            limit_requests: lim_req,
            remaining_requests: rem_req,
            limit_tokens: None,
            remaining_tokens: None,
            reset_at_ns,
            staleness_ms: 0,
            updated_ns: 1_000,
        }
    }

    #[test]
    fn pool_exhaustion_duration_boundaries() {
        let now_ns = 1_000_000_000i64;
        assert_eq!(format_quota_duration_remaining(now_ns, now_ns), None);
        assert_eq!(format_quota_duration_remaining(now_ns - 1, now_ns), None);
        assert_eq!(
            format_quota_duration_remaining(now_ns + 45_000_000_000, now_ns).as_deref(),
            Some("45s")
        );
        assert_eq!(
            format_quota_duration_remaining(now_ns + 252_000_000_000, now_ns).as_deref(),
            Some("4m 12s")
        );
        assert_eq!(
            format_quota_duration_remaining(now_ns + 8_100_000_000_000, now_ns).as_deref(),
            Some("2h 15m")
        );
        assert_eq!(
            format_quota_duration_remaining(now_ns + 273_600_000_000_000, now_ns).as_deref(),
            Some("3d 4h")
        );
    }

    #[test]
    fn pool_exhaustion_expired_reset_manual_only_and_eta_folding() {
        let now_ns = 1_000_000_000i64;
        let sec = 1_000_000_000i64;

        // Window helper: expired reset clears exhaustion; None/future stays exhausted; non-zero is not.
        assert!(!is_quota_window_expired(
            &mk_win("fp1", "openai", Some(0), Some(100), None),
            now_ns
        ));
        assert!(!is_quota_window_expired(
            &mk_win("fp1", "openai", Some(0), Some(100), Some(now_ns + sec)),
            now_ns
        ));
        assert!(is_quota_window_expired(
            &mk_win("fp1", "openai", Some(0), Some(100), Some(now_ns)),
            now_ns
        ));
        assert!(is_quota_window_expired(
            &mk_win("fp1", "openai", Some(0), Some(100), Some(now_ns - 1)),
            now_ns
        ));
        assert!(!is_quota_window_actively_exhausted(
            &mk_win("fp1", "openai", Some(0), Some(100), Some(now_ns)),
            now_ns
        ));
        assert!(is_quota_window_actively_exhausted(
            &mk_win("fp1", "openai", Some(0), Some(100), None),
            now_ns
        ));
        assert!(is_quota_window_actively_exhausted(
            &mk_win("fp1", "openai", Some(0), Some(100), Some(now_ns + sec)),
            now_ns
        ));
        assert!(!is_quota_window_actively_exhausted(
            &mk_win("fp1", "openai", Some(1), Some(100), Some(now_ns + sec)),
            now_ns
        ));

        // Expired reset clears exhaustion for an active account.
        let healthy_pool = PoolStatusResp {
            quota_revision: 1,
            accounts: alloc::vec![mk_acct("fp1", "openai", "active", false, None)],
            session_overrides: Vec::new(),
        };
        let expired_sum = QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".into()),
            active_account_fp: Some("fp1".into()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: alloc::vec![mk_win("fp1", "openai", Some(0), Some(100), Some(now_ns))],
        };
        assert_eq!(
            format_pool_exhaustion_summary(&healthy_pool, Some(&expired_sum), now_ns),
            None
        );

        // Manual-only statuses omit "earliest reset in" even with future window resets.
        for (status, draining, expected_label) in [
            ("quarantined", false, "1 quarantined"),
            ("reauth_required", false, "1 re-auth"),
            ("auth_expired", false, "1 re-auth"),
            ("healthy", true, "1 draining"),
        ] {
            let pool = PoolStatusResp {
                quota_revision: 2,
                accounts: alloc::vec![mk_acct("fp1", "openai", status, draining, None)],
                session_overrides: Vec::new(),
            };
            let sum = QuotaSummaryResp {
                quota_revision: 2,
                active_provider: Some("openai".into()),
                active_account_fp: Some("fp1".into()),
                quarantined_accounts: 0,
                draining_accounts: 0,
                windows: alloc::vec![mk_win(
                    "fp1",
                    "openai",
                    Some(0),
                    Some(100),
                    Some(now_ns + 60 * sec),
                )],
            };
            let text = format_pool_exhaustion_summary(&pool, Some(&sum), now_ns)
                .unwrap_or_else(|| panic!("expected summary for {status}/{draining}"));
            assert!(text.contains(expected_label), "got: {text}");
            assert!(!text.contains("earliest reset in"), "got: {text}");
        }

        // Per-account max (cooldown +10m vs window +2h => 2h) folded with cross-account min (+15m => 15m 0s).
        let two_pool = PoolStatusResp {
            quota_revision: 3,
            accounts: alloc::vec![
                mk_acct("fp1", "openai", "cooldown", false, Some(now_ns + 600 * sec)),
                mk_acct("fp2", "openai", "cooldown", false, Some(now_ns + 900 * sec)),
            ],
            session_overrides: Vec::new(),
        };
        let two_sum = QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("openai".into()),
            active_account_fp: Some("fp1".into()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: alloc::vec![mk_win(
                "fp1",
                "openai",
                Some(0),
                Some(100),
                Some(now_ns + 7200 * sec),
            )],
        };
        let single_max = format_pool_exhaustion_summary(
            &PoolStatusResp {
                quota_revision: 3,
                accounts: alloc::vec![two_pool.accounts[0].clone()],
                session_overrides: Vec::new(),
            },
            Some(&two_sum),
            now_ns,
        )
        .unwrap_or_else(|| panic!("expected single-account summary"));
        assert!(
            single_max.contains("earliest reset in 2h 0m"),
            "got: {single_max}"
        );
        let pooled_min = format_pool_exhaustion_summary(&two_pool, Some(&two_sum), now_ns)
            .unwrap_or_else(|| panic!("expected two-account summary"));
        assert!(
            pooled_min.contains("earliest reset in 15m 0s"),
            "got: {pooled_min}"
        );

        // Healthy account with future cooldown counts as 1 cooldown.
        let future_cd_pool = PoolStatusResp {
            quota_revision: 4,
            accounts: alloc::vec![mk_acct(
                "fp1",
                "openai",
                "healthy",
                false,
                Some(now_ns + 300 * sec),
            )],
            session_overrides: Vec::new(),
        };
        let future_cd = format_pool_exhaustion_summary(&future_cd_pool, None, now_ns)
            .unwrap_or_else(|| panic!("expected future cooldown summary"));
        assert!(future_cd.contains("1 cooldown"), "got: {future_cd}");
        assert!(
            future_cd.contains("earliest reset in 5m 0s"),
            "got: {future_cd}"
        );

        // Elapsed cooldown recovers to "healthy" and clears exhaustion; None/future stays "cooldown".
        let elapsed_cd = mk_acct("fp1", "openai", "cooldown", false, Some(now_ns));
        assert_eq!(
            effective_pool_account_status(&elapsed_cd, now_ns),
            "healthy"
        );
        assert_eq!(
            format_pool_exhaustion_summary(
                &PoolStatusResp {
                    quota_revision: 4,
                    accounts: alloc::vec![elapsed_cd],
                    session_overrides: Vec::new(),
                },
                None,
                now_ns,
            ),
            None
        );
        assert_eq!(
            effective_pool_account_status(
                &mk_acct("fp1", "openai", "cooldown", false, None),
                now_ns
            ),
            "cooldown"
        );
        assert_eq!(
            effective_pool_account_status(
                &mk_acct("fp1", "openai", "cooldown", false, Some(now_ns + sec)),
                now_ns
            ),
            "cooldown"
        );
        assert_eq!(
            effective_pool_account_status(
                &mk_acct("fp1", "openai", "healthy", false, Some(now_ns + sec)),
                now_ns
            ),
            "cooldown"
        );
        assert_eq!(
            effective_pool_account_status(
                &mk_acct("fp1", "openai", "quarantined", false, Some(now_ns)),
                now_ns
            ),
            "quarantined"
        );

        // Cross-provider isolation: exhausted window on ("anthropic", fp1) does not exhaust ("openai", fp1).
        let cross_sum = QuotaSummaryResp {
            quota_revision: 5,
            active_provider: Some("openai".into()),
            active_account_fp: Some("fp1".into()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: alloc::vec![mk_win(
                "fp1",
                "anthropic",
                Some(0),
                Some(100),
                Some(now_ns + 600 * sec),
            )],
        };
        assert_eq!(
            format_pool_exhaustion_summary(&healthy_pool, Some(&cross_sum), now_ns),
            None
        );
    }

    #[test]
    fn select_active_quota_window_prefers_active_account_measured_and_rolling_5h() {
        let mk = |fp: &str,
                  provider: &str,
                  kind: &str,
                  rem_req: Option<u64>,
                  lim_req: Option<u64>,
                  updated_ns: i64| QuotaWindowStatusDto {
            account_fp: fp.into(),
            provider: provider.into(),
            handle_label: "work".into(),
            window_kind: kind.into(),
            billing_class: "quota_pack".into(),
            trust_ring: "org_zdr".into(),
            source: "official_header".into(),
            draining: false,
            limit_requests: lim_req,
            remaining_requests: rem_req,
            limit_tokens: None,
            remaining_tokens: None,
            reset_at_ns: None,
            staleness_ms: 0,
            updated_ns,
        };

        // Empty 'burst' placeholder must not shadow measured rolling_7d or rolling_5h windows.
        let sum = QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".into()),
            active_account_fp: Some("fp1".into()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: alloc::vec![
                mk("fp1", "openai", "burst", None, None, 9_999),
                mk("fp1", "openai", "rolling_7d", Some(40), Some(100), 2_000),
                mk("fp2", "anthropic", "rolling_5h", Some(90), Some(100), 5_000),
            ],
        };
        let picked = select_active_quota_window(&sum)
            .unwrap_or_else(|| panic!("expected active rolling_7d window"));
        assert_eq!(picked.account_fp, "fp1");
        assert_eq!(picked.window_kind, "rolling_7d");

        // rolling_5h beats rolling_7d on the active account.
        let mut with_5h = sum.clone();
        with_5h.windows.push(mk(
            "fp1",
            "openai",
            "rolling_5h",
            Some(50),
            Some(100),
            1_000,
        ));
        let picked_5h = select_active_quota_window(&with_5h)
            .unwrap_or_else(|| panic!("expected rolling_5h window"));
        assert_eq!(picked_5h.window_kind, "rolling_5h");

        // Without active_account_fp, still selects the best measured window.
        let mut no_active = with_5h;
        no_active.active_account_fp = None;
        let picked_fallback = select_active_quota_window(&no_active)
            .unwrap_or_else(|| panic!("expected fallback window"));
        assert_eq!(picked_fallback.account_fp, "fp2");
        assert_eq!(picked_fallback.window_kind, "rolling_5h");
    }

    #[test]
    fn pool_action_req_scope_wire_roundtrip() {
        let legacy = r#"{"action":"switch","provider":"openai","account_fp":"fp1","trust_ring":null,"expected_token_epoch":null,"surface_kind":null}"#;
        let decoded: PoolActionReq =
            serde_json::from_str(legacy).unwrap_or_else(|e| panic!("legacy decode: {e}"));
        assert_eq!(decoded.scope, None);
        assert_eq!(decoded.session_id, None);

        let encoded =
            serde_json::to_string(&decoded).unwrap_or_else(|e| panic!("legacy encode: {e}"));
        assert!(!encoded.contains("\"scope\""));
        assert!(!encoded.contains("\"session_id\""));

        let scoped = PoolActionReq {
            action: "switch".into(),
            provider: "anthropic".into(),
            account_fp: "deadbeef0001".into(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: Some("desktop_gui".into()),
            scope: Some("pin_thread".into()),
            session_id: Some("sess-123".into()),
        };
        let scoped_json =
            serde_json::to_string(&scoped).unwrap_or_else(|e| panic!("scoped encode: {e}"));
        let scoped_back: PoolActionReq =
            serde_json::from_str(&scoped_json).unwrap_or_else(|e| panic!("scoped decode: {e}"));
        assert_eq!(scoped_back, scoped);

        let next_turn = PoolActionReq {
            scope: Some("next_turn".into()),
            ..scoped
        };
        let next_json =
            serde_json::to_string(&next_turn).unwrap_or_else(|e| panic!("next_turn encode: {e}"));
        let next_back: PoolActionReq =
            serde_json::from_str(&next_json).unwrap_or_else(|e| panic!("next_turn decode: {e}"));
        assert_eq!(next_back.scope.as_deref(), Some("next_turn"));
        assert_eq!(next_back.session_id.as_deref(), Some("sess-123"));
    }

    #[test]
    fn pool_status_resp_session_overrides_wire_roundtrip() {
        let legacy = r#"{"quota_revision":5,"accounts":[]}"#;
        let decoded: PoolStatusResp =
            serde_json::from_str(legacy).unwrap_or_else(|e| panic!("legacy decode: {e}"));
        assert!(decoded.session_overrides.is_empty());

        let encoded =
            serde_json::to_string(&decoded).unwrap_or_else(|e| panic!("legacy encode: {e}"));
        assert!(!encoded.contains("\"session_overrides\""));

        let with_ov = PoolStatusResp {
            quota_revision: 6,
            accounts: Vec::new(),
            session_overrides: alloc::vec![
                PoolSessionOverrideDto {
                    session_id: "sess-a".into(),
                    provider: "openai".into(),
                    account_fp: "fp1111111111".into(),
                    scope: "pin_thread".into(),
                },
                PoolSessionOverrideDto {
                    session_id: "sess-b".into(),
                    provider: "anthropic".into(),
                    account_fp: "fp2222222222".into(),
                    scope: "next_turn".into(),
                },
            ],
        };
        let json = serde_json::to_string(&with_ov).unwrap_or_else(|e| panic!("encode: {e}"));
        let back: PoolStatusResp =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(back, with_ov);
    }
}
