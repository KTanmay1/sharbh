//! Delegated policy envelopes, ratification queues, and A2A contract wire DTOs (`RFC-H2`).
//!
//! Negotiated via [`crate::EXT_CAP_DELEGATED_POLICY_V1`] and [`crate::EXT_CAP_A2A_CONTRACT_V1`]
//! inside `EXT_TAG_CAP_EXT_V2` (`0x0009`). Opcodes occupy `0x0DF9..=0x0DFF`, spending `0`
//! primary `CapFlags` bits.

use crate::{ProtoError, is_invisible_or_control};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Prefix for monotonic `org_policy_state` scopes governing delegated envelopes (`RFC-H2`).
pub const DELEGATED_ORG_SCOPE_PREFIX: &str = "delegated:";
/// Default workspace-wide freeze scope for `srx envelope revoke --all`.
pub const DELEGATED_ORG_SCOPE_ALL: &str = "delegated:*";
/// Maximum number of envelopes returned by one `CMD_DELEGATED_ENVELOPE_LIST` call.
pub const MAX_ENVELOPE_LIST: usize = 128;
/// Maximum number of proposals returned by one `CMD_RATIFY_PROPOSAL_LIST` call.
pub const MAX_RATIFY_PROPOSAL_LIST: usize = 128;
/// Maximum UTF-8 byte length for bounded string fields in envelope DTOs.
pub const MAX_ENVELOPE_TEXT_BYTES: usize = 256;
/// Maximum UTF-8 byte length for a custom tighten-only Cedar overlay payload (`64 KiB`).
pub const MAX_ENVELOPE_CEDAR_BYTES: usize = 64 * 1024;
/// Maximum `srx-bots` alert hop count for `DevProd` loops (`RFC-H2`).
pub const MAX_DEV_PROD_HOP_COUNT: u8 = 2;

/// Validates a bounded, trimmed, control-free, BiDi-free text field in envelope DTOs.
pub fn validate_envelope_text(raw: &str, max_bytes: usize, label: &str) -> Result<(), ProtoError> {
    if raw.trim().is_empty() || raw.trim() != raw || raw.len() > max_bytes {
        return Err(ProtoError::Codec(format!(
            "envelope {label} must be trimmed and 1..={max_bytes} bytes"
        )));
    }
    if raw.chars().any(is_invisible_or_control) {
        return Err(ProtoError::Codec(format!(
            "envelope {label} contains forbidden control or invisible characters"
        )));
    }
    Ok(())
}

/// Curated tighten-only envelope template identifier (`RFC-H2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeTemplateId {
    ReadOnlyTriage,
    TwinReproPatch,
    CanaryRollbackOnly,
    A2aDraftNegotiator,
    Custom,
}

impl EnvelopeTemplateId {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyTriage => "read_only_triage",
            Self::TwinReproPatch => "twin_repro_patch",
            Self::CanaryRollbackOnly => "canary_rollback_only",
            Self::A2aDraftNegotiator => "a2a_draft_negotiator",
            Self::Custom => "custom",
        }
    }

    /// Parses the canonical template identifier string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "read_only_triage" => Ok(Self::ReadOnlyTriage),
            "twin_repro_patch" => Ok(Self::TwinReproPatch),
            "canary_rollback_only" => Ok(Self::CanaryRollbackOnly),
            "a2a_draft_negotiator" => Ok(Self::A2aDraftNegotiator),
            "custom" => Ok(Self::Custom),
            other => Err(ProtoError::Codec(format!(
                "invalid EnvelopeTemplateId '{other}'"
            ))),
        }
    }

    /// Returns a plain-English `Permission Scope` summary for operator UX.
    pub const fn summary(self) -> &'static str {
        match self {
            Self::ReadOnlyTriage => {
                "Read scrubbed logs and telemetry only. Cannot edit files or deploy."
            }
            Self::TwinReproPatch => {
                "Reproduce alerts in an isolated twin and queue patch proposals for review."
            }
            Self::CanaryRollbackOnly => {
                "Prepare canary rollback proposals only. Human approval required to apply."
            }
            Self::A2aDraftNegotiator => {
                "Accept remote A2A drafts at TrustRank 0 and hold for human ratification."
            }
            Self::Custom => "Custom tighten-only Cedar forbid overlay verified before mint.",
        }
    }
}

/// Bounded loop class producing a `ratification_proposals` entry (`RFC-H2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EnvelopeLoopKind {
    DevProd,
    Compiler,
    A2aContract,
}

impl EnvelopeLoopKind {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevProd => "DevProd",
            Self::Compiler => "Compiler",
            Self::A2aContract => "A2aContract",
        }
    }

    /// Parses the canonical loop kind string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "DevProd" => Ok(Self::DevProd),
            "Compiler" => Ok(Self::Compiler),
            "A2aContract" => Ok(Self::A2aContract),
            other => Err(ProtoError::Codec(format!(
                "invalid EnvelopeLoopKind '{other}'"
            ))),
        }
    }
}

/// Status of one `ratification_proposals` row (`KERNEL_V26_DDL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RatificationStatus {
    Pending,
    Ratified,
    Rejected,
    Expired,
}

impl RatificationStatus {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Ratified => "Ratified",
            Self::Rejected => "Rejected",
            Self::Expired => "Expired",
        }
    }

    /// Parses the canonical ratification status string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Pending" => Ok(Self::Pending),
            "Ratified" => Ok(Self::Ratified),
            "Rejected" => Ok(Self::Rejected),
            "Expired" => Ok(Self::Expired),
            other => Err(ProtoError::Codec(format!(
                "invalid RatificationStatus '{other}'"
            ))),
        }
    }
}

/// State machine values for `a2a_contract_negotiations` (`KERNEL_V26_DDL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum A2aNegotiationState {
    Proposed,
    Counteroffered,
    VerifiedDraft,
    Ratified,
    Rejected,
    Expired,
}

impl A2aNegotiationState {
    /// Returns the canonical SQLite `CHECK`-constraint string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "Proposed",
            Self::Counteroffered => "Counteroffered",
            Self::VerifiedDraft => "VerifiedDraft",
            Self::Ratified => "Ratified",
            Self::Rejected => "Rejected",
            Self::Expired => "Expired",
        }
    }

    /// Parses the canonical negotiation state string fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "Proposed" => Ok(Self::Proposed),
            "Counteroffered" => Ok(Self::Counteroffered),
            "VerifiedDraft" => Ok(Self::VerifiedDraft),
            "Ratified" => Ok(Self::Ratified),
            "Rejected" => Ok(Self::Rejected),
            "Expired" => Ok(Self::Expired),
            other => Err(ProtoError::Codec(format!(
                "invalid A2aNegotiationState '{other}'"
            ))),
        }
    }
}

/// Wire representation of one `delegated_envelopes` row (`KERNEL_V26_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedPolicyEnvelopeV1 {
    pub envelope_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub template_id: EnvelopeTemplateId,
    pub tighten_cedar_blake3: [u8; 32],
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
    pub revocation_epoch: u64,
    pub revoked_ns: Option<i64>,
    pub max_usd_total_micro: u64,
    pub spent_micro_usd: u64,
    pub not_before_ns: i64,
    pub expires_ns: i64,
    pub created_ns: i64,
}

/// Request payload for `CMD_DELEGATED_ENVELOPE_MINT` (`0x0DF9`, `Lane::Serial`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeMintReqV1 {
    pub workspace_id: [u8; 16],
    pub template_id: EnvelopeTemplateId,
    pub custom_cedar_overlay: Option<String>,
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
    pub max_usd_total_micro: u64,
    pub ttl_ns: i64,
}

/// Request payload for `CMD_DELEGATED_ENVELOPE_LIST` (`0x0DFA`, `Lane::Review`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeListReqV1 {
    pub workspace_id: Option<[u8; 16]>,
    pub include_revoked: bool,
    pub limit: Option<u32>,
}

/// Response payload for `CMD_DELEGATED_ENVELOPE_LIST` (`0x0DFA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeListRespV1 {
    pub envelopes: Vec<DelegatedPolicyEnvelopeV1>,
    pub frozen: bool,
    pub denials_total: u64,
}

/// Request payload for `CMD_DELEGATED_ENVELOPE_DRY_RUN` (`0x0DFB`, `Lane::Review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeDryRunReqV1 {
    pub template_id: EnvelopeTemplateId,
    pub custom_cedar_overlay: Option<String>,
    pub max_usd_total_micro: u64,
    pub ttl_ns: i64,
}

/// Response payload for `CMD_DELEGATED_ENVELOPE_DRY_RUN` (`0x0DFB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeDryRunRespV1 {
    pub template_id: EnvelopeTemplateId,
    pub summary: String,
    pub tighten_only_verified: bool,
    pub forbidden_p03_actions: Vec<String>,
    pub max_usd_total_micro: u64,
    pub ttl_ns: i64,
}

/// Request payload for `CMD_DELEGATED_ENVELOPE_REVOKE` (`0x0DFC`, `Lane::Control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRevokeReqV1 {
    pub envelope_id: Option<[u8; 16]>,
    pub revoke_all: bool,
    pub reason: Option<String>,
}

/// Response payload for `CMD_DELEGATED_ENVELOPE_REVOKE` (`0x0DFC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRevokeRespV1 {
    pub revoked_count: u64,
    pub policy_epoch: u64,
    pub freeze_epoch: u64,
    pub scope: String,
}

/// Wire representation of one `ratification_proposals` row (`KERNEL_V26_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatificationProposalV1 {
    pub proposal_id: [u8; 16],
    pub envelope_id: [u8; 16],
    pub loop_kind: EnvelopeLoopKind,
    pub proof_bundle_blake3: [u8; 32],
    pub status: RatificationStatus,
    pub decision_receipt_blake3: Option<[u8; 32]>,
    pub created_ns: i64,
    pub decided_ns: Option<i64>,
}

/// Request payload for `CMD_RATIFY_PROPOSAL_LIST` (`0x0DFD`, `Lane::Review`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatifyProposalListReqV1 {
    pub status_filter: Option<RatificationStatus>,
    pub limit: Option<u32>,
}

/// Response payload for `CMD_RATIFY_PROPOSAL_LIST` (`0x0DFD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatifyProposalListRespV1 {
    pub proposals: Vec<RatificationProposalV1>,
}

/// Request payload for `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`, `Lane::Serial`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatifyProposalDecideReqV1 {
    pub proposal_id: [u8; 16],
    pub ratify: bool,
    pub decision_receipt_blake3: [u8; 32],
    pub reason: Option<String>,
}

/// Response payload for `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatifyProposalDecideRespV1 {
    pub proposal: RatificationProposalV1,
}

/// Wire representation of one `a2a_contract_negotiations` row (`KERNEL_V26_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A2aNegotiationStateV1 {
    pub negotiation_id: [u8; 16],
    pub peer_card_blake3: [u8; 32],
    pub peer_trust_rank: u8,
    pub state: A2aNegotiationState,
    pub contract_batch_id: Option<[u8; 16]>,
    pub payload_cas_blake3: [u8; 32],
    pub updated_ns: i64,
}

/// Request payload for `CMD_A2A_NEGOTIATION_STEP` (`0x0DFF`, `Lane::Serial`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A2aNegotiationStepReqV1 {
    pub negotiation_id: [u8; 16],
    pub peer_card_blake3: [u8; 32],
    pub payload_cas_blake3: [u8; 32],
    pub next_state: A2aNegotiationState,
    pub ratify_receipt_blake3: Option<[u8; 32]>,
    pub contract_batch_id: Option<[u8; 16]>,
}

/// Response payload for `CMD_A2A_NEGOTIATION_STEP` (`0x0DFF`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A2aNegotiationStepRespV1 {
    pub negotiation: A2aNegotiationStateV1,
}
