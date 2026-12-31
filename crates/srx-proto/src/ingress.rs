//! Edge ingress, scheduled grant, and managed CLI catalog wire DTOs (`ADR-0046`).

use crate::{EgressTier, SandboxTier};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Maximum number of entries returned by one edge ingress list RPC.
pub const MAX_EDGE_INGRESS_LIST: usize = 256;

/// Maximum UTF-8 byte length of a `ScheduledGrantV1` `issuer_key_id`.
pub const MAX_GRANT_KEY_ID_BYTES: usize = 128;

/// Minimum allowed webhook body cap for `bot_edge_endpoints`.
pub const MIN_EDGE_ENDPOINT_BODY_BYTES: u32 = 1_024;

/// Maximum allowed webhook body cap for `bot_edge_endpoints` (`960 KiB`).
pub const MAX_EDGE_ENDPOINT_BODY_BYTES: u32 = 983_040;

/// Minimum allowed webhook replay window in seconds (`1 min`).
pub const MIN_EDGE_REPLAY_WINDOW_SECS: i64 = 60;

/// Maximum allowed webhook replay window in seconds (`24 h`).
pub const MAX_EDGE_REPLAY_WINDOW_SECS: i64 = 86_400;

/// Trigger kind distinguishing timer-fired vs webhook-fired scheduled grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ScheduledGrantKind {
    #[default]
    Timer,
    Webhook,
}

impl ScheduledGrantKind {
    /// Returns the canonical SQLite and wire string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timer => "Timer",
            Self::Webhook => "Webhook",
        }
    }

    /// Returns the compact binary encoding byte used in canonical signing.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Timer => 0,
            Self::Webhook => 1,
        }
    }

    /// Parses a canonical label into [`Self`].
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "Timer" => Some(Self::Timer),
            "Webhook" => Some(Self::Webhook),
            _ => None,
        }
    }
}

/// Dependency classification bounding the maximum TTL of a scheduled grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScheduledGrantDepClass {
    ExternalOnly,
    RepoScoped,
}

impl ScheduledGrantDepClass {
    /// Returns the canonical SQLite and wire string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalOnly => "ExternalOnly",
            Self::RepoScoped => "RepoScoped",
        }
    }

    /// Returns the compact binary encoding byte used in canonical signing.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ExternalOnly => 0,
            Self::RepoScoped => 1,
        }
    }

    /// Parses a canonical label into [`Self`].
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "ExternalOnly" => Some(Self::ExternalOnly),
            "RepoScoped" => Some(Self::RepoScoped),
            _ => None,
        }
    }
}

/// Webhook signature verification scheme stored in `bot_edge_endpoints`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeAuthScheme {
    HmacSha256,
    Ed25519,
}

impl EdgeAuthScheme {
    /// Returns the canonical SQLite and wire string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HmacSha256 => "hmac_sha256",
            Self::Ed25519 => "ed25519",
        }
    }

    /// Parses a canonical label into [`Self`].
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "hmac_sha256" => Some(Self::HmacSha256),
            "ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Canonical error codes returned by `0x0148..=0x0151` edge ingress RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EdgeIngressErrorCode {
    BiometricRequired,
    InvalidGrantBounds,
    UntrustedHead,
    UntrustedIssuer,
    NotFound,
    AlreadyRevoked,
    InvalidAuthScheme,
    InvalidRule,
    AirgapBlocked,
    WitnessAgeHold,
    GrantDenied,
    BudgetExhausted,
    GrantRevoked,
    AlreadySettled,
    CapabilityRequired,
}

impl EdgeIngressErrorCode {
    /// Returns the uppercase wire error code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BiometricRequired => "BIOMETRIC_REQUIRED",
            Self::InvalidGrantBounds => "INVALID_GRANT_BOUNDS",
            Self::UntrustedHead => "UNTRUSTED_HEAD",
            Self::UntrustedIssuer => "UNTRUSTED_ISSUER",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyRevoked => "ALREADY_REVOKED",
            Self::InvalidAuthScheme => "INVALID_AUTH_SCHEME",
            Self::InvalidRule => "INVALID_RULE",
            Self::AirgapBlocked => "AIRGAP_BLOCKED",
            Self::WitnessAgeHold => "WITNESS_AGE_HOLD",
            Self::GrantDenied => "GRANT_DENIED",
            Self::BudgetExhausted => "BUDGET_EXHAUSTED",
            Self::GrantRevoked => "GRANT_REVOKED",
            Self::AlreadySettled => "ALREADY_SETTLED",
            Self::CapabilityRequired => "CAPABILITY_REQUIRED",
        }
    }
}

/// Request payload for `CMD_GRANT_MINT` (`0x0148`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantMintReq {
    #[serde(default)]
    pub grant_id: Option<[u8; 16]>,
    pub automation_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub dep_class: ScheduledGrantDepClass,
    pub issuer_key_id: String,
    pub repo_head_oid: Vec<u8>,
    pub allow_head_drift: bool,
    pub prompt_blake3: [u8; 32],
    pub allowed_tools_blake3: [u8; 32],
    pub max_runs: u64,
    pub max_usd_per_day_micro_usd: u64,
    pub max_usd_total_micro_usd: u64,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub not_before_ns: i64,
    pub expires_ns: i64,
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

/// Wire representation of one persisted `scheduled_grants` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledGrantDto {
    pub grant_id: [u8; 16],
    pub automation_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub dep_class: ScheduledGrantDepClass,
    pub repo_head_oid: Vec<u8>,
    pub allow_head_drift: bool,
    pub prompt_blake3: [u8; 32],
    pub allowed_tools_blake3: [u8; 32],
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
    pub revocation_epoch: u64,
    pub revoked_ns: Option<i64>,
    pub max_runs: u64,
    pub runs_used: u64,
    pub max_usd_per_day_micro_usd: u64,
    pub max_usd_total_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub not_before_ns: i64,
    pub expires_ns: i64,
    pub created_ns: i64,
}

/// Request payload for `CMD_GRANT_LIST` (`0x0149`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantListReq {
    pub automation_id: Option<[u8; 16]>,
    pub include_revoked: bool,
    pub limit: u32,
}

/// Request payload for `CMD_GRANT_REVOKE` (`0x014A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRevokeReq {
    pub grant_id: [u8; 16],
    pub reason: Option<String>,
    /// When set, revokes all active grants for this workspace and advances the revocation epoch.
    #[serde(default)]
    pub revoke_all_for_workspace: Option<[u8; 16]>,
}

/// Request payload for `CMD_GRANT_RESERVE` (`0x0150`).
///
/// The daemon supplies the authoritative host timestamp; callers must not pass `now_ns`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantReserveReq {
    pub grant_id: [u8; 16],
    pub request_id: String,
    pub reserve_micro_usd: u64,
}

/// Response payload for `CMD_GRANT_RESERVE` (`0x0150`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantReserveResp {
    pub leg_id: String,
    pub granted: bool,
    pub runs_used: u64,
    pub day_utc: u64,
    pub revocation_epoch: u64,
}

/// Request payload for `CMD_GRANT_SETTLE` (`0x0151`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSettleReq {
    pub leg_id: String,
    pub actual_micro_usd: u64,
    pub release: bool,
}

/// Request payload for `CMD_GRANT_EXPLAIN` (`0x014B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantExplainReq {
    pub grant_id: [u8; 16],
}

/// Response payload for `CMD_GRANT_EXPLAIN` (`0x014B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantExplainDto {
    pub grant: ScheduledGrantDto,
    pub active: bool,
    pub remaining_runs: u64,
    pub remaining_total_micro_usd: u64,
    pub head_drift_blocked: bool,
    pub deny_reasons: Vec<String>,
}

/// Request payload for `CMD_EDGE_ENDPOINT_UPSERT` (`0x014C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEndpointUpsertReq {
    pub endpoint_id: [u8; 16],
    pub provider: String,
    pub auth_scheme: EdgeAuthScheme,
    pub key_ref: String,
    pub rule_id: String,
    pub enabled: bool,
    pub max_body_bytes: u32,
    pub replay_window_s: i64,
}

/// Wire representation of one persisted `bot_edge_endpoints` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEndpointDto {
    pub endpoint_id: [u8; 16],
    pub provider: String,
    pub auth_scheme: EdgeAuthScheme,
    pub key_ref: String,
    pub rule_id: String,
    pub enabled: bool,
    pub max_body_bytes: u32,
    pub replay_window_s: i64,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Request payload for `CMD_EDGE_ENDPOINT_LIST` (`0x014D`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEndpointListReq {
    pub provider: Option<String>,
    pub only_enabled: bool,
}

/// Request payload for `CMD_EDGE_ENDPOINT_DELETE` (`0x014E`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEndpointDeleteReq {
    pub endpoint_id: [u8; 16],
}

/// Request payload for `CMD_CLI_CATALOG_STATUS` (`0x014F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliCatalogStatusReq {
    pub tool_slug: Option<String>,
    pub include_disabled: bool,
}

/// Status entry returned by `CMD_CLI_CATALOG_STATUS` (`0x014F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliCatalogEntryDto {
    pub slug: String,
    pub display_name: String,
    pub interop_kind: String,
    pub enabled_by_opt_in: bool,
    pub installed_version: Option<String>,
    pub pinned_sha256_hex: Option<String>,
    pub witness_age_hours: Option<u64>,
    pub witness_age_ok: bool,
    pub crl_state: String,
    pub airgap_blocked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::{
        CapFlags, EXT_CAP_EDGE_INGRESS_V1, decode_cap_ext_v2, encode_cap_ext_v2, rpc_kind,
    };
    use alloc::vec;

    #[test]
    fn ext_cap_edge_ingress_roundtrips_without_new_cap_bits() -> Result<(), crate::ProtoError> {
        let encoded = encode_cap_ext_v2(&[EXT_CAP_EDGE_INGRESS_V1])?;
        let decoded = decode_cap_ext_v2(&encoded)?;
        assert_eq!(decoded, vec![String::from("edge_ingress_v1")]);
        assert_eq!(CapFlags::WORKFLOW_PARITY_V1.bits(), 1 << 51);
        assert_eq!(rpc_kind::EDGE_INGRESS_RANGE_START, 0x0148);
        assert_eq!(rpc_kind::EDGE_INGRESS_RANGE_END, 0x0151);
        assert_eq!(rpc_kind::CMD_GRANT_MINT, 0x0148);
        assert_eq!(rpc_kind::CMD_CLI_CATALOG_STATUS, 0x014F);
        assert_eq!(rpc_kind::CMD_GRANT_RESERVE, 0x0150);
        assert_eq!(rpc_kind::CMD_GRANT_SETTLE, 0x0151);
        Ok(())
    }

    #[test]
    fn labels_and_error_codes_match_canonical_strings() {
        assert_eq!(
            ScheduledGrantDepClass::parse_str(ScheduledGrantDepClass::RepoScoped.as_str()),
            Some(ScheduledGrantDepClass::RepoScoped)
        );
        assert_eq!(
            ScheduledGrantDepClass::parse_str(ScheduledGrantDepClass::ExternalOnly.as_str()),
            Some(ScheduledGrantDepClass::ExternalOnly)
        );
        assert_eq!(ScheduledGrantDepClass::parse_str("invalid"), None);
        assert_eq!(
            EdgeAuthScheme::parse_str(EdgeAuthScheme::Ed25519.as_str()),
            Some(EdgeAuthScheme::Ed25519)
        );
        assert_eq!(
            EdgeAuthScheme::parse_str(EdgeAuthScheme::HmacSha256.as_str()),
            Some(EdgeAuthScheme::HmacSha256)
        );
        assert_eq!(
            EdgeIngressErrorCode::BiometricRequired.as_str(),
            "BIOMETRIC_REQUIRED"
        );
        assert_eq!(
            EdgeIngressErrorCode::WitnessAgeHold.as_str(),
            "WITNESS_AGE_HOLD"
        );
    }

    #[test]
    fn edge_dtos_roundtrip_and_deny_unknown_fields() {
        let req = EdgeEndpointUpsertReq {
            endpoint_id: [0x11; 16],
            provider: String::from("github"),
            auth_scheme: EdgeAuthScheme::Ed25519,
            key_ref: String::from("keychain://edge/github"),
            rule_id: String::from("rule-pr-check"),
            enabled: true,
            max_body_bytes: 65_536,
            replay_window_s: 300,
        };
        let raw = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("postcard encode: {e}"));
        let back: EdgeEndpointUpsertReq =
            postcard::from_bytes(&raw).unwrap_or_else(|e| panic!("postcard decode: {e}"));
        assert_eq!(back, req);

        let json_str = serde_json::to_string(&req).unwrap_or_else(|e| panic!("json encode: {e}"));
        let json_back: EdgeEndpointUpsertReq =
            serde_json::from_str(&json_str).unwrap_or_else(|e| panic!("json decode: {e}"));
        assert_eq!(json_back, req);

        let bad_json = json_str.replace(r#""enabled":true"#, r#""enabled":true,"extra":1"#);
        assert!(serde_json::from_str::<EdgeEndpointUpsertReq>(&bad_json).is_err());

        let grant_req = GrantMintReq {
            grant_id: Some([0x11; 16]),
            automation_id: [0x22; 16],
            workspace_id: [0x33; 16],
            dep_class: ScheduledGrantDepClass::RepoScoped,
            issuer_key_id: String::from("op-key-1"),
            repo_head_oid: vec![0xAA; 20],
            allow_head_drift: false,
            prompt_blake3: [0x44; 32],
            allowed_tools_blake3: [0x55; 32],
            max_runs: 5,
            max_usd_per_day_micro_usd: 1_000_000,
            max_usd_total_micro_usd: 2_000_000,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            not_before_ns: 100,
            expires_ns: 200,
            issuer_pubkey: [0x66; 32],
            signature: vec![0x77; 64],
        };
        let grant_raw =
            postcard::to_allocvec(&grant_req).unwrap_or_else(|e| panic!("postcard encode: {e}"));
        let grant_back: GrantMintReq =
            postcard::from_bytes(&grant_raw).unwrap_or_else(|e| panic!("postcard decode: {e}"));
        assert_eq!(grant_back, grant_req);
    }
}
