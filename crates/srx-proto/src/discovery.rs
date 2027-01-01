//! `#![no_std]` + `alloc` wire contracts for zero-config offline host discovery (`0x0381..=0x0382`).
//! Negotiated via [`crate::EXT_CAP_HOST_DISCOVERY_V1`] inside `EXT_TAG_CAP_EXT_V2` (`0x0009`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};

/// Fetch or refresh the ephemeral host discovery snapshot (`0x0381`, `Lane::Quota`).
pub const CMD_HOST_DISCOVERY_STATUS: u16 = 0x0381;
/// Explain resolved configuration keys with `EffectiveConfigSource` (`0x0382`, `Lane::Quota`).
pub const CMD_CONFIG_EXPLAIN: u16 = 0x0382;
/// Daemon event topic published when Phase 1A or Phase 1B updates the snapshot.
pub const HOST_DISCOVERY_EVENT_TOPIC: &str = "host_discovery.updated";

/// Hard upper bound for `HostDiscoveryStatusReq::wait_budget_ms`.
pub const MAX_DISCOVERY_WAIT_BUDGET_MS: u16 = 150;
/// Maximum shadow account entries returned in one `HostDiscoveryStatusResp`.
pub const MAX_DISCOVERY_ACCOUNTS: usize = 64;
/// Maximum `PATH` entries returned in one `HostDetectedDefaultsDto`.
pub const MAX_DISCOVERY_PATH_ENTRIES: usize = 128;
/// Maximum redacted proxy hints returned in one `HostDetectedDefaultsDto`.
pub const MAX_DISCOVERY_PROXY_HINTS: usize = 16;
/// Maximum config keys accepted by one `ConfigExplainReq`.
pub const MAX_CONFIG_EXPLAIN_KEYS: usize = 64;
/// Maximum UTF-8 bytes accepted or emitted for one discovery text field.
pub const MAX_DISCOVERY_TEXT_BYTES: usize = 512;

/// Strips invisible/control characters and bounds UTF-8 byte length cleanly.
#[must_use]
pub fn sanitize_discovery_text(raw: &str, max_bytes: usize) -> String {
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

/// Source precedence reported by `CMD_CONFIG_EXPLAIN` (`0x0382`), separate from frozen `ConfigLayer` (`0..=4`).
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize_repr, Deserialize_repr,
)]
pub enum EffectiveConfigSource {
    BuiltIn = 0,
    HostDetected = 1,
    UserGlobal = 2,
    TrustedRepoHead = 3,
    Cli = 4,
    OrgMdm = 5,
}

impl EffectiveConfigSource {
    /// Returns a stable lowercase provenance label for CLI and UI display.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::BuiltIn => "built-in",
            Self::HostDetected => "host-detected",
            Self::UserGlobal => "user-global",
            Self::TrustedRepoHead => "trusted-repo-head",
            Self::Cli => "cli",
            Self::OrgMdm => "org-mdm",
        }
    }
}

/// Lifecycle stage of the asynchronous two-phase discovery pipeline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeStage {
    #[default]
    Pending,
    LocalReady,
    FullReady,
    Degraded,
}

/// Raw host observation for one discovered account or external CLI footprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedState {
    ActiveLocal,
    DetectedUnconfirmed,
    Promoted,
    BinaryOnly,
    SessionMetadataPresent,
    RejectedUnowned,
}

/// Query-time policy evaluation decoupled from raw `ObservedState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVerdict {
    Allowed,
    BlockedByAirgap,
    BlockedByMdm,
    NeedsConfirmation,
}

/// Mechanism used to hydrate `PATH` on the host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathHydrationMode {
    #[default]
    StaticOnly,
    LoginShell,
    TimedOut,
    SkippedNonPosix,
    DisabledByMdm,
}

/// Request payload for `CMD_HOST_DISCOVERY_STATUS` (`0x0381`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDiscoveryStatusReq {
    #[serde(default)]
    pub force_refresh: bool,
    #[serde(default)]
    pub wait_budget_ms: Option<u16>,
    #[serde(default)]
    pub surface_kind: Option<String>,
}

impl HostDiscoveryStatusReq {
    /// Returns the bounded wait budget clamped to `MAX_DISCOVERY_WAIT_BUDGET_MS`.
    #[must_use]
    pub fn clamped_wait_budget_ms(&self) -> u16 {
        self.wait_budget_ms
            .unwrap_or(0)
            .min(MAX_DISCOVERY_WAIT_BUDGET_MS)
    }

    /// Returns `true` when `surface_kind` identifies a read-only TV or kiosk client.
    #[must_use]
    pub fn is_kiosk_surface(&self) -> bool {
        let Some(ref kind) = self.surface_kind else {
            return false;
        };
        let norm = kind.trim();
        norm.eq_ignore_ascii_case("tv") || norm.eq_ignore_ascii_case("tv_kiosk")
    }
}

/// Redacted HTTP proxy hint discovered from ambient environment variables.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyHintDto {
    pub env_key: String,
    pub redacted_url: String,
    pub credentials_stripped: bool,
    pub verdict: PolicyVerdict,
}

/// Read-only `HostDetected` shadow defaults strictly below `UserGlobal`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDetectedDefaultsDto {
    #[serde(default)]
    pub path_entries: Vec<String>,
    #[serde(default)]
    pub git_user_name: Option<String>,
    #[serde(default)]
    pub git_user_email: Option<String>,
    #[serde(default)]
    pub git_signing_key: Option<String>,
    #[serde(default)]
    pub gpg_format: Option<String>,
    #[serde(default)]
    pub ssh_pub_keys: Vec<String>,
    #[serde(default)]
    pub proxy_hints: Vec<ProxyHintDto>,
}

/// One non-PII entry inside the ephemeral `ShadowAccountInventory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowAccountDto {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub default_billing_class: String,
    pub trust_ring_hint: String,
    pub observed: ObservedState,
    pub verdict: PolicyVerdict,
    pub source_kind: String,
    /// Usage provenance: `"official_header"`, `"local_ledger"`, or `"none"`.
    #[serde(default)]
    pub usage_source: String,
}

/// Structured timing and safety counters surfaced in `srx doctor --json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDiscoveryDiagnostics {
    pub discovery_epoch: u64,
    pub phase0_ms: u32,
    pub phase1a_ms: u32,
    pub phase1b_ms: u32,
    pub path_hydration_mode: PathHydrationMode,
    pub local_engines_accepted: u16,
    pub local_engines_rejected_unowned_uid: u16,
    pub symlink_skips: u16,
    pub mdm_suppressed_probes: u16,
    #[serde(default)]
    pub counts_by_state: BTreeMap<String, u16>,
}

/// Response payload for `CMD_HOST_DISCOVERY_STATUS` (`0x0381`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDiscoveryStatusResp {
    pub discovery_epoch: u64,
    pub probe_stage: ProbeStage,
    pub debounced: bool,
    pub retry_after_ms: u32,
    pub defaults: HostDetectedDefaultsDto,
    #[serde(default)]
    pub accounts: Vec<ShadowAccountDto>,
    pub diagnostics: HostDiscoveryDiagnostics,
}

impl HostDiscoveryStatusResp {
    /// Verifies response collection counts stay within hard wire caps.
    pub fn validate_bounds(&self) -> Result<(), &'static str> {
        if self.accounts.len() > MAX_DISCOVERY_ACCOUNTS {
            return Err("host discovery accounts exceed MAX_DISCOVERY_ACCOUNTS");
        }
        if self.defaults.path_entries.len() > MAX_DISCOVERY_PATH_ENTRIES {
            return Err("host discovery path_entries exceed MAX_DISCOVERY_PATH_ENTRIES");
        }
        if self.defaults.proxy_hints.len() > MAX_DISCOVERY_PROXY_HINTS {
            return Err("host discovery proxy_hints exceed MAX_DISCOVERY_PROXY_HINTS");
        }
        Ok(())
    }
}

/// Push event payload emitted on `HOST_DISCOVERY_EVENT_TOPIC`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDiscoveryEventPayload {
    pub discovery_epoch: u64,
    pub probe_stage: ProbeStage,
}

/// Request payload for `CMD_CONFIG_EXPLAIN` (`0x0382`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigExplainReq {
    #[serde(default)]
    pub keys: Vec<String>,
}

impl ConfigExplainReq {
    /// Verifies requested key count and per-key byte length stay bounded.
    pub fn validate_bounds(&self) -> Result<(), &'static str> {
        if self.keys.len() > MAX_CONFIG_EXPLAIN_KEYS {
            return Err("config explain keys exceed MAX_CONFIG_EXPLAIN_KEYS");
        }
        if self.keys.iter().any(|k| k.len() > MAX_DISCOVERY_TEXT_BYTES) {
            return Err("config explain key exceeds MAX_DISCOVERY_TEXT_BYTES");
        }
        Ok(())
    }
}

/// One resolved configuration entry paired with its effective provenance layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigExplainEntry {
    pub key: String,
    pub value_redacted: String,
    pub source: EffectiveConfigSource,
}

/// Response payload for `CMD_CONFIG_EXPLAIN` (`0x0382`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigExplainResp {
    #[serde(default)]
    pub entries: Vec<ConfigExplainEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigLayer;
    use alloc::vec;

    #[test]
    fn effective_config_source_order_and_serde_repr() -> Result<(), String> {
        let ordered = [
            EffectiveConfigSource::BuiltIn,
            EffectiveConfigSource::HostDetected,
            EffectiveConfigSource::UserGlobal,
            EffectiveConfigSource::TrustedRepoHead,
            EffectiveConfigSource::Cli,
            EffectiveConfigSource::OrgMdm,
        ];
        for (idx, &src) in ordered.iter().enumerate() {
            assert_eq!(src as u8, idx as u8);
            let encoded = serde_json::to_string(&src).map_err(|e| alloc::format!("{e}"))?;
            assert_eq!(encoded, alloc::format!("{idx}"));
            let decoded: EffectiveConfigSource =
                serde_json::from_str(&encoded).map_err(|e| alloc::format!("{e}"))?;
            assert_eq!(decoded, src);
            assert!(!src.as_label().is_empty());
        }
        assert!(EffectiveConfigSource::BuiltIn < EffectiveConfigSource::HostDetected);
        assert!(EffectiveConfigSource::HostDetected < EffectiveConfigSource::UserGlobal);
        assert!(EffectiveConfigSource::UserGlobal < EffectiveConfigSource::OrgMdm);

        assert_eq!(ConfigLayer::BuiltIn as u8, 0);
        assert_eq!(ConfigLayer::UserGlobal as u8, 1);
        assert_eq!(ConfigLayer::TrustedRepoHead as u8, 2);
        assert_eq!(ConfigLayer::Cli as u8, 3);
        assert_eq!(ConfigLayer::OrgMdm as u8, 4);
        Ok(())
    }

    #[test]
    fn status_req_clamp_kiosk_and_deny_unknown() {
        let req = HostDiscoveryStatusReq::default();
        assert_eq!(req.clamped_wait_budget_ms(), 0);
        assert!(!req.is_kiosk_surface());

        let req_mid = HostDiscoveryStatusReq {
            force_refresh: true,
            wait_budget_ms: Some(50),
            surface_kind: Some("  TV_KIOSK ".into()),
        };
        assert_eq!(req_mid.clamped_wait_budget_ms(), 50);
        assert!(req_mid.is_kiosk_surface());

        let req_max = HostDiscoveryStatusReq {
            force_refresh: false,
            wait_budget_ms: Some(9_999),
            surface_kind: Some("desktop".into()),
        };
        assert_eq!(
            req_max.clamped_wait_budget_ms(),
            MAX_DISCOVERY_WAIT_BUDGET_MS
        );
        assert!(!req_max.is_kiosk_surface());

        let req_tv = HostDiscoveryStatusReq {
            surface_kind: Some("tv".into()),
            ..Default::default()
        };
        assert!(req_tv.is_kiosk_surface());

        let bad = r#"{"force_refresh":false,"extra":1}"#;
        assert!(serde_json::from_str::<HostDiscoveryStatusReq>(bad).is_err());
    }

    #[test]
    fn dto_round_trips_and_deny_unknown_fields() -> Result<(), String> {
        let mut counts = BTreeMap::new();
        counts.insert(String::from("ActiveLocal"), 1);

        let resp = HostDiscoveryStatusResp {
            discovery_epoch: 7,
            probe_stage: ProbeStage::LocalReady,
            debounced: false,
            retry_after_ms: 0,
            defaults: HostDetectedDefaultsDto {
                path_entries: vec![String::from("/opt/homebrew/bin")],
                git_user_name: Some(String::from("Sarvex")),
                proxy_hints: vec![ProxyHintDto {
                    env_key: String::from("HTTPS_PROXY"),
                    redacted_url: String::from("http://proxy.corp:8080"),
                    credentials_stripped: true,
                    verdict: PolicyVerdict::BlockedByAirgap,
                }],
                ..Default::default()
            },
            accounts: vec![ShadowAccountDto {
                account_fp: String::from("0123456789ab"),
                provider: String::from("anthropic"),
                handle_label: String::from("host-env:ANTHROPIC_API_KEY"),
                default_billing_class: String::from("byok_direct"),
                trust_ring_hint: String::from("personal"),
                observed: ObservedState::DetectedUnconfirmed,
                verdict: PolicyVerdict::NeedsConfirmation,
                source_kind: String::from("env"),
                usage_source: String::from("none"),
            }],
            diagnostics: HostDiscoveryDiagnostics {
                discovery_epoch: 7,
                phase0_ms: 1,
                phase1a_ms: 18,
                phase1b_ms: 0,
                path_hydration_mode: PathHydrationMode::StaticOnly,
                local_engines_accepted: 1,
                local_engines_rejected_unowned_uid: 0,
                symlink_skips: 0,
                mdm_suppressed_probes: 0,
                counts_by_state: counts,
            },
        };
        resp.validate_bounds().map_err(String::from)?;
        let raw = serde_json::to_string(&resp).map_err(|e| alloc::format!("{e}"))?;
        let back: HostDiscoveryStatusResp =
            serde_json::from_str(&raw).map_err(|e| alloc::format!("{e}"))?;
        assert_eq!(back, resp);
        assert!(serde_json::from_str::<HostDiscoveryStatusResp>(r#"{"unknown":true}"#).is_err());

        let ev = HostDiscoveryEventPayload {
            discovery_epoch: 7,
            probe_stage: ProbeStage::FullReady,
        };
        let ev_raw = serde_json::to_string(&ev).map_err(|e| alloc::format!("{e}"))?;
        assert_eq!(
            serde_json::from_str::<HostDiscoveryEventPayload>(&ev_raw)
                .map_err(|e| alloc::format!("{e}"))?,
            ev
        );
        assert!(
            serde_json::from_str::<HostDiscoveryEventPayload>(
                r#"{"discovery_epoch":1,"probe_stage":"Pending","extra":true}"#
            )
            .is_err()
        );

        let explain_req = ConfigExplainReq {
            keys: vec![String::from("git.user_name")],
        };
        explain_req.validate_bounds().map_err(String::from)?;
        let explain_resp = ConfigExplainResp {
            entries: vec![ConfigExplainEntry {
                key: String::from("git.user_name"),
                value_redacted: String::from("Sarvex"),
                source: EffectiveConfigSource::HostDetected,
            }],
        };
        let er_raw = serde_json::to_string(&explain_resp).map_err(|e| alloc::format!("{e}"))?;
        assert_eq!(
            serde_json::from_str::<ConfigExplainResp>(&er_raw)
                .map_err(|e| alloc::format!("{e}"))?,
            explain_resp
        );
        assert!(serde_json::from_str::<ConfigExplainReq>(r#"{"extra":1}"#).is_err());
        assert!(serde_json::from_str::<ConfigExplainResp>(r#"{"extra":1}"#).is_err());
        Ok(())
    }

    #[test]
    fn validate_bounds_and_sanitize_discovery_text() {
        let mut resp = HostDiscoveryStatusResp {
            discovery_epoch: 1,
            probe_stage: ProbeStage::Pending,
            debounced: false,
            retry_after_ms: 0,
            defaults: HostDetectedDefaultsDto::default(),
            accounts: Vec::new(),
            diagnostics: HostDiscoveryDiagnostics::default(),
        };
        resp.defaults.path_entries = (0..=MAX_DISCOVERY_PATH_ENTRIES)
            .map(|i| alloc::format!("/p/{i}"))
            .collect();
        assert!(resp.validate_bounds().is_err());

        resp.defaults.path_entries.clear();
        resp.defaults.proxy_hints = (0..=MAX_DISCOVERY_PROXY_HINTS)
            .map(|_| ProxyHintDto {
                env_key: String::from("HTTP_PROXY"),
                redacted_url: String::from("http://p:8080"),
                credentials_stripped: false,
                verdict: PolicyVerdict::BlockedByAirgap,
            })
            .collect();
        assert!(resp.validate_bounds().is_err());

        resp.defaults.proxy_hints.clear();
        resp.accounts = (0..=MAX_DISCOVERY_ACCOUNTS)
            .map(|i| ShadowAccountDto {
                account_fp: alloc::format!("{i:012x}"),
                provider: String::from("openai"),
                handle_label: String::from("host-env:OPENAI_API_KEY"),
                default_billing_class: String::from("byok_direct"),
                trust_ring_hint: String::from("personal"),
                observed: ObservedState::DetectedUnconfirmed,
                verdict: PolicyVerdict::NeedsConfirmation,
                source_kind: String::from("env"),
                usage_source: String::from("none"),
            })
            .collect();
        assert!(resp.validate_bounds().is_err());

        let too_many_keys = ConfigExplainReq {
            keys: (0..=MAX_CONFIG_EXPLAIN_KEYS)
                .map(|i| alloc::format!("k{i}"))
                .collect(),
        };
        assert!(too_many_keys.validate_bounds().is_err());

        let oversize_key = ConfigExplainReq {
            keys: vec!["a".repeat(MAX_DISCOVERY_TEXT_BYTES + 1)],
        };
        assert!(oversize_key.validate_bounds().is_err());

        let cleaned = sanitize_discovery_text("ok\u{202E}bad\x00!ééé", 8);
        assert_eq!(cleaned, "okbad!é");
    }
}
