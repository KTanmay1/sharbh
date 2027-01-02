//! Fail-closed Layer 0 host hooks, SSRF guard, and invisible-character hygiene for `srx-webview`
//! (`design/apps.md` §2, `ADR-0056`).
//!
//! `srx-webview::browser_core` compiles on `wasm32-unknown-unknown --no-default-features --lib`
//! with zero `srx-*` dependencies. ADE mode injects `srx-policy::LinearSecretMatcher`, `SystemClock`,
//! and `StderrTelemetrySink`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Returns `true` for Unicode BiDi overrides, isolates, invisible formatters, and fillers.
pub const fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Returns `true` for Unicode control characters or invisible format/BiDi characters.
pub fn is_invisible_or_control(c: char) -> bool {
    c.is_control() || is_invisible_format(c)
}

/// Layer 0 mirror of `srx_proto::EgressTier` used when `worker` is disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserEgressTier {
    AirgapLocal,
    LanVpnMesh,
    InternetRelay,
}

#[cfg(feature = "worker")]
impl From<BrowserEgressTier> for srx_proto::EgressTier {
    fn from(tier: BrowserEgressTier) -> Self {
        match tier {
            BrowserEgressTier::AirgapLocal => Self::AirgapLocal,
            BrowserEgressTier::LanVpnMesh => Self::LanVpnMesh,
            BrowserEgressTier::InternetRelay => Self::InternetRelay,
        }
    }
}

#[cfg(feature = "worker")]
impl From<srx_proto::EgressTier> for BrowserEgressTier {
    fn from(tier: srx_proto::EgressTier) -> Self {
        match tier {
            srx_proto::EgressTier::AirgapLocal => Self::AirgapLocal,
            srx_proto::EgressTier::LanVpnMesh => Self::LanVpnMesh,
            srx_proto::EgressTier::InternetRelay => Self::InternetRelay,
        }
    }
}

/// Layer 0 mirror of `srx_proto::TrustRank` used when `worker` is disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserTrustRank {
    UntrustedExternal,
    RepoUnverified,
    ToolOutput,
    VerifiedArtifact,
    OperatorSigned,
}

#[cfg(feature = "worker")]
impl From<BrowserTrustRank> for srx_proto::TrustRank {
    fn from(rank: BrowserTrustRank) -> Self {
        match rank {
            BrowserTrustRank::UntrustedExternal => Self::UntrustedExternal,
            BrowserTrustRank::RepoUnverified => Self::RepoUnverified,
            BrowserTrustRank::ToolOutput => Self::ToolOutput,
            BrowserTrustRank::VerifiedArtifact => Self::VerifiedArtifact,
            BrowserTrustRank::OperatorSigned => Self::OperatorSigned,
        }
    }
}

#[cfg(feature = "worker")]
impl From<srx_proto::TrustRank> for BrowserTrustRank {
    fn from(rank: srx_proto::TrustRank) -> Self {
        match rank {
            srx_proto::TrustRank::UntrustedExternal => Self::UntrustedExternal,
            srx_proto::TrustRank::RepoUnverified => Self::RepoUnverified,
            srx_proto::TrustRank::ToolOutput => Self::ToolOutput,
            srx_proto::TrustRank::VerifiedArtifact => Self::VerifiedArtifact,
            srx_proto::TrustRank::OperatorSigned => Self::OperatorSigned,
        }
    }
}

/// Side-effect intent passed from `srx-webview` to a host-supplied [`PolicyGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEffectIntent {
    Navigate { origin: String },
    InvokeElement { profile: String, handle: String },
    MountFrame { uri: String },
    InspectPdf { bytes: usize },
}

/// Authorization verdict returned by [`PolicyGate::authorize`] and [`EgressGuard::check_egress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
}

/// Host-supplied authorization gate for browser side effects.
pub trait PolicyGate: Send + Sync {
    fn authorize(&self, intent: &EngineEffectIntent) -> PolicyDecision;
}

/// Default fail-closed gate that denies every side-effect intent.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllGate;

impl PolicyGate for DenyAllGate {
    fn authorize(&self, _intent: &EngineEffectIntent) -> PolicyDecision {
        PolicyDecision::Deny
    }
}

/// Outcome returned by [`SecretRedactor::redact_str`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactOutcome {
    pub text: String,
    pub redacted_count: usize,
}

/// Host-supplied secret redactor (`K-INV-12`).
pub trait SecretRedactor: Send + Sync {
    fn redact_str(&self, input: &str) -> RedactOutcome;
}

/// Canonical `K-INV-12` marker prefixes mirrored against `srx-policy::LinearSecretMatcher`.
pub const FALLBACK_SECRET_PREFIXES: &[&str] = &[
    "SRX-RK1-",
    "Bearer ",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "ghp_",
    "github_pat_",
    "AKIA",
];

/// Linear-time Layer 0 fallback redactor covering direct and BiDi/invisible-split tokens.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinearFallbackRedactor;

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

fn redact_once(input: &str) -> RedactOutcome {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut redacted_count = 0usize;
    while i < bytes.len() {
        let mut matched_prefix: Option<&str> = None;
        for &prefix in FALLBACK_SECRET_PREFIXES {
            if bytes[i..].starts_with(prefix.as_bytes()) {
                matched_prefix = Some(prefix);
                break;
            }
        }
        if let Some(prefix) = matched_prefix {
            let start_tok = i + prefix.len();
            let mut end_tok = start_tok;
            while end_tok < bytes.len() && is_token_char(bytes[end_tok]) {
                end_tok += 1;
            }
            if end_tok > start_tok {
                if prefix == "Bearer " {
                    out.push_str("Bearer [REDACTED]");
                } else {
                    out.push_str("[REDACTED]");
                }
                redacted_count += 1;
                i = end_tok;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    RedactOutcome {
        text: out,
        redacted_count,
    }
}

impl SecretRedactor for LinearFallbackRedactor {
    fn redact_str(&self, input: &str) -> RedactOutcome {
        let first = redact_once(input);
        let stripped: String = first
            .text
            .chars()
            .filter(|&c| !is_invisible_format(c))
            .collect();
        if stripped.len() == first.text.len() {
            return first;
        }
        let second = redact_once(&stripped);
        RedactOutcome {
            text: if second.redacted_count > 0 {
                second.text
            } else {
                first.text
            },
            redacted_count: first.redacted_count.saturating_add(second.redacted_count),
        }
    }
}

/// ADE-mode redactor wrapping `srx_policy::LinearSecretMatcher` (`K-INV-12`).
#[cfg(feature = "worker")]
#[derive(Debug, Default, Clone, Copy)]
pub struct PolicySecretRedactor;

#[cfg(feature = "worker")]
impl SecretRedactor for PolicySecretRedactor {
    fn redact_str(&self, input: &str) -> RedactOutcome {
        use srx_policy::{LinearSecretMatcher, SecretMatcher};
        let matcher = LinearSecretMatcher::new();
        let (text, redacted_count) = matcher.redact(input);
        RedactOutcome {
            text,
            redacted_count: redacted_count as usize,
        }
    }
}

/// Returns the default secret redactor (`PolicySecretRedactor` in `worker`, fallback in Layer 0).
pub fn default_redactor() -> &'static dyn SecretRedactor {
    #[cfg(feature = "worker")]
    {
        static POLICY: PolicySecretRedactor = PolicySecretRedactor;
        &POLICY
    }
    #[cfg(not(feature = "worker"))]
    {
        static FALLBACK: LinearFallbackRedactor = LinearFallbackRedactor;
        &FALLBACK
    }
}

/// SSRF policy mode enforced by [`AirgapDenyGuard`] (`design/apps.md` §2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SsrfPolicy {
    /// Fail-closed default: denies every host and IP including unresolved `ip: None`.
    #[default]
    AirgapLocal,
    /// Allows strictly one port-pinned and origin-pinned loopback origin.
    PinnedLoopback { origin: String },
    /// Allows globally routable public IPs; blocks private/reserved/metadata ranges.
    InternetRelay { allow_lan_rfc1918: bool },
}

/// Host-supplied network egress guard (`core::net::IpAddr` keeps signatures `no_std`-compatible).
pub trait EgressGuard: Send + Sync {
    fn check_egress(&self, host: &str, ip: Option<IpAddr>) -> PolicyDecision;
}

/// Fail-closed default egress guard enforcing [`SsrfPolicy`] with `ssrf.rs` IP parity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AirgapDenyGuard {
    policy: SsrfPolicy,
}

impl AirgapDenyGuard {
    /// Creates an `AirgapLocal` guard that denies every host and IP.
    pub const fn airgap() -> Self {
        Self {
            policy: SsrfPolicy::AirgapLocal,
        }
    }

    /// Creates a guard enforcing the given [`SsrfPolicy`].
    pub fn with_policy(policy: SsrfPolicy) -> Self {
        Self { policy }
    }

    /// Returns the active [`SsrfPolicy`].
    pub fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    /// Checks a full `scheme://host[:port]` origin string against this guard.
    pub fn check_origin_egress(&self, origin: &str, ip: Option<IpAddr>) -> PolicyDecision {
        let norm_origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
        match &self.policy {
            SsrfPolicy::AirgapLocal => PolicyDecision::Deny,
            SsrfPolicy::PinnedLoopback { origin: pinned } => {
                let norm_pinned = pinned.trim().trim_end_matches('/').to_ascii_lowercase();
                if norm_origin == norm_pinned && ip.is_none_or(|addr| addr.is_loopback()) {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::Deny
                }
            }
            SsrfPolicy::InternetRelay { .. } => {
                let host = norm_origin
                    .split_once("://")
                    .map(|(_, rest)| rest)
                    .unwrap_or(&norm_origin);
                let bare = strip_port(host);
                self.check_egress(bare, ip)
            }
        }
    }
}

fn strip_port(authority: &str) -> &str {
    if let Some(after) = authority.strip_prefix('[') {
        after.split_once(']').map(|(v6, _)| v6).unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

fn is_nonstandard_ipv4_encoding(norm: &str) -> bool {
    if norm.is_empty() || norm.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    norm.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// Validates a flat `.localhost` hostname matching `LoopbackPreviewProxy::is_valid_flat_localhost`.
pub fn is_valid_flat_localhost_pure(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    let Some(label) = lower.strip_suffix(".localhost") else {
        return false;
    };
    !label.is_empty()
        && label.len() <= 63
        && !label.contains('.')
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Checks whether a parsed IPv4 or IPv6 address is permitted under `egress` (`ssrf.rs` parity).
pub fn check_ip_allowed_pure(
    ip: IpAddr,
    egress: BrowserEgressTier,
    allow_lan_rfc1918: bool,
) -> Result<(), &'static str> {
    if egress == BrowserEgressTier::AirgapLocal {
        return Err("airgap_local_denied");
    }
    match ip {
        IpAddr::V4(v4) => check_ipv4_allowed_pure(v4, egress, allow_lan_rfc1918),
        IpAddr::V6(v6) => check_ipv6_allowed_pure(v6, egress, allow_lan_rfc1918),
    }
}

fn check_ipv4_allowed_pure(
    ip: Ipv4Addr,
    egress: BrowserEgressTier,
    allow_lan_rfc1918: bool,
) -> Result<(), &'static str> {
    let o = ip.octets();
    if o[0] == 0 {
        return Err("ipv4_unspecified_0_8");
    }
    if ip.is_loopback() {
        return Err("ipv4_loopback");
    }
    if ip.is_link_local() {
        return Err("ipv4_link_local_metadata");
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Err("ipv4_cgnat_100_64_10");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return Err("ipv4_ietf_protocol_192_0_0_24");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return Err("ipv4_testnet_192_0_2_24");
    }
    if o[0] == 198 && (18..=19).contains(&o[1]) {
        return Err("ipv4_benchmark_198_18_15");
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return Err("ipv4_testnet_198_51_100_24");
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return Err("ipv4_testnet_203_0_113_24");
    }
    if ip.is_multicast() {
        return Err("ipv4_multicast");
    }
    if ip.is_broadcast() || o[0] >= 240 {
        return Err("ipv4_reserved_or_broadcast");
    }
    let is_rfc1918 = ip.is_private();
    if is_rfc1918 && !(egress == BrowserEgressTier::LanVpnMesh && allow_lan_rfc1918) {
        return Err("ipv4_rfc1918_private");
    }
    Ok(())
}

fn check_ipv6_allowed_pure(
    ip: Ipv6Addr,
    egress: BrowserEgressTier,
    allow_lan_rfc1918: bool,
) -> Result<(), &'static str> {
    let s = ip.segments();
    if ip.is_unspecified() {
        return Err("ipv6_unspecified");
    }
    if ip.is_loopback() {
        return Err("ipv6_loopback");
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return Err(check_ipv4_allowed_pure(mapped, egress, allow_lan_rfc1918)
            .err()
            .unwrap_or("ipv6_v4_mapped_denied"));
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Err("ipv6_link_local");
    }
    if ip.is_multicast() {
        return Err("ipv6_multicast");
    }
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return Err("ipv6_nat64");
    }
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0 {
        return Err("ipv6_benchmark_2001_2_48");
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return Err("ipv6_documentation_2001_db8_32");
    }
    if s[0] == 0x2002 {
        return Err("ipv6_6to4");
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return Err("ipv6_teredo");
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return Err("ipv6_ula_fc00_7");
    }
    Ok(())
}

impl EgressGuard for AirgapDenyGuard {
    fn check_egress(&self, host: &str, ip: Option<IpAddr>) -> PolicyDecision {
        match &self.policy {
            SsrfPolicy::AirgapLocal => PolicyDecision::Deny,
            SsrfPolicy::PinnedLoopback { origin } => {
                let norm_origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
                let pinned_auth = norm_origin
                    .split_once("://")
                    .map(|(_, rest)| rest)
                    .unwrap_or(&norm_origin);
                let pinned_host = strip_port(pinned_auth);
                let norm_host = host
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !norm_host.is_empty()
                    && norm_host == pinned_host
                    && ip.is_none_or(|addr| addr.is_loopback())
                {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::Deny
                }
            }
            SsrfPolicy::InternetRelay { allow_lan_rfc1918 } => {
                let Some(resolved) = ip else {
                    // Fail closed against DNS rebinding when IP is unresolved.
                    return PolicyDecision::Deny;
                };
                if host.chars().any(is_invisible_or_control) {
                    return PolicyDecision::Deny;
                }
                let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
                if trimmed.contains('%') {
                    return PolicyDecision::Deny;
                }
                let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
                if norm.is_empty()
                    || norm == "localhost"
                    || norm.ends_with(".localhost")
                    || norm.ends_with(".local")
                    || norm == "metadata.google.internal"
                    || is_nonstandard_ipv4_encoding(&norm)
                {
                    return PolicyDecision::Deny;
                }
                if let Ok(lit) = trimmed.parse::<IpAddr>()
                    && lit != resolved
                {
                    return PolicyDecision::Deny;
                }
                let tier = if *allow_lan_rfc1918 {
                    BrowserEgressTier::LanVpnMesh
                } else {
                    BrowserEgressTier::InternetRelay
                };
                if check_ip_allowed_pure(resolved, tier, *allow_lan_rfc1918).is_ok() {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::Deny
                }
            }
        }
    }
}

/// Host-supplied monotonic/Unix clock returning nanoseconds.
pub trait EngineClock: Send + Sync {
    fn now_ns(&self) -> u64;
}

/// Deterministic fixed clock for tests and pure `wasm32` hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticClock(pub u64);

impl EngineClock for StaticClock {
    fn now_ns(&self) -> u64 {
        self.0
    }
}

/// Native wall-clock adapter implementing [`EngineClock`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

#[cfg(not(target_arch = "wasm32"))]
impl EngineClock for SystemClock {
    fn now_ns(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// Structured diagnostic event emitted by Layer 0 browser engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineDiagEvent {
    pub code: &'static str,
    pub message: String,
}

/// Host-supplied telemetry sink (`.srxcap` ring in standalone mode, `srx-telemetry` in ADE mode).
pub trait EngineTelemetrySink: Send + Sync {
    fn record_metric(&self, name: &'static str, value: u64);
    fn record_event(&self, event: EngineDiagEvent);
}

/// Default no-op telemetry sink for pure headless embeds.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetrySink;

impl EngineTelemetrySink for NoopTelemetrySink {
    fn record_metric(&self, _name: &'static str, _value: u64) {}
    fn record_event(&self, _event: EngineDiagEvent) {}
}

/// Native worker telemetry sink writing sanitized diagnostic lines directly to `stderr`.
#[cfg(feature = "worker")]
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrTelemetrySink;

#[cfg(feature = "worker")]
impl EngineTelemetrySink for StderrTelemetrySink {
    fn record_metric(&self, _name: &'static str, _value: u64) {}

    fn record_event(&self, event: EngineDiagEvent) {
        use std::io::Write;
        let line = if event.code.is_empty() {
            format!("{}\n", event.message)
        } else {
            format!("[{}] {}\n", event.code, event.message)
        };
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(line.as_bytes());
    }
}

/// Shared boxed hook bundle used by Layer 0 engines.
#[derive(Clone)]
pub struct BrowserHooks {
    pub egress: Arc<dyn EgressGuard>,
    pub policy: Arc<dyn PolicyGate>,
    pub redactor: Arc<dyn SecretRedactor>,
    pub clock: Arc<dyn EngineClock>,
    pub telemetry: Arc<dyn EngineTelemetrySink>,
}

impl Default for BrowserHooks {
    fn default() -> Self {
        Self {
            egress: Arc::new(AirgapDenyGuard::airgap()),
            policy: Arc::new(DenyAllGate),
            redactor: Arc::new(LinearFallbackRedactor),
            clock: Arc::new(StaticClock(0)),
            telemetry: Arc::new(NoopTelemetrySink),
        }
    }
}
