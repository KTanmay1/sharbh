//! Re-exported pure Layer 0 browser hooks from `netrh` plus `worker` ADE adapters.

pub use netrh::hooks::{
    AirgapDenyGuard, BrowserEgressTier, BrowserHooks, BrowserTrustRank, DenyAllGate, EgressGuard,
    EngineClock, EngineDiagEvent, EngineEffectIntent, EngineTelemetrySink,
    FALLBACK_SECRET_PREFIXES, LinearFallbackRedactor, NoopTelemetrySink, PolicyDecision,
    PolicyGate, RedactOutcome, SecretRedactor, SsrfPolicy, StaticClock, check_ip_allowed_pure,
    is_invisible_format, is_invisible_or_control, is_valid_flat_localhost_pure,
};

#[cfg(not(target_arch = "wasm32"))]
pub use netrh::hooks::SystemClock;

/// Converts `srx_proto::EgressTier` into `netrh::hooks::BrowserEgressTier`.
#[cfg(feature = "worker")]
pub const fn to_browser_egress_tier(tier: srx_proto::EgressTier) -> BrowserEgressTier {
    match tier {
        srx_proto::EgressTier::AirgapLocal => BrowserEgressTier::AirgapLocal,
        srx_proto::EgressTier::LanVpnMesh => BrowserEgressTier::LanVpnMesh,
        srx_proto::EgressTier::InternetRelay => BrowserEgressTier::InternetRelay,
    }
}

/// Converts `srx_proto::TrustRank` into `netrh::hooks::BrowserTrustRank`.
#[cfg(feature = "worker")]
pub const fn to_browser_trust_rank(rank: srx_proto::TrustRank) -> BrowserTrustRank {
    match rank {
        srx_proto::TrustRank::UntrustedExternal => BrowserTrustRank::UntrustedExternal,
        srx_proto::TrustRank::RepoUnverified => BrowserTrustRank::RepoUnverified,
        srx_proto::TrustRank::ToolOutput => BrowserTrustRank::ToolOutput,
        srx_proto::TrustRank::VerifiedArtifact => BrowserTrustRank::VerifiedArtifact,
        srx_proto::TrustRank::OperatorSigned => BrowserTrustRank::OperatorSigned,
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
        netrh::hooks::default_redactor()
    }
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
