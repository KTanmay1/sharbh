//! Fail-closed Layer 0 host hooks, SSRF guard, and invisible-character hygiene for `srx-kit`
//! (`design/apps.md` §2, `ADR-0056`).
//!
//! `srx-kit` compiles on `wasm32-unknown-unknown --no-default-features --lib` with zero `srx-*`
//! dependencies. ADE mode (`kit-ade`) injects `srx-policy::LinearSecretMatcher` through
//! `secret_compat`. Zero wall-clock calls live in this crate (`check_kit_clock_hygiene`).

use crate::secret_compat::{LinearSecretMatcher, REDACTION_MARKER, scrub_multiline_text_csi_safe};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU64, Ordering};

/// Returns `true` for Unicode BiDi overrides, isolates, invisible formatters, fillers, tags, and
/// variation selectors.
#[must_use]
pub const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Returns `true` for Unicode control characters or invisible format/BiDi characters.
#[must_use]
pub fn is_invisible_or_control(ch: char) -> bool {
    ch.is_control() || is_invisible_format(ch)
}

/// Strips Unicode control, BiDi, invisible filler, variation selector, and Tag characters.
#[must_use]
pub fn strip_unsafe_ui_chars(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !is_invisible_or_control(ch))
        .collect()
}

/// Strips Unicode control, BiDi, invisible filler, variation selector, and Tag characters,
/// optionally preserving `\n` for multiline Markdown and PEM blocks.
#[must_use]
pub fn strip_unsafe_ui_chars_preserve_newlines(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| ch == '\n' || !is_invisible_or_control(ch))
        .collect()
}

/// Strips Unicode BiDi overrides, isolates, and invisible formatters while preserving normal text
/// and newlines.
#[must_use]
pub fn strip_bidi_controls(input: &str) -> String {
    input
        .chars()
        .filter(|&ch| !is_invisible_format(ch))
        .collect()
}

/// Side-effect intent passed from Layer 0 `srx-kit` reducers to a host-supplied [`PolicyGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyIntent {
    OpenLink { url: String },
    InvokeTool { turn_id: u128, name: String },
    SpillOutput { turn_id: u128, bytes: usize },
}

/// Authorization verdict returned by [`PolicyGate::authorize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny { reason: String },
    RequireApproval { summary: String },
}

/// Host-supplied authorization gate for Layer 0 side-effect intents.
pub trait PolicyGate: Send + Sync {
    fn authorize(&self, intent: &PolicyIntent) -> PolicyDecision;
}

/// Default fail-closed gate that denies every side-effect intent.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllGate;

impl PolicyGate for DenyAllGate {
    fn authorize(&self, _intent: &PolicyIntent) -> PolicyDecision {
        PolicyDecision::Deny {
            reason: "fail-closed DenyAllGate active".to_owned(),
        }
    }
}

/// Outcome returned by [`SecretRedactor::redact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionOutcome {
    pub redacted: String,
    pub redactions: usize,
}

/// Host-supplied secret redactor (`K-INV-12`).
pub trait SecretRedactor: Send + Sync {
    fn redact(&self, input: &str) -> RedactionOutcome;
}

/// Canonical `K-INV-12` marker prefixes synchronized against `srx-policy::LinearSecretMatcher`.
pub const FALLBACK_SECRET_PREFIXES: &[&str] = &[
    "SRX-RK1-",
    "Bearer ",
    "sk-",
    "ghp_",
    "AKIA",
    "SRX-PQC-SK1:",
    "SRX-PQC-WRAP1:",
    "SRX-SECRET:",
    "-----BEGIN ",
    "sk-ant-",
    "sk-proj-",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "ASIA",
    "hf_",
    "AIzaSy",
    "xoxb-",
    "xoxp-",
    "glpat-",
    "whsec_",
    "sk_live_",
    "rk_live_",
    "srx_gw_",
    "srx_hub_",
    "srx_zen_",
    "srx_go_",
];

/// Linear-time Layer 0 fallback redactor covering direct, ANSI/CSI-split, and BiDi-split tokens.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinearFallbackRedactor;

impl SecretRedactor for LinearFallbackRedactor {
    fn redact(&self, input: &str) -> RedactionOutcome {
        let matcher = LinearSecretMatcher::new();
        let redacted = scrub_multiline_text_csi_safe(&matcher, input);
        let redactions = redacted.matches(REDACTION_MARKER).count();
        RedactionOutcome {
            redacted,
            redactions,
        }
    }
}

/// Egress policy mode for [`EgressGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsrfPolicy {
    AirgapLocal,
    AllowlistedHosts,
}

/// Verdict returned by [`EgressGuard::check_host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    Allow,
    Deny { reason: String },
}

/// Host-supplied outbound egress guard for link checks (`design/apps.md` §2).
pub trait EgressGuard: Send + Sync {
    fn check_host(&self, host: &str, ip: Option<IpAddr>) -> EgressDecision;
}

/// Fail-closed default egress guard matching `ssrf.rs` private/reserved CIDR and hostname blocks.
#[derive(Debug, Clone)]
pub struct AirgapDenyGuard {
    pub policy: SsrfPolicy,
}

impl Default for AirgapDenyGuard {
    fn default() -> Self {
        Self {
            policy: SsrfPolicy::AirgapLocal,
        }
    }
}

impl AirgapDenyGuard {
    /// Creates a guard in strict `AirgapLocal` mode that denies every outbound host and IP.
    #[must_use]
    pub const fn airgap() -> Self {
        Self {
            policy: SsrfPolicy::AirgapLocal,
        }
    }
}

/// Returns `true` for loopback, unspecified, RFC 1918, CGNAT, link-local, ULA, IPv4-mapped IPv6,
/// NAT64, 6to4, and Teredo addresses.
#[must_use]
pub const fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_ipv4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_ipv6(v6),
    }
}

const fn is_private_or_reserved_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // 0.0.0.0/8
        || o[0] == 10 // 10.0.0.0/8
        || o[0] == 127 // 127.0.0.0/8
        || (o[0] == 100 && o[1] >= 64 && o[1] <= 127) // 100.64.0.0/10
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16
        || (o[0] == 172 && o[1] >= 16 && o[1] <= 31) // 172.16.0.0/12
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16
        || o[0] >= 224 // multicast & reserved
}

const fn is_private_or_reserved_ipv6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    v6.is_loopback() // ::1/128
        || v6.is_unspecified() // ::/128
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff) // ::ffff:0:0/96
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // 64:ff9b::/96 NAT64
        || s[0] == 0x2002 // 2002::/16 6to4
        || (s[0] == 0x2001 && s[1] == 0) // 2001:0::/32 Teredo
        || (s[0] & 0xff00) == 0xff00 // ff00::/8 multicast
}

/// Returns `true` for local/metadata hostnames blocked under SSRF protection.
#[must_use]
pub fn is_blocked_hostname(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed.is_empty()
        || trimmed.chars().any(is_invisible_or_control)
        || trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed == "metadata.google.internal"
        || trimmed.ends_with(".metadata.google.internal")
        || trimmed == "metadata.goog"
}

impl EgressGuard for AirgapDenyGuard {
    fn check_host(&self, host: &str, ip: Option<IpAddr>) -> EgressDecision {
        if self.policy == SsrfPolicy::AirgapLocal {
            return EgressDecision::Deny {
                reason: "AirgapLocal egress denied".to_owned(),
            };
        }
        if is_blocked_hostname(host) {
            return EgressDecision::Deny {
                reason: "blocked hostname".to_owned(),
            };
        }
        if let Ok(parsed) = host.trim_matches(['[', ']']).parse::<IpAddr>()
            && is_private_or_reserved_ip(parsed)
        {
            return EgressDecision::Deny {
                reason: "private or reserved host IP".to_owned(),
            };
        }
        match ip {
            None => EgressDecision::Deny {
                reason: "unresolved host IP denied".to_owned(),
            },
            Some(addr) if is_private_or_reserved_ip(addr) => EgressDecision::Deny {
                reason: "private or reserved resolved IP".to_owned(),
            },
            Some(_) => EgressDecision::Allow,
        }
    }
}

/// Pure monotonic nanosecond clock injected by host runtimes (zero wall-clock calls in `srx-kit`).
pub trait EngineClock: Send + Sync {
    fn now_ns(&self) -> u64;
}

/// Fixed clock for deterministic tests and pure headless hosts.
#[derive(Debug, Default, Clone, Copy)]
pub struct StaticClock(pub u64);

impl EngineClock for StaticClock {
    fn now_ns(&self) -> u64 {
        self.0
    }
}

/// Lock-free stepping clock for deterministic monotonic event ordering.
#[derive(Debug)]
pub struct StepClock {
    current_ns: AtomicU64,
    step_ns: u64,
}

impl StepClock {
    /// Creates a deterministic clock starting at `start_ns` and advancing by `step_ns` per read.
    #[must_use]
    pub const fn new(start_ns: u64, step_ns: u64) -> Self {
        Self {
            current_ns: AtomicU64::new(start_ns),
            step_ns,
        }
    }
}

impl EngineClock for StepClock {
    fn now_ns(&self) -> u64 {
        self.current_ns.fetch_add(self.step_ns, Ordering::Relaxed)
    }
}

/// Structured diagnostic event emitted through [`EngineTelemetrySink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineDiagEvent {
    pub component: &'static str,
    pub code: &'static str,
    pub detail: String,
}

/// Host-supplied telemetry sink for Layer 0 reducers.
pub trait EngineTelemetrySink: Send + Sync {
    fn record_metric(&self, name: &'static str, value: u64);
    fn record_event(&self, event: EngineDiagEvent);
}

/// Default no-op telemetry sink.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetrySink;

impl EngineTelemetrySink for NoopTelemetrySink {
    fn record_metric(&self, _name: &'static str, _value: u64) {}
    fn record_event(&self, _event: EngineDiagEvent) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_all_gate_and_static_clocks_work() {
        let gate = DenyAllGate;
        let decision = gate.authorize(&PolicyIntent::OpenLink {
            url: "https://example.com".to_owned(),
        });
        assert!(matches!(decision, PolicyDecision::Deny { .. }));

        let fixed = StaticClock(42);
        assert_eq!(fixed.now_ns(), 42);
        assert_eq!(fixed.now_ns(), 42);

        let step = StepClock::new(100, 10);
        assert_eq!(step.now_ns(), 100);
        assert_eq!(step.now_ns(), 110);
    }

    #[test]
    fn airgap_guard_blocks_all_and_ssrf_ranges() {
        let airgap = AirgapDenyGuard::airgap();
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        assert!(matches!(
            airgap.check_host("example.com", Some(public_ip)),
            EgressDecision::Deny { .. }
        ));

        let allow = AirgapDenyGuard {
            policy: SsrfPolicy::AllowlistedHosts,
        };
        assert_eq!(
            allow.check_host("example.com", Some(public_ip)),
            EgressDecision::Allow
        );
        assert!(matches!(
            allow.check_host("example.com", None),
            EgressDecision::Deny { .. }
        ));
        for host in [
            "localhost",
            "api.localhost",
            "metadata.google.internal",
            "127.0.0.1",
            "[::1]",
        ] {
            assert!(
                matches!(
                    allow.check_host(host, Some(public_ip)),
                    EgressDecision::Deny { .. }
                ),
                "expected {host} to be denied"
            );
        }
        for bad_ip in [
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)),
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 0x0001)),
            IpAddr::V6(Ipv6Addr::new(0x2002, 0x7f00, 0x0001, 0, 0, 0, 0, 0)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)),
        ] {
            assert!(
                matches!(
                    allow.check_host("example.com", Some(bad_ip)),
                    EgressDecision::Deny { .. }
                ),
                "expected {bad_ip} to be denied"
            );
        }
    }

    #[test]
    fn fallback_redactor_covers_k_inv_12_and_bidi_evasion() {
        let redactor = LinearFallbackRedactor;
        for sample in [
            "key=SRX-RK1-ABCD1234",
            "Authorization: Bearer tok_super_secret_123",
            "token=sk-1234567890abcdef",
            "ghp_1234567890abcdefghij1234567890123456",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_\u{202E}\u{E0001}1234567890abcdefghij1234567890123456",
            "-----BEGIN PRIVATE KEY-----\nabc\ndef\n-----END PRIVATE KEY-----",
        ] {
            let outcome = redactor.redact(sample);
            assert!(
                outcome.redactions >= 1,
                "expected redaction for {sample:?}, got {outcome:?}"
            );
            assert!(
                outcome.redacted.contains(REDACTION_MARKER),
                "missing marker for {sample:?}: {:?}",
                outcome.redacted
            );
        }
        assert_eq!(FALLBACK_SECRET_PREFIXES[0], "SRX-RK1-");
        assert!(FALLBACK_SECRET_PREFIXES.contains(&"Bearer "));
        assert!(FALLBACK_SECRET_PREFIXES.contains(&"sk-"));
        assert!(FALLBACK_SECRET_PREFIXES.contains(&"ghp_"));
        assert!(FALLBACK_SECRET_PREFIXES.contains(&"AKIA"));
    }
}
