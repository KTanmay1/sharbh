//! Fail-closed Layer 0 host hooks and invisible-character hygiene for `srx-pty` (`design/apps.md` §2).
//!
//! `srx-pty::vt_core` intentionally omits `EgressGuard`; only `srx-webview` and outbound `chat_dag`
//! link checks require network egress authorization.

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

/// Side-effect intent passed from `srx-pty` to a host-supplied [`PolicyGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEffectIntent {
    ClipboardWrite { bytes: usize },
    OpenHyperlink { uri: String },
    SpawnSubprocess { program: String },
    StoreInlineImage { bytes: usize },
}

/// Authorization verdict returned by [`PolicyGate::authorize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
}

/// Host-supplied authorization gate for terminal side effects.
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

/// Host-supplied monotonic clock returning nanoseconds.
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

/// Structured diagnostic event emitted by Layer 0 terminal engines.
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
