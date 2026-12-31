//! Scrubbed `OTLP` error skeleton intake for `RFC-C2` runtime twins (`design/twin.md`).

use crate::error::TelemetryError;
use crate::otlp::map_span_to_otlp_json;
use crate::scrub::scrub_span_event;
use serde_json::{Value, json};
use srx_policy::LinearSecretMatcher;
use srx_proto::{AdeSpanEvent, is_invisible_or_control};

/// Hard ceiling for one distilled scrubbed `OTLP` error skeleton (`4 KiB`).
pub const MAX_TWIN_SKELETON_BYTES: usize = 4 * 1024;
const MAX_TWIN_SKELETON_SPANS: usize = 64;
const MAX_TWIN_ATTRS_PER_SPAN: usize = 64;

/// Attribute keys dropped unconditionally during skeleton intake (raw dumps, headers, bodies).
const FORBIDDEN_SKELETON_KEYS: &[&str] = &[
    "authorization",
    "proxyauthorization",
    "cookie",
    "setcookie",
    "xapikey",
    "xauthtoken",
    "xsessiontoken",
    "xcsrftoken",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "clientsecret",
    "privatekey",
    "password",
    "passwd",
    "secret",
    "httprequestbody",
    "httpresponsebody",
    "dbstatementraw",
    "heapdump",
    "coredump",
    "rawdump",
    "dbdump",
    "envdump",
];

/// Distilled, policy-scrubbed `OTLP` skeleton ready for `CAS` pinning (`owner_kind = "runtime_twin"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubbedOtlpSkeleton {
    pub trace_id: String,
    pub span_count: usize,
    pub redaction_count: usize,
    pub otlp_json: String,
    pub blake3_digest: [u8; 32],
}

fn key_alnum(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_hard_rejected_dump_key(alnum: &str) -> bool {
    alnum.contains("heapdump")
        || alnum.contains("coredump")
        || alnum.contains("rawdump")
        || alnum.contains("dbdump")
        || alnum.contains("envdump")
}

fn sanitize_key_for_err(raw: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut out = String::new();
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if is_invisible_or_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_forbidden_dump_key(key: &str) -> bool {
    let alnum = key_alnum(key);
    FORBIDDEN_SKELETON_KEYS.contains(&alnum.as_str()) || is_hard_rejected_dump_key(&alnum)
}

fn hex_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Scrubs an `OTLP` span batch into a deterministic `<= 4 KiB` skeleton with `BLAKE3` digest.
///
/// Always drops prompt text, stamps `srx.policy_applied = "true"`, rejects raw heap/core/DB dumps
/// outright, strips sensitive headers and bodies, re-scans serialized output with
/// [`LinearSecretMatcher`], and fails closed on residual secrets or invisible/BiDi characters.
pub fn ingest_otlp_error_skeleton(
    spans: &[AdeSpanEvent],
) -> Result<ScrubbedOtlpSkeleton, TelemetryError> {
    if spans.is_empty() {
        return Err(TelemetryError::InvalidConfig(
            "OTLP skeleton span batch must not be empty".to_owned(),
        ));
    }
    if spans.len() > MAX_TWIN_SKELETON_SPANS {
        return Err(TelemetryError::InvalidConfig(format!(
            "OTLP skeleton span count {} exceeds max {MAX_TWIN_SKELETON_SPANS}",
            spans.len()
        )));
    }
    if spans[0].trace_id == [0u8; 16] {
        return Err(TelemetryError::InvalidConfig(
            "OTLP skeleton trace_id must be non-zero".to_owned(),
        ));
    }
    let trace_id = hex_16(&spans[0].trace_id);
    let mut mapped_spans: Vec<Value> = Vec::with_capacity(spans.len());
    let mut total_redactions = 0usize;

    for span in spans {
        if span.trace_id != spans[0].trace_id {
            return Err(TelemetryError::InvalidConfig(
                "OTLP skeleton batch must share one trace_id".to_owned(),
            ));
        }
        if span.attrs.len() > MAX_TWIN_ATTRS_PER_SPAN {
            return Err(TelemetryError::InvalidConfig(format!(
                "OTLP skeleton span attr count {} exceeds max {MAX_TWIN_ATTRS_PER_SPAN}",
                span.attrs.len()
            )));
        }
        if span.operation.chars().any(is_invisible_or_control) {
            return Err(TelemetryError::InvalidConfig(
                "OTLP skeleton operation contains forbidden control or invisible characters"
                    .to_owned(),
            ));
        }
        let mut filtered_attrs = Vec::with_capacity(span.attrs.len());
        for (k, v) in &span.attrs {
            let alnum = key_alnum(k);
            if is_hard_rejected_dump_key(&alnum) {
                return Err(TelemetryError::InvalidConfig(format!(
                    "raw dump attribute '{}' is forbidden in runtime twin skeletons",
                    sanitize_key_for_err(k)
                )));
            }
            if is_forbidden_dump_key(k) {
                total_redactions = total_redactions.saturating_add(1);
                continue;
            }
            if k.chars().any(is_invisible_or_control)
                || v.chars()
                    .any(|c| is_invisible_or_control(c) && c != '\n' && c != '\t')
            {
                return Err(TelemetryError::InvalidConfig(
                    "OTLP skeleton attribute contains forbidden control or invisible characters"
                        .to_owned(),
                ));
            }
            filtered_attrs.push((k.clone(), v.clone()));
        }
        let filtered = AdeSpanEvent {
            attrs: filtered_attrs,
            ..span.clone()
        };
        let (_clean, hits) = scrub_span_event(&filtered, false, true);
        total_redactions = total_redactions.saturating_add(hits);
        mapped_spans.push(map_span_to_otlp_json(&filtered, false, true));
    }

    let payload = json!({
        "trace_id": trace_id,
        "spans": mapped_spans,
    });
    let otlp_json = serde_json::to_string(&payload)
        .map_err(|e| TelemetryError::Serialization(format!("serialize OTLP skeleton: {e}")))?;

    if otlp_json.len() > MAX_TWIN_SKELETON_BYTES {
        return Err(TelemetryError::InvalidConfig(format!(
            "scrubbed OTLP skeleton ({} bytes) exceeds {MAX_TWIN_SKELETON_BYTES} bytes",
            otlp_json.len()
        )));
    }
    if otlp_json.chars().any(is_invisible_or_control) {
        return Err(TelemetryError::InvalidConfig(
            "scrubbed OTLP skeleton contains forbidden control or invisible characters".to_owned(),
        ));
    }
    let matcher = LinearSecretMatcher::new();
    if !matcher.find_matches(otlp_json.as_bytes()).is_empty() {
        return Err(TelemetryError::InvalidConfig(
            "scrubbed OTLP skeleton still contains secret material".to_owned(),
        ));
    }

    let blake3_digest = *blake3::hash(otlp_json.as_bytes()).as_bytes();
    Ok(ScrubbedOtlpSkeleton {
        trace_id,
        span_count: spans.len(),
        redaction_count: total_redactions,
        otlp_json,
        blake3_digest,
    })
}
