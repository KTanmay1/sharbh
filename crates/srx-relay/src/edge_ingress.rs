//! Zero-SQLite edge webhook capability-URL authorization and arrival attestation (`ADR-0046`).
//!
//! `srx-relay` keeps zero SQLite linkage. It loads an immutable `0600` `edge-ingress.json`
//! routing table, checks capability tokens in constant time before any slot allocation, and
//! Ed25519-signs arrival timestamps with domain separation [`RELAY_ARRIVAL_DOMAIN`].

use crate::RelayError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use subtle::ConstantTimeEq;

const MAX_EDGE_INGRESS_JSON_DEPTH: usize = 16;

fn sanitize_err_token(raw: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || srx_proto::is_invisible_or_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), RelayError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(RelayError::ConfigInvalid {
                        detail: format!("edge-ingress.json exceeds max depth {max_depth}"),
                    });
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Config filename loaded by `srx-relay` under its state directory.
pub const EDGE_INGRESS_CONFIG_FILENAME: &str = "edge-ingress.json";

/// Maximum serialized `edge-ingress.json` payload size (`256 KiB`).
pub const MAX_EDGE_INGRESS_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum number of endpoints loaded into one relay routing table.
pub const MAX_EDGE_INGRESS_ENDPOINTS: usize = 256;

/// Domain-separation prefix for Ed25519 relay arrival attestations.
pub const RELAY_ARRIVAL_DOMAIN: &[u8] = b"srx.relay.arrival.v1\0";

/// Maximum allowed webhook request body ceiling (`960 KiB`).
pub const MAX_EDGE_WEBHOOK_BODY_BYTES: u32 = 983_040;

const ALLOWED_PROVIDERS: [&str; 9] = [
    "srx", "github", "slack", "stripe", "linear", "jira", "ci", "sentry", "datadog",
];

/// One static edge webhook endpoint entry in `edge-ingress.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeIngressEndpointEntry {
    pub endpoint_id: [u8; 16],
    pub provider: String,
    pub route_slug: String,
    pub cap_token_sha256_hex: String,
    pub enabled: bool,
    pub max_body_bytes: u32,
    /// Optional 64-hex recipient node ID for enqueuing accepted webhooks into the blind mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_node_id_hex: Option<String>,
}

/// Compact binary header magic (`"SRXC"`) matching `srx-bots`'s chunk frame codec (`38 B` header).
pub const WEBHOOK_CHUNK_FRAME_MAGIC: &[u8; 4] = b"SRXC";

/// Encodes one webhook chunk into `"SRXC" || manifest[32] || idx[1] || count[1] || payload`.
pub fn encode_webhook_chunk_frame(
    manifest_sha256: &[u8; 32],
    chunk_index: u8,
    chunk_count: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 + 2 + payload.len());
    out.extend_from_slice(WEBHOOK_CHUNK_FRAME_MAGIC);
    out.extend_from_slice(manifest_sha256);
    out.push(chunk_index);
    out.push(chunk_count);
    out.extend_from_slice(payload);
    out
}

/// Builds the JSON payload matching `srx-bots`'s `RelayedWebhookPayload` wire schema.
pub fn build_relayed_webhook_payload_json(
    provider: &str,
    headers: &std::collections::BTreeMap<String, String>,
    arrival_ns: i64,
    raw_body: &[u8],
    relay_pubkey_hex: &str,
    attestation: &RelayArrivalAttestation,
) -> serde_json::Value {
    let wire_provider = if provider == "github" {
        "git_hub"
    } else {
        provider
    };
    let get = |name: &str| headers.get(name).map(String::as_str);
    let parse_ts = |name: &str| get(name).and_then(|v| v.trim().parse::<i64>().ok());
    let (signature_header, timestamp_secs, delivery_key) = match provider {
        "github" => (
            get("x-hub-signature-256").unwrap_or_default(),
            None,
            get("x-github-delivery"),
        ),
        "slack" => (
            get("x-slack-signature").unwrap_or_default(),
            parse_ts("x-slack-request-timestamp"),
            get("x-slack-delivery"),
        ),
        "stripe" => (get("stripe-signature").unwrap_or_default(), None, None),
        "linear" => (
            get("linear-signature").unwrap_or_default(),
            parse_ts("linear-timestamp").or_else(|| parse_ts("x-linear-timestamp")),
            get("linear-delivery"),
        ),
        "jira" => (
            get("x-hub-signature").unwrap_or_default(),
            parse_ts("x-jira-timestamp").or_else(|| parse_ts("x-atlassian-webhook-timestamp")),
            get("x-atlassian-webhook-identifier"),
        ),
        "ci" => (
            get("x-ci-signature-256").unwrap_or_default(),
            parse_ts("x-ci-timestamp"),
            get("x-ci-delivery"),
        ),
        "sentry" => (
            get("sentry-hook-signature").unwrap_or_default(),
            parse_ts("sentry-hook-timestamp"),
            get("request-id").or_else(|| get("sentry-hook-resource")),
        ),
        "datadog" => (
            get("x-datadog-signature").unwrap_or_default(),
            parse_ts("x-datadog-timestamp"),
            get("x-datadog-delivery"),
        ),
        "srx" => (
            get("x-srx-signature").unwrap_or_default(),
            parse_ts("x-srx-timestamp"),
            get("x-srx-nonce"),
        ),
        _ => ("", None, None),
    };
    serde_json::json!({
        "provider": wire_provider,
        "signature_header": signature_header,
        "timestamp_secs": timestamp_secs,
        "delivery_key": delivery_key,
        "received_ns": arrival_ns,
        "raw_body": raw_body,
        "relay_pubkey_hex": relay_pubkey_hex,
        "relay_arrival_attestation": attestation,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeIngressConfigFile {
    schema_ver: u32,
    endpoints: Vec<EdgeIngressEndpointEntry>,
}

/// Validated, zero-SQLite in-memory routing table loaded from `edge-ingress.json`.
#[derive(Clone, Debug, Default)]
pub struct EdgeIngressTable {
    entries: Vec<(EdgeIngressEndpointEntry, [u8; 32], Option<[u8; 32]>)>,
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], RelayError> {
    if raw.len() != 64 {
        return Err(RelayError::ConfigInvalid {
            detail: "cap_token_sha256_hex must be 64 hex chars".to_owned(),
        });
    }
    let mut out = [0u8; 32];
    for (i, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| RelayError::ConfigInvalid {
                detail: "cap_token_sha256_hex contains non-hex char".to_owned(),
            })?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| RelayError::ConfigInvalid {
                detail: "cap_token_sha256_hex contains non-hex char".to_owned(),
            })?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    if out == [0u8; 32] {
        return Err(RelayError::ConfigInvalid {
            detail: "cap_token_sha256_hex must not be all-zero".to_owned(),
        });
    }
    Ok(out)
}

fn is_valid_slug(raw: &str, max_len: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_len
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl EdgeIngressTable {
    /// Validates and builds an [`EdgeIngressTable`] from endpoint entries.
    pub fn from_entries(endpoints: Vec<EdgeIngressEndpointEntry>) -> Result<Self, RelayError> {
        if endpoints.len() > MAX_EDGE_INGRESS_ENDPOINTS {
            return Err(RelayError::ConfigInvalid {
                detail: format!("edge-ingress.json exceeds {MAX_EDGE_INGRESS_ENDPOINTS} endpoints"),
            });
        }
        let mut entries = Vec::with_capacity(endpoints.len());
        for entry in endpoints {
            if entry.endpoint_id == [0u8; 16] {
                return Err(RelayError::ConfigInvalid {
                    detail: "endpoint_id must not be all-zero".to_owned(),
                });
            }
            if !ALLOWED_PROVIDERS.contains(&entry.provider.as_str()) {
                return Err(RelayError::ConfigInvalid {
                    detail: format!(
                        "unsupported provider '{}'",
                        sanitize_err_token(&entry.provider)
                    ),
                });
            }
            if !is_valid_slug(&entry.route_slug, 64) {
                return Err(RelayError::ConfigInvalid {
                    detail: "route_slug must be 1..=64 ASCII slug chars".to_owned(),
                });
            }
            if entry.max_body_bytes < 1024 || entry.max_body_bytes > MAX_EDGE_WEBHOOK_BODY_BYTES {
                return Err(RelayError::ConfigInvalid {
                    detail: "max_body_bytes out of bounds".to_owned(),
                });
            }
            let cap_sha = decode_hex_32(&entry.cap_token_sha256_hex)?;
            let recipient_node_id = entry
                .recipient_node_id_hex
                .as_deref()
                .map(decode_hex_32)
                .transpose()?;
            if entries.iter().any(
                |(prev, prev_sha, _): &(EdgeIngressEndpointEntry, [u8; 32], Option<[u8; 32]>)| {
                    prev.endpoint_id == entry.endpoint_id
                        || (prev.provider == entry.provider && prev.route_slug == entry.route_slug)
                        || bool::from(prev_sha.ct_eq(&cap_sha))
                },
            ) {
                return Err(RelayError::ConfigInvalid {
                    detail: "duplicate endpoint_id, (provider, route_slug), or cap_token_sha256"
                        .to_owned(),
                });
            }
            entries.push((entry, cap_sha, recipient_node_id));
        }
        Ok(Self { entries })
    }

    /// Loads `edge-ingress.json` with `O_NOFOLLOW`, owner-only `0600` mode check, and size cap.
    pub fn load_from_state_dir(state_dir: &Path) -> Result<Self, RelayError> {
        let dir_meta = std::fs::symlink_metadata(state_dir)
            .map_err(|e| RelayError::Io(format!("stat {}: {e}", state_dir.display())))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(RelayError::ConfigInvalid {
                detail: "edge-ingress state_dir must be a real non-symlink directory".to_owned(),
            });
        }
        let path = state_dir.join(EDGE_INGRESS_CONFIG_FILENAME);
        let file = srx_sys::open_regular_read_nofollow(&path)
            .map_err(|e| RelayError::Io(format!("open {}: {e}", path.display())))?;
        let meta = file
            .metadata()
            .map_err(|e| RelayError::Io(format!("stat {}: {e}", path.display())))?;
        if !meta.is_file() {
            return Err(RelayError::ConfigInvalid {
                detail: "edge-ingress.json must be a regular file".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(RelayError::ConfigInvalid {
                    detail: format!("edge-ingress.json must be mode 0600 (got {mode:o})"),
                });
            }
        }
        if meta.len() > MAX_EDGE_INGRESS_CONFIG_BYTES as u64 {
            return Err(RelayError::ConfigInvalid {
                detail: "edge-ingress.json exceeds size cap".to_owned(),
            });
        }
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take((MAX_EDGE_INGRESS_CONFIG_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| RelayError::Io(format!("read {}: {e}", path.display())))?;
        if buf.len() > MAX_EDGE_INGRESS_CONFIG_BYTES {
            return Err(RelayError::ConfigInvalid {
                detail: "edge-ingress.json exceeds size cap".to_owned(),
            });
        }
        precheck_json_depth(&buf, MAX_EDGE_INGRESS_JSON_DEPTH)?;
        let parsed: EdgeIngressConfigFile =
            serde_json::from_slice(&buf).map_err(|e| RelayError::ConfigInvalid {
                detail: format!("parse edge-ingress.json: {e}"),
            })?;
        if parsed.schema_ver != 1 {
            return Err(RelayError::ConfigInvalid {
                detail: format!(
                    "unsupported edge-ingress.json schema_ver {}",
                    parsed.schema_ver
                ),
            });
        }
        Self::from_entries(parsed.endpoints)
    }

    /// Returns the number of configured endpoints.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when no endpoints are configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the validated blind-mailbox recipient node ID configured for `endpoint_id`, if any.
    pub fn recipient_node_id_for_endpoint(&self, endpoint_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.entries
            .iter()
            .find(|(entry, _, _)| &entry.endpoint_id == endpoint_id)
            .and_then(|(_, _, recipient)| *recipient)
    }
}

/// Parses `/webhooks/<provider>/<route_slug>/<cap_token>` and checks `SHA-256(cap_token)` in
/// constant time before any queue or slot allocation.
pub fn parse_and_authorize_webhook_path<'a>(
    path: &str,
    table: &'a EdgeIngressTable,
) -> Option<&'a EdgeIngressEndpointEntry> {
    let trimmed = path.strip_prefix("/webhooks/")?;
    let mut parts = trimmed.split('/');
    let provider = parts.next()?;
    let route_slug = parts.next()?;
    let cap_token = parts.next()?;
    if parts.next().is_some()
        || !is_valid_slug(provider, 32)
        || !is_valid_slug(route_slug, 64)
        || cap_token.is_empty()
        || cap_token.len() > 256
        || !cap_token.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let token_digest = digest(&SHA256, cap_token.as_bytes());
    let mut matched: Option<&'a EdgeIngressEndpointEntry> = None;
    for (entry, expected_sha, _) in &table.entries {
        let eq = bool::from(token_digest.as_ref().ct_eq(expected_sha));
        if entry.enabled && entry.provider == provider && entry.route_slug == route_slug && eq {
            matched = Some(entry);
        }
    }
    matched
}

/// Signed arrival attestation stamped by `srx-relay` when forwarding an authorized webhook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayArrivalAttestation {
    pub endpoint_id: [u8; 16],
    pub provider: String,
    pub route_slug: String,
    pub arrival_secs: i64,
    pub body_sha256: [u8; 32],
    pub signature: Vec<u8>,
}

fn canonical_arrival_bytes(
    endpoint_id: &[u8; 16],
    provider: &str,
    route_slug: &str,
    arrival_secs: i64,
    body_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        RELAY_ARRIVAL_DOMAIN.len() + 16 + 8 + 32 + 4 + provider.len() + route_slug.len(),
    );
    out.extend_from_slice(RELAY_ARRIVAL_DOMAIN);
    out.extend_from_slice(endpoint_id);
    out.extend_from_slice(&arrival_secs.to_le_bytes());
    out.extend_from_slice(body_sha256);
    out.extend_from_slice(&u16::try_from(provider.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(provider.as_bytes());
    out.extend_from_slice(&u16::try_from(route_slug.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(route_slug.as_bytes());
    out
}

/// Signs a [`RelayArrivalAttestation`] with the relay's Ed25519 key.
pub fn sign_relay_arrival_attestation(
    signing_key: &SigningKey,
    endpoint_id: [u8; 16],
    provider: &str,
    route_slug: &str,
    arrival_secs: i64,
    body_bytes: &[u8],
) -> Result<RelayArrivalAttestation, RelayError> {
    if endpoint_id == [0u8; 16]
        || arrival_secs < 0
        || !ALLOWED_PROVIDERS.contains(&provider)
        || !is_valid_slug(route_slug, 64)
    {
        return Err(RelayError::ConfigInvalid {
            detail:
                "invalid endpoint_id, arrival_secs, provider, or route_slug for arrival attestation"
                    .to_owned(),
        });
    }
    let body_hash_raw = digest(&SHA256, body_bytes);
    let mut body_sha256 = [0u8; 32];
    body_sha256.copy_from_slice(body_hash_raw.as_ref());
    let msg = canonical_arrival_bytes(
        &endpoint_id,
        provider,
        route_slug,
        arrival_secs,
        &body_sha256,
    );
    let sig = signing_key.sign(&msg);
    Ok(RelayArrivalAttestation {
        endpoint_id,
        provider: provider.to_owned(),
        route_slug: route_slug.to_owned(),
        arrival_secs,
        body_sha256,
        signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies a [`RelayArrivalAttestation`] strictly against the relay Ed25519 public key and body.
pub fn verify_relay_arrival_attestation(
    pubkey: &[u8; 32],
    att: &RelayArrivalAttestation,
    body_bytes: &[u8],
) -> Result<(), RelayError> {
    if bool::from(pubkey.ct_eq(&[0u8; 32]))
        || att.endpoint_id == [0u8; 16]
        || att.arrival_secs < 0
        || !ALLOWED_PROVIDERS.contains(&att.provider.as_str())
        || !is_valid_slug(&att.route_slug, 64)
    {
        return Err(RelayError::ChallengeFailed);
    }
    let body_hash_raw = digest(&SHA256, body_bytes);
    if !bool::from(body_hash_raw.as_ref().ct_eq(&att.body_sha256)) {
        return Err(RelayError::ChallengeFailed);
    }
    let sig_arr: [u8; 64] = att
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| RelayError::ChallengeFailed)?;
    let sig = Signature::from_bytes(&sig_arr);
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| RelayError::ChallengeFailed)?;
    if vk.is_weak() {
        return Err(RelayError::ChallengeFailed);
    }
    let msg = canonical_arrival_bytes(
        &att.endpoint_id,
        &att.provider,
        &att.route_slug,
        att.arrival_secs,
        &att.body_sha256,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| RelayError::ChallengeFailed)
}
