//! Broker-side OAuth 2.0 refresh grant (`RFC 6749` section 6, rotation per `RFC 9700`).
//!
//! Only `srx-proxy` runs this code. The caller names a keychain record and nothing else:
//! the token endpoint, client id, and access-token slot come from that record. Tokens never
//! enter argv, the environment, output, or error text. Redirects are never followed.

use crate::proxy_server::{connect_pinned_tls_to_addr, dial_pinned_outbound_tls};
use crate::{SandboxError, parse_broker_secret_ref};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::EgressTier;
use srx_sandbox_sys::{KeychainRef, KeychainStore};
use std::fs::TryLockError;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Token endpoints that may receive a refresh token. Matching is exact.
pub const OAUTH_TOKEN_ENDPOINT_ALLOWLIST: &[&str] = &[
    "https://auth.openai.com/oauth/token",
    "https://console.anthropic.com/v1/oauth/token",
    "https://oauth2.googleapis.com/token",
    "https://github.com/login/oauth/access_token",
];

/// Lock wait deadline, split from [`HTTP_GRANT_TIMEOUT`] (`ADR-0046`).
pub const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
/// Total HTTP grant deadline, below the credential pool refresh timeout of ten seconds.
pub const HTTP_GRANT_TIMEOUT: Duration = Duration::from_secs(8);
/// Domain-separation prefix for operator-signed `<state_dir>/oauth-issuers.json` (`ADR-0046`).
pub const OAUTH_ISSUERS_DOMAIN: &[u8] = b"srx.oauth_issuers.v1\0";
/// Maximum byte size accepted for `<state_dir>/oauth-issuers.json`.
pub const MAX_OAUTH_ISSUERS_BYTES: usize = 64 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const LOCK_POLL: Duration = Duration::from_millis(50);

/// Lifecycle state persisted inside a v2 `RefreshRecord` (`ADR-0046`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefreshState {
    #[default]
    Active,
    ReauthRequired,
}

/// One issuer/token-endpoint pair inside operator-signed `<state_dir>/oauth-issuers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOAuthIssuerEntry {
    pub issuer_url: String,
    pub token_url: String,
}

/// Operator-signed `<state_dir>/oauth-issuers.json` allowlist (zero `toml` crate added).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOAuthIssuersFile {
    pub schema_ver: u16,
    pub issuers: Vec<SignedOAuthIssuerEntry>,
    pub signature_hex: String,
}

/// Computes canonical domain-separated bytes for [`SignedOAuthIssuersFile`].
pub fn canonical_oauth_issuers_bytes(
    schema_ver: u16,
    issuers: &[SignedOAuthIssuerEntry],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + issuers.len() * 128);
    out.extend_from_slice(OAUTH_ISSUERS_DOMAIN);
    out.extend_from_slice(&schema_ver.to_le_bytes());
    out.extend_from_slice(&(u16::try_from(issuers.len()).unwrap_or(u16::MAX)).to_le_bytes());
    for entry in issuers {
        out.extend_from_slice(&(entry.issuer_url.len() as u16).to_le_bytes());
        out.extend_from_slice(entry.issuer_url.as_bytes());
        out.extend_from_slice(&(entry.token_url.len() as u16).to_le_bytes());
        out.extend_from_slice(entry.token_url.as_bytes());
    }
    out
}

/// Verifies and loads operator-signed `<state_dir>/oauth-issuers.json` without symlinks.
pub fn load_signed_oauth_issuers(
    path: &Path,
    expected_pubkey: &[u8; 32],
) -> Result<Vec<SignedOAuthIssuerEntry>, OAuthRefreshError> {
    use ed25519_dalek::{Signature, VerifyingKey};
    use subtle::ConstantTimeEq;

    if bool::from(expected_pubkey.ct_eq(&[0u8; 32])) {
        return Err(Failed("oauth-issuers operator key must not be all-zero"));
    }
    let vk = VerifyingKey::from_bytes(expected_pubkey)
        .map_err(|_| Failed("oauth-issuers operator key is invalid"))?;
    if vk.is_weak() {
        return Err(Failed("oauth-issuers operator key is weak"));
    }
    let mut raw = Vec::new();
    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|_| Failed("cannot open oauth-issuers.json safely"))?;
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, (MAX_OAUTH_ISSUERS_BYTES + 1) as u64),
        &mut raw,
    )
    .map_err(|_| Failed("cannot read oauth-issuers.json"))?;
    if raw.len() > MAX_OAUTH_ISSUERS_BYTES {
        return Err(Failed("oauth-issuers.json exceeds size cap"));
    }
    let _ = srx_policy::parse_json_no_duplicate_keys(&raw, 8)
        .map_err(|_| Failed("oauth-issuers.json contains duplicate or invalid JSON"))?;
    let parsed: SignedOAuthIssuersFile =
        serde_json::from_slice(&raw).map_err(|_| Failed("oauth-issuers.json schema invalid"))?;
    if parsed.schema_ver != 1 || parsed.issuers.len() > 64 {
        return Err(Failed("oauth-issuers.json version or count invalid"));
    }
    let sig_bytes = decode_hex_64(&parsed.signature_hex)
        .ok_or(Failed("oauth-issuers.json signature_hex invalid"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = canonical_oauth_issuers_bytes(parsed.schema_ver, &parsed.issuers);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| Failed("oauth-issuers.json Ed25519 signature invalid"))?;
    for entry in &parsed.issuers {
        let _ = parse_endpoint(&entry.token_url)?;
    }
    Ok(parsed.issuers)
}

fn decode_hex_64(raw: &str) -> Option<[u8; 64]> {
    if raw.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[idx] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Refresh instruction read from stdin. It contains no secret.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthRefreshRequest {
    /// `keychain://` reference of the stored refresh record.
    pub refresh_ref: String,
    #[serde(default = "airgap")]
    pub egress_tier: EgressTier,
    #[serde(default)]
    pub allow_lan_rfc1918: bool,
    /// Optional RFC 8707 canonical `resource` URI sent on refresh.
    #[serde(default)]
    pub resource_uri: Option<String>,
    /// Optional canonical `0700` lock directory (defaults to `~/.srx/locks`).
    #[serde(default)]
    pub lock_dir: Option<String>,
}

fn airgap() -> EgressTier {
    EgressTier::AirgapLocal
}

/// Keychain record stored at [`OAuthRefreshRequest::refresh_ref`] (v1 fields + v2 defaults).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshRecord {
    token_url: String,
    client_id: String,
    access_ref: String,
    refresh_token: String,
    #[serde(default)]
    resource_uri: Option<String>,
    #[serde(default)]
    expires_at_ns: Option<i64>,
    #[serde(default)]
    canonical_scopes: Vec<String>,
    #[serde(default)]
    state: RefreshState,
}

impl Drop for RefreshRecord {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.refresh_token);
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.access_token);
        zeroize::Zeroize::zeroize(&mut self.refresh_token);
    }
}

/// Why a refresh did not happen. No variant carries token bytes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OAuthRefreshError {
    /// The authorization server refused the grant. The account needs a new login.
    #[error("authorization server rejected the refresh grant with HTTP {status}")]
    Rejected { status: u16 },
    /// Timed out waiting for the per-record refresh lock (`EX_TEMPFAIL` `75`).
    #[error("another refresh of this record held the lock past timeout")]
    LockTimeout,
    /// Policy, network, or storage fault.
    #[error("oauth refresh failed: {0}")]
    Failed(&'static str),
}

use OAuthRefreshError::Failed;

struct TokenEndpoint {
    host: String,
    port: u16,
    path: String,
}

fn is_valid_endpoint_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_endpoint(url: &str) -> Result<TokenEndpoint, OAuthRefreshError> {
    let bad = || Failed("token endpoint is not a valid https URL");
    let rest = url.strip_prefix("https://").ok_or_else(bad)?;
    if !rest.bytes().all(|b| b.is_ascii_graphic()) || rest.contains(['@', '?', '#', '\\']) {
        return Err(bad());
    }
    let at = rest.find('/').ok_or_else(bad)?;
    let (authority, path) = rest.split_at(at);
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().map_err(|_| bad())?),
        None => (authority, 443),
    };
    if !is_valid_endpoint_host(host) || port == 0 {
        return Err(bad());
    }
    if path.len() > 1024
        || path.contains("//")
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(bad());
    }
    Ok(TokenEndpoint {
        host: host.to_ascii_lowercase(),
        port,
        path: path.to_owned(),
    })
}

fn keychain_ref(raw: &str) -> Result<KeychainRef, OAuthRefreshError> {
    parse_broker_secret_ref(raw)
        .ok()
        .and_then(|_| KeychainRef::parse(raw).ok())
        .ok_or(Failed("secret reference must use keychain://"))
}

fn form_encode_into(out: &mut Vec<u8>, raw: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0f)]]);
        }
    }
}

fn check_egress(request: &OAuthRefreshRequest) -> Result<(), OAuthRefreshError> {
    if request.egress_tier == EgressTier::AirgapLocal {
        return Err(Failed("egress blocked in airgap_local"));
    }
    if request.allow_lan_rfc1918 && request.egress_tier != EgressTier::LanVpnMesh {
        return Err(Failed("allow_lan_rfc1918 requires the lan_vpn_mesh tier"));
    }
    Ok(())
}

fn read_record(
    store: &dyn KeychainStore,
    reference: &KeychainRef,
) -> Result<Zeroizing<String>, OAuthRefreshError> {
    store
        .read_secret(reference)
        .map_err(|_| Failed("refresh record is not in the keychain"))
}

/// Takes the advisory lock that serializes brokers for one refresh record.
async fn lock_record(
    lock_dir: &Path,
    reference: &KeychainRef,
) -> Result<std::fs::File, OAuthRefreshError> {
    let unusable = |_| Failed("cannot create the refresh lock");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        builder.mode(0o700);
        options
            .mode(0o600)
            .custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK);
    }
    builder.create(lock_dir).map_err(unusable)?;
    let dir_meta = std::fs::symlink_metadata(lock_dir).map_err(unusable)?;
    if !dir_meta.file_type().is_dir() {
        return Err(Failed("cannot create the refresh lock"));
    }
    #[cfg(unix)]
    let euid = {
        use std::os::unix::fs::MetadataExt;
        let euid = srx_sandbox_sys::current_euid()
            .map_err(|_| Failed("cannot create the refresh lock"))?;
        if dir_meta.uid() != euid || (dir_meta.mode() & 0o022 != 0) {
            return Err(Failed("cannot create the refresh lock"));
        }
        euid
    };
    let name: String = Sha256::digest(reference.to_uri().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let file = srx_sys::open_private_lock_file(
        &lock_dir.join(format!("oauth-{name}.lock")),
        "oauth refresh lock",
    )
    .map_err(|_| Failed("cannot create the refresh lock"))?;
    let meta = file.metadata().map_err(unusable)?;
    if !meta.file_type().is_file() {
        return Err(Failed("cannot create the refresh lock"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != euid || meta.nlink() != 1 || (meta.mode() & 0o077 != 0) {
            return Err(Failed("cannot create the refresh lock"));
        }
    }
    let deadline = Instant::now() + LOCK_WAIT_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                tokio::time::sleep(LOCK_POLL).await;
            }
            Err(TryLockError::WouldBlock) => return Err(OAuthRefreshError::LockTimeout),
            Err(_) => return Err(Failed("another refresh of this record holds the lock")),
        }
    }
}

/// [`refresh_oauth_tokens`] serialized across processes for one refresh record.
///
/// A rotating refresh token must reach the server once: a second use can revoke the grant.
/// A caller that waited for the lock and finds the record changed does not repeat the grant.
pub async fn refresh_oauth_tokens_exclusive(
    lock_dir: &Path,
    request: &OAuthRefreshRequest,
    allowed_endpoints: &[&str],
    store: &dyn KeychainStore,
    tls_config: Arc<rustls::ClientConfig>,
    tls_override_addr: Option<SocketAddr>,
) -> Result<(), OAuthRefreshError> {
    check_egress(request)?;
    let refresh_ref = keychain_ref(&request.refresh_ref)?;
    let before = read_record(store, &refresh_ref)?;
    let _lock = lock_record(lock_dir, &refresh_ref).await?;
    if *read_record(store, &refresh_ref)? != *before {
        return Ok(());
    }
    refresh_oauth_tokens(
        request,
        allowed_endpoints,
        store,
        tls_config,
        tls_override_addr,
    )
    .await
}

fn validate_resource_uri(uri: &str) -> Result<(), OAuthRefreshError> {
    let bad = || Failed("resource_uri must be a valid https or loopback URI");
    if uri.is_empty()
        || uri.len() > 512
        || !uri.bytes().all(|b| b.is_ascii_graphic())
        || uri.contains(['?', '#', '\\', '@'])
        || uri.contains("..")
    {
        return Err(bad());
    }
    if uri.starts_with("https://") {
        return Ok(());
    }
    for prefix in ["http://127.0.0.1", "http://[::1]", "http://localhost"] {
        if let Some(rest) = uri.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with('/') || rest.starts_with(':'))
        {
            return Ok(());
        }
    }
    Err(bad())
}

/// Refreshes the tokens named by `request` and stores the rotated values in `store`.
///
/// `tls_override_addr` dials a fixed address for tests; certificate checks still apply.
pub async fn refresh_oauth_tokens(
    request: &OAuthRefreshRequest,
    allowed_endpoints: &[&str],
    store: &dyn KeychainStore,
    tls_config: Arc<rustls::ClientConfig>,
    tls_override_addr: Option<SocketAddr>,
) -> Result<(), OAuthRefreshError> {
    check_egress(request)?;
    let refresh_ref = keychain_ref(&request.refresh_ref)?;
    let stored = read_record(store, &refresh_ref)?;
    let mut record: RefreshRecord = serde_json::from_str(&stored)
        .map_err(|_| Failed("refresh record is not a valid OAuth record"))?;
    if !allowed_endpoints.contains(&record.token_url.as_str()) {
        return Err(Failed("token endpoint is not on the allowlist"));
    }
    let endpoint = parse_endpoint(&record.token_url)?;
    let access_ref = keychain_ref(&record.access_ref)?;
    if access_ref.to_uri() == refresh_ref.to_uri() {
        return Err(Failed("access and refresh references must differ"));
    }
    if record.refresh_token.is_empty()
        || record.refresh_token.bytes().any(|b| !b.is_ascii_graphic())
        || record.client_id.is_empty()
        || record
            .client_id
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b))
    {
        return Err(Failed("refresh record is incomplete"));
    }

    if let Some(ref req_res) = request.resource_uri {
        validate_resource_uri(req_res)?;
    }
    if let Some(ref rec_res) = record.resource_uri {
        validate_resource_uri(rec_res)?;
    }
    if let (Some(existing), Some(incoming)) = (
        record.resource_uri.as_deref(),
        request.resource_uri.as_deref(),
    ) && existing != incoming
    {
        return Err(Failed("resource_uri does not match pinned refresh record"));
    }
    let effective_resource = request
        .resource_uri
        .as_deref()
        .or(record.resource_uri.as_deref());

    if record.state == RefreshState::ReauthRequired {
        return Err(OAuthRefreshError::Rejected { status: 401 });
    }
    let grant_result = tokio::time::timeout(
        HTTP_GRANT_TIMEOUT,
        post_grant(
            request,
            &endpoint,
            &record,
            effective_resource,
            tls_config,
            tls_override_addr,
        ),
    )
    .await
    .map_err(|_| Failed("token endpoint timed out"))?;
    let mut tokens = match grant_result {
        Ok(tok) => tok,
        Err(OAuthRefreshError::Rejected { status }) => {
            record.state = RefreshState::ReauthRequired;
            if let Ok(updated) = serde_json::to_string(&record) {
                let updated = Zeroizing::new(updated);
                let _ = store.write_secret(&refresh_ref, &updated);
            }
            return Err(OAuthRefreshError::Rejected { status });
        }
        Err(err) => return Err(err),
    };
    let access_token = Zeroizing::new(std::mem::take(&mut tokens.access_token));
    let rotated_refresh = tokens.refresh_token.take().map(Zeroizing::new);

    // Persist the rotated refresh token before any other check: the old one may be revoked.
    record.state = RefreshState::Active;
    if let Some(ref res_uri) = request.resource_uri {
        record.resource_uri = Some(res_uri.clone());
    }
    record.canonical_scopes.sort();
    record.canonical_scopes.dedup();
    if let Some(next) = rotated_refresh.filter(|t| !t.is_empty()) {
        if next.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(Failed("token response has no usable refresh token"));
        }
        zeroize::Zeroize::zeroize(&mut record.refresh_token);
        record.refresh_token = (*next).clone();
    }
    let updated = Zeroizing::new(
        serde_json::to_string(&record).map_err(|_| Failed("record encoding failed"))?,
    );
    store
        .write_secret(&refresh_ref, &updated)
        .map_err(|_| Failed("cannot store the rotated refresh token"))?;
    if access_token.is_empty() || access_token.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(Failed("token response has no usable access token"));
    }
    store
        .write_secret(&access_ref, &access_token)
        .map_err(|_| Failed("cannot store the access token"))
}

async fn post_grant(
    request: &OAuthRefreshRequest,
    endpoint: &TokenEndpoint,
    record: &RefreshRecord,
    effective_resource: Option<&str>,
    tls_config: Arc<rustls::ClientConfig>,
    tls_override_addr: Option<SocketAddr>,
) -> Result<TokenResponse, OAuthRefreshError> {
    let dialed: Result<_, SandboxError> = match tls_override_addr {
        Some(addr) => connect_pinned_tls_to_addr(addr, &endpoint.host, tls_config).await,
        None => {
            dial_pinned_outbound_tls(
                &endpoint.host,
                endpoint.port,
                request.egress_tier,
                request.allow_lan_rfc1918,
                tls_config,
            )
            .await
        }
    };
    let stream = dialed
        .map_err(|_| Failed("cannot open a verified TLS connection to the token endpoint"))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Failed("token endpoint HTTP handshake failed"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut form = Zeroizing::new(Vec::with_capacity(
        64 + record.refresh_token.len() * 3
            + record.client_id.len() * 3
            + effective_resource.map_or(0, |r| 10 + r.len() * 3),
    ));
    form.extend_from_slice(b"grant_type=refresh_token&refresh_token=");
    form_encode_into(&mut form, &record.refresh_token);
    form.extend_from_slice(b"&client_id=");
    form_encode_into(&mut form, &record.client_id);
    if let Some(res_uri) = effective_resource {
        form.extend_from_slice(b"&resource=");
        form_encode_into(&mut form, res_uri);
    }
    let host = if endpoint.port == 443 {
        endpoint.host.clone()
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let outbound = Request::post(endpoint.path.as_str())
        .header(hyper::header::HOST, host)
        .header(
            hyper::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(hyper::header::ACCEPT, "application/json")
        .header(hyper::header::CONNECTION, "close")
        .body(Full::new(Bytes::from_owner(form)))
        .map_err(|_| Failed("cannot build the token request"))?;
    let response = sender
        .send_request(outbound)
        .await
        .map_err(|_| Failed("token request failed"))?;
    let status = response.status().as_u16();
    if matches!(status, 400 | 401 | 403) {
        return Err(OAuthRefreshError::Rejected { status });
    }
    if status != 200 {
        return Err(Failed("token endpoint returned an unexpected status"));
    }
    let raw_bytes = Limited::new(response.into_body(), MAX_TOKEN_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|_| Failed("token response is unreadable or too large"))?
        .to_bytes();
    let body = Zeroizing::new(Vec::from(raw_bytes));
    // The parser error is dropped on purpose: it can quote token bytes.
    serde_json::from_slice(&body).map_err(|_| Failed("token response is not valid JSON"))
}
