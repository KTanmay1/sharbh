//! Profile isolation, `PreviewProxy` routing (`INV-GUI-07`), and `@eN` `frame_epoch` refs (`FF-095`, `FF-097`).

use crate::cdp::OriginTierRouter;
use crate::hooks::{EngineClock, SystemClock};
#[cfg(feature = "html")]
use crate::html_fetch::{HtmlFetchRequest, fetch_html_document};
#[cfg(feature = "html")]
use crate::html_session::HtmlSessionPool;
use crate::ipc::MAX_IPC_FRAME_BYTES;
use crate::preview::{
    LinkPreviewRequest, extract_url_host, extract_url_origin, is_loopback_host_or_ip,
    validate_link_preview_request,
};
use crate::types::{
    AddToChatSelection, BrowserLogsSnapshot, BrowserProfileId, ConsoleLogEntry, ElementRef,
    MAX_ACCESSIBLE_NAME_BYTES, MAX_LOG_ENTRIES, MAX_USER_AGENT_BYTES, NetworkRequestSummary,
    WebviewAction, WebviewError, WebviewHost, WebviewPolicy, parse_element_handle_index,
};
use crate::vault::is_vault_domain_blocked;
use async_trait::async_trait;
use srx_policy::{
    ExpectedWebviewApproval, LinearSecretMatcher, MAX_WEBVIEW_APPROVAL_NONCES, SecretMatcher,
    SessionId, WebviewApprovalReceipt, verify_webview_approval_receipt, webview_action_digest,
    webview_action_digest_v2, webview_origin_sha256,
};
use srx_proto::EgressTier;
use srx_sandbox::{LoopbackPreviewProxy, PreviewProxy};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Maximum `@eN` elements snapshotted in one request.
pub const MAX_SNAPSHOT_REFS: usize = 512;
/// Maximum isolated browser profiles retained inside one [`IsolatedWebviewEngine`].
pub const MAX_WEBVIEW_PROFILES: usize = 64;
/// Maximum cookie or storage entries retained per profile.
pub const MAX_PROFILE_KV_ENTRIES: usize = 512;
/// Maximum byte length for one profile cookie/storage key or value.
pub const MAX_PROFILE_KV_BYTES: usize = 4_096;

/// Partitioned on-disk directories for one isolated [`BrowserProfileId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileStorageLayout {
    pub root_dir: PathBuf,
    pub cookies_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub storage_dir: PathBuf,
}

impl ProfileStorageLayout {
    /// Creates strictly isolated `0700` cookies, cache, and storage directories for `profile`.
    pub fn ensure(base_dir: &Path, profile: &BrowserProfileId) -> Result<Self, WebviewError> {
        let validated = BrowserProfileId::parse(profile.as_str())?;
        if base_dir.as_os_str().is_empty()
            || base_dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || base_dir
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Storage(
                "invalid profile storage base directory".to_owned(),
            ));
        }
        reject_symlink_or_non_dir(base_dir)?;
        srx_sys::ensure_clean_dir(base_dir, "profile-base").map_err(|e| {
            WebviewError::Storage(format!(
                "create profile base dir {} failed: {e}",
                base_dir.display()
            ))
        })?;
        reject_symlink_or_non_dir(base_dir)?;
        let canon_base = fs::canonicalize(base_dir).map_err(|e| {
            WebviewError::Storage(format!(
                "canonicalize profile base dir {} failed: {e}",
                base_dir.display()
            ))
        })?;
        let root_dir = base_dir.join(validated.as_str());
        let cookies_dir = root_dir.join("cookies");
        let cache_dir = root_dir.join("cache");
        let storage_dir = root_dir.join("storage");
        for dir in [&root_dir, &cookies_dir, &cache_dir, &storage_dir] {
            reject_symlink_or_non_dir(dir)?;
            srx_sys::ensure_private_dir(dir, "profile-dir").map_err(|e| {
                WebviewError::Storage(format!("prepare profile dir {} failed: {e}", dir.display()))
            })?;
            reject_symlink_or_non_dir(dir)?;
            let canon_dir = fs::canonicalize(dir).map_err(|e| {
                WebviewError::Storage(format!(
                    "canonicalize profile dir {} failed: {e}",
                    dir.display()
                ))
            })?;
            if !canon_dir.starts_with(&canon_base) {
                return Err(WebviewError::Storage(format!(
                    "profile directory escaped base dir: {}",
                    dir.display()
                )));
            }
        }
        Ok(Self {
            root_dir,
            cookies_dir,
            cache_dir,
            storage_dir,
        })
    }
}

fn reject_symlink_or_non_dir(path: &Path) -> Result<(), WebviewError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(WebviewError::Storage(format!(
            "refusing symlink path: {}",
            path.display()
        ))),
        Ok(meta) if !meta.file_type().is_dir() => Err(WebviewError::Storage(format!(
            "refusing non-directory path: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WebviewError::Storage(format!(
            "stat {} failed: {e}",
            path.display()
        ))),
    }
}

fn sanitize_label(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect();
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

fn scrub_url_userinfo(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_owned();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let suffix = &rest[auth_end..];
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        format!("{scheme}://[REDACTED:SRX]@{host_port}{suffix}")
    } else {
        raw.to_owned()
    }
}

fn is_windows_reserved_filename(file_name: &str) -> bool {
    let base = file_name.split('.').next().unwrap_or(file_name).trim();
    matches!(
        base.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Seeded DOM element descriptor stored inside one profile frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameElementSpec {
    pub role: String,
    pub accessible_name: String,
}

#[derive(Debug)]
struct ProfileState {
    policy: WebviewPolicy,
    frame_epoch: u64,
    last_nav_ns: Option<i64>,
    active_url: Option<String>,
    active_origin: Option<String>,
    viewport_width: u32,
    viewport_height: u32,
    history: Vec<String>,
    history_index: usize,
    cookies: BTreeMap<String, String>,
    storage: BTreeMap<String, String>,
    elements: Vec<ElementRef>,
    console_logs: VecDeque<ConsoleLogEntry>,
    network_logs: VecDeque<NetworkRequestSummary>,
}

static INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn current_unix_ns() -> i64 {
    i64::try_from(SystemClock.now_ns()).unwrap_or(i64::MAX)
}

fn next_webview_instance_id() -> [u8; 16] {
    let seq = INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = u128::from(SystemClock.now_ns());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SRX-WEBVIEW-INSTANCE-V1\0");
    if let Ok(rand_bytes) = srx_sandbox::generate_forward_uuid() {
        hasher.update(&rand_bytes);
    }
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    if out == [0u8; 16] {
        out[0] = 1;
    }
    out
}

fn load_nonce_ledger_0600(path: &Path) -> Result<Vec<([u8; 16], i64)>, WebviewError> {
    use std::io::Read;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(WebviewError::Storage(
                "nonce ledger must be a regular non-symlink file".to_owned(),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(WebviewError::Storage(format!("stat nonce ledger: {e}")));
        }
        Ok(_) => {}
    }
    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| WebviewError::Storage(format!("open nonce ledger: {e}")))?;
    let max_bytes = (MAX_WEBVIEW_APPROVAL_NONCES as u64) * 24;
    let mut buf = Vec::new();
    file.take(max_bytes)
        .read_to_end(&mut buf)
        .map_err(|e| WebviewError::Storage(format!("read nonce ledger: {e}")))?;
    if !buf.len().is_multiple_of(24) {
        return Err(WebviewError::Storage(
            "corrupt nonce ledger record length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(buf.len() / 24);
    for chunk in buf.as_chunks::<24>().0 {
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&chunk[..16]);
        let mut exp_bytes = [0u8; 8];
        exp_bytes.copy_from_slice(&chunk[16..24]);
        out.push((nonce, i64::from_le_bytes(exp_bytes)));
    }
    Ok(out)
}

fn save_nonce_ledger_0600(
    path: &Path,
    nonces: &BTreeMap<[u8; 16], i64>,
) -> Result<(), WebviewError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(WebviewError::Storage(
            "nonce ledger must be a regular non-symlink file".to_owned(),
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| WebviewError::Storage("invalid nonce ledger file name".to_owned()))?;
    let root = srx_sys::ensure_private_dir(parent, "nonce-ledger-dir")
        .map_err(|e| WebviewError::Storage(format!("mkdir nonce ledger parent: {e}")))?;
    let mut buf = Vec::with_capacity(nonces.len().min(MAX_WEBVIEW_APPROVAL_NONCES) * 24);
    for (nonce, exp) in nonces.iter().take(MAX_WEBVIEW_APPROVAL_NONCES) {
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(&exp.to_le_bytes());
    }
    use srx_sys::OsFs;
    srx_sys::NativeFs
        .write_atomic_under(&root, file_name, &buf)
        .map_err(|e| WebviewError::Storage(format!("write nonce ledger: {e}")))?;
    Ok(())
}

/// Pure-Rust isolated browser engine enforcing profile partitions, `PreviewProxy`, and `@eN` epochs.
pub struct IsolatedWebviewEngine {
    preview_proxy: Option<Arc<LoopbackPreviewProxy>>,
    profiles: Mutex<BTreeMap<String, ProfileState>>,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
    extra_vault_blocked: Vec<String>,
    approval_verifying_key: Option<[u8; 32]>,
    session_id: SessionId,
    webview_instance_id: [u8; 16],
    consumed_approval_nonces: Mutex<BTreeMap<[u8; 16], i64>>,
    nonce_store_path: Option<PathBuf>,
    tier_a_pool: Mutex<crate::cdp::TierACdpSessionPool>,
    html_router: OriginTierRouter,
    #[cfg(feature = "html")]
    html_pool: Mutex<HtmlSessionPool>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Default for IsolatedWebviewEngine {
    fn default() -> Self {
        Self::new(None, EgressTier::AirgapLocal, false)
    }
}

impl IsolatedWebviewEngine {
    /// Creates a new isolated engine wired to an optional [`LoopbackPreviewProxy`].
    ///
    /// Defaults to fail-closed approval verification (`approval_verifying_key: None`) so
    /// all `SubmitForm` and `FileUpload` actions fail unless configured with
    /// [`Self::new_with_approval`] or [`Self::with_approval_authority`].
    pub fn new(
        preview_proxy: Option<Arc<LoopbackPreviewProxy>>,
        egress_tier: EgressTier,
        allow_lan_rfc1918: bool,
    ) -> Self {
        Self {
            preview_proxy,
            profiles: Mutex::new(BTreeMap::new()),
            egress_tier,
            allow_lan_rfc1918,
            extra_vault_blocked: Vec::new(),
            approval_verifying_key: None,
            session_id: SessionId([0u8; 16]),
            webview_instance_id: next_webview_instance_id(),
            consumed_approval_nonces: Mutex::new(BTreeMap::new()),
            nonce_store_path: None,
            tier_a_pool: Mutex::new(crate::cdp::TierACdpSessionPool::default()),
            html_router: OriginTierRouter::default(),
            #[cfg(feature = "html")]
            html_pool: Mutex::new(HtmlSessionPool::new()),
            clock: Arc::new(current_unix_ns),
        }
    }

    /// Attaches an operator Html origin allowlist (`ADR-0057`). Unlisted origins stay refused.
    pub fn with_html_allowlist(mut self, origins: &[&str]) -> Result<Self, WebviewError> {
        self.html_router =
            OriginTierRouter::with_html_allowlist(origins, &[], self.extra_vault_blocked.clone())?;
        Ok(self)
    }

    /// Attaches a persistent `0600` `O_NOFOLLOW` nonce ledger file so consumed approval nonces
    /// survive process restarts (`ADR-0037`).
    pub fn with_nonce_store_path(mut self, path: PathBuf) -> Result<Self, WebviewError> {
        let loaded = load_nonce_ledger_0600(&path)?;
        {
            let mut guard = self
                .consumed_approval_nonces
                .lock()
                .map_err(|_| WebviewError::Storage("approval nonce lock poisoned".to_owned()))?;
            for (nonce, exp) in loaded {
                if guard.len() >= MAX_WEBVIEW_APPROVAL_NONCES {
                    break;
                }
                guard.insert(nonce, exp);
            }
        }
        self.nonce_store_path = Some(path);
        Ok(self)
    }

    /// Overrides the wall-clock source used for receipt expiry checks (primarily for tests).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Creates an isolated engine wired with a trusted Ed25519 approval verifying key.
    pub fn new_with_approval(
        preview_proxy: Option<Arc<LoopbackPreviewProxy>>,
        egress_tier: EgressTier,
        allow_lan_rfc1918: bool,
        verifying_key: [u8; 32],
        session_id: SessionId,
        webview_instance_id: [u8; 16],
    ) -> Self {
        Self::new(preview_proxy, egress_tier, allow_lan_rfc1918).with_approval_authority(
            verifying_key,
            session_id,
            webview_instance_id,
        )
    }

    /// Configures the trusted Ed25519 verifying key, session ID, and instance ID for approvals.
    pub fn with_approval_authority(
        mut self,
        verifying_key: [u8; 32],
        session_id: SessionId,
        webview_instance_id: [u8; 16],
    ) -> Self {
        self.approval_verifying_key = Some(verifying_key);
        self.session_id = session_id;
        self.webview_instance_id = webview_instance_id;
        self
    }

    /// Returns the host session ID bound to this engine's approval verifier.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Returns the per-instance ID bound to this engine's approval verifier.
    pub fn webview_instance_id(&self) -> [u8; 16] {
        self.webview_instance_id
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_action_approval(
        &self,
        profile_id: &str,
        kind: &str,
        handle: &str,
        normalized_target: &str,
        file_name: Option<&str>,
        form_payload_sha256: Option<&[u8; 32]>,
        file_sha256: Option<&[u8; 32]>,
        frame_epoch: u64,
        now_ns: i64,
        receipt: Option<&WebviewApprovalReceipt>,
        context_label: &str,
    ) -> Result<(), WebviewError> {
        let Some(receipt) = receipt else {
            return Err(WebviewError::ApprovalRequired(context_label.to_owned()));
        };
        let Some(verifying_key) = self.approval_verifying_key.as_ref() else {
            return Err(WebviewError::ApprovalRequired(format!(
                "{context_label}: no trusted approval verifying key configured"
            )));
        };
        let origin_sha256 = webview_origin_sha256(normalized_target);
        let action_digest = if form_payload_sha256.is_some() || file_sha256.is_some() {
            webview_action_digest_v2(
                profile_id,
                kind,
                handle,
                file_name.unwrap_or("POST"),
                &origin_sha256,
                form_payload_sha256,
                file_sha256,
            )
        } else {
            webview_action_digest(kind, handle, normalized_target, file_name)
        };
        let expected = ExpectedWebviewApproval {
            session_id: self.session_id,
            webview_instance_id: self.webview_instance_id,
            origin_sha256,
            frame_epoch,
            action_digest,
        };
        let mut seen = self
            .consumed_approval_nonces
            .lock()
            .map_err(|_| WebviewError::Storage("approval nonce lock poisoned".to_owned()))?;
        verify_webview_approval_receipt(
            receipt,
            verifying_key,
            &expected,
            &mut seen,
            MAX_WEBVIEW_APPROVAL_NONCES,
            now_ns,
        )
        .map_err(|e| WebviewError::ApprovalRequired(format!("{context_label}: {e}")))?;
        if let Some(ref ledger_path) = self.nonce_store_path {
            save_nonce_ledger_0600(ledger_path, &seen)?;
        }
        Ok(())
    }

    /// Configures additional password-manager vault domains blocked from agent navigation.
    pub fn with_extra_vault_blocked_domains(mut self, domains: Vec<String>) -> Self {
        self.extra_vault_blocked = domains;
        self
    }

    fn lock_profiles(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, ProfileState>>, WebviewError> {
        self.profiles
            .lock()
            .map_err(|_| WebviewError::Storage("profile map lock poisoned".to_owned()))
    }

    fn validate_policy(policy: &WebviewPolicy) -> Result<(), WebviewError> {
        let _ = BrowserProfileId::parse(policy.profile.as_str())?;
        if let Some(ref ua) = policy.user_agent_override
            && (ua.trim().is_empty()
                || ua.len() > MAX_USER_AGENT_BYTES
                || ua
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c)))
        {
            return Err(WebviewError::InvalidUserAgent(
                "user agent must be 1..=256 printable bytes".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_navigation_url(
        &self,
        policy: &WebviewPolicy,
        url: &str,
        resolved_ips: &[IpAddr],
        now_ns: i64,
    ) -> Result<String, WebviewError> {
        if is_vault_domain_blocked(url, &self.extra_vault_blocked)? {
            return Err(WebviewError::VaultDomainBlocked(url.to_owned()));
        }
        let origin = extract_url_origin(url)?;
        let host = extract_url_host(url)?;
        let lower_host = host.trim_end_matches('.').to_ascii_lowercase();

        if lower_host.ends_with(".localhost") || is_loopback_host_or_ip(&lower_host) {
            if !LoopbackPreviewProxy::is_valid_flat_localhost(&lower_host) {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            }
            let Some(ref proxy) = self.preview_proxy else {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            };
            let routes = proxy
                .list_routes(now_ns)
                .map_err(|e| WebviewError::Storage(e.to_string()))?;
            let registered = routes
                .iter()
                .any(|r| r.loopback_host.eq_ignore_ascii_case(&lower_host));
            if !registered {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            }
            return Ok(origin);
        }

        if policy.preview_proxy_only {
            return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
        }

        if resolved_ips.len() > crate::preview::MAX_RESOLVED_IPS {
            return Err(WebviewError::SsrfDenied {
                target: url.to_owned(),
                rule: format!(
                    "resolved_ips_exceeded_max_{}",
                    crate::preview::MAX_RESOLVED_IPS
                ),
            });
        }
        let req = LinkPreviewRequest {
            url: url.to_owned(),
            resolved_ips: resolved_ips.to_vec(),
            egress_tier: self.egress_tier,
            allow_lan_rfc1918: self.allow_lan_rfc1918,
            redirect_hops: Vec::new(),
        };
        let _pinned = validate_link_preview_request(&req, self.preview_proxy.as_deref(), now_ns)?;
        Ok(origin)
    }

    /// Registers or updates an isolated profile.
    pub fn open_profile_sync(&self, policy: WebviewPolicy) -> Result<(), WebviewError> {
        Self::validate_policy(&policy)?;
        let mut profiles = self.lock_profiles()?;
        let key = policy.profile.as_str().to_owned();
        if let Some(existing) = profiles.get_mut(&key) {
            existing.policy = policy;
        } else {
            if profiles.len() >= MAX_WEBVIEW_PROFILES {
                return Err(WebviewError::Storage(format!(
                    "webview profile limit reached ({MAX_WEBVIEW_PROFILES})"
                )));
            }
            profiles.insert(
                key,
                ProfileState {
                    policy,
                    frame_epoch: 1,
                    last_nav_ns: None,
                    active_url: None,
                    active_origin: None,
                    viewport_width: 1280,
                    viewport_height: 720,
                    history: Vec::new(),
                    history_index: 0,
                    cookies: BTreeMap::new(),
                    storage: BTreeMap::new(),
                    elements: Vec::new(),
                    console_logs: VecDeque::new(),
                    network_logs: VecDeque::new(),
                },
            );
        }
        Ok(())
    }

    /// Navigates `profile` to `url`, validates `PreviewProxy`/SSRF rules, increments `frame_epoch`,
    /// and binds new `@e1..@eN` elements to the new epoch.
    pub fn navigate(
        &self,
        profile: &BrowserProfileId,
        url: &str,
        resolved_ips: &[IpAddr],
        elements: &[FrameElementSpec],
        now_ns: i64,
    ) -> Result<u64, WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        let origin = self.validate_navigation_url(&state.policy, url, resolved_ips, now_ns)?;
        state.frame_epoch = state.frame_epoch.saturating_add(1);
        let epoch = state.frame_epoch;
        state.last_nav_ns = Some(now_ns);
        state.active_url = Some(url.to_owned());
        state.active_origin = Some(origin);
        if !state.history.is_empty() && state.history_index + 1 < state.history.len() {
            state.history.truncate(state.history_index + 1);
        }
        state.history.push(url.to_owned());
        if state.history.len() > 64 {
            let overflow = state.history.len() - 64;
            state.history.drain(..overflow);
        }
        state.history_index = state.history.len().saturating_sub(1);
        state.elements = elements
            .iter()
            .take(MAX_SNAPSHOT_REFS)
            .enumerate()
            .map(|(i, spec)| ElementRef {
                handle: format!("@e{}", i + 1),
                frame_epoch: epoch,
                role: sanitize_label(&spec.role, 64),
                accessible_name: sanitize_label(&spec.accessible_name, MAX_ACCESSIBLE_NAME_BYTES),
            })
            .collect();
        Ok(epoch)
    }

    /// Sets one profile-local cookie without leaking to any other profile.
    pub fn set_cookie(
        &self,
        profile: &BrowserProfileId,
        name: &str,
        value: &str,
    ) -> Result<(), WebviewError> {
        if name.is_empty()
            || name.len() > MAX_PROFILE_KV_BYTES
            || value.len() > MAX_PROFILE_KV_BYTES
            || name.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || crate::is_invisible_format(c)
                    || matches!(c, ';' | '=')
            })
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c) || c == ';')
        {
            return Err(WebviewError::Storage(format!(
                "cookie name/value must be <= {MAX_PROFILE_KV_BYTES} bytes without control, BiDi, or delimiter chars"
            )));
        }
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if !state.cookies.contains_key(name) && state.cookies.len() >= MAX_PROFILE_KV_ENTRIES {
            return Err(WebviewError::Storage(format!(
                "profile cookie limit reached ({MAX_PROFILE_KV_ENTRIES})"
            )));
        }
        state.cookies.insert(name.to_owned(), value.to_owned());
        Ok(())
    }

    /// Reads one profile-local cookie.
    pub fn get_cookie(
        &self,
        profile: &BrowserProfileId,
        name: &str,
    ) -> Result<Option<String>, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(state.cookies.get(name).cloned())
    }

    /// Sets one profile-local storage entry without leaking to any other profile.
    pub fn set_storage(
        &self,
        profile: &BrowserProfileId,
        key: &str,
        value: &str,
    ) -> Result<(), WebviewError> {
        if key.trim().is_empty()
            || key.len() > MAX_PROFILE_KV_BYTES
            || value.len() > MAX_PROFILE_KV_BYTES
            || key
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Storage(format!(
                "storage key/value must be <= {MAX_PROFILE_KV_BYTES} bytes without control or BiDi chars"
            )));
        }
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if !state.storage.contains_key(key) && state.storage.len() >= MAX_PROFILE_KV_ENTRIES {
            return Err(WebviewError::Storage(format!(
                "profile storage limit reached ({MAX_PROFILE_KV_ENTRIES})"
            )));
        }
        state.storage.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    /// Reads one profile-local storage entry.
    pub fn get_storage(
        &self,
        profile: &BrowserProfileId,
        key: &str,
    ) -> Result<Option<String>, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(state.storage.get(key).cloned())
    }

    /// Returns the current monotonic `frame_epoch` for `profile`.
    pub fn frame_epoch(&self, profile: &BrowserProfileId) -> Result<u64, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(state.frame_epoch)
    }

    /// Appends one sanitized console log entry into the bounded profile ring buffer.
    pub fn record_console_log(
        &self,
        profile: &BrowserProfileId,
        level: &str,
        message: &str,
        timestamp_ns: i64,
    ) -> Result<(), WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if state.console_logs.len() >= MAX_LOG_ENTRIES {
            state.console_logs.pop_front();
        }
        state.console_logs.push_back(ConsoleLogEntry {
            level: sanitize_label(level, 32),
            message: sanitize_label(message, MAX_ACCESSIBLE_NAME_BYTES),
            timestamp_ns,
        });
        Ok(())
    }

    /// Appends one sanitized network request summary into the bounded profile ring buffer.
    pub fn record_network_event(
        &self,
        profile: &BrowserProfileId,
        method: &str,
        url_origin: &str,
        status: u16,
        timestamp_ns: i64,
    ) -> Result<(), WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if state.network_logs.len() >= MAX_LOG_ENTRIES {
            state.network_logs.pop_front();
        }
        state.network_logs.push_back(NetworkRequestSummary {
            method: sanitize_label(method, 16),
            url_origin: sanitize_label(&scrub_url_userinfo(url_origin), 256),
            status,
            timestamp_ns,
        });
        Ok(())
    }

    /// Returns bounded console and network logs for `profile`.
    pub fn inspect_logs(
        &self,
        profile: &BrowserProfileId,
    ) -> Result<BrowserLogsSnapshot, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(BrowserLogsSnapshot {
            profile: profile.as_str().to_owned(),
            console: state.console_logs.iter().cloned().collect(),
            network: state.network_logs.iter().cloned().collect(),
        })
    }

    /// Builds a secret-scrubbed [`AddToChatSelection`] anchored to `frame_epoch` and `@eN`.
    pub fn pick_element_for_chat(
        &self,
        profile: &BrowserProfileId,
        handle: &str,
        frame_epoch: u64,
    ) -> Result<AddToChatSelection, WebviewError> {
        let _idx = parse_element_handle_index(handle)?;
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if frame_epoch != state.frame_epoch {
            return Err(WebviewError::StaleElementEpoch {
                expected: state.frame_epoch,
                got: frame_epoch,
            });
        }
        let elem = state
            .elements
            .iter()
            .find(|e| e.handle == handle)
            .ok_or_else(|| WebviewError::ElementNotFound(handle.to_owned()))?;
        let origin = state
            .active_origin
            .clone()
            .unwrap_or_else(|| "about:blank".to_owned());
        Ok(AddToChatSelection {
            profile_id: profile.as_str().to_owned(),
            origin,
            frame_epoch: state.frame_epoch,
            element_handle: elem.handle.clone(),
            role: elem.role.clone(),
            text_snippet: sanitize_label(&elem.accessible_name, MAX_ACCESSIBLE_NAME_BYTES),
            screenshot_digest: None,
        })
    }

    /// Snapshots bounded `@eN` accessibility references for `profile`.
    pub fn snapshot_refs_sync(
        &self,
        profile: &BrowserProfileId,
        max_tokens: u32,
    ) -> Result<Vec<ElementRef>, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        let budget = usize::try_from(max_tokens).unwrap_or(MAX_SNAPSHOT_REFS);
        let max_items = (budget / 8).clamp(1, MAX_SNAPSHOT_REFS);
        Ok(state.elements.iter().take(max_items).cloned().collect())
    }

    /// Updates bounded viewport dimensions (`1..=4096`) for `profile`.
    pub fn resize_viewport(
        &self,
        profile: &BrowserProfileId,
        width: u32,
        height: u32,
    ) -> Result<(u32, u32, u64), WebviewError> {
        if !(1..=4096).contains(&width) || !(1..=4096).contains(&height) {
            return Err(WebviewError::Ipc(format!(
                "viewport dimensions {width}x{height} outside 1..=4096"
            )));
        }
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        state.viewport_width = width;
        state.viewport_height = height;
        Ok((width, height, state.frame_epoch))
    }

    /// Validates and records a synthetic viewport input event (`click`, `type`, `key`, `scroll`, `pinch`).
    pub fn dispatch_input(
        &self,
        profile: &BrowserProfileId,
        frame_epoch: u64,
        kind: &str,
        payload_json: &str,
    ) -> Result<(u64, String), WebviewError> {
        let kind_norm = kind.trim().to_ascii_lowercase();
        if !matches!(
            kind_norm.as_str(),
            "click" | "type" | "key" | "scroll" | "pinch"
        ) {
            return Err(WebviewError::Ipc(format!(
                "unsupported browser input kind: {kind}"
            )));
        }
        if payload_json.len() > 4096
            || payload_json
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(
                "browser input payload exceeds 4 KiB or contains control/invisible chars"
                    .to_owned(),
            ));
        }
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if frame_epoch != state.frame_epoch {
            return Err(WebviewError::StaleElementEpoch {
                expected: state.frame_epoch,
                got: frame_epoch,
            });
        }
        Ok((state.frame_epoch, format!("dispatched {kind_norm}")))
    }

    /// Queries or navigates bounded browser history (`list`, `back`, `forward`, `reload`).
    pub fn browser_history(
        &self,
        profile: &BrowserProfileId,
        action: &str,
    ) -> Result<(usize, Vec<String>, u64), WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        match action.trim().to_ascii_lowercase().as_str() {
            "list" => {}
            "back" => {
                if state.history_index > 0 {
                    state.history_index -= 1;
                    state.active_url = state.history.get(state.history_index).cloned();
                    state.frame_epoch = state.frame_epoch.saturating_add(1);
                }
            }
            "forward" => {
                if state.history_index + 1 < state.history.len() {
                    state.history_index += 1;
                    state.active_url = state.history.get(state.history_index).cloned();
                    state.frame_epoch = state.frame_epoch.saturating_add(1);
                }
            }
            "reload" => {
                if !state.history.is_empty() {
                    state.frame_epoch = state.frame_epoch.saturating_add(1);
                }
            }
            other => {
                return Err(WebviewError::Ipc(format!(
                    "unsupported browser history action: {other}"
                )));
            }
        }
        Ok((
            state.history_index,
            state.history.clone(),
            state.frame_epoch,
        ))
    }

    /// Removes `profile` and all in-memory state associated with it.
    pub fn close_profile(&self, profile: &BrowserProfileId) -> Result<bool, WebviewError> {
        let mut profiles = self.lock_profiles()?;
        Ok(profiles.remove(profile.as_str()).is_some())
    }

    /// Validates `frame_epoch`, `@eN` handle, and cross-origin/upload approval gates before acting.
    pub fn invoke_ref_sync(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
        action_json: &str,
    ) -> Result<String, WebviewError> {
        let _idx = parse_element_handle_index(&target.handle)?;
        if action_json.len() > MAX_IPC_FRAME_BYTES {
            return Err(WebviewError::Ipc(format!(
                "action JSON exceeds {MAX_IPC_FRAME_BYTES} bytes"
            )));
        }
        crate::precheck_json_depth(action_json.as_bytes(), crate::MAX_JSON_NESTING_DEPTH)?;
        let action: WebviewAction = serde_json::from_str(action_json)
            .map_err(|e| WebviewError::Ipc(format!("invalid webview action JSON: {e}")))?;

        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;

        if target.frame_epoch != state.frame_epoch {
            return Err(WebviewError::StaleElementEpoch {
                expected: state.frame_epoch,
                got: target.frame_epoch,
            });
        }
        if !state.elements.iter().any(|e| e.handle == target.handle) {
            return Err(WebviewError::ElementNotFound(target.handle.clone()));
        }

        match action {
            WebviewAction::Click => Ok(format!("clicked {}@{}", target.handle, target.frame_epoch)),
            WebviewAction::TypeText { text } => {
                let sanitized = sanitize_label(&text, MAX_ACCESSIBLE_NAME_BYTES);
                Ok(format!(
                    "typed {} bytes into {}@{}",
                    sanitized.len(),
                    target.handle,
                    target.frame_epoch
                ))
            }
            WebviewAction::SubmitForm {
                target_origin,
                form_payload_sha256,
                approval_receipt,
            } => {
                if is_vault_domain_blocked(&target_origin, &self.extra_vault_blocked)? {
                    return Err(WebviewError::VaultDomainBlocked(target_origin));
                }
                let normalized_target = extract_url_origin(&target_origin)?;
                let same_origin = state
                    .active_origin
                    .as_deref()
                    .is_some_and(|active| active.eq_ignore_ascii_case(&normalized_target));
                let scope_label = if same_origin {
                    format!("same-origin form submit to {normalized_target}")
                } else {
                    format!("cross-origin form submit to {normalized_target}")
                };
                self.verify_action_approval(
                    profile.as_str(),
                    "SubmitForm",
                    &target.handle,
                    &normalized_target,
                    None,
                    form_payload_sha256.as_ref(),
                    None,
                    state.frame_epoch,
                    (self.clock)(),
                    approval_receipt.as_ref(),
                    &scope_label,
                )?;
                Ok(format!(
                    "submitted {} to {normalized_target}",
                    target.handle
                ))
            }
            WebviewAction::FileUpload {
                file_name,
                target_origin,
                file_sha256,
                approval_receipt,
            } => {
                if file_name.is_empty()
                    || file_name.len() > 255
                    || file_name == "."
                    || file_name.ends_with('.')
                    || file_name.trim() != file_name
                    || file_name.contains('/')
                    || file_name.contains('\\')
                    || file_name.contains(':')
                    || file_name.contains("..")
                    || is_windows_reserved_filename(&file_name)
                    || file_name.chars().any(|c| {
                        c.is_control()
                            || crate::is_invisible_format(c)
                            || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
                    })
                {
                    return Err(WebviewError::Ipc(
                        "invalid file_name for FileUpload".to_owned(),
                    ));
                }
                if is_vault_domain_blocked(&target_origin, &self.extra_vault_blocked)? {
                    return Err(WebviewError::VaultDomainBlocked(target_origin));
                }
                let normalized_target = extract_url_origin(&target_origin)?;
                self.verify_action_approval(
                    profile.as_str(),
                    "FileUpload",
                    &target.handle,
                    &normalized_target,
                    Some(&file_name),
                    None,
                    file_sha256.as_ref(),
                    state.frame_epoch,
                    (self.clock)(),
                    approval_receipt.as_ref(),
                    &format!("file upload '{file_name}' to {normalized_target}"),
                )?;
                Ok(format!(
                    "uploaded {} bytes name via {}",
                    file_name.len(),
                    target.handle
                ))
            }
            WebviewAction::Navigate { url } => {
                if is_vault_domain_blocked(&url, &self.extra_vault_blocked)? {
                    return Err(WebviewError::VaultDomainBlocked(url));
                }
                let _ = extract_url_origin(&url)?;
                let host = extract_url_host(&url)?;
                let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
                let is_local =
                    lower_host.ends_with(".localhost") || is_loopback_host_or_ip(&lower_host);
                if is_local {
                    if !LoopbackPreviewProxy::is_valid_flat_localhost(&lower_host) {
                        return Err(WebviewError::PreviewProxyRequired(url));
                    }
                    let Some(ref proxy) = self.preview_proxy else {
                        return Err(WebviewError::PreviewProxyRequired(url));
                    };
                    let routes = proxy
                        .list_routes(state.last_nav_ns.unwrap_or(0))
                        .map_err(|e| WebviewError::Storage(e.to_string()))?;
                    if !routes
                        .iter()
                        .any(|r| r.loopback_host.eq_ignore_ascii_case(&lower_host))
                    {
                        return Err(WebviewError::PreviewProxyRequired(url));
                    }
                    return Ok(format!("navigate requested via {}", target.handle));
                }
                if state.policy.preview_proxy_only {
                    return Err(WebviewError::PreviewProxyRequired(url));
                }
                if self.egress_tier == EgressTier::AirgapLocal {
                    return Err(WebviewError::SsrfDenied {
                        target: url,
                        rule: "airgap_local_denied".to_owned(),
                    });
                }
                if let Ok(literal_ip) = lower_host.parse::<IpAddr>() {
                    srx_sandbox::check_ip_allowed(
                        literal_ip,
                        self.egress_tier,
                        self.allow_lan_rfc1918,
                    )
                    .map_err(|e| WebviewError::SsrfDenied {
                        target: literal_ip.to_string(),
                        rule: e.to_string(),
                    })?;
                }
                Ok(format!("navigate requested via {}", target.handle))
            }
        }
    }

    /// Opens a Tier A CDP pipe session inside the confined session pool (`ADR-0037`).
    pub fn tier_a_viewport_open(
        &self,
        session_id: &str,
        url: &str,
        width: u32,
        height: u32,
    ) -> Result<crate::cdp::TierAOpenOutcome, WebviewError> {
        let mut pool = self
            .tier_a_pool
            .lock()
            .map_err(|_| WebviewError::Storage("tier_a_pool lock poisoned".to_owned()))?;
        pool.open_session(session_id, url, width, height, (self.clock)())
    }

    /// Captures a frame from an active Tier A CDP pipe session.
    pub fn tier_a_viewport_frame_pull(
        &self,
        session_id: &str,
    ) -> Result<crate::cdp::TierAFrameOutcome, WebviewError> {
        let mut pool = self
            .tier_a_pool
            .lock()
            .map_err(|_| WebviewError::Storage("tier_a_pool lock poisoned".to_owned()))?;
        pool.pull_frame(session_id, (self.clock)())
    }

    /// Validates and forwards an input event to an active Tier A CDP pipe session.
    pub fn tier_a_viewport_input(
        &self,
        session_id: &str,
        kind: &str,
        payload_json: &str,
    ) -> Result<(), WebviewError> {
        let mut pool = self
            .tier_a_pool
            .lock()
            .map_err(|_| WebviewError::Storage("tier_a_pool lock poisoned".to_owned()))?;
        pool.dispatch_input(session_id, kind, payload_json, (self.clock)())
    }

    /// Closes an active Tier A CDP pipe session and removes its ephemeral `0700` directory.
    pub fn tier_a_viewport_close(&self, session_id: &str) -> Result<bool, WebviewError> {
        let mut pool = self
            .tier_a_pool
            .lock()
            .map_err(|_| WebviewError::Storage("tier_a_pool lock poisoned".to_owned()))?;
        Ok(pool.close_session(session_id))
    }

    #[cfg(feature = "html")]
    fn html_cookie_header(
        &self,
        profile: Option<&BrowserProfileId>,
    ) -> Result<(Option<String>, String), WebviewError> {
        let Some(profile) = profile else {
            return Ok((None, "SharbhHtml/0.0.1".to_owned()));
        };
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        let user_agent = state
            .policy
            .user_agent_override
            .clone()
            .unwrap_or_else(|| "SharbhHtml/0.0.1".to_owned());
        if state.cookies.is_empty() {
            return Ok((None, user_agent));
        }
        let mut cookie = String::new();
        for (name, value) in &state.cookies {
            if !cookie.is_empty() {
                cookie.push_str("; ");
            }
            cookie.push_str(name);
            cookie.push('=');
            cookie.push_str(value);
        }
        Ok((Some(cookie), user_agent))
    }

    /// Fetches an allowlisted Html document and opens a bounded session.
    #[cfg(feature = "html")]
    #[allow(clippy::too_many_arguments)]
    pub fn html_session_open(
        &self,
        session_id: &str,
        url: &str,
        resolved_ips: &[IpAddr],
        width: u32,
        height: u32,
        profile: Option<&BrowserProfileId>,
    ) -> Result<crate::html_session::HtmlOpenOutcome, WebviewError> {
        let now_ns = (self.clock)();
        let (cookie_header, user_agent) = self.html_cookie_header(profile)?;
        let fetched = fetch_html_document(
            &HtmlFetchRequest {
                url: url.to_owned(),
                resolved_ips: resolved_ips.to_vec(),
                egress_tier: self.egress_tier,
                allow_lan_rfc1918: self.allow_lan_rfc1918,
                cookie_header,
                user_agent,
            },
            self.preview_proxy.as_deref(),
            &self.html_router,
            now_ns,
        )?;
        let mut pool = self
            .html_pool
            .lock()
            .map_err(|_| WebviewError::Storage("html_pool lock poisoned".to_owned()))?;
        pool.open_session(
            session_id,
            &fetched.final_url,
            &fetched.origin,
            &fetched.body,
            width,
            height,
            now_ns,
        )
    }

    /// Returns the text extract for one live Html session.
    #[cfg(feature = "html")]
    pub fn html_session_extract(
        &self,
        session_id: &str,
    ) -> Result<crate::html_session::HtmlOpenOutcome, WebviewError> {
        let mut pool = self
            .html_pool
            .lock()
            .map_err(|_| WebviewError::Storage("html_pool lock poisoned".to_owned()))?;
        pool.extract(session_id, (self.clock)())
    }

    /// Returns the PNG screenshot for one live Html session.
    #[cfg(feature = "html")]
    pub fn html_session_screenshot(&self, session_id: &str) -> Result<Vec<u8>, WebviewError> {
        let mut pool = self
            .html_pool
            .lock()
            .map_err(|_| WebviewError::Storage("html_pool lock poisoned".to_owned()))?;
        pool.screenshot(session_id, (self.clock)())
    }

    /// Returns `@eN` refs for one live Html session.
    #[cfg(feature = "html")]
    pub fn html_session_refs(
        &self,
        session_id: &str,
    ) -> Result<Vec<crate::types::ElementRef>, WebviewError> {
        let mut pool = self
            .html_pool
            .lock()
            .map_err(|_| WebviewError::Storage("html_pool lock poisoned".to_owned()))?;
        pool.refs(session_id, (self.clock)())
    }

    /// Closes one live Html session.
    #[cfg(feature = "html")]
    pub fn html_session_close(&self, session_id: &str) -> Result<bool, WebviewError> {
        let mut pool = self
            .html_pool
            .lock()
            .map_err(|_| WebviewError::Storage("html_pool lock poisoned".to_owned()))?;
        Ok(pool.close_session(session_id))
    }
}

#[async_trait]
impl WebviewHost for IsolatedWebviewEngine {
    async fn open_profile(&self, policy: WebviewPolicy) -> Result<(), WebviewError> {
        self.open_profile_sync(policy)
    }

    async fn snapshot_refs(
        &self,
        profile: &BrowserProfileId,
        max_tokens: u32,
    ) -> Result<Vec<ElementRef>, WebviewError> {
        self.snapshot_refs_sync(profile, max_tokens)
    }

    async fn invoke_ref(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
        action_json: &str,
    ) -> Result<(), WebviewError> {
        let _ = self.invoke_ref_sync(profile, target, action_json)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn add_to_chat_scrubs_secrets_and_rejects_stale_epoch() -> Result<(), WebviewError> {
        let engine = IsolatedWebviewEngine::new(None, EgressTier::InternetRelay, false);
        let profile = BrowserProfileId::parse("chat-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let epoch = engine.navigate(
            &profile,
            "https://example.com/docs",
            &[public_ip],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Token sk-1234567890abcdefghijklmnop".to_owned(),
            }],
            100,
        )?;

        let picked = engine.pick_element_for_chat(&profile, "@e1", epoch)?;
        assert_eq!(picked.element_handle, "@e1");
        assert_eq!(picked.origin, "https://example.com");
        assert!(
            !picked
                .text_snippet
                .contains("sk-1234567890abcdefghijklmnop")
        );

        let stale = engine.pick_element_for_chat(&profile, "@e1", epoch.saturating_sub(1));
        assert!(matches!(stale, Err(WebviewError::StaleElementEpoch { .. })));

        let blocked = engine.navigate(
            &profile,
            "https://vault.1password.com/",
            &[public_ip],
            &[],
            200,
        );
        assert!(matches!(blocked, Err(WebviewError::VaultDomainBlocked(_))));
        Ok(())
    }

    #[test]
    fn logs_ring_buffer_is_bounded_and_sanitized() -> Result<(), WebviewError> {
        let engine = IsolatedWebviewEngine::default();
        let profile = BrowserProfileId::parse("log-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        for i in 0..(MAX_LOG_ENTRIES + 10) {
            engine.record_console_log(&profile, "info", &format!("msg-{i}"), i as i64)?;
            engine.record_network_event(&profile, "GET", "https://example.com", 200, i as i64)?;
        }
        let snap = engine.inspect_logs(&profile)?;
        assert_eq!(snap.console.len(), MAX_LOG_ENTRIES);
        assert_eq!(snap.network.len(), MAX_LOG_ENTRIES);
        assert_eq!(
            snap.console.first().map(|e| e.message.as_str()),
            Some("msg-10")
        );
        Ok(())
    }

    #[test]
    fn cookie_delimiters_storage_keys_network_userinfo_and_upload_reserved_names_are_guarded()
    -> Result<(), WebviewError> {
        let engine = IsolatedWebviewEngine::new(None, EgressTier::InternetRelay, false);
        let profile = BrowserProfileId::parse("guard-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;

        assert!(matches!(
            engine.set_cookie(&profile, "sid", "ok; admin=true"),
            Err(WebviewError::Storage(_))
        ));
        assert!(matches!(
            engine.set_storage(&profile, "   ", "val"),
            Err(WebviewError::Storage(_))
        ));

        engine.record_network_event(
            &profile,
            "GET",
            "https://alice:hunter2@example.com/api",
            200,
            42,
        )?;
        let snap = engine.inspect_logs(&profile)?;
        let logged_url = snap
            .network
            .first()
            .map(|e| e.url_origin.as_str())
            .unwrap_or("");
        assert!(!logged_url.contains("hunter2"));
        assert!(logged_url.contains("[REDACTED:SRX]@example.com"));

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let epoch = engine.navigate(
            &profile,
            "https://example.com/",
            &[public_ip],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Upload".to_owned(),
            }],
            100,
        )?;
        let target = ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch,
            role: "button".to_owned(),
            accessible_name: "Upload".to_owned(),
        };
        for bad_name in ["NUL.txt", "con", "LPT1.pdf", "bad|name.txt", "a?b.md"] {
            let payload = format!(
                r#"{{"kind":"FileUpload","file_name":"{bad_name}","target_origin":"https://example.com"}}"#
            );
            assert!(
                matches!(
                    engine.invoke_ref_sync(&profile, &target, &payload),
                    Err(WebviewError::Ipc(_))
                ),
                "expected Ipc error for {bad_name}"
            );
        }
        Ok(())
    }

    #[test]
    fn v2_receipt_binds_payload_and_file_sha256_and_persists_nonce_ledger()
    -> Result<(), WebviewError> {
        use srx_policy::{
            ed25519_verifying_key_from_seed, sign_webview_approval_receipt_from_seed,
        };

        let seed = [0x5Au8; 32];
        let vk = ed25519_verifying_key_from_seed(&seed);
        let session_id = SessionId([0x11u8; 16]);
        let instance_id = [0x22u8; 16];
        let now_ns = 1_700_000_000_000_000_000i64;
        let nanos = u128::from(SystemClock.now_ns());
        let ledger_dir =
            std::env::temp_dir().join(format!("srx-wv-nonce-{}-{nanos}", std::process::id()));
        let ledger_path = ledger_dir.join("nonces.bin");
        let _ = fs::remove_dir_all(&ledger_dir);

        let engine = IsolatedWebviewEngine::new_with_approval(
            None,
            EgressTier::InternetRelay,
            false,
            vk,
            session_id,
            instance_id,
        )
        .with_clock(Arc::new(move || now_ns))
        .with_nonce_store_path(ledger_path.clone())?;
        let profile = BrowserProfileId::parse("v2-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let epoch = engine.navigate(
            &profile,
            "https://example.com/form",
            &[public_ip],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Submit".to_owned(),
            }],
            now_ns,
        )?;
        let target = ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch,
            role: "button".to_owned(),
            accessible_name: "Submit".to_owned(),
        };
        let origin_sha = webview_origin_sha256("https://example.com");
        let form_hash = [0xAAu8; 32];
        let form_digest = webview_action_digest_v2(
            "v2-test",
            "SubmitForm",
            "@e1",
            "POST",
            &origin_sha,
            Some(&form_hash),
            None,
        );
        let form_receipt = sign_webview_approval_receipt_from_seed(
            &seed,
            session_id,
            instance_id,
            origin_sha,
            epoch,
            form_digest,
            [0x71u8; 16],
            now_ns + 60_000_000_000,
        )
        .map_err(|e| WebviewError::ApprovalRequired(e.to_string()))?;

        // Swapped form payload digest fails closed without burning the nonce.
        let swapped_form = serde_json::to_string(&WebviewAction::SubmitForm {
            target_origin: "https://example.com".to_owned(),
            form_payload_sha256: Some([0xBBu8; 32]),
            approval_receipt: Some(form_receipt.clone()),
        })
        .map_err(|e| WebviewError::Ipc(e.to_string()))?;
        assert!(matches!(
            engine.invoke_ref_sync(&profile, &target, &swapped_form),
            Err(WebviewError::ApprovalRequired(_))
        ));

        // Exact form payload digest succeeds and persists the consumed nonce to 0600 file.
        let valid_form = serde_json::to_string(&WebviewAction::SubmitForm {
            target_origin: "https://example.com".to_owned(),
            form_payload_sha256: Some(form_hash),
            approval_receipt: Some(form_receipt),
        })
        .map_err(|e| WebviewError::Ipc(e.to_string()))?;
        assert!(
            engine
                .invoke_ref_sync(&profile, &target, &valid_form)
                .is_ok()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&ledger_path)
                .map_err(|e| WebviewError::Storage(e.to_string()))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Cross-restart replay with same instance_id and ledger file fails closed.
        let restarted = IsolatedWebviewEngine::new_with_approval(
            None,
            EgressTier::InternetRelay,
            false,
            vk,
            session_id,
            instance_id,
        )
        .with_clock(Arc::new(move || now_ns))
        .with_nonce_store_path(ledger_path.clone())?;
        restarted.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        let epoch_r = restarted.navigate(
            &profile,
            "https://example.com/form",
            &[public_ip],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Submit".to_owned(),
            }],
            now_ns,
        )?;
        assert_eq!(epoch_r, epoch);
        assert!(matches!(
            restarted.invoke_ref_sync(&profile, &target, &valid_form),
            Err(WebviewError::ApprovalRequired(_))
        ));

        // FileUpload v2 binds file_sha256 and rejects swapped file bytes.
        let file_hash = [0xCCu8; 32];
        let upload_digest = webview_action_digest_v2(
            "v2-test",
            "FileUpload",
            "@e1",
            "report.pdf",
            &origin_sha,
            None,
            Some(&file_hash),
        );
        let upload_receipt = sign_webview_approval_receipt_from_seed(
            &seed,
            session_id,
            instance_id,
            origin_sha,
            epoch,
            upload_digest,
            [0x72u8; 16],
            now_ns + 60_000_000_000,
        )
        .map_err(|e| WebviewError::ApprovalRequired(e.to_string()))?;
        let swapped_upload = serde_json::to_string(&WebviewAction::FileUpload {
            file_name: "report.pdf".to_owned(),
            target_origin: "https://example.com".to_owned(),
            file_sha256: Some([0xDDu8; 32]),
            approval_receipt: Some(upload_receipt.clone()),
        })
        .map_err(|e| WebviewError::Ipc(e.to_string()))?;
        assert!(matches!(
            engine.invoke_ref_sync(&profile, &target, &swapped_upload),
            Err(WebviewError::ApprovalRequired(_))
        ));
        let valid_upload = serde_json::to_string(&WebviewAction::FileUpload {
            file_name: "report.pdf".to_owned(),
            target_origin: "https://example.com".to_owned(),
            file_sha256: Some(file_hash),
            approval_receipt: Some(upload_receipt),
        })
        .map_err(|e| WebviewError::Ipc(e.to_string()))?;
        assert!(
            engine
                .invoke_ref_sync(&profile, &target, &valid_upload)
                .is_ok()
        );

        let _ = fs::remove_dir_all(&ledger_dir);
        Ok(())
    }
}
