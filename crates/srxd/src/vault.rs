//! Fail-closed password vault restricted strictly to trusted `srxd` custody (`FF-096`, `ADR-0056`).
//!
//! Moved out of `srx-webview` so the isolated browser worker holds zero credential custody.
//! Zero vault APIs exist on `WebviewHost` or the out-of-process agent IPC protocol.

use srx_proto::is_invisible_format;
use srx_sandbox::LoopbackPreviewProxy;
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;
use thiserror::Error;
use zeroize::Zeroizing;

/// Maximum lifetime of a single-use human autofill gesture token (`5 s`).
pub const MAX_GESTURE_TTL_MS: u64 = 5_000;
/// Maximum byte length allowed for one [`VaultOrigin`].
pub const MAX_VAULT_ORIGIN_BYTES: usize = 256;
/// Maximum byte length allowed for one [`VaultProfileId`].
pub const MAX_VAULT_PROFILE_ID_BYTES: usize = 64;
/// Maximum credential entries retained inside one [`TrustedChromeVault`].
pub const MAX_VAULT_ENTRIES: usize = 1_024;
/// Maximum unexpired consumed gesture identifiers retained for replay protection.
pub const MAX_CONSUMED_GESTURES: usize = 4_096;
/// Maximum byte length allowed for one vault username or password.
pub const MAX_VAULT_CREDENTIAL_BYTES: usize = 4_096;

/// Typed errors returned by [`TrustedChromeVault`] operations inside `srxd`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    #[error("invalid vault profile id: {0}")]
    InvalidProfileId(String),
    #[error("invalid vault origin: {0}")]
    InvalidVaultOrigin(String),
    #[error("password vault autofill denied inside subframe")]
    SubframeAutofillDenied,
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch { expected: String, got: String },
    #[error("password vault autofill requires a valid unused human gesture")]
    HumanGestureRequired,
    #[error("password vault entry not found for origin: {0}")]
    VaultEntryNotFound(String),
    #[error("vault storage error: {0}")]
    Storage(String),
}

/// Validated isolated browser profile identifier (`1..=64` ASCII `[a-z0-9_-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultProfileId(String);

impl VaultProfileId {
    /// Parses and validates a [`VaultProfileId`].
    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        if raw.is_empty() || raw.len() > MAX_VAULT_PROFILE_ID_BYTES {
            return Err(VaultError::InvalidProfileId(
                "profile id must be 1..=64 ASCII bytes".to_owned(),
            ));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(VaultError::InvalidProfileId(
                "profile id must contain only lowercase [a-z0-9_-]".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated profile id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Verified top-frame origin key (`https://host[:port]` or flat `.localhost`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultOrigin(String);

fn is_valid_vault_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

impl VaultOrigin {
    /// Parses and normalizes an exact origin string (`scheme://host[:port]`).
    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        if raw.is_empty()
            || raw.len() > MAX_VAULT_ORIGIN_BYTES
            || raw.contains('@')
            || raw.contains('?')
            || raw.contains('#')
            || raw.contains('\\')
            || raw
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
        {
            return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
        };
        let lower_scheme = scheme.to_ascii_lowercase();
        if rest.contains('/') || rest.is_empty() {
            return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
        }
        let mut canonical_authority: Option<String> = None;
        let raw_host = if let Some(after_open) = rest.strip_prefix('[') {
            let Some((v6, trailing)) = after_open.split_once(']') else {
                return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
            };
            if v6.is_empty() || v6.contains('%') {
                return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
            }
            let Ok(parsed_v6) = v6.parse::<Ipv6Addr>() else {
                return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
            };
            if !trailing.is_empty() {
                let Some(port) = trailing.strip_prefix(':') else {
                    return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
                };
                if !is_valid_vault_port(port) {
                    return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
                }
                canonical_authority = Some(format!("[{parsed_v6}]:{port}"));
            } else {
                canonical_authority = Some(format!("[{parsed_v6}]"));
            }
            v6
        } else {
            let h = match rest.split_once(':') {
                Some((h, port)) => {
                    if h.is_empty() || port.contains(':') || !is_valid_vault_port(port) {
                        return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
                    }
                    h
                }
                None => rest,
            };
            if h.is_empty()
                || h.len() > 253
                || h.starts_with('.')
                || h.ends_with('.')
                || h.contains("..")
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                || h.split('.')
                    .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
            {
                return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
            }
            h
        };
        let host = raw_host.to_ascii_lowercase();
        let is_flat_local = LoopbackPreviewProxy::is_valid_flat_localhost(&host);
        if lower_scheme != "https" && !(lower_scheme == "http" && is_flat_local) {
            return Err(VaultError::InvalidVaultOrigin(format!(
                "insecure scheme '{scheme}' denied for {raw}"
            )));
        }
        if host.is_empty() {
            return Err(VaultError::InvalidVaultOrigin(raw.to_owned()));
        }
        let authority = canonical_authority.unwrap_or_else(|| rest.to_ascii_lowercase());
        Ok(Self(format!("{lower_scheme}://{authority}")))
    }

    /// Returns the canonical origin string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Frame nesting context required before autofill may execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameContext {
    TopFrame,
    Subframe,
}

/// Single-use human gesture proof issued exclusively by trusted UI chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HumanGestureToken {
    id: u64,
    issued_ms: u64,
}

impl HumanGestureToken {
    /// Creates a new gesture token.
    pub const fn new(id: u64, issued_ms: u64) -> Self {
        Self { id, issued_ms }
    }

    /// Returns the gesture identifier.
    pub const fn id(self) -> u64 {
        self.id
    }

    /// Returns the issue timestamp in milliseconds.
    pub const fn issued_ms(self) -> u64 {
        self.issued_ms
    }
}

/// Zeroizing credential lease handed exclusively to trusted UI chrome autofill.
pub struct AutofillLease {
    pub origin: VaultOrigin,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl AutofillLease {
    /// Returns the leased username.
    pub fn username(&self) -> &str {
        self.username.as_str()
    }

    /// Returns the leased password.
    pub fn password(&self) -> &str {
        self.password.as_str()
    }
}

impl fmt::Debug for AutofillLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutofillLease")
            .field("origin", &self.origin)
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

struct StoredCredential {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

/// Trusted-chrome-only in-memory password vault partitioned by `(VaultProfileId, VaultOrigin)`.
#[derive(Default)]
pub struct TrustedChromeVault {
    entries: BTreeMap<(VaultProfileId, VaultOrigin), StoredCredential>,
    consumed_gestures: BTreeMap<u64, u64>,
}

impl fmt::Debug for TrustedChromeVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedChromeVault")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl TrustedChromeVault {
    /// Creates an empty trusted-chrome vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a credential scoped strictly to `(profile, origin)` using `Zeroizing<String>`.
    pub fn store_credential(
        &mut self,
        profile: VaultProfileId,
        origin: VaultOrigin,
        username: String,
        password: String,
    ) -> Result<(), VaultError> {
        let validated = VaultProfileId::parse(profile.as_str())?;
        if username.len() > MAX_VAULT_CREDENTIAL_BYTES
            || username
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(VaultError::Storage(
                "vault username exceeds limit or contains control/BiDi chars".to_owned(),
            ));
        }
        if password.is_empty() || password.len() > MAX_VAULT_CREDENTIAL_BYTES {
            return Err(VaultError::Storage(format!(
                "vault password must be 1..={MAX_VAULT_CREDENTIAL_BYTES} bytes"
            )));
        }
        if password.chars().any(char::is_control) {
            return Err(VaultError::Storage(
                "vault password must not contain control characters".to_owned(),
            ));
        }
        let key = (validated, origin);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_VAULT_ENTRIES {
            return Err(VaultError::Storage(format!(
                "vault entry limit reached ({MAX_VAULT_ENTRIES})"
            )));
        }
        self.entries.insert(
            key,
            StoredCredential {
                username: Zeroizing::new(username),
                password: Zeroizing::new(password),
            },
        );
        Ok(())
    }

    /// Returns a zeroizing [`AutofillLease`] only when frame is `TopFrame`, origin matches,
    /// and `gesture` is fresh and unused.
    pub fn autofill_for_trusted_chrome(
        &mut self,
        profile: &VaultProfileId,
        top_frame_origin: &VaultOrigin,
        requested_origin: &VaultOrigin,
        frame_ctx: FrameContext,
        gesture: HumanGestureToken,
        now_ms: u64,
    ) -> Result<AutofillLease, VaultError> {
        if frame_ctx != FrameContext::TopFrame {
            return Err(VaultError::SubframeAutofillDenied);
        }
        if top_frame_origin != requested_origin {
            return Err(VaultError::OriginMismatch {
                expected: top_frame_origin.as_str().to_owned(),
                got: requested_origin.as_str().to_owned(),
            });
        }
        if gesture.id == 0
            || now_ms < gesture.issued_ms
            || now_ms.saturating_sub(gesture.issued_ms) > MAX_GESTURE_TTL_MS
        {
            return Err(VaultError::HumanGestureRequired);
        }
        self.consumed_gestures.retain(|_, exp| *exp >= now_ms);
        if self.consumed_gestures.contains_key(&gesture.id) {
            return Err(VaultError::HumanGestureRequired);
        }
        let validated_profile = VaultProfileId::parse(profile.as_str())?;
        let key = (validated_profile, top_frame_origin.clone());
        let entry = self
            .entries
            .get(&key)
            .ok_or_else(|| VaultError::VaultEntryNotFound(top_frame_origin.as_str().to_owned()))?;
        if self.consumed_gestures.len() >= MAX_CONSUMED_GESTURES {
            return Err(VaultError::HumanGestureRequired);
        }
        let expires_ms = gesture.issued_ms.saturating_add(MAX_GESTURE_TTL_MS);
        self.consumed_gestures.insert(gesture.id, expires_ms);
        Ok(AutofillLease {
            origin: top_frame_origin.clone(),
            username: Zeroizing::new(entry.username.as_str().to_owned()),
            password: Zeroizing::new(entry.password.as_str().to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_rejects_leading_zero_port_control_passwords_and_canonicalizes_ipv6()
    -> Result<(), VaultError> {
        assert!(VaultOrigin::parse("https://example.com:0443").is_err());
        let a = VaultOrigin::parse("https://[0:0::1]:8443")?;
        let b = VaultOrigin::parse("https://[::1]:8443")?;
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "https://[::1]:8443");

        let mut vault = TrustedChromeVault::new();
        let profile = VaultProfileId::parse("default")?;
        assert!(
            vault
                .store_credential(profile, a, "alice".to_owned(), "pass\r\nword".to_owned())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn trusted_vault_enforces_top_frame_origin_gesture_profile_isolation_and_redacted_debug() {
        let mut vault = TrustedChromeVault::new();
        let prof_a = VaultProfileId::parse("main_a").unwrap_or_else(|e| panic!("a: {e}"));
        let prof_b = VaultProfileId::parse("main_b").unwrap_or_else(|e| panic!("b: {e}"));
        let origin_ok =
            VaultOrigin::parse("https://login.example.org").unwrap_or_else(|e| panic!("o1: {e}"));
        let origin_evil =
            VaultOrigin::parse("https://evil.example.org").unwrap_or_else(|e| panic!("o2: {e}"));
        assert!(VaultOrigin::parse("http://example.org").is_err());
        assert!(VaultOrigin::parse("https://user:pass@example.org").is_err());

        vault
            .store_credential(
                prof_a.clone(),
                origin_ok.clone(),
                "alice".to_owned(),
                "super-secret-pw".to_owned(),
            )
            .unwrap_or_else(|e| panic!("store: {e}"));

        // Subframe denied.
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof_a,
                &origin_ok,
                &origin_ok,
                FrameContext::Subframe,
                HumanGestureToken::new(10, 1_000),
                1_100,
            ),
            Err(VaultError::SubframeAutofillDenied)
        ));
        // Cross-origin denied.
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof_a,
                &origin_ok,
                &origin_evil,
                FrameContext::TopFrame,
                HumanGestureToken::new(11, 1_000),
                1_100,
            ),
            Err(VaultError::OriginMismatch { .. })
        ));
        // Wrong profile denied.
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof_b,
                &origin_ok,
                &origin_ok,
                FrameContext::TopFrame,
                HumanGestureToken::new(12, 1_000),
                1_100,
            ),
            Err(VaultError::VaultEntryNotFound(_))
        ));
        // Expired gesture denied.
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof_a,
                &origin_ok,
                &origin_ok,
                FrameContext::TopFrame,
                HumanGestureToken::new(13, 1_000),
                1_000 + MAX_GESTURE_TTL_MS + 1,
            ),
            Err(VaultError::HumanGestureRequired)
        ));

        // Valid call returns redacted-Debug Zeroizing lease; replaying gesture fails.
        let lease = vault
            .autofill_for_trusted_chrome(
                &prof_a,
                &origin_ok,
                &origin_ok,
                FrameContext::TopFrame,
                HumanGestureToken::new(14, 1_000),
                1_200,
            )
            .unwrap_or_else(|e| panic!("autofill: {e}"));
        assert_eq!(lease.username(), "alice");
        assert_eq!(lease.password(), "super-secret-pw");
        assert!(!format!("{lease:?}").contains("super-secret-pw"));
        assert!(!format!("{vault:?}").contains("super-secret-pw"));
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof_a,
                &origin_ok,
                &origin_ok,
                FrameContext::TopFrame,
                HumanGestureToken::new(14, 1_000),
                1_250,
            ),
            Err(VaultError::HumanGestureRequired)
        ));
    }

    #[test]
    fn vault_enforces_ports_zero_gesture_ttl_pruning_bidi_and_dns_label_bounds() {
        let label_64 = "a".repeat(64);
        for bad_origin in [
            "https://example.org:abc".to_owned(),
            "https://example.org:0".to_owned(),
            "https://example.org\\foo".to_owned(),
            "https://example.org\x07".to_owned(),
            "https://[not-an-ip]".to_owned(),
            "https://[::1%25lo0]".to_owned(),
            "https://example.org.".to_owned(),
            "https://example.org\u{202E}".to_owned(),
            "https://-bad.example".to_owned(),
            "https://bad-.example".to_owned(),
            format!("https://{label_64}.example"),
            "https://example.org\u{200B}".to_owned(),
            "https://example.org\u{2028}".to_owned(),
            "https://example.org\u{E0001}".to_owned(),
        ] {
            assert!(
                matches!(
                    VaultOrigin::parse(&bad_origin),
                    Err(VaultError::InvalidVaultOrigin(_))
                ),
                "expected InvalidVaultOrigin for {bad_origin:?}"
            );
        }

        let prof = VaultProfileId::parse("hardening").unwrap_or_else(|e| panic!("prof: {e}"));
        let origin = VaultOrigin::parse("https://vault.example.org")
            .unwrap_or_else(|e| panic!("origin: {e}"));
        let mut vault = TrustedChromeVault::new();
        assert!(matches!(
            vault.store_credential(prof.clone(), origin.clone(), "u".to_owned(), String::new()),
            Err(VaultError::Storage(_))
        ));
        for bad_user in ["alice\u{202E}", "alice\u{200B}", "bob\u{2060}"] {
            assert!(matches!(
                vault.store_credential(
                    prof.clone(),
                    origin.clone(),
                    bad_user.to_owned(),
                    "pw".to_owned(),
                ),
                Err(VaultError::Storage(_))
            ));
        }
        assert!(matches!(
            vault.store_credential(
                prof.clone(),
                origin.clone(),
                "alice".to_owned(),
                "x".repeat(MAX_VAULT_CREDENTIAL_BYTES + 1),
            ),
            Err(VaultError::Storage(_))
        ));
        assert!(matches!(
            vault.store_credential(
                prof.clone(),
                origin.clone(),
                "alice".to_owned(),
                "pw\0secret".to_owned(),
            ),
            Err(VaultError::Storage(_))
        ));

        vault
            .store_credential(
                prof.clone(),
                origin.clone(),
                "alice".to_owned(),
                "s3cret".to_owned(),
            )
            .unwrap_or_else(|e| panic!("store: {e}"));
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof,
                &origin,
                &origin,
                FrameContext::TopFrame,
                HumanGestureToken::new(0, 100),
                120,
            ),
            Err(VaultError::HumanGestureRequired)
        ));
        let _lease1 = vault
            .autofill_for_trusted_chrome(
                &prof,
                &origin,
                &origin,
                FrameContext::TopFrame,
                HumanGestureToken::new(42, 1_000),
                1_100,
            )
            .unwrap_or_else(|e| panic!("autofill: {e}"));
        assert!(matches!(
            vault.autofill_for_trusted_chrome(
                &prof,
                &origin,
                &origin,
                FrameContext::TopFrame,
                HumanGestureToken::new(42, 1_000),
                1_200,
            ),
            Err(VaultError::HumanGestureRequired)
        ));
        let after_expiry = 1_000 + MAX_GESTURE_TTL_MS + 100;
        let _lease2 = vault
            .autofill_for_trusted_chrome(
                &prof,
                &origin,
                &origin,
                FrameContext::TopFrame,
                HumanGestureToken::new(42, after_expiry),
                after_expiry + 10,
            )
            .unwrap_or_else(|e| panic!("post-expiry autofill: {e}"));
    }
}
