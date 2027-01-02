//! Fail-closed password-manager vault domain blocklist (`FF-096`, `ADR-0056`).
//!
//! `TrustedChromeVault` credential custody lives strictly inside `crates/srxd/src/vault.rs`.
//! Layer 0 `srx-webview` keeps only the blocklist preventing navigation to password managers.

use crate::types::WebviewError;

/// Password-manager vault domains automatically blocked from agent browser navigation.
pub const DEFAULT_VAULT_BLOCKED_DOMAINS: &[&str] = &[
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "passwords.google.com",
    "icloud.com",
    "proton.me",
];

/// Returns `true` when `url` resolves to a default or configured password-manager vault domain.
///
/// Fails closed with [`WebviewError::InvalidVaultOrigin`] on malformed URLs.
pub fn is_vault_domain_blocked(url: &str, extra_blocked: &[String]) -> Result<bool, WebviewError> {
    let host = crate::preview::extract_url_host(url)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty() {
        return Err(WebviewError::InvalidVaultOrigin(url.to_owned()));
    }
    let matches_domain = |domain: &str| -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        if lower_host == d {
            return true;
        }
        lower_host
            .strip_suffix(&d)
            .is_some_and(|prefix| prefix.ends_with('.'))
    };
    if DEFAULT_VAULT_BLOCKED_DOMAINS
        .iter()
        .copied()
        .any(matches_domain)
    {
        return Ok(true);
    }
    Ok(extra_blocked.iter().map(String::as_str).any(matches_domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_default_and_extra_vault_domains() {
        let extra = vec!["secrets.internal.example".to_owned()];
        assert_eq!(
            is_vault_domain_blocked("https://1password.com/app", &extra).ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_domain_blocked("https://sub.bitwarden.com/vault", &extra).ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_domain_blocked("https://secrets.internal.example/login", &extra).ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_domain_blocked("https://fake1password.com/", &extra).ok(),
            Some(false)
        );
        assert!(is_vault_domain_blocked("not-a-url", &extra).is_err());
    }
}
