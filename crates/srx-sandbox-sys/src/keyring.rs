//! OS keyring secret lookup for `CUJ 1` Cloud API turns.
//!
//! Values stay inside the caller. Errors never echo the secret.

use std::process::{Command, Stdio};

const MAX_SEGMENT: usize = 128;
const MAX_SECRET: usize = 64 * 1024;

fn valid_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_SEGMENT
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        && !raw.contains("..")
}

/// Parses `keychain://service/account` and `keychain:service/account` forms.
pub fn parse_os_keyring_ref(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("keychain://")
        .or_else(|| trimmed.strip_prefix("keychain:"))
        .or_else(|| trimmed.strip_prefix("secret-service://"))
        .or_else(|| trimmed.strip_prefix("secret-service:"))
        .or_else(|| trimmed.strip_prefix("dpapi://"))
        .or_else(|| trimmed.strip_prefix("dpapi:"))?;
    let (service, account) = rest.split_once('/')?;
    if !valid_segment(service) || !valid_segment(account) {
        return None;
    }
    Some((service.to_owned(), account.to_owned()))
}

fn read_command_secret(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let secret = String::from_utf8(out.stdout).ok()?;
    let secret = secret.trim().to_owned();
    if secret.is_empty() || secret.len() > MAX_SECRET || secret.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(secret)
}

/// Reads one OS keyring secret. Returns `None` when the slot is missing.
pub fn read_os_keyring_secret(service: &str, account: &str) -> Option<String> {
    if !valid_segment(service) || !valid_segment(account) {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        read_command_secret(
            "security",
            &["find-generic-password", "-s", service, "-a", account, "-w"],
        )
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(secret) = read_command_secret(
            "secret-tool",
            &["lookup", "service", service, "account", account],
        ) {
            return Some(secret);
        }
        read_command_secret(
            "secret-tool",
            &["lookup", "service", service, "username", account],
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (service, account);
        None
    }
}

#[cfg(all(unix, feature = "keychain"))]
pub use secret_service::SecretToolStore;

/// Writable Secret Service backend through the `secret-tool` program.
#[cfg(all(unix, feature = "keychain"))]
mod secret_service {
    use crate::keychain::{KeychainError, KeychainRef, KeychainStore, MAX_KEYCHAIN_SECRET_BYTES};
    use std::io::{ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const POLL: Duration = Duration::from_millis(10);
    const MAX_DIAGNOSTIC: u64 = 512;
    const SYSTEM_DIRS: [&str; 3] = ["/usr/bin", "/usr/local/bin", "/run/current-system/sw/bin"];

    /// [`KeychainStore`] over `secret-tool`. The secret travels on stdin, never in arguments.
    #[derive(Debug, Clone)]
    pub struct SecretToolStore {
        program: Option<PathBuf>,
        timeout: Duration,
    }

    impl SecretToolStore {
        /// Uses `program`, and stops it after `timeout`.
        pub fn at(program: PathBuf, timeout: Duration) -> Self {
            Self {
                program: Some(program),
                timeout,
            }
        }

        /// Uses `secret-tool` from a system directory. `PATH` is not searched,
        /// so a program in the workspace cannot receive the secret.
        pub fn system(timeout: Duration) -> Self {
            let program = SYSTEM_DIRS
                .iter()
                .map(|dir| Path::new(dir).join("secret-tool"))
                .find(|candidate| candidate.is_file());
            Self { program, timeout }
        }

        /// Returns the program that this store runs, if one was found.
        pub fn program(&self) -> Option<&Path> {
            self.program.as_deref()
        }

        fn run(
            &self,
            verb: &[&str],
            reference: &KeychainRef,
            input: Option<&str>,
        ) -> Result<Zeroizing<String>, KeychainError> {
            const MISSING: KeychainError =
                KeychainError::Unsupported("secret-tool is not installed");
            let program = self.program.as_ref().ok_or(MISSING)?;
            let platform = |detail: String| KeychainError::Platform(detail);
            let mut child = Command::new(program)
                .args(verb)
                .args([
                    "service",
                    reference.service(),
                    "account",
                    reference.account(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| match e.kind() {
                    ErrorKind::NotFound => MISSING,
                    _ => platform(format!("secret-tool: {e}")),
                })?;
            if let Some(mut stdin) = child.stdin.take()
                && let Some(secret) = input
            {
                // A failed write shows as a failed exit status below.
                let _ = stdin.write_all(secret.as_bytes());
            }
            let deadline = Instant::now() + self.timeout;
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
                    other => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(platform(match other {
                            Err(e) => format!("secret-tool: {e}"),
                            Ok(_) => "secret-tool did not answer in time".to_owned(),
                        }));
                    }
                }
            };
            let mut out = Zeroizing::new(String::new());
            let mut diagnostic = Vec::new();
            if let Some(pipe) = child.stdout.take() {
                pipe.take(MAX_KEYCHAIN_SECRET_BYTES as u64)
                    .read_to_string(&mut out)
                    .map_err(|e| platform(format!("secret-tool output: {e}")))?;
            }
            if let Some(pipe) = child.stderr.take() {
                let _ = pipe.take(MAX_DIAGNOSTIC).read_to_end(&mut diagnostic);
            }
            if status.success() {
                return Ok(out);
            }
            // Only a silent exit 1 means "no such item". A message or a signal does not.
            let message: String = String::from_utf8_lossy(&diagnostic)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            match message.trim() {
                "" if status.code() == Some(1) => Err(KeychainError::NotFound),
                "" => Err(platform(format!("secret-tool: {status}"))),
                detail => Err(platform(format!("secret-tool: {detail}"))),
            }
        }
    }

    impl KeychainStore for SecretToolStore {
        fn write_secret(&self, reference: &KeychainRef, secret: &str) -> Result<(), KeychainError> {
            crate::keychain::validate_secret(secret)?;
            self.run(&["store", "--label=Sharbh secret"], reference, Some(secret))
                .map(|_| ())
        }

        fn read_secret(&self, reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
            let out = self.run(&["lookup"], reference, None)?;
            if out.is_empty() {
                return Err(KeychainError::NotFound);
            }
            Ok(out)
        }

        fn delete_secret(&self, reference: &KeychainRef) -> Result<(), KeychainError> {
            self.run(&["clear"], reference, None).map(|_| ())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_os_keyring_ref;

    #[test]
    fn parse_os_keyring_ref_accepts_canonical_forms_and_rejects_unsafe() {
        assert_eq!(
            parse_os_keyring_ref("keychain://openai/default"),
            Some(("openai".to_owned(), "default".to_owned()))
        );
        assert_eq!(
            parse_os_keyring_ref("keychain:openai/work"),
            Some(("openai".to_owned(), "work".to_owned()))
        );
        assert!(parse_os_keyring_ref("keychain://openai/../etc").is_none());
        assert!(parse_os_keyring_ref("env:PROVIDER").is_none());
        assert!(parse_os_keyring_ref("sk-raw-secret").is_none());
    }
}
