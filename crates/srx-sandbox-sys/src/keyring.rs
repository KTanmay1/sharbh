//! OS keyring secret lookup for `CUJ 1` Cloud API turns.
//!
//! Values stay inside the caller. Errors never echo the secret.

use std::io::{ErrorKind, Read};
use std::path::Path;
#[cfg(any(target_os = "linux", all(unix, feature = "keychain")))]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_SEGMENT: usize = 128;
const MAX_SECRET: usize = 64 * 1024;
const POLL: Duration = Duration::from_millis(10);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(any(target_os = "linux", all(unix, feature = "keychain")))]
const SYSTEM_DIRS: [&str; 3] = ["/usr/bin", "/usr/local/bin", "/run/current-system/sw/bin"];

/// Zeroes buffered secret bytes on drop without requiring `unsafe` or optional features.
struct WipedBytes(Vec<u8>);

impl Drop for WipedBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_slice());
    }
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[cfg(any(test, all(unix, feature = "keychain")))]
fn sanitize_diagnostic(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut chars = text.chars().peekable();
    let mut out = String::with_capacity(text.len());
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if !c.is_control() && !is_invisible_or_bidi(c) {
            out.push(c);
        }
    }
    out
}

enum BinaryCheckError {
    Missing,
    Invalid(#[cfg_attr(not(all(unix, feature = "keychain")), allow(dead_code))] &'static str),
}

fn validate_trusted_binary(path: &Path) -> Result<(), BinaryCheckError> {
    if !path.is_absolute() {
        return Err(BinaryCheckError::Invalid("binary path must be absolute"));
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(BinaryCheckError::Missing),
        Err(_) => return Err(BinaryCheckError::Invalid("binary metadata unreadable")),
    };
    if !meta.file_type().is_file() {
        return Err(BinaryCheckError::Invalid(
            "binary must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o022) != 0 {
            return Err(BinaryCheckError::Invalid(
                "binary must not be group- or world-writable",
            ));
        }
    }
    Ok(())
}

fn read_bounded_stdout<R: Read>(pipe: R, limit: usize) -> std::io::Result<Option<WipedBytes>> {
    let mut buf = WipedBytes(Vec::new());
    let cap = (limit as u64).saturating_add(1);
    pipe.take(cap).read_to_end(&mut buf.0)?;
    if buf.0.len() > limit {
        return Ok(None);
    }
    Ok(Some(buf))
}

#[cfg(any(target_os = "linux", all(unix, feature = "keychain")))]
fn find_system_binary(name: &str) -> Option<PathBuf> {
    SYSTEM_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|candidate| validate_trusted_binary(candidate).is_ok())
}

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

fn read_command_secret(bin: &Path, args: &[&str]) -> Option<String> {
    if validate_trusted_binary(bin).is_err() {
        return None;
    }
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let pipe = child.stdout.take()?;
    let buf = read_bounded_stdout(pipe, MAX_SECRET).ok()??;
    let raw = std::str::from_utf8(&buf.0).ok()?;
    let secret = raw.trim();
    if secret.is_empty()
        || secret.len() > MAX_SECRET
        || secret
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return None;
    }
    Some(secret.to_owned())
}

/// Reads one OS keyring secret. Returns `None` when the slot is missing.
pub fn read_os_keyring_secret(service: &str, account: &str) -> Option<String> {
    if !valid_segment(service) || !valid_segment(account) {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        read_command_secret(
            Path::new("/usr/bin/security"),
            &["find-generic-password", "-s", service, "-a", account, "-w"],
        )
    }
    #[cfg(target_os = "linux")]
    {
        let bin = find_system_binary("secret-tool")?;
        if let Some(secret) =
            read_command_secret(&bin, &["lookup", "service", service, "account", account])
        {
            return Some(secret);
        }
        read_command_secret(&bin, &["lookup", "service", service, "username", account])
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
    use super::{
        BinaryCheckError, POLL, find_system_binary, read_bounded_stdout, sanitize_diagnostic,
        validate_trusted_binary,
    };
    use crate::keychain::{KeychainError, KeychainRef, KeychainStore, MAX_KEYCHAIN_SECRET_BYTES};
    use std::io::{ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const MAX_DIAGNOSTIC: u64 = 512;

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
            Self {
                program: find_system_binary("secret-tool"),
                timeout,
            }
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
            match validate_trusted_binary(program) {
                Ok(()) => {}
                Err(BinaryCheckError::Missing) => return Err(MISSING),
                Err(BinaryCheckError::Invalid(reason)) => {
                    return Err(platform(format!("secret-tool: {reason}")));
                }
            }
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
                let buf = read_bounded_stdout(pipe, MAX_KEYCHAIN_SECRET_BYTES)
                    .map_err(|e| platform(format!("secret-tool output: {e}")))?
                    .ok_or(KeychainError::InvalidSecret("secret exceeds maximum size"))?;
                let text = std::str::from_utf8(&buf.0)
                    .map_err(|e| platform(format!("secret-tool output: {e}")))?;
                out.push_str(text);
            }
            if let Some(pipe) = child.stderr.take() {
                let _ = pipe.take(MAX_DIAGNOSTIC).read_to_end(&mut diagnostic);
            }
            if status.success() {
                return Ok(out);
            }
            // Only a silent exit 1 means "no such item". A message or a signal does not.
            let message = sanitize_diagnostic(&diagnostic);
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
    use super::{
        BinaryCheckError, parse_os_keyring_ref, read_bounded_stdout, sanitize_diagnostic,
        validate_trusted_binary,
    };
    use std::path::Path;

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

    #[test]
    fn sanitize_diagnostic_strips_ansi_control_and_invisible_chars() {
        let raw = "\x1b[31merr\x1b[0m \x1b]0;title\x07\x1bX\u{202E}bad\u{E0001}\r\n!".as_bytes();
        assert_eq!(sanitize_diagnostic(raw), "err bad!");
    }

    #[test]
    fn read_bounded_stdout_rejects_oversize_instead_of_truncating() -> std::io::Result<()> {
        let ok = read_bounded_stdout(&b"abcde"[..], 5)?;
        assert_eq!(ok.as_ref().map(|b| b.0.as_slice()), Some(&b"abcde"[..]));
        let too_big = read_bounded_stdout(&b"abcdef"[..], 5)?;
        assert!(too_big.is_none());
        Ok(())
    }

    #[test]
    fn validate_trusted_binary_rejects_relative_symlink_and_writable()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(matches!(
            validate_trusted_binary(Path::new("secret-tool")),
            Err(BinaryCheckError::Invalid(_))
        ));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-keyring-test-{nanos}"));
        std::fs::create_dir_all(&dir)?;
        let bin = dir.join("tool");
        std::fs::write(&bin, b"#!/bin/sh\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
            assert!(validate_trusted_binary(&bin).is_ok());

            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775))?;
            assert!(matches!(
                validate_trusted_binary(&bin),
                Err(BinaryCheckError::Invalid(_))
            ));

            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
            let link = dir.join("link");
            symlink(&bin, &link)?;
            assert!(matches!(
                validate_trusted_binary(&link),
                Err(BinaryCheckError::Invalid(_))
            ));
        }
        assert!(matches!(
            validate_trusted_binary(&dir.join("missing")),
            Err(BinaryCheckError::Missing)
        ));
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
