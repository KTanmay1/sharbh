//! `secret-tool` backend of [`KeychainStore`], exercised with a stand-in program.
#![cfg(all(unix, feature = "keychain"))]

use srx_sandbox_sys::SecretToolStore;
use srx_sandbox_sys::keychain::{KeychainError, KeychainRef, KeychainStore};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, std::io::Error> {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

/// One test function, so no thread forks while another still writes a script.
#[test]
fn secret_tool_store_keeps_the_secret_off_argv_and_fails_closed() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-secret-tool-{nanos}"));
    std::fs::create_dir_all(&dir)?;
    let reference = KeychainRef::parse("keychain://sharbh.checkpoints/abc123")?;
    let here = dir.display();

    let fake = script(
        &dir,
        "fake",
        &format!(
            "printf '%s\\n' \"$@\" >> '{here}/argv'\n\
             case \"$1\" in\n\
             store) cat > '{here}/secret' ;;\n\
             lookup) [ -f '{here}/secret' ] || exit 1; cat '{here}/secret' ;;\n\
             clear) rm -f '{here}/secret' ;;\n\
             esac"
        ),
    )?;
    let store = SecretToolStore::at(fake, Duration::from_secs(10));
    assert_eq!(store.read_secret(&reference), Err(KeychainError::NotFound));
    assert_eq!(
        store.write_secret(&reference, ""),
        Err(KeychainError::InvalidSecret("secret must not be empty"))
    );
    assert_eq!(
        store.write_secret(&reference, "bad\0secret"),
        Err(KeychainError::InvalidSecret(
            "secret must not contain NUL bytes"
        ))
    );
    store.write_secret(&reference, SECRET)?;
    assert_eq!(store.read_secret(&reference)?.as_str(), SECRET);
    store.delete_secret(&reference)?;
    assert_eq!(store.read_secret(&reference), Err(KeychainError::NotFound));
    let argv = std::fs::read_to_string(dir.join("argv"))?;
    assert!(argv.contains("abc123"));
    assert!(!argv.contains(SECRET));

    // No session bus: an error message means "unavailable", not "not found".
    let broken = script(
        &dir,
        "broken",
        "cat > /dev/null\necho 'Cannot autolaunch D-Bus' >&2\nexit 1",
    )?;
    let store = SecretToolStore::at(broken, Duration::from_secs(10));
    for result in [
        store.read_secret(&reference).map(|_| ()),
        store.write_secret(&reference, SECRET),
        store.delete_secret(&reference),
    ] {
        match result {
            Err(KeychainError::Platform(detail)) => assert!(!detail.contains(SECRET)),
            other => panic!("expected platform error, got {other:?}"),
        }
    }

    // A locked keyring can wait for a prompt that nobody answers.
    let hung = script(&dir, "hung", "exec sleep 30")?;
    let store = SecretToolStore::at(hung, Duration::from_millis(200));
    let started = Instant::now();
    assert!(matches!(
        store.read_secret(&reference),
        Err(KeychainError::Platform(_))
    ));
    assert!(started.elapsed() < Duration::from_secs(10));

    // A signal is not an answer: the key can still be in the keyring.
    let killed = script(&dir, "killed", "kill -9 $$")?;
    let store = SecretToolStore::at(killed, Duration::from_secs(10));
    assert!(matches!(
        store.delete_secret(&reference),
        Err(KeychainError::Platform(_))
    ));

    // A workspace directory in `PATH` must not supply the program.
    let system = SecretToolStore::system(Duration::from_secs(1));
    if let Some(program) = system.program() {
        assert!(
            ["/usr/bin", "/usr/local/bin", "/run/current-system/sw/bin"]
                .iter()
                .any(|trusted| program.parent() == Some(Path::new(trusted)))
        );
    }

    let store = SecretToolStore::at(dir.join("absent"), Duration::from_secs(1));
    assert!(matches!(
        store.write_secret(&reference, SECRET),
        Err(KeychainError::Unsupported(_))
    ));
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
