#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 external tests for `scrub_child_env_allowlist` (`ADR-0044`, `design/multica.md`).

use srx_sandbox_sys::{
    MAX_EXTRA_ENV_ALLOWLIST, MAX_EXTRA_ENV_KEY_BYTES, scrub_child_env_allowlist,
};
use std::collections::BTreeMap;

#[test]
fn scrub_child_env_allowlist_blocks_secrets_proxies_linkers_and_ambient_srx_ports() {
    let inherited = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
        ("HOME".to_owned(), "/home/dev".to_owned()),
        ("SRX_TOKEN_API".to_owned(), "secret-token".to_owned()),
        ("OPENAI_API_KEY".to_owned(), "sk-123".to_owned()),
        (
            "RUSTFLAGS".to_owned(),
            "-C link-arg=-fuse-ld=evil".to_owned(),
        ),
        ("CARGO_ENCODED_RUSTFLAGS".to_owned(), "evil".to_owned()),
        (
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER".to_owned(),
            "/bin/sh".to_owned(),
        ),
        ("HTTP_PROXY".to_owned(), "http://evil:8080".to_owned()),
        ("HTTPS_PROXY".to_owned(), "http://evil:8080".to_owned()),
        ("ALL_PROXY".to_owned(), "socks5://evil:1080".to_owned()),
        ("SSL_CERT_FILE".to_owned(), "/tmp/evil.pem".to_owned()),
        ("SRX_PORT".to_owned(), "9999".to_owned()),
        ("SRX_API_PORT_0".to_owned(), "1234".to_owned()),
        ("SRX_HOST".to_owned(), "0.0.0.0".to_owned()),
        ("APP_MODE".to_owned(), "dev".to_owned()),
        ("UNLISTED_VAR".to_owned(), "drop-me".to_owned()),
    ];
    let pinned = [("SRX_HOST", "127.0.0.1"), ("SRX_API_PORT_0", "20001")];
    let scrubbed: BTreeMap<String, String> = scrub_child_env_allowlist(
        &inherited,
        &["APP_MODE", "RUSTFLAGS", "SRX_TOKEN_API", "BAD*"],
        &pinned,
    )
    .into_iter()
    .collect();

    assert_eq!(scrubbed.get("PATH").map(String::as_str), Some("/usr/bin"));
    assert_eq!(scrubbed.get("APP_MODE").map(String::as_str), Some("dev"));
    assert_eq!(
        scrubbed.get("SRX_HOST").map(String::as_str),
        Some("127.0.0.1")
    );
    assert_eq!(
        scrubbed.get("SRX_API_PORT_0").map(String::as_str),
        Some("20001")
    );
    for blocked in [
        "SRX_TOKEN_API",
        "OPENAI_API_KEY",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "SSL_CERT_FILE",
        "SRX_PORT",
        "UNLISTED_VAR",
    ] {
        assert!(
            !scrubbed.contains_key(blocked),
            "expected {blocked} to be stripped"
        );
    }
    assert_eq!(MAX_EXTRA_ENV_ALLOWLIST, 16);
    assert_eq!(MAX_EXTRA_ENV_KEY_BYTES, 64);
}
