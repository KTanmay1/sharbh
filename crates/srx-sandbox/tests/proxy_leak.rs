#![forbid(unsafe_code)]

use srx_policy::ScrubStatus;
use srx_sandbox::{
    ByokRouteDecision, CedarGrantScope, CoalescedGateOutcome, CoalescedRegistryGate,
    MAX_COALESCED_DENIAL_WAITS, RegistryMountDecision, StreamingSecretScrubber,
    sanitize_tool_child_env, validate_byok_inference_route, validate_registry_mount_path,
};

#[test]
fn byok_route_guard_allows_only_inference_post_and_blocks_files_uploads_batches() {
    assert_eq!(
        validate_byok_inference_route("POST", "/v1/messages"),
        ByokRouteDecision::Allow
    );
    assert_eq!(
        validate_byok_inference_route("post", "/v1/responses"),
        ByokRouteDecision::Allow
    );
    assert_eq!(
        validate_byok_inference_route("POST", "/v1/chat/completions"),
        ByokRouteDecision::Allow
    );
    assert_eq!(
        validate_byok_inference_route("POST", "/api/v1/chat/completions"),
        ByokRouteDecision::Allow
    );
    assert_eq!(
        validate_byok_inference_route("POST", "/v1beta/openai/chat/completions"),
        ByokRouteDecision::Allow
    );

    for (method, path) in [
        ("GET", "/v1/messages"),
        ("GET", "/api/v1/chat/completions"),
        ("POST", "/v1/files"),
        ("POST", "/v1/files/abc"),
        ("POST", "/v1/uploads"),
        ("POST", "/v1/batches"),
        ("POST", "/v1/messages?extra=1"),
        ("POST", "/v1/messages#frag"),
        ("POST", "/v1/%6dessages"),
        ("POST", "/v1/../v1/messages"),
        ("POST", "/v1/messages\u{202E}"),
        ("POST", "/v1/models"),
        ("POST", "/api/v1/models"),
        ("POST", "/api/v1/files"),
        ("POST", "/api/v1/uploads"),
        ("POST", "/api/v1/batches"),
        ("POST", "/v1beta/openai/files"),
        ("POST", "/v1beta/openai/uploads"),
        ("POST", "/v1beta/openai/batches"),
        ("POST", "/v1beta/files"),
        ("POST", "/upload/v1beta/files"),
        ("POST", "/v1/messages;v=1"),
        ("POST", "/v1//messages"),
        ("POST", "/v1/messages "),
    ] {
        assert!(
            matches!(
                validate_byok_inference_route(method, path),
                ByokRouteDecision::Deny { .. }
            ),
            "expected Deny for ({method}, {path})"
        );
    }
    for exfil in [
        "/api/v1/files",
        "/v1beta/openai/files",
        "/v1beta/files",
        "/upload/v1beta/files",
    ] {
        assert!(matches!(
            validate_byok_inference_route("POST", exfil),
            ByokRouteDecision::Deny { ref reason } if reason == "blocked exfiltration endpoint"
        ));
    }
}

#[test]
fn tool_child_env_and_scrubber_expose_zero_secret_bytes() {
    let synthetic_key = "sk-ant-api03-TESTKEY0123456789abcdefghijklmnop";
    let parent_env = vec![
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("SRX_BYOK_SOCK".to_owned(), "/run/srx/byok.sock".to_owned()),
        (
            "SRX_PROXY_SOCK".to_owned(),
            "/run/srx/proxy.sock".to_owned(),
        ),
        ("OPENAI_API_KEY".to_owned(), synthetic_key.to_owned()),
        ("ANTHROPIC_API_KEY".to_owned(), synthetic_key.to_owned()),
        ("GOOGLE_API_KEY".to_owned(), synthetic_key.to_owned()),
        ("OPENROUTER_API_KEY".to_owned(), synthetic_key.to_owned()),
        (
            "HUGGING_FACE_HUB_TOKEN".to_owned(),
            synthetic_key.to_owned(),
        ),
        ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned()),
        ("CUSTOM_LEAK".to_owned(), format!("token={synthetic_key}")),
        ("EXTRA_BLOCKED".to_owned(), "secret-val".to_owned()),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
    ];

    let clean = sanitize_tool_child_env(&parent_env, &["EXTRA_BLOCKED"], &[synthetic_key]);
    assert_eq!(
        clean,
        vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ]
    );
    for (k, v) in &clean {
        assert!(!k.contains(synthetic_key));
        assert!(!v.contains(synthetic_key));
    }

    let mut scrubber = StreamingSecretScrubber::new();
    let chunk1 = b"prefix sk-ant-api03-TESTKEY";
    let chunk2 = b"0123456789abcdefghijklmnop suffix";
    let _ = scrubber.push_chunk(chunk1);
    assert!(matches!(
        scrubber.push_chunk(chunk2),
        ScrubStatus::SecretFound { .. }
    ));
    let (redacted, count) = scrubber.redact(&format!("header: {synthetic_key}"));
    assert!(count >= 1);
    assert!(!redacted.contains(synthetic_key));
}

#[test]
fn registry_mount_guard_blocks_raw_caches_and_requires_readonly_lockfile_subset() {
    for raw in [
        "",
        "relative/subset",
        "/home/dev/../subset",
        "/home/dev/.cargo//registry",
        "/home/dev/.cargo/./registry",
        "/home/dev/.cargo/\u{200B}registry",
        "/home/dev/.cargo/git/checkouts",
        "/home/dev/.cache//uv",
        "/home/dev/.cache/pip",
        "/home/dev/.cargo/registry",
        "/home/dev/.cargo/registry/cache",
        "/home/dev/.npm/_cacache",
        "/home/dev/.cache/uv/archive-v0",
        "C:\\Users\\dev\\.cargo\\registry",
    ] {
        assert!(
            matches!(
                validate_registry_mount_path(raw, true, true),
                RegistryMountDecision::Deny { .. }
            ),
            "raw cache path must be denied: {raw}"
        );
    }

    let subset = "/var/tmp/srx-lockfile-subset/crates";
    assert!(matches!(
        validate_registry_mount_path(subset, false, true),
        RegistryMountDecision::Deny { .. }
    ));
    assert!(matches!(
        validate_registry_mount_path(subset, true, false),
        RegistryMountDecision::Deny { .. }
    ));
    assert_eq!(
        validate_registry_mount_path(subset, true, true),
        RegistryMountDecision::Allow
    );
}

#[test]
fn coalesced_denial_to_cedar_caps_at_8_and_fails_closed_in_ci() {
    let scope_a = CedarGrantScope {
        scheme: "https".to_owned(),
        host: "index.crates.io".to_owned(),
        path_prefix: "/".to_owned(),
        http_method: "GET".to_owned(),
    };
    let mut ci_gate = CoalescedRegistryGate::new(true);
    assert_eq!(
        ci_gate.request(scope_a.clone()),
        CoalescedGateOutcome::FailClosedCi
    );
    assert_eq!(ci_gate.suspended_count(), 0);

    let mut gate = CoalescedRegistryGate::new(false);
    for i in 1..=MAX_COALESCED_DENIAL_WAITS {
        assert_eq!(
            gate.request(scope_a.clone()),
            CoalescedGateOutcome::Queued {
                wait_id: i as u64,
                total_suspended: i,
            }
        );
    }
    assert_eq!(
        gate.request(scope_a.clone()),
        CoalescedGateOutcome::QueueCapExceeded
    );
    assert_eq!(gate.suspended_count(), MAX_COALESCED_DENIAL_WAITS);

    let released = gate.approve_scope(&scope_a);
    assert_eq!(released.len(), MAX_COALESCED_DENIAL_WAITS);
    assert_eq!(gate.suspended_count(), 0);
    assert_eq!(gate.request(scope_a), CoalescedGateOutcome::Approved);
}
