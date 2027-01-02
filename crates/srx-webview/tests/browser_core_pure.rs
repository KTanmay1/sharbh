//! Pure Layer 0 verification suite for `srx-webview` (`--no-default-features`, zero `srx-*` deps).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use netrh::plugin_frame::{PluginUiFrameSpec, validate_plugin_ui_frame_mount};
use netrh::preview::{LinkPreviewRequest, sanitize_link_preview_card};
use srx_webview::browser_core::BrowserCoreEngine;
use srx_webview::hooks::{
    AirgapDenyGuard, BrowserEgressTier, BrowserEgressTier as EgressTier, BrowserHooks,
    BrowserTrustRank as TrustRank, DenyAllGate, EgressGuard, EngineClock, EngineDiagEvent,
    EngineEffectIntent, EngineTelemetrySink, FALLBACK_SECRET_PREFIXES, LinearFallbackRedactor,
    NoopTelemetrySink, PolicyDecision, PolicyGate, SecretRedactor, SsrfPolicy, StaticClock,
    check_ip_allowed_pure,
};
use srx_webview::mcp_ui::{
    MCP_UI_IFRAME_SANDBOX, McpUiBridgeIntent, McpUiBridgeSession, McpUiFrameRequest,
    validate_mcp_ui_frame,
};
use srx_webview::pdf::render_pdf_visual_preview;
use srx_webview::types::{BrowserProfileId, WebviewError};
use srx_webview::vault::{DEFAULT_VAULT_BLOCKED_DOMAINS, is_vault_domain_blocked};
use std::sync::Arc;

struct AllowAllGate;

impl PolicyGate for AllowAllGate {
    fn authorize(&self, _intent: &EngineEffectIntent) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

#[test]
fn layer0_hooks_ssrf_and_redactor_fail_closed() {
    let gate = DenyAllGate;
    assert_eq!(
        gate.authorize(&EngineEffectIntent::InspectPdf { bytes: 16 }),
        PolicyDecision::Deny
    );
    let clock = StaticClock(7_000_000);
    assert_eq!(clock.now_ns(), 7_000_000);
    let sink = NoopTelemetrySink;
    sink.record_metric("browser.test", 1);
    sink.record_event(EngineDiagEvent {
        code: "W-0",
        message: "ok".to_owned(),
    });

    assert!(FALLBACK_SECRET_PREFIXES.contains(&"SRX-RK1-"));
    assert!(FALLBACK_SECRET_PREFIXES.contains(&"Bearer "));
    let redactor = LinearFallbackRedactor;
    let out = redactor.redact_str("tok=sk-test1234567890 auth=Bearer secret_tok_99");
    assert!(out.redacted_count >= 2);
    assert!(!out.text.contains("sk-test1234567890"));
    assert!(!out.text.contains("secret_tok_99"));

    let split = redactor.redact_str("sk-\u{200B}splitsecret99");
    assert!(split.redacted_count >= 1);
    assert!(!split.text.contains("splitsecret99"));

    // Default AirgapDenyGuard denies public IPs, loopback, and unresolved hosts.
    let airgap = AirgapDenyGuard::airgap();
    assert_eq!(
        airgap.check_egress(
            "example.com",
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        ),
        PolicyDecision::Deny
    );
    assert_eq!(
        airgap.check_egress("example.com", None),
        PolicyDecision::Deny
    );

    // PinnedLoopback permits strictly the matching origin and loopback IP.
    let pinned = AirgapDenyGuard::with_policy(SsrfPolicy::PinnedLoopback {
        origin: "http://127.0.0.1:4173".to_owned(),
    });
    assert_eq!(
        pinned.check_origin_egress(
            "http://127.0.0.1:4173",
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ),
        PolicyDecision::Allow
    );
    assert_eq!(
        pinned.check_origin_egress(
            "http://127.0.0.1:9999",
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ),
        PolicyDecision::Deny
    );

    // InternetRelay blocks private, metadata, CGNAT, ULA, NAT64, 6to4, Teredo, and unresolved ip: None.
    let relay = AirgapDenyGuard::with_policy(SsrfPolicy::InternetRelay {
        allow_lan_rfc1918: false,
    });
    assert_eq!(
        relay.check_egress("example.com", None),
        PolicyDecision::Deny
    );
    assert_eq!(
        relay.check_egress(
            "example.com",
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        ),
        PolicyDecision::Allow
    );
    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 1)),
    ] {
        assert!(
            check_ip_allowed_pure(blocked_ip, BrowserEgressTier::InternetRelay, false).is_err(),
            "expected blocked IP {blocked_ip}"
        );
    }
    for blocked_host in [
        "localhost",
        "sub.localhost",
        "printer.local",
        "metadata.google.internal",
    ] {
        assert_eq!(
            relay.check_egress(
                blocked_host,
                Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            ),
            PolicyDecision::Deny,
            "expected blocked host {blocked_host}"
        );
    }
}

#[test]
fn browser_core_enforces_vault_blocklist_epochs_frames_preview_and_pdf() -> Result<(), WebviewError>
{
    assert!(DEFAULT_VAULT_BLOCKED_DOMAINS.contains(&"1password.com"));
    assert!(is_vault_domain_blocked(
        "https://sub.bitwarden.com/vault",
        &[]
    )?);

    // Default engine fails closed on navigation.
    let default_engine = BrowserCoreEngine::default();
    let prof = BrowserProfileId::parse("core-test")?;
    default_engine.open_profile(&prof)?;
    assert!(matches!(
        default_engine.check_navigation(
            "https://example.org/",
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        ),
        Err(WebviewError::SsrfDenied { .. })
    ));

    // With InternetRelay + AllowAllGate, monotonic frame_epoch rejects stale @e1 handles.
    let hooks = BrowserHooks {
        egress: Arc::new(AirgapDenyGuard::with_policy(SsrfPolicy::InternetRelay {
            allow_lan_rfc1918: false,
        })),
        policy: Arc::new(AllowAllGate),
        redactor: Arc::new(LinearFallbackRedactor),
        clock: Arc::new(StaticClock(99)),
        telemetry: Arc::new(NoopTelemetrySink),
    };
    let engine = BrowserCoreEngine::new(hooks);
    assert_eq!(engine.now_ns(), 99);
    engine.open_profile(&prof)?;
    assert!(matches!(
        engine.check_navigation(
            "https://1password.com/app",
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        ),
        Err(WebviewError::VaultDomainBlocked(_))
    ));
    let (epoch1, refs1) = engine.navigate_and_snapshot(
        &prof,
        "https://example.org/a",
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        &[(
            "button".to_owned(),
            "Submit ghp_1234567890abcdef".to_owned(),
        )],
    )?;
    assert_eq!(epoch1, 1);
    assert!(!refs1[0].accessible_name.contains("ghp_1234567890abcdef"));
    assert!(engine.validate_element_ref(&prof, &refs1[0]).is_ok());

    let (epoch2, _) = engine.navigate_and_snapshot(
        &prof,
        "https://example.org/b",
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        &[("link".to_owned(), "Next".to_owned())],
    )?;
    assert_eq!(epoch2, 2);
    assert!(matches!(
        engine.validate_element_ref(&prof, &refs1[0]),
        Err(WebviewError::StaleElementEpoch {
            expected: 2,
            got: 1
        })
    ));

    // Preview validation & secret-scrubbed card.
    assert!(
        engine
            .validate_preview(&LinkPreviewRequest {
                url: "https://example.org/doc".to_owned(),
                resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                redirect_hops: Vec::new(),
            })
            .is_ok()
    );
    let card = sanitize_link_preview_card("https://example.org", "<b>Docs</b>", "AKIA1234567890");
    assert_eq!(card.title, "Docs");
    assert!(!card.description.contains("AKIA1234567890"));

    // Plugin & MCP UI frame grants.
    let grant = validate_plugin_ui_frame_mount(&PluginUiFrameSpec {
        plugin_id: "acme/widget".to_owned(),
        widget_uri: "ui://acme/widget/panel".to_owned(),
        title: "Acme".to_owned(),
        max_payload_bytes: 1024,
        plugin_active: true,
        plugin_revoked: false,
        trust_rank: TrustRank::VerifiedArtifact,
    })?;
    assert!(!grant.allow_vault_autofill);
    assert!(!grant.allow_downloads);

    let mcp_grant = validate_mcp_ui_frame(&McpUiFrameRequest {
        server_id: "demo".to_owned(),
        resource_uri: "ui://demo/panel".to_owned(),
        title: "Demo".to_owned(),
        mime_type: "text/html;profile=mcp-app".to_owned(),
        html_payload: "<!doctype html><html><body>ok</body></html>".to_owned(),
        max_payload_bytes: 4096,
    })?;
    assert_eq!(mcp_grant.sandbox_attr, MCP_UI_IFRAME_SANDBOX);
    let mut bridge = McpUiBridgeSession::new(mcp_grant);
    let init = bridge.handle_post_message(
        br#"{"jsonrpc":"2.0","id":1,"method":"ui/initialize","params":{}}"#,
        10,
    )?;
    assert!(matches!(init, McpUiBridgeIntent::Initialized { .. }));

    // Metadata-only PDF inspection + forbidden active directive rejection.
    let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Title (Spec) >> endobj\n2 0 obj << /Type /Page >> endobj\n(Hello Sharbh)\n";
    let visual = render_pdf_visual_preview(pdf, 0, 64, 64)?;
    assert!(visual.external_handoff_required);
    assert!(visual.rendered_page.rgba_pixels.is_empty());
    assert!(render_pdf_visual_preview(b"%PDF-1.7\n/JavaScript (x)\n", 0, 32, 32).is_err());
    Ok(())
}
