#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-JS `srx-web` `/checkers` SSR, `DOCUMENT_CSP`, XSS escaping, and read-only tests (`RFC-H1C`).

use srx_proto::{CheckerLibraryStatV1, CheckerLifecycleState, GraphCompleteness};
use srx_web::{CheckersPageModel, DOCUMENT_CSP, render_checkers_page};

#[test]
fn checkers_page_is_zero_js_escapes_html_and_shows_badges() {
    assert!(DOCUMENT_CSP.contains("script-src 'none'"));

    let entry = CheckerLibraryStatV1 {
        checker_id: "chk-<script>alert(1)</script>".to_owned(),
        wasm_blake3: [0x11; 32],
        liveness_receipt_blake3: [0x22; 32],
        retired_approval_blake3: None,
        state: CheckerLifecycleState::Quarantined,
        runs_total: 20,
        catches_total: 4,
        false_positives_total: 3,
        p95_ms: 15,
        updated_ns: 1_000,
    };

    let rw_html = render_checkers_page(&CheckersPageModel {
        items: vec![entry.clone()],
        quarantined_count: 1,
        pruned_total: 2,
        occ_enabled: false,
        graph_completeness: GraphCompleteness::Partial,
        tier2_fallback_count: 7,
        csrf_token: "tok\"<img src=x>".to_owned(),
        notice: Some("<svg onload=alert(1)>".to_owned()),
        read_only: false,
    });
    assert!(rw_html.contains("Partial code index"));
    assert!(rw_html.contains("WalkthroughRequired"));
    assert!(rw_html.contains("quarantined=1"));
    assert!(rw_html.contains("pruned_total=2"));
    assert!(rw_html.contains("/restore\""));
    assert!(rw_html.contains("/retire\""));
    assert!(!rw_html.contains("<script>"));
    assert!(!rw_html.contains("<img src=x>"));
    assert!(!rw_html.contains("<svg onload="));
    assert!(rw_html.contains("&lt;script&gt;"));

    let ro_html = render_checkers_page(&CheckersPageModel {
        items: vec![entry],
        quarantined_count: 1,
        pruned_total: 2,
        occ_enabled: true,
        graph_completeness: GraphCompleteness::Exact,
        tier2_fallback_count: 0,
        csrf_token: "tok".to_owned(),
        notice: None,
        read_only: true,
    });
    assert!(!ro_html.contains("Partial code index"));
    assert!(!ro_html.contains("<form method=\"post\""));
}
