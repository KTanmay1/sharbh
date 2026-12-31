#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-JS `srx-web` `/speculate` SSR, `DOCUMENT_CSP`, XSS escaping, and read-only tests (`RFC-H1B`).

use srx_proto::{SpeculateDraftRecordV1, SpeculateDraftState};
use srx_web::{DOCUMENT_CSP, SpeculatePageModel, render_speculate_page};

#[test]
fn speculate_page_is_zero_js_escapes_html_and_respects_readonly_and_freeze() {
    assert!(DOCUMENT_CSP.contains("script-src 'none'"));

    let entry = SpeculateDraftRecordV1 {
        draft_id: [0xAB; 16],
        workspace_id: [0x10; 16],
        plan_item_id: "plan<script>alert(1)</script>".to_owned(),
        plan_digest_blake3: [0x22; 32],
        base_head_oid: vec![0x33; 20],
        worktree_lease_id: None,
        ghost_commit_oid: Some(vec![0x44; 20]),
        state: SpeculateDraftState::Ready,
        evidence_cas_blake3: None,
        cloud_spend_micro_usd: 0,
        created_ns: 1_000,
        expires_ns: 9_000,
        evicted_reason: None,
    };

    let rw_html = render_speculate_page(&SpeculatePageModel {
        items: vec![entry.clone()],
        frozen: false,
        speculative_evictions_total: 2,
        ac_power_skips_total: 5,
        csrf_token: "tok\"<img src=x>".to_owned(),
        notice: Some("<svg onload=alert(1)>".to_owned()),
        read_only: false,
    });
    assert!(rw_html.contains("Speculative Draft"));
    assert!(rw_html.contains("Evictions: 2"));
    assert!(rw_html.contains("AC power skips: 5"));
    assert!(rw_html.contains("action=\"/speculate/freeze\""));
    assert!(rw_html.contains("action=\"/speculate/abababababababababababababababab/open\""));
    assert!(rw_html.contains("action=\"/speculate/abababababababababababababababab/discard\""));
    assert!(!rw_html.contains("<script>"));
    assert!(!rw_html.contains("<img src=x>"));
    assert!(!rw_html.contains("<svg onload="));
    assert!(rw_html.contains("&lt;script&gt;"));

    let frozen_html = render_speculate_page(&SpeculatePageModel {
        items: vec![entry.clone()],
        frozen: true,
        speculative_evictions_total: 2,
        ac_power_skips_total: 5,
        csrf_token: "tok".to_owned(),
        notice: None,
        read_only: false,
    });
    assert!(frozen_html.contains("Speculative Draft (Frozen)"));
    assert!(frozen_html.contains("Unfreeze"));
    assert!(!frozen_html.contains("/open\">"));

    let ro_html = render_speculate_page(&SpeculatePageModel {
        items: vec![entry],
        frozen: false,
        speculative_evictions_total: 0,
        ac_power_skips_total: 0,
        csrf_token: "tok".to_owned(),
        notice: None,
        read_only: true,
    });
    assert!(ro_html.contains("Read-only session: open, discard, and freeze actions are disabled."));
    assert!(!ro_html.contains("<form method=\"post\""));
}
