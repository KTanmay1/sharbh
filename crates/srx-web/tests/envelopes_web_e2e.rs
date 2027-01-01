#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-JS `srx-web` `/envelopes` SSR, `DOCUMENT_CSP`, XSS escaping, and read-only tests (`RFC-H2`).

use srx_proto::{
    DelegatedPolicyEnvelopeV1, EnvelopeLoopKind, EnvelopeTemplateId, RatificationProposalV1,
    RatificationStatus,
};
use srx_web::{DOCUMENT_CSP, EnvelopesPageModel, render_envelopes_page};

#[test]
fn envelopes_page_is_zero_js_escapes_html_and_shows_permission_scopes() {
    assert!(DOCUMENT_CSP.contains("script-src 'none'"));

    let env = DelegatedPolicyEnvelopeV1 {
        envelope_id: [0xaa; 16],
        workspace_id: [0xbb; 16],
        template_id: EnvelopeTemplateId::TwinReproPatch,
        tighten_cedar_blake3: [0xcc; 32],
        issuer_pubkey: [0xdd; 32],
        signature: vec![0xee; 64],
        revocation_epoch: 0,
        revoked_ns: None,
        max_usd_total_micro: 250_000,
        spent_micro_usd: 12_500,
        not_before_ns: 1_000,
        expires_ns: 9_000,
        created_ns: 1_000,
    };
    let prop = RatificationProposalV1 {
        proposal_id: [0x11; 16],
        envelope_id: [0xaa; 16],
        loop_kind: EnvelopeLoopKind::DevProd,
        proof_bundle_blake3: [0x22; 32],
        status: RatificationStatus::Pending,
        decision_receipt_blake3: None,
        created_ns: 1_500,
        decided_ns: None,
    };

    let rw_html = render_envelopes_page(&EnvelopesPageModel {
        envelopes: vec![env.clone()],
        proposals: vec![prop.clone()],
        frozen: true,
        denials_total: 4,
        csrf_token: "tok\"<img src=x>".to_owned(),
        notice: Some("<svg onload=alert(1)>".to_owned()),
        read_only: false,
    });
    assert!(rw_html.contains("Frozen"));
    assert!(rw_html.contains("denials_total=4"));
    assert!(rw_html.contains("Permission Scope"));
    assert!(rw_html.contains("isolated twin"));
    assert!(rw_html.contains("/envelopes/revoke-all"));
    assert!(rw_html.contains("/ratify/11111111111111111111111111111111/ratify"));
    assert!(rw_html.contains("/ratify/11111111111111111111111111111111/reject"));
    assert!(!rw_html.contains("<script>"));
    assert!(!rw_html.contains("<img src=x>"));
    assert!(!rw_html.contains("<svg onload="));

    let ro_html = render_envelopes_page(&EnvelopesPageModel {
        envelopes: vec![env],
        proposals: vec![prop],
        frozen: false,
        denials_total: 0,
        csrf_token: "tok".to_owned(),
        notice: None,
        read_only: true,
    });
    assert!(!ro_html.contains("Frozen"));
    assert!(!ro_html.contains("<form method=\"post\""));
}
