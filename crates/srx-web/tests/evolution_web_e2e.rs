#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-JS `srx-web` `/evolution` SSR, `STATIC_NO_JS_CSP`, XSS escaping, and read-only tests (`RFC-H3`).

use srx_proto::{
    EvolutionCandidateState, EvolutionCandidateV1, LoraAdapterRecordV1, LoraAdapterState,
};
use srx_web::{EvolutionPageModel, STATIC_NO_JS_CSP, render_evolution_page};

#[test]
fn evolution_page_is_zero_js_escapes_html_and_respects_read_only() {
    assert!(STATIC_NO_JS_CSP.contains("script-src 'none'"));

    let adapter = LoraAdapterRecordV1 {
        adapter_id: [0xaa; 16],
        workspace_id: [0xbb; 16],
        base_model_sha256: [0xcc; 32],
        weights_blake3: [0xdd; 32],
        training_manifest_blake3: [0xee; 32],
        declassification_receipt_blake3: Some([0xff; 32]),
        min_host_vram_gib: 64,
        canary_pass: true,
        eval_pass3_delta_bp: 520,
        state: LoraAdapterState::Promoted,
        created_ns: 1_000,
    };
    let cand = EvolutionCandidateV1 {
        candidate_id: [0x11; 16],
        workspace_id: [0xbb; 16],
        cedar_non_widening_proof_blake3: [0x22; 32],
        source_min_trust_rank: 3,
        zone01_hash_sha256: [0x33; 32],
        eval_pass3_bp: 8100,
        usd_per_outcome_micro: 42_000,
        state: EvolutionCandidateState::Verified,
        created_ns: 2_000,
    };

    let rw_html = render_evolution_page(&EvolutionPageModel {
        adapters: vec![adapter.clone()],
        candidates: vec![cand.clone()],
        frozen: true,
        total_adapters: 1,
        csrf_token: "tok\"<img src=x>".to_owned(),
        notice: Some("<svg onload=alert(1)>".to_owned()),
        read_only: false,
    });
    assert!(rw_html.contains("Frozen"));
    assert!(rw_html.contains("lora_adapters_total=1"));
    assert!(rw_html.contains("520"));
    assert!(rw_html.contains("8100"));
    assert!(rw_html.contains("/evolution/freeze"));
    assert!(!rw_html.contains("<script"));
    assert!(!rw_html.contains("<img src=x>"));
    assert!(!rw_html.contains("<svg onload="));

    let ro_html = render_evolution_page(&EvolutionPageModel {
        adapters: vec![adapter],
        candidates: vec![cand],
        frozen: false,
        total_adapters: 1,
        csrf_token: "tok".to_owned(),
        notice: None,
        read_only: true,
    });
    assert!(!ro_html.contains("Frozen"));
    assert!(!ro_html.contains("<form method=\"post\""));
}
