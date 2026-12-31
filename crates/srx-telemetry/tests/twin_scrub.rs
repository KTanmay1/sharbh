//! Scrubbing and `4 KiB` ceiling tests for `srx_telemetry::twin` (`RFC-C2`).

use srx_proto::{AdeSpanEvent, SessionId, SpanBucket};
use srx_telemetry::{MAX_TWIN_SKELETON_BYTES, ingest_otlp_error_skeleton};

fn sample_span(attrs: Vec<(String, String)>) -> AdeSpanEvent {
    AdeSpanEvent {
        trace_id: [0xabu8; 16],
        span_id: [0xcdu8; 8],
        parent_span_id: None,
        change_id: None,
        session_id: SessionId([1u8; 16]),
        bucket: SpanBucket::LocalTool,
        operation: "http.request".to_owned(),
        start_unix_ns: 1_000,
        end_unix_ns: 43_000_000,
        status_ok: false,
        dropped_spans_total: 0,
        attrs,
    }
}

#[test]
fn skeleton_scrubs_secrets_drops_headers_and_stamps_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let span = sample_span(vec![
        (
            "authorization".to_owned(),
            "Bearer secret-token-value".to_owned(),
        ),
        ("cookie".to_owned(), "sid=abc".to_owned()),
        (
            "http.request.body".to_owned(),
            "{\"password\":\"123\"}".to_owned(),
        ),
        ("error_type".to_owned(), "Timeout".to_owned()),
        (
            "note".to_owned(),
            "leaked sk-1234567890abcdefghijklmnop".to_owned(),
        ),
    ]);
    let s1 = ingest_otlp_error_skeleton(std::slice::from_ref(&span))?;
    let s2 = ingest_otlp_error_skeleton(&[span])?;
    assert_eq!(s1.blake3_digest, s2.blake3_digest);
    assert!(s1.otlp_json.len() <= MAX_TWIN_SKELETON_BYTES);
    assert!(!s1.otlp_json.contains("secret-token-value"));
    assert!(!s1.otlp_json.contains("sid=abc"));
    assert!(!s1.otlp_json.contains("password"));
    assert!(!s1.otlp_json.contains("sk-1234567890abcdefghijklmnop"));
    assert!(s1.otlp_json.contains("srx.policy_applied"));
    assert!(s1.otlp_json.contains("Timeout"));
    Ok(())
}

#[test]
fn skeleton_rejects_raw_dump_empty_and_oversize_batches() {
    assert!(ingest_otlp_error_skeleton(&[]).is_err());

    let dump_span = sample_span(vec![("heap_dump".to_owned(), "ELF...".to_owned())]);
    assert!(ingest_otlp_error_skeleton(&[dump_span]).is_err());

    let mut big_attrs = Vec::new();
    for i in 0..20 {
        big_attrs.push((format!("k{i}"), "x".repeat(400)));
    }
    let big_span = sample_span(big_attrs);
    assert!(ingest_otlp_error_skeleton(&[big_span]).is_err());
}

#[test]
fn skeleton_hardening_rejects_zero_mixed_trace_ids_prefixed_dumps_and_raw_controls()
-> Result<(), Box<dyn std::error::Error>> {
    let mut zero_trace = sample_span(vec![]);
    zero_trace.trace_id = [0u8; 16];
    assert!(ingest_otlp_error_skeleton(&[zero_trace]).is_err());

    let s1 = sample_span(vec![]);
    let mut s2 = sample_span(vec![]);
    s2.trace_id = [0xefu8; 16];
    assert!(ingest_otlp_error_skeleton(&[s1, s2]).is_err());

    for bad_key in ["jvm.heap_dump.bytes", "pg.db_dump_raw", "service.env_dump"] {
        let sp = sample_span(vec![(bad_key.to_owned(), "data".to_owned())]);
        assert!(
            ingest_otlp_error_skeleton(&[sp]).is_err(),
            "expected dump key rejection for {bad_key}"
        );
    }

    let dirty_key_span = sample_span(vec![(
        "heap_dump\x1b[31m\u{202E}".to_owned(),
        "x".to_owned(),
    )]);
    let err_msg = match ingest_otlp_error_skeleton(&[dirty_key_span]) {
        Err(e) => e.to_string(),
        Ok(_) => return Err("expected dirty dump key rejection".into()),
    };
    assert!(!err_msg.contains('\x1b'));
    assert!(!err_msg.contains('\u{202E}'));

    let mut ansi_op = sample_span(vec![]);
    ansi_op.operation = "http\x1b[31m.req".to_owned();
    assert!(ingest_otlp_error_skeleton(&[ansi_op]).is_err());

    let ansi_val = sample_span(vec![("error_type".to_owned(), "bad\x1b[31m".to_owned())]);
    assert!(ingest_otlp_error_skeleton(&[ansi_val]).is_err());

    let sens_span = sample_span(vec![
        ("access_token".to_owned(), "tok-a".to_owned()),
        ("private_key".to_owned(), "pem-b".to_owned()),
        ("x-csrf-token".to_owned(), "csrf-c".to_owned()),
    ]);
    let clean = ingest_otlp_error_skeleton(&[sens_span])?;
    assert_eq!(clean.redaction_count, 3);
    assert!(!clean.otlp_json.contains("tok-a"));
    assert!(!clean.otlp_json.contains("pem-b"));
    assert!(!clean.otlp_json.contains("csrf-c"));

    let many: Vec<_> = (0..65).map(|_| sample_span(vec![])).collect();
    assert!(ingest_otlp_error_skeleton(&many).is_err());
    Ok(())
}
