//! Pure Layer 0 integration tests for `srx-kit::chat_dag`, `markdown`, and `hooks`
//! (runs under BOTH `--no-default-features` and default features with zero `srx-*` deps).

use srx_kit::chat_dag::{
    CHAT_CAS_SPILL_THRESHOLD_BYTES, CHAT_REPLAY_RING_CAPACITY, CasSpillRecord, CasSpillSink,
    ChatDagError, ChatEnvelope, ChatInputEvent, ChatLayoutBudget, ChatNodeSnapshot,
    ConversationDag, TruncatingCasSpillSink, TrustLevel,
};
use srx_kit::hooks::{
    EngineClock, EngineDiagEvent, EngineTelemetrySink, LinearFallbackRedactor, StaticClock,
    StepClock,
};
use srx_kit::markdown::{MAX_MARKDOWN_TAIL_BYTES, MarkdownBlock, SyntaxSpan};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct CountingSpillSink {
    calls: AtomicUsize,
}

impl CasSpillSink for CountingSpillSink {
    fn spill(&self, turn_id: u128, call_id: u128, redacted_payload: &str) -> CasSpillRecord {
        self.calls.fetch_add(1, Ordering::Relaxed);
        TruncatingCasSpillSink.spill(turn_id, call_id, redacted_payload)
    }
}

#[derive(Default)]
struct CountingTelemetry {
    metrics: AtomicUsize,
    events: AtomicUsize,
}

impl EngineTelemetrySink for CountingTelemetry {
    fn record_metric(&self, _name: &'static str, _value: u64) {
        self.metrics.fetch_add(1, Ordering::Relaxed);
    }
    fn record_event(&self, _event: EngineDiagEvent) {
        self.events.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn unit_meta_never_erases_untrusted_external_taint() {
    let mut dag: ConversationDag<()> =
        ConversationDag::new("/tmp/repo", ChatLayoutBudget::default());
    let clock = StepClock::new(10, 1);
    let redactor = LinearFallbackRedactor;
    let tel = CountingTelemetry::default();

    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 1,
                event: ChatInputEvent::TurnStart {
                    turn_id: 100,
                    parent_id: None,
                    trust: TrustLevel::VerifiedLocal,
                    meta: (),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );

    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 2,
                event: ChatInputEvent::ToolCall {
                    turn_id: 100,
                    call_id: 1,
                    name: "fetch".to_owned(),
                    trust: TrustLevel::UntrustedExternal,
                    summary: "external page".to_owned(),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );

    let node = dag.node(100);
    assert_eq!(node.map(|n| n.trust), Some(TrustLevel::UntrustedExternal));
    let projected = dag.project_active_blocks();
    assert!(!projected.is_empty());
    assert!(
        projected
            .iter()
            .all(|item| item.trust == TrustLevel::UntrustedExternal)
    );
}

#[test]
fn monotonic_seq_rejects_stale_and_snapshot_replace_recovers() {
    let mut dag: ConversationDag<u32> =
        ConversationDag::new("/tmp/repo", ChatLayoutBudget::default());
    let clock = StaticClock(100);
    let redactor = LinearFallbackRedactor;
    let tel = CountingTelemetry::default();

    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 5,
                event: ChatInputEvent::TurnStart {
                    turn_id: 1,
                    parent_id: None,
                    trust: TrustLevel::WorkspaceAuthored,
                    meta: 7,
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );

    let err = dag.apply(
        ChatEnvelope {
            seq: 5,
            event: ChatInputEvent::TextDelta {
                turn_id: 1,
                chunk: "dup".to_owned(),
            },
        },
        &clock,
        &redactor,
        None,
        &tel,
    );
    assert!(matches!(
        err,
        Err(ChatDagError::DuplicateOrStaleSeq {
            seq: 5,
            last_seq: 5
        })
    ));

    let ring_seq = u64::try_from(CHAT_REPLAY_RING_CAPACITY).unwrap_or(256) + 10;
    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 0,
                event: ChatInputEvent::SnapshotReplace {
                    last_seq: ring_seq,
                    nodes: vec![ChatNodeSnapshot {
                        id: 99,
                        parent_id: None,
                        trust: TrustLevel::UntrustedExternal,
                        kind: srx_kit::chat_dag::ChatNodeKind::Turn,
                        meta: 42,
                        text: "recovered".to_owned(),
                        reasoning: String::new(),
                        cancelled: false,
                        completed: true,
                        created_at_ns: clock.now_ns(),
                    }],
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );
    assert_eq!(dag.last_seq(), ring_seq);
    assert_eq!(dag.node_count(), 1);
    assert!(dag.node(1).is_none());
    assert_eq!(
        dag.node(99).map(|n| n.trust),
        Some(TrustLevel::UntrustedExternal)
    );
}

#[test]
fn rewind_and_fork_preserve_historical_branches() {
    let mut dag: ConversationDag<()> =
        ConversationDag::new("/tmp/repo", ChatLayoutBudget::default());
    let clock = StepClock::new(1, 1);
    let redactor = LinearFallbackRedactor;
    let tel = CountingTelemetry::default();

    for (seq, id, parent) in [(1, 1, None), (2, 2, Some(1))] {
        assert!(
            dag.apply(
                ChatEnvelope {
                    seq,
                    event: ChatInputEvent::TurnStart {
                        turn_id: id,
                        parent_id: parent,
                        trust: TrustLevel::VerifiedLocal,
                        meta: (),
                    },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .is_ok()
        );
    }
    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 3,
                event: ChatInputEvent::RewindTo { node_id: 1 },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );
    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 4,
                event: ChatInputEvent::TurnStart {
                    turn_id: 3,
                    parent_id: Some(1),
                    trust: TrustLevel::VerifiedLocal,
                    meta: (),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );

    assert_eq!(dag.forks_of(1), &[2, 3]);
    let lineage_ids: Vec<u128> = dag.active_lineage().iter().map(|n| n.id).collect();
    assert_eq!(lineage_ids, vec![1, 3]);
    assert_eq!(dag.node_count(), 3);
}

#[test]
fn cas_spill_threshold_secret_redaction_and_64k_tail_cap() {
    let mut dag: ConversationDag<()> = ConversationDag::new(
        "/tmp/repo",
        ChatLayoutBudget {
            max_nodes_per_frame: 4,
            max_frame_us: 8_000,
        },
    );
    let clock = StaticClock(1);
    let redactor = LinearFallbackRedactor;
    let tel = CountingTelemetry::default();
    let sink = CountingSpillSink::default();

    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 1,
                event: ChatInputEvent::TurnStart {
                    turn_id: 10,
                    parent_id: None,
                    trust: TrustLevel::VerifiedLocal,
                    meta: (),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );
    assert!(
        dag.apply(
            ChatEnvelope {
                seq: 2,
                event: ChatInputEvent::ToolCall {
                    turn_id: 10,
                    call_id: 20,
                    name: "run".to_owned(),
                    trust: TrustLevel::VerifiedLocal,
                    summary: "cmd".to_owned(),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .is_ok()
    );

    let inline = dag.ingest_tool_output(
        3,
        10,
        20,
        TrustLevel::VerifiedLocal,
        "Bearer secret_tok_abc123",
        &sink,
        &clock,
        &redactor,
        &tel,
    );
    assert_eq!(inline, Ok(false));
    assert_eq!(sink.calls.load(Ordering::Relaxed), 0);

    let big_payload = format!(
        "SRX-RK1-ABCD1234 {} sk-1234567890abcdef ghp_1234567890abcdefghij1234567890123456 AKIAIOSFODNN7EXAMPLE",
        "x".repeat(CHAT_CAS_SPILL_THRESHOLD_BYTES + 100)
    );
    let spilled = dag.ingest_tool_output(
        4,
        10,
        20,
        TrustLevel::UntrustedExternal,
        &big_payload,
        &sink,
        &clock,
        &redactor,
        &tel,
    );
    assert_eq!(spilled, Ok(true));
    assert_eq!(sink.calls.load(Ordering::Relaxed), 1);
    assert_eq!(dag.spilled_count(), 1);
    assert!(dag.redacted_count() >= 5);

    let oversized_md = "m".repeat(MAX_MARKDOWN_TAIL_BYTES * 2 + 512);
    let mut hl = |_path: &str, line: &str| {
        vec![SyntaxSpan {
            range: 0..line.len().min(3),
            role: 1,
        }]
    };
    assert!(
        dag.apply_with_highlighter(
            ChatEnvelope {
                seq: 5,
                event: ChatInputEvent::TextDelta {
                    turn_id: 10,
                    chunk: format!("```rust\nlet a = 1;\n```\n{oversized_md}"),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
            &mut hl,
        )
        .is_ok()
    );
    let turn = dag.node(10).unwrap_or_else(|| panic!("turn 10 missing"));
    assert!(turn.doc.tail_raw_len() <= MAX_MARKDOWN_TAIL_BYTES);
    assert!(!turn.text.contains("SRX-RK1-"));
    assert!(matches!(
        turn.doc.block_at(1),
        Some(MarkdownBlock::CodeFence { lines, .. }) if !lines[0].spans.is_empty()
    ));

    // Layout budget caps projected blocks at 4.
    let projected = dag.project_active_blocks();
    assert!(projected.len() <= 4);
}
