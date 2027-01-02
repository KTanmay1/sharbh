//! Layer 0 pure-crate verification for `srx-editor` (`--no-default-features`, `ADR-0056`).

use srx_editor::macros::MonotonicClock;
use srx_editor::{
    BufferRev, ByteOffset, ByteSpan, CharOffset, DenyAllGate, EngineClock, EngineEffectIntent,
    LinearFallbackRedactor, MonotonicClockAdapter, Oid, PolicyDecision, PolicyGate, RepoHashAlgo,
    RopeBuffer, SearchQuery, SecretRedactor, StaticClock, TextBuffer, TrustRank, compute_line_diff,
    parse_outliner, search_buffer,
};

struct FixedMsClock(u64);

impl MonotonicClock for FixedMsClock {
    fn elapsed_ms(&self) -> u64 {
        self.0
    }
}

#[test]
fn layer0_core_offsets_buffer_diff_search_and_outliner_work_without_srx_proto() {
    let span = ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(5),
        rev: BufferRev(1),
    };
    assert!(span.is_valid());
    let buf = RopeBuffer::from_str("alpha\nbeta\ngamma\n");
    assert_eq!(buf.byte_to_char(ByteOffset(6)), Ok(CharOffset(6)));
    let hunks = compute_line_diff("alpha\nbeta\n", "alpha\ngamma\n");
    assert!(!hunks.hunks.is_empty());
    let hits = search_buffer(&buf, &SearchQuery::literal("beta")).unwrap_or_default();
    assert_eq!(hits.len(), 1);
    let tree = parse_outliner("pages/a.md", true, "- hello\n  - world\n");
    assert_eq!(tree.blocks.len(), 2);
}

#[test]
fn layer0_hooks_fail_closed_and_redact_direct_and_bidi_split_secrets() {
    let gate = DenyAllGate;
    assert_eq!(
        gate.authorize(&EngineEffectIntent {
            action: "fs.write",
            target: "/tmp/x".to_owned(),
        }),
        PolicyDecision::Deny
    );

    let redactor = LinearFallbackRedactor;
    let direct = redactor.redact_str("Authorization: Bearer tok123 and SRX-RK1-abcdef123456");
    assert!(direct.redacted_count >= 2);
    assert!(!direct.text.contains("tok123"));
    assert!(!direct.text.contains("abcdef123456"));

    let split = redactor.redact_str("key=ghp_\u{200B}1234567890abcdef");
    assert!(split.redacted_count >= 1);
    assert!(!split.text.contains("1234567890abcdef"));

    let static_clk = StaticClock(42);
    assert_eq!(static_clk.now_ns(), 42);
    let adapted = MonotonicClockAdapter(FixedMsClock(7));
    assert_eq!(adapted.now_ns(), 7_000_000);

    let oid = Oid::from_slice(RepoHashAlgo::Sha256, &[0xAB; 32]);
    assert!(oid.is_some_and(|o| o.is_canonical()));
    assert_eq!(
        TrustRank::OperatorSigned.min_rank(TrustRank::UntrustedExternal),
        TrustRank::UntrustedExternal
    );
}

#[cfg(feature = "ade")]
#[test]
fn ade_feature_bridges_round_trip_with_srx_proto() {
    use srx_editor::ade_bridge;
    let b = ByteOffset(12);
    assert_eq!(
        ade_bridge::byte_offset_from_proto(ade_bridge::byte_offset_to_proto(b)),
        b
    );
    let c = CharOffset(9);
    assert_eq!(
        ade_bridge::char_offset_from_proto(ade_bridge::char_offset_to_proto(c)),
        c
    );
    let s = ByteSpan {
        start: ByteOffset(1),
        end: ByteOffset(4),
        rev: BufferRev(3),
    };
    assert_eq!(
        ade_bridge::byte_span_from_proto(ade_bridge::byte_span_to_proto(s)),
        s
    );
    let o = Oid::from_slice(RepoHashAlgo::Sha1, &[0x11; 20]).unwrap_or(Oid {
        algo: RepoHashAlgo::Sha256,
        bytes: [0; 32],
    });
    assert_eq!(ade_bridge::oid_from_proto(ade_bridge::oid_to_proto(o)), o);
    for rank in [
        TrustRank::UntrustedExternal,
        TrustRank::RepoUnverified,
        TrustRank::ToolOutput,
        TrustRank::VerifiedArtifact,
        TrustRank::OperatorSigned,
    ] {
        assert_eq!(
            ade_bridge::trust_rank_from_proto(ade_bridge::trust_rank_to_proto(rank)),
            rank
        );
    }
}
