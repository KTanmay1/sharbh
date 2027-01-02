//! Explicit bidirectional conversion helpers between pure `granth` types and `srx_proto` DTOs.
//!
//! Kept as free functions instead of `From` impls to satisfy Rust's orphan rule without pulling
//! `srx-proto` into the standalone `granth` repository (`ADR-0056`).

use granth::{
    BufferRev, ByteOffset, ByteSpan, CharOffset, LspPosition, LspRange, Oid, PositionEncoding,
    RepoHashAlgo, TrustRank, Utf16UnitOffset,
};

pub const fn byte_offset_from_proto(v: srx_proto::ByteOffset) -> ByteOffset {
    ByteOffset(v.0)
}

pub const fn byte_offset_to_proto(v: ByteOffset) -> srx_proto::ByteOffset {
    srx_proto::ByteOffset(v.0)
}

pub const fn char_offset_from_proto(v: srx_proto::CharOffset) -> CharOffset {
    CharOffset(v.0)
}

pub const fn char_offset_to_proto(v: CharOffset) -> srx_proto::CharOffset {
    srx_proto::CharOffset(v.0)
}

pub const fn utf16_unit_offset_from_proto(v: srx_proto::Utf16UnitOffset) -> Utf16UnitOffset {
    Utf16UnitOffset(v.0)
}

pub const fn utf16_unit_offset_to_proto(v: Utf16UnitOffset) -> srx_proto::Utf16UnitOffset {
    srx_proto::Utf16UnitOffset(v.0)
}

pub const fn buffer_rev_from_proto(v: srx_proto::BufferRev) -> BufferRev {
    BufferRev(v.0)
}

pub const fn buffer_rev_to_proto(v: BufferRev) -> srx_proto::BufferRev {
    srx_proto::BufferRev(v.0)
}

pub const fn byte_span_from_proto(v: srx_proto::ByteSpan) -> ByteSpan {
    ByteSpan {
        start: byte_offset_from_proto(v.start),
        end: byte_offset_from_proto(v.end),
        rev: buffer_rev_from_proto(v.rev),
    }
}

pub const fn byte_span_to_proto(v: ByteSpan) -> srx_proto::ByteSpan {
    srx_proto::ByteSpan {
        start: byte_offset_to_proto(v.start),
        end: byte_offset_to_proto(v.end),
        rev: buffer_rev_to_proto(v.rev),
    }
}

pub const fn position_encoding_from_proto(v: srx_proto::PositionEncoding) -> PositionEncoding {
    match v {
        srx_proto::PositionEncoding::Utf8 => PositionEncoding::Utf8,
        srx_proto::PositionEncoding::Utf16 => PositionEncoding::Utf16,
        srx_proto::PositionEncoding::Utf32 => PositionEncoding::Utf32,
    }
}

pub const fn position_encoding_to_proto(v: PositionEncoding) -> srx_proto::PositionEncoding {
    match v {
        PositionEncoding::Utf8 => srx_proto::PositionEncoding::Utf8,
        PositionEncoding::Utf16 => srx_proto::PositionEncoding::Utf16,
        PositionEncoding::Utf32 => srx_proto::PositionEncoding::Utf32,
    }
}

pub const fn lsp_position_from_proto(v: srx_proto::LspPosition) -> LspPosition {
    LspPosition {
        line: v.line,
        character: v.character,
    }
}

pub const fn lsp_position_to_proto(v: LspPosition) -> srx_proto::LspPosition {
    srx_proto::LspPosition {
        line: v.line,
        character: v.character,
    }
}

pub const fn lsp_range_from_proto(v: srx_proto::LspRange) -> LspRange {
    LspRange {
        start: lsp_position_from_proto(v.start),
        end: lsp_position_from_proto(v.end),
    }
}

pub const fn lsp_range_to_proto(v: LspRange) -> srx_proto::LspRange {
    srx_proto::LspRange {
        start: lsp_position_to_proto(v.start),
        end: lsp_position_to_proto(v.end),
    }
}

pub const fn repo_hash_algo_from_proto(v: srx_proto::RepoHashAlgo) -> RepoHashAlgo {
    match v {
        srx_proto::RepoHashAlgo::Sha1 => RepoHashAlgo::Sha1,
        srx_proto::RepoHashAlgo::Sha256 => RepoHashAlgo::Sha256,
    }
}

pub const fn repo_hash_algo_to_proto(v: RepoHashAlgo) -> srx_proto::RepoHashAlgo {
    match v {
        RepoHashAlgo::Sha1 => srx_proto::RepoHashAlgo::Sha1,
        RepoHashAlgo::Sha256 => srx_proto::RepoHashAlgo::Sha256,
    }
}

pub const fn oid_from_proto(v: srx_proto::Oid) -> Oid {
    Oid {
        algo: repo_hash_algo_from_proto(v.algo),
        bytes: v.bytes,
    }
}

pub const fn oid_to_proto(v: Oid) -> srx_proto::Oid {
    srx_proto::Oid {
        algo: repo_hash_algo_to_proto(v.algo),
        bytes: v.bytes,
    }
}

pub const fn trust_rank_from_proto(v: srx_proto::TrustRank) -> TrustRank {
    match v {
        srx_proto::TrustRank::UntrustedExternal => TrustRank::UntrustedExternal,
        srx_proto::TrustRank::RepoUnverified => TrustRank::RepoUnverified,
        srx_proto::TrustRank::ToolOutput => TrustRank::ToolOutput,
        srx_proto::TrustRank::VerifiedArtifact => TrustRank::VerifiedArtifact,
        srx_proto::TrustRank::OperatorSigned => TrustRank::OperatorSigned,
    }
}

pub const fn trust_rank_to_proto(v: TrustRank) -> srx_proto::TrustRank {
    match v {
        TrustRank::UntrustedExternal => srx_proto::TrustRank::UntrustedExternal,
        TrustRank::RepoUnverified => srx_proto::TrustRank::RepoUnverified,
        TrustRank::ToolOutput => srx_proto::TrustRank::ToolOutput,
        TrustRank::VerifiedArtifact => srx_proto::TrustRank::VerifiedArtifact,
        TrustRank::OperatorSigned => srx_proto::TrustRank::OperatorSigned,
    }
}
