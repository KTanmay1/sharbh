//! Local pure-Rust coordinate, identity, trust-rank, and Unicode hygiene types (`OQ-APP-1`, `ADR-0056`).
//!
//! Keeps `srx-editor` Layer 0 free of `srx-proto` under `--no-default-features`.
//! When the `ade` feature is enabled, bidirectional `From` conversions bridge cleanly to `srx-proto`.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

/// Byte offset from the start of a UTF-8 text buffer.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct ByteOffset(pub u64);

/// Unicode scalar value (`char`) offset from the start of a text buffer.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct CharOffset(pub u64);

/// UTF-16 code-unit offset for LSP position interoperability.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct Utf16UnitOffset(pub u64);

/// Monotonic buffer revision counter for compare-and-swap edits.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct BufferRev(pub u64);

/// Typed coordinate span within one buffer revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteSpan {
    pub start: ByteOffset,
    pub end: ByteOffset,
    pub rev: BufferRev,
}

impl ByteSpan {
    /// Returns `true` when the span start does not exceed its end.
    pub const fn is_valid(self) -> bool {
        self.start.0 <= self.end.0
    }
}

/// Negotiated LSP character-position encoding (`ADR-0004`, `ADR-0035`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PositionEncoding {
    Utf8 = 1,
    #[default]
    Utf16 = 2,
    Utf32 = 3,
}

impl PositionEncoding {
    /// Returns the official LSP `positionEncoding` string value.
    pub const fn as_lsp_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16 => "utf-16",
            Self::Utf32 => "utf-32",
        }
    }

    /// Parses an LSP `positionEncoding` string value.
    pub fn from_lsp_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "utf-8" | "utf8" => Some(Self::Utf8),
            "utf-16" | "utf16" => Some(Self::Utf16),
            "utf-32" | "utf32" => Some(Self::Utf32),
            _ => None,
        }
    }
}

/// Zero-based LSP line and character position interpreted under [`PositionEncoding`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspPosition {
    pub line: u32,
    pub character: u32,
}

/// Zero-based half-open LSP range interpreted under [`PositionEncoding`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LspRange {
    pub start: LspPosition,
    pub end: LspPosition,
}

/// Hash algorithm backing a repository object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RepoHashAlgo {
    Sha1 = 1,
    Sha256 = 2,
}

impl RepoHashAlgo {
    /// Returns the exact digest length in bytes.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Algorithm-tagged Git object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid {
    pub algo: RepoHashAlgo,
    /// Raw digest bytes. Bytes past `algo.byte_len()` must be zero.
    pub bytes: [u8; 32],
}

impl Oid {
    /// Constructs an `Oid` after checking exact digest length.
    pub fn from_slice(algo: RepoHashAlgo, raw: &[u8]) -> Option<Self> {
        if raw.len() != algo.byte_len() {
            return None;
        }
        let mut bytes = [0u8; 32];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { algo, bytes })
    }

    /// Returns `true` when trailing padding bytes past `algo.byte_len()` are zero.
    pub fn is_canonical(&self) -> bool {
        self.bytes[self.algo.byte_len()..].iter().all(|&b| b == 0)
    }
}

#[derive(Serialize)]
struct RawOidRef<'a> {
    algo: RepoHashAlgo,
    bytes: &'a [u8; 32],
}

impl Serialize for Oid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if !self.is_canonical() {
            return Err(ser::Error::custom("non-canonical OID padding bytes"));
        }
        RawOidRef {
            algo: self.algo,
            bytes: &self.bytes,
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOid {
    algo: RepoHashAlgo,
    bytes: [u8; 32],
}

impl<'de> Deserialize<'de> for Oid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawOid::deserialize(deserializer)?;
        let oid = Self {
            algo: raw.algo,
            bytes: raw.bytes,
        };
        if !oid.is_canonical() {
            return Err(de::Error::custom("non-canonical OID padding bytes"));
        }
        Ok(oid)
    }
}

/// Ordered trust rank for taint tracking across annotations and edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TrustRank {
    UntrustedExternal = 0,
    RepoUnverified = 1,
    ToolOutput = 2,
    VerifiedArtifact = 3,
    OperatorSigned = 4,
}

impl TrustRank {
    /// Returns the lower (more restrictive) of two trust ranks.
    pub const fn min_rank(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

/// Returns `true` for Unicode bidirectional override and isolate controls.
pub const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` for the canonical superset of bidi-override and invisible format scalars.
pub const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Returns `true` for Unicode control characters or any scalar matched by [`is_invisible_format`].
pub fn is_invisible_or_control(ch: char) -> bool {
    ch.is_control() || is_invisible_format(ch)
}

#[cfg(feature = "ade")]
mod ade_bridge {
    use super::*;

    impl From<srx_proto::ByteOffset> for ByteOffset {
        fn from(v: srx_proto::ByteOffset) -> Self {
            Self(v.0)
        }
    }
    impl From<ByteOffset> for srx_proto::ByteOffset {
        fn from(v: ByteOffset) -> Self {
            Self(v.0)
        }
    }

    impl From<srx_proto::CharOffset> for CharOffset {
        fn from(v: srx_proto::CharOffset) -> Self {
            Self(v.0)
        }
    }
    impl From<CharOffset> for srx_proto::CharOffset {
        fn from(v: CharOffset) -> Self {
            Self(v.0)
        }
    }

    impl From<srx_proto::Utf16UnitOffset> for Utf16UnitOffset {
        fn from(v: srx_proto::Utf16UnitOffset) -> Self {
            Self(v.0)
        }
    }
    impl From<Utf16UnitOffset> for srx_proto::Utf16UnitOffset {
        fn from(v: Utf16UnitOffset) -> Self {
            Self(v.0)
        }
    }

    impl From<srx_proto::BufferRev> for BufferRev {
        fn from(v: srx_proto::BufferRev) -> Self {
            Self(v.0)
        }
    }
    impl From<BufferRev> for srx_proto::BufferRev {
        fn from(v: BufferRev) -> Self {
            Self(v.0)
        }
    }

    impl From<srx_proto::ByteSpan> for ByteSpan {
        fn from(v: srx_proto::ByteSpan) -> Self {
            Self {
                start: v.start.into(),
                end: v.end.into(),
                rev: v.rev.into(),
            }
        }
    }
    impl From<ByteSpan> for srx_proto::ByteSpan {
        fn from(v: ByteSpan) -> Self {
            Self {
                start: v.start.into(),
                end: v.end.into(),
                rev: v.rev.into(),
            }
        }
    }

    impl From<srx_proto::PositionEncoding> for PositionEncoding {
        fn from(v: srx_proto::PositionEncoding) -> Self {
            match v {
                srx_proto::PositionEncoding::Utf8 => Self::Utf8,
                srx_proto::PositionEncoding::Utf16 => Self::Utf16,
                srx_proto::PositionEncoding::Utf32 => Self::Utf32,
            }
        }
    }
    impl From<PositionEncoding> for srx_proto::PositionEncoding {
        fn from(v: PositionEncoding) -> Self {
            match v {
                PositionEncoding::Utf8 => Self::Utf8,
                PositionEncoding::Utf16 => Self::Utf16,
                PositionEncoding::Utf32 => Self::Utf32,
            }
        }
    }

    impl From<srx_proto::LspPosition> for LspPosition {
        fn from(v: srx_proto::LspPosition) -> Self {
            Self {
                line: v.line,
                character: v.character,
            }
        }
    }
    impl From<LspPosition> for srx_proto::LspPosition {
        fn from(v: LspPosition) -> Self {
            Self {
                line: v.line,
                character: v.character,
            }
        }
    }

    impl From<srx_proto::LspRange> for LspRange {
        fn from(v: srx_proto::LspRange) -> Self {
            Self {
                start: v.start.into(),
                end: v.end.into(),
            }
        }
    }
    impl From<LspRange> for srx_proto::LspRange {
        fn from(v: LspRange) -> Self {
            Self {
                start: v.start.into(),
                end: v.end.into(),
            }
        }
    }

    impl From<srx_proto::RepoHashAlgo> for RepoHashAlgo {
        fn from(v: srx_proto::RepoHashAlgo) -> Self {
            match v {
                srx_proto::RepoHashAlgo::Sha1 => Self::Sha1,
                srx_proto::RepoHashAlgo::Sha256 => Self::Sha256,
            }
        }
    }
    impl From<RepoHashAlgo> for srx_proto::RepoHashAlgo {
        fn from(v: RepoHashAlgo) -> Self {
            match v {
                RepoHashAlgo::Sha1 => Self::Sha1,
                RepoHashAlgo::Sha256 => Self::Sha256,
            }
        }
    }

    impl From<srx_proto::Oid> for Oid {
        fn from(v: srx_proto::Oid) -> Self {
            Self {
                algo: v.algo.into(),
                bytes: v.bytes,
            }
        }
    }
    impl From<Oid> for srx_proto::Oid {
        fn from(v: Oid) -> Self {
            Self {
                algo: v.algo.into(),
                bytes: v.bytes,
            }
        }
    }

    impl From<srx_proto::TrustRank> for TrustRank {
        fn from(v: srx_proto::TrustRank) -> Self {
            match v {
                srx_proto::TrustRank::UntrustedExternal => Self::UntrustedExternal,
                srx_proto::TrustRank::RepoUnverified => Self::RepoUnverified,
                srx_proto::TrustRank::ToolOutput => Self::ToolOutput,
                srx_proto::TrustRank::VerifiedArtifact => Self::VerifiedArtifact,
                srx_proto::TrustRank::OperatorSigned => Self::OperatorSigned,
            }
        }
    }
    impl From<TrustRank> for srx_proto::TrustRank {
        fn from(v: TrustRank) -> Self {
            match v {
                TrustRank::UntrustedExternal => Self::UntrustedExternal,
                TrustRank::RepoUnverified => Self::RepoUnverified,
                TrustRank::ToolOutput => Self::ToolOutput,
                TrustRank::VerifiedArtifact => Self::VerifiedArtifact,
                TrustRank::OperatorSigned => Self::OperatorSigned,
            }
        }
    }
}
