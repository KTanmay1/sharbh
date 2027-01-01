//! Layer 0 `PackedViewportFrameV1` ownership and pure-Rust wire codec (`design/apps.md` Wave 1B).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical magic identifier for `PackedViewportFrameV1` frames (`"SRXV"` little-endian).
pub const VIEWPORT_MAGIC: u32 = u32::from_le_bytes(*b"SRXV");
/// Supported `PackedViewportFrameV1` format version.
pub const VIEWPORT_VERSION: u16 = 1;
/// Fixed encoded header size in bytes (matches `PackedViewportFrameV1` layout).
pub const VIEWPORT_HEADER_LEN: usize = 48;
/// Fixed encoded cell size in bytes (`4 * u32`).
pub const PACKED_CELL_LEN: usize = 16;
/// Hard ceiling on columns accepted from a viewport header.
pub const MAX_VIEWPORT_COLS: u16 = 1024;
/// Hard ceiling on rows accepted from a viewport header.
pub const MAX_VIEWPORT_ROWS: u16 = 512;

/// Fixed 16-byte GPU terminal cell inside [`PackedViewportFrameV1`].
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedCell {
    pub codepoint_or_pool_idx: u32,
    pub fg: u32,
    pub bg: u32,
    pub attrs_flags: u32,
}

/// Canonical double-buffered SHM viewport header (`ring_kind = 1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedViewportFrameV1 {
    pub magic: u32,
    pub version: u16,
    pub cols: u16,
    pub rows: u16,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_style: u8,
    pub flags: u8,
    pub active_slot_gen: u64,
    pub sync_frame_gen: u64,
    pub palette_gen: u32,
    pub grapheme_pool_off: u32,
    pub image_count: u32,
    pub dirty_row_bitmap_len: u32,
}

/// Decoded viewport frame carrying header and owned cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedViewportFrame {
    pub header: PackedViewportFrameV1,
    pub cells: Vec<PackedCell>,
}

/// Validation error returned by [`encode_viewport_frame`] and [`decode_viewport_frame`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ViewportFrameError {
    #[error("invalid viewport frame magic: {0:#010x}")]
    InvalidMagic(u32),
    #[error("unsupported viewport frame version: {0}")]
    UnsupportedVersion(u16),
    #[error("viewport dimensions out of range: {cols}x{rows}")]
    DimensionsOutOfRange { cols: u16, rows: u16 },
    #[error("viewport cursor out of bounds: ({col}, {row}) in {cols}x{rows}")]
    CursorOutOfBounds {
        col: u16,
        row: u16,
        cols: u16,
        rows: u16,
    },
    #[error("viewport frame has odd active_slot_gen: {0}")]
    OddGeneration(u64),
    #[error("viewport frame truncated: expected at least {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
    #[error("viewport cell count mismatch: expected {expected}, got {actual}")]
    CellCountMismatch { expected: usize, actual: usize },
    #[error("viewport trailing metadata out of bounds: {0}")]
    InvalidMetadata(&'static str),
}

fn validate_header(header: &PackedViewportFrameV1) -> Result<(), ViewportFrameError> {
    if header.magic != VIEWPORT_MAGIC {
        return Err(ViewportFrameError::InvalidMagic(header.magic));
    }
    if header.version != VIEWPORT_VERSION {
        return Err(ViewportFrameError::UnsupportedVersion(header.version));
    }
    if header.cols == 0
        || header.rows == 0
        || header.cols > MAX_VIEWPORT_COLS
        || header.rows > MAX_VIEWPORT_ROWS
    {
        return Err(ViewportFrameError::DimensionsOutOfRange {
            cols: header.cols,
            rows: header.rows,
        });
    }
    if header.cursor_col >= header.cols || header.cursor_row >= header.rows {
        return Err(ViewportFrameError::CursorOutOfBounds {
            col: header.cursor_col,
            row: header.cursor_row,
            cols: header.cols,
            rows: header.rows,
        });
    }
    if header.grapheme_pool_off != 0 || header.dirty_row_bitmap_len != 0 {
        return Err(ViewportFrameError::InvalidMetadata(
            "non-zero trailing section offsets unsupported in base frame",
        ));
    }
    Ok(())
}

/// Encodes a [`PackedViewportFrameV1`] header and cell grid into little-endian bytes.
pub fn encode_viewport_frame(
    header: &PackedViewportFrameV1,
    cells: &[PackedCell],
) -> Result<Vec<u8>, ViewportFrameError> {
    validate_header(header)?;
    let expected_cells = usize::from(header.cols).saturating_mul(usize::from(header.rows));
    if cells.len() != expected_cells {
        return Err(ViewportFrameError::CellCountMismatch {
            expected: expected_cells,
            actual: cells.len(),
        });
    }
    let total_len =
        VIEWPORT_HEADER_LEN.saturating_add(expected_cells.saturating_mul(PACKED_CELL_LEN));
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header.magic.to_le_bytes());
    out.extend_from_slice(&header.version.to_le_bytes());
    out.extend_from_slice(&header.cols.to_le_bytes());
    out.extend_from_slice(&header.rows.to_le_bytes());
    out.extend_from_slice(&header.cursor_col.to_le_bytes());
    out.extend_from_slice(&header.cursor_row.to_le_bytes());
    out.push(header.cursor_style);
    out.push(header.flags);
    out.extend_from_slice(&header.active_slot_gen.to_le_bytes());
    out.extend_from_slice(&header.sync_frame_gen.to_le_bytes());
    out.extend_from_slice(&header.palette_gen.to_le_bytes());
    out.extend_from_slice(&header.grapheme_pool_off.to_le_bytes());
    out.extend_from_slice(&header.image_count.to_le_bytes());
    out.extend_from_slice(&header.dirty_row_bitmap_len.to_le_bytes());
    debug_assert_eq!(out.len(), VIEWPORT_HEADER_LEN);
    for cell in cells {
        out.extend_from_slice(&cell.codepoint_or_pool_idx.to_le_bytes());
        out.extend_from_slice(&cell.fg.to_le_bytes());
        out.extend_from_slice(&cell.bg.to_le_bytes());
        out.extend_from_slice(&cell.attrs_flags.to_le_bytes());
    }
    Ok(out)
}

/// Decodes and validates a [`PackedViewportFrameV1`] header from the first 48 bytes.
pub fn decode_viewport_header(bytes: &[u8]) -> Result<PackedViewportFrameV1, ViewportFrameError> {
    if bytes.len() < VIEWPORT_HEADER_LEN {
        return Err(ViewportFrameError::Truncated {
            expected: VIEWPORT_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    let header = PackedViewportFrameV1 {
        magic: read_u32(bytes, 0)?,
        version: read_u16(bytes, 4)?,
        cols: read_u16(bytes, 6)?,
        rows: read_u16(bytes, 8)?,
        cursor_col: read_u16(bytes, 10)?,
        cursor_row: read_u16(bytes, 12)?,
        cursor_style: bytes[14],
        flags: bytes[15],
        active_slot_gen: read_u64(bytes, 16)?,
        sync_frame_gen: read_u64(bytes, 24)?,
        palette_gen: read_u32(bytes, 32)?,
        grapheme_pool_off: read_u32(bytes, 36)?,
        image_count: read_u32(bytes, 40)?,
        dirty_row_bitmap_len: read_u32(bytes, 44)?,
    };
    validate_header(&header)?;
    Ok(header)
}

/// Decodes and validates a complete little-endian viewport frame slice.
pub fn decode_viewport_frame(bytes: &[u8]) -> Result<DecodedViewportFrame, ViewportFrameError> {
    let header = decode_viewport_header(bytes)?;
    if header.active_slot_gen & 1 != 0 {
        return Err(ViewportFrameError::OddGeneration(header.active_slot_gen));
    }
    let cell_count = usize::from(header.cols).saturating_mul(usize::from(header.rows));
    let expected_len =
        VIEWPORT_HEADER_LEN.saturating_add(cell_count.saturating_mul(PACKED_CELL_LEN));
    if bytes.len() < expected_len {
        return Err(ViewportFrameError::Truncated {
            expected: expected_len,
            actual: bytes.len(),
        });
    }
    let mut cells = Vec::with_capacity(cell_count);
    let mut off = VIEWPORT_HEADER_LEN;
    for _ in 0..cell_count {
        cells.push(PackedCell {
            codepoint_or_pool_idx: read_u32(bytes, off)?,
            fg: read_u32(bytes, off + 4)?,
            bg: read_u32(bytes, off + 8)?,
            attrs_flags: read_u32(bytes, off + 12)?,
        });
        off += PACKED_CELL_LEN;
    }
    Ok(DecodedViewportFrame { header, cells })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, ViewportFrameError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(ViewportFrameError::Truncated {
            expected: offset + 2,
            actual: bytes.len(),
        })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ViewportFrameError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(ViewportFrameError::Truncated {
            expected: offset + 4,
            actual: bytes.len(),
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, ViewportFrameError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(ViewportFrameError::Truncated {
            expected: offset + 8,
            actual: bytes.len(),
        })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(feature = "mux")]
impl From<PackedCell> for srx_proto::PackedCell {
    fn from(c: PackedCell) -> Self {
        Self {
            codepoint_or_pool_idx: c.codepoint_or_pool_idx,
            fg: c.fg,
            bg: c.bg,
            attrs_flags: c.attrs_flags,
        }
    }
}

#[cfg(feature = "mux")]
impl From<srx_proto::PackedCell> for PackedCell {
    fn from(c: srx_proto::PackedCell) -> Self {
        Self {
            codepoint_or_pool_idx: c.codepoint_or_pool_idx,
            fg: c.fg,
            bg: c.bg,
            attrs_flags: c.attrs_flags,
        }
    }
}

#[cfg(feature = "mux")]
impl From<PackedViewportFrameV1> for srx_proto::PackedViewportFrameV1 {
    fn from(h: PackedViewportFrameV1) -> Self {
        Self {
            magic: h.magic,
            version: h.version,
            cols: h.cols,
            rows: h.rows,
            cursor_col: h.cursor_col,
            cursor_row: h.cursor_row,
            cursor_style: h.cursor_style,
            flags: h.flags,
            active_slot_gen: h.active_slot_gen,
            sync_frame_gen: h.sync_frame_gen,
            palette_gen: h.palette_gen,
            grapheme_pool_off: h.grapheme_pool_off,
            image_count: h.image_count,
            dirty_row_bitmap_len: h.dirty_row_bitmap_len,
        }
    }
}

#[cfg(feature = "mux")]
impl From<srx_proto::PackedViewportFrameV1> for PackedViewportFrameV1 {
    fn from(h: srx_proto::PackedViewportFrameV1) -> Self {
        Self {
            magic: h.magic,
            version: h.version,
            cols: h.cols,
            rows: h.rows,
            cursor_col: h.cursor_col,
            cursor_row: h.cursor_row,
            cursor_style: h.cursor_style,
            flags: h.flags,
            active_slot_gen: h.active_slot_gen,
            sync_frame_gen: h.sync_frame_gen,
            palette_gen: h.palette_gen,
            grapheme_pool_off: h.grapheme_pool_off,
            image_count: h.image_count,
            dirty_row_bitmap_len: h.dirty_row_bitmap_len,
        }
    }
}
