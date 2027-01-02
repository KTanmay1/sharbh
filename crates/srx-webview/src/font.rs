#![forbid(unsafe_code)]

//! Clean-room pure-Rust inline ASCII SFNT (TrueType) fallback font generator.
//!
//! Synthesizes a compact, deterministic monospace-cell fallback font strictly in
//! memory for `resvg` SVG `<text>` preview rasterization without system font
//! enumeration, external crates, or binary `.ttf` assets in Git (`P-01`, `P-06`).

#[cfg(feature = "worker")]
const UNITS_PER_EM: i16 = 1000;
#[cfg(feature = "worker")]
const ASCENT: i16 = 800;
#[cfg(feature = "worker")]
const DESCENT: i16 = -200;
#[cfg(feature = "worker")]
const LINE_GAP: i16 = 200;
#[cfg(feature = "worker")]
const ADVANCE_WIDTH: u16 = 600;
#[cfg(feature = "worker")]
const CELL_SIZE: i16 = 100;
#[cfg(feature = "worker")]
const X_OFFSET: i16 = 50;
#[cfg(feature = "worker")]
const FIRST_CHAR: u16 = 0x0020;
#[cfg(feature = "worker")]
const LAST_CHAR: u16 = 0x007E;
const NUM_PRINTABLE_ASCII: usize = 94;
#[cfg(feature = "worker")]
const NUM_GLYPHS: usize = 2 + NUM_PRINTABLE_ASCII; // .notdef + space + U+0021..=U+007E
#[cfg(feature = "worker")]
const SFNT_CHECKSUM_MAGIC: u32 = 0xB1B0_AFBA;

/// Clean-room 5×7 pixel bitmap table for printable ASCII `U+0021` (`!`) .. `U+007E` (`~`).
///
/// Row `0` is top (`y = 600..700`); row `6` is bottom (`y = 0..100`).
/// Bits `0x10..=0x01` map to columns `0..5`.
#[rustfmt::skip]
const ASCII_5X7: [[u8; 7]; NUM_PRINTABLE_ASCII] = [
    [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04], // !
    [0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00], // "
    [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A], // #
    [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04], // $
    [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03], // %
    [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D], // &
    [0x0C, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00], // '
    [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02], // (
    [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08], // )
    [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00], // *
    [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00], // +
    [0x00, 0x00, 0x00, 0x00, 0x0C, 0x04, 0x08], // ,
    [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00], // -
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C], // .
    [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x00], // /
    [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E], // 0
    [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E], // 1
    [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F], // 2
    [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E], // 3
    [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02], // 4
    [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E], // 5
    [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E], // 6
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08], // 7
    [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E], // 8
    [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C], // 9
    [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00], // :
    [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x04, 0x08], // ;
    [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02], // <
    [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00], // =
    [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08], // >
    [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04], // ?
    [0x0E, 0x11, 0x01, 0x0D, 0x15, 0x15, 0x0E], // @
    [0x0E, 0x11, 0x11, 0x11, 0x1F, 0x11, 0x11], // A
    [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E], // B
    [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E], // C
    [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C], // D
    [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F], // E
    [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10], // F
    [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F], // G
    [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11], // H
    [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E], // I
    [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C], // J
    [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11], // K
    [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F], // L
    [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11], // M
    [0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11], // N
    [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E], // O
    [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10], // P
    [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D], // Q
    [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11], // R
    [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E], // S
    [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04], // T
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E], // U
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04], // V
    [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11], // W
    [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11], // X
    [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04], // Y
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F], // Z
    [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E], // [
    [0x00, 0x10, 0x08, 0x04, 0x02, 0x01, 0x00], // \
    [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E], // ]
    [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00], // ^
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F], // _
    [0x08, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00], // `
    [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F], // a
    [0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x1E], // b
    [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E], // c
    [0x01, 0x01, 0x0D, 0x13, 0x11, 0x11, 0x0F], // d
    [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E], // e
    [0x06, 0x09, 0x08, 0x1C, 0x08, 0x08, 0x08], // f
    [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E], // g
    [0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x11], // h
    [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E], // i
    [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C], // j
    [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12], // k
    [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E], // l
    [0x00, 0x00, 0x1A, 0x15, 0x15, 0x15, 0x15], // m
    [0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11], // n
    [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E], // o
    [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10], // p
    [0x00, 0x00, 0x0D, 0x13, 0x0F, 0x01, 0x01], // q
    [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10], // r
    [0x00, 0x00, 0x0E, 0x10, 0x0E, 0x01, 0x1E], // s
    [0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06], // t
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D], // u
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04], // v
    [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A], // w
    [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11], // x
    [0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E], // y
    [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F], // z
    [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02], // {
    [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04], // |
    [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08], // }
    [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00], // ~
];

#[cfg(feature = "worker")]
struct GlyphStats {
    lsb: i16,
    rsb: i16,
    x_min: i16,
    y_min: i16,
    x_max: i16,
    y_max: i16,
    x_extent: i16,
    points: u16,
    contours: u16,
}

#[cfg(feature = "worker")]
fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[cfg(feature = "worker")]
fn push_i16(out: &mut Vec<u8>, v: i16) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[cfg(feature = "worker")]
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[cfg(feature = "worker")]
fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[cfg(feature = "worker")]
fn calc_checksum(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for chunk in chunks {
        sum = sum.wrapping_add(u32::from_be_bytes(*chunk));
    }
    if !remainder.is_empty() {
        let mut tail = [0u8; 4];
        for (idx, &b) in remainder.iter().enumerate() {
            tail[idx] = b;
        }
        sum = sum.wrapping_add(u32::from_be_bytes(tail));
    }
    sum
}

#[cfg(feature = "worker")]
fn encode_simple_glyph(contours: &[Vec<(i16, i16)>]) -> (Vec<u8>, GlyphStats) {
    if contours.is_empty() {
        return (
            Vec::new(),
            GlyphStats {
                lsb: 0,
                rsb: i16::try_from(ADVANCE_WIDTH).unwrap_or(600),
                x_min: 0,
                y_min: 0,
                x_max: 0,
                y_max: 0,
                x_extent: 0,
                points: 0,
                contours: 0,
            },
        );
    }

    let mut x_min = i16::MAX;
    let mut y_min = i16::MAX;
    let mut x_max = i16::MIN;
    let mut y_max = i16::MIN;
    let mut end_pts = Vec::with_capacity(contours.len());
    let mut pts = Vec::new();
    for contour in contours {
        for &(x, y) in contour {
            x_min = x_min.min(x);
            y_min = y_min.min(y);
            x_max = x_max.max(x);
            y_max = y_max.max(y);
            pts.push((x, y));
        }
        let end = u16::try_from(pts.len().saturating_sub(1)).unwrap_or(0);
        end_pts.push(end);
    }

    let mut out = Vec::new();
    let num_contours = i16::try_from(contours.len()).unwrap_or(0);
    push_i16(&mut out, num_contours);
    push_i16(&mut out, x_min);
    push_i16(&mut out, y_min);
    push_i16(&mut out, x_max);
    push_i16(&mut out, y_max);
    for end in end_pts {
        push_u16(&mut out, end);
    }
    // instructionLength = 0
    push_u16(&mut out, 0);
    // Flag 0x01 = ON_CURVE only; every coordinate is encoded as a signed 16-bit delta.
    out.resize(out.len() + pts.len(), 0x01);

    let mut prev_x = 0i16;
    for &(x, _) in &pts {
        push_i16(&mut out, x.wrapping_sub(prev_x));
        prev_x = x;
    }
    let mut prev_y = 0i16;
    for &(_, y) in &pts {
        push_i16(&mut out, y.wrapping_sub(prev_y));
        prev_y = y;
    }
    pad4(&mut out);

    let adv = i16::try_from(ADVANCE_WIDTH).unwrap_or(600);
    let rsb = adv.saturating_sub(x_max);
    let x_extent = x_max;
    (
        out,
        GlyphStats {
            lsb: x_min,
            rsb,
            x_min,
            y_min,
            x_max,
            y_max,
            x_extent,
            points: u16::try_from(pts.len()).unwrap_or(0),
            contours: u16::try_from(contours.len()).unwrap_or(0),
        },
    )
}

#[cfg(feature = "worker")]
fn notdef_contours() -> Vec<Vec<(i16, i16)>> {
    vec![
        // Outer clockwise frame.
        vec![(50, 0), (50, 700), (550, 700), (550, 0)],
        // Inner counter-clockwise cutout.
        vec![(130, 80), (470, 80), (470, 620), (130, 620)],
    ]
}

#[cfg(feature = "worker")]
fn bitmap_contours(rows: &[u8; 7]) -> Vec<Vec<(i16, i16)>> {
    let mut contours = Vec::new();
    for (r, &bits) in rows.iter().enumerate() {
        let row_i = i16::try_from(r).unwrap_or(0);
        let y_top = (7 - row_i) * CELL_SIZE;
        let y_bot = (6 - row_i) * CELL_SIZE;
        let mut c = 0usize;
        while c < 5 {
            let mask = 1u8 << (4 - c);
            if (bits & mask) == 0 {
                c += 1;
                continue;
            }
            let c0 = c;
            while c < 5 && (bits & (1u8 << (4 - c))) != 0 {
                c += 1;
            }
            let x_left = X_OFFSET + i16::try_from(c0).unwrap_or(0) * CELL_SIZE;
            let x_right = X_OFFSET + i16::try_from(c).unwrap_or(0) * CELL_SIZE;
            contours.push(vec![
                (x_left, y_bot),
                (x_left, y_top),
                (x_right, y_top),
                (x_right, y_bot),
            ]);
        }
    }
    contours
}

#[cfg(feature = "worker")]
fn build_os2() -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    push_u16(&mut out, 4); // version
    push_i16(&mut out, i16::try_from(ADVANCE_WIDTH).unwrap_or(600)); // xAvgCharWidth
    push_u16(&mut out, 400); // usWeightClass
    push_u16(&mut out, 5); // usWidthClass
    push_u16(&mut out, 0); // fsType (installable)
    push_i16(&mut out, 650); // ySubscriptXSize
    push_i16(&mut out, 600); // ySubscriptYSize
    push_i16(&mut out, 0); // ySubscriptXOffset
    push_i16(&mut out, 75); // ySubscriptYOffset
    push_i16(&mut out, 650); // ySuperscriptXSize
    push_i16(&mut out, 600); // ySuperscriptYSize
    push_i16(&mut out, 0); // ySuperscriptXOffset
    push_i16(&mut out, 350); // ySuperscriptYOffset
    push_i16(&mut out, 50); // yStrikeoutSize
    push_i16(&mut out, 300); // yStrikeoutPosition
    push_i16(&mut out, 0); // sFamilyClass
    out.extend_from_slice(&[2, 0, 5, 3, 0, 0, 0, 0, 0, 0]); // panose
    push_u32(&mut out, 1); // ulUnicodeRange1 (Basic Latin)
    push_u32(&mut out, 0); // ulUnicodeRange2
    push_u32(&mut out, 0); // ulUnicodeRange3
    push_u32(&mut out, 0); // ulUnicodeRange4
    out.extend_from_slice(b"SRX "); // achVendID
    push_u16(&mut out, 0x0040); // fsSelection (REGULAR)
    push_u16(&mut out, FIRST_CHAR); // usFirstCharIndex
    push_u16(&mut out, LAST_CHAR); // usLastCharIndex
    push_i16(&mut out, ASCENT); // sTypoAscender
    push_i16(&mut out, DESCENT); // sTypoDescender
    push_i16(&mut out, LINE_GAP); // sTypoLineGap
    push_u16(&mut out, u16::try_from(ASCENT).unwrap_or(800)); // usWinAscent
    push_u16(&mut out, DESCENT.unsigned_abs()); // usWinDescent
    push_u32(&mut out, 1); // ulCodePageRange1 (Latin 1)
    push_u32(&mut out, 0); // ulCodePageRange2
    push_i16(&mut out, 500); // sxHeight
    push_i16(&mut out, 700); // sCapHeight
    push_u16(&mut out, 0); // usDefaultChar
    push_u16(&mut out, FIRST_CHAR); // usBreakChar
    push_u16(&mut out, 0); // usMaxContext
    out
}

#[cfg(feature = "worker")]
fn build_cmap() -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    push_u16(&mut out, 0); // version
    push_u16(&mut out, 2); // numTables
    // Encoding record 0: Unicode BMP (0, 3) -> subtable offset 20
    push_u16(&mut out, 0);
    push_u16(&mut out, 3);
    push_u32(&mut out, 20);
    // Encoding record 1: Windows Unicode BMP (3, 1) -> subtable offset 20
    push_u16(&mut out, 3);
    push_u16(&mut out, 1);
    push_u32(&mut out, 20);
    // Format 4 subtable (32 bytes, segCount = 2)
    push_u16(&mut out, 4); // format
    push_u16(&mut out, 32); // length
    push_u16(&mut out, 0); // language
    push_u16(&mut out, 4); // segCountX2
    push_u16(&mut out, 4); // searchRange
    push_u16(&mut out, 1); // entrySelector
    push_u16(&mut out, 0); // rangeShift
    push_u16(&mut out, LAST_CHAR); // endCode[0]
    push_u16(&mut out, 0xFFFF); // endCode[1]
    push_u16(&mut out, 0); // reservedPad
    push_u16(&mut out, FIRST_CHAR); // startCode[0]
    push_u16(&mut out, 0xFFFF); // startCode[1]
    push_i16(&mut out, 1 - i16::try_from(FIRST_CHAR).unwrap_or(0)); // idDelta[0] = -31
    push_i16(&mut out, 1); // idDelta[1]
    push_u16(&mut out, 0); // idRangeOffset[0]
    push_u16(&mut out, 0); // idRangeOffset[1]
    out
}

#[cfg(feature = "worker")]
fn build_head(x_min: i16, y_min: i16, x_max: i16, y_max: i16) -> Vec<u8> {
    let mut out = Vec::with_capacity(54);
    push_u16(&mut out, 1); // majorVersion
    push_u16(&mut out, 0); // minorVersion
    push_u32(&mut out, 0x0001_0000); // fontRevision
    push_u32(&mut out, 0); // checkSumAdjustment (patched after assembly)
    push_u32(&mut out, 0x5F0F_3CF5); // magicNumber
    push_u16(&mut out, 0x000B); // flags
    push_u16(&mut out, u16::try_from(UNITS_PER_EM).unwrap_or(1000)); // unitsPerEm
    push_u32(&mut out, 0); // created (high)
    push_u32(&mut out, 0); // created (low)
    push_u32(&mut out, 0); // modified (high)
    push_u32(&mut out, 0); // modified (low)
    push_i16(&mut out, x_min);
    push_i16(&mut out, y_min);
    push_i16(&mut out, x_max);
    push_i16(&mut out, y_max);
    push_u16(&mut out, 0); // macStyle
    push_u16(&mut out, 8); // lowestRecPPEM
    push_i16(&mut out, 2); // fontDirectionHint
    push_i16(&mut out, 1); // indexToLocFormat (long 32-bit offsets)
    push_i16(&mut out, 0); // glyphDataFormat
    out
}

#[cfg(feature = "worker")]
fn build_hhea(min_lsb: i16, min_rsb: i16, max_x_extent: i16) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    push_u16(&mut out, 1); // majorVersion
    push_u16(&mut out, 0); // minorVersion
    push_i16(&mut out, ASCENT);
    push_i16(&mut out, DESCENT);
    push_i16(&mut out, LINE_GAP);
    push_u16(&mut out, ADVANCE_WIDTH);
    push_i16(&mut out, min_lsb);
    push_i16(&mut out, min_rsb);
    push_i16(&mut out, max_x_extent);
    push_i16(&mut out, 1); // caretSlopeRise
    push_i16(&mut out, 0); // caretSlopeRun
    push_i16(&mut out, 0); // caretOffset
    for _ in 0..4 {
        push_i16(&mut out, 0); // reserved
    }
    push_i16(&mut out, 0); // metricDataFormat
    push_u16(&mut out, u16::try_from(NUM_GLYPHS).unwrap_or(0)); // numberOfHMetrics
    out
}

#[cfg(feature = "worker")]
fn build_maxp(max_points: u16, max_contours: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    push_u32(&mut out, 0x0001_0000); // version 1.0
    push_u16(&mut out, u16::try_from(NUM_GLYPHS).unwrap_or(0));
    push_u16(&mut out, max_points);
    push_u16(&mut out, max_contours);
    push_u16(&mut out, 0); // maxCompositePoints
    push_u16(&mut out, 0); // maxCompositeContours
    push_u16(&mut out, 1); // maxZones
    push_u16(&mut out, 0); // maxTwilightPoints
    push_u16(&mut out, 0); // maxStorage
    push_u16(&mut out, 0); // maxFunctionDefs
    push_u16(&mut out, 0); // maxInstructionDefs
    push_u16(&mut out, 0); // maxStackElements
    push_u16(&mut out, 0); // maxSizeOfInstructions
    push_u16(&mut out, 0); // maxComponentElements
    push_u16(&mut out, 0); // maxComponentDepth
    out
}

#[cfg(feature = "worker")]
fn build_name(family_name: &str) -> Vec<u8> {
    let full_name = format!("{family_name} Regular");
    let ps_family: String = family_name.chars().filter(|c| !c.is_whitespace()).collect();
    let ps_name = format!("{ps_family}-Regular");
    let entries: [(u16, &str); 4] = [
        (1, family_name),
        (2, "Regular"),
        (4, &full_name),
        (6, &ps_name),
    ];

    let mut string_data = Vec::new();
    let mut records = Vec::with_capacity(entries.len());
    for (name_id, text) in entries {
        let offset = u16::try_from(string_data.len()).unwrap_or(0);
        for unit in text.encode_utf16() {
            string_data.extend_from_slice(&unit.to_be_bytes());
        }
        let length =
            u16::try_from(string_data.len().saturating_sub(usize::from(offset))).unwrap_or(0);
        records.push((name_id, length, offset));
    }

    let count = u16::try_from(records.len()).unwrap_or(0);
    let string_offset = 6u16.saturating_add(count.saturating_mul(12));
    let mut out = Vec::with_capacity(usize::from(string_offset) + string_data.len());
    push_u16(&mut out, 0); // format
    push_u16(&mut out, count);
    push_u16(&mut out, string_offset);
    for (name_id, length, offset) in records {
        push_u16(&mut out, 3); // Windows platform
        push_u16(&mut out, 1); // Unicode BMP
        push_u16(&mut out, 0x0409); // en-US
        push_u16(&mut out, name_id);
        push_u16(&mut out, length);
        push_u16(&mut out, offset);
    }
    out.extend_from_slice(&string_data);
    out
}

#[cfg(feature = "worker")]
fn build_post() -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    push_u32(&mut out, 0x0003_0000); // format 3.0 (no glyph names)
    push_u32(&mut out, 0); // italicAngle
    push_i16(&mut out, -100); // underlinePosition
    push_i16(&mut out, 50); // underlineThickness
    push_u32(&mut out, 1); // isFixedPitch
    push_u32(&mut out, 0); // minMemType42
    push_u32(&mut out, 0); // maxMemType42
    push_u32(&mut out, 0); // minMemType1
    push_u32(&mut out, 0); // maxMemType1
    out
}

/// Returns the 5×7 bitmap for printable ASCII, or `None` for space and non-ASCII.
pub(crate) fn ascii_5x7_rows(ch: char) -> Option<&'static [u8; 7]> {
    let code = ch as u32;
    if !(0x21..=0x7E).contains(&code) {
        return None;
    }
    ASCII_5X7.get((code - 0x21) as usize)
}

/// Builds a deterministic in-memory TrueType SFNT fallback font covering printable ASCII.
#[cfg(feature = "worker")]
pub(crate) fn build_fallback_sans_ttf(family_name: &str) -> Vec<u8> {
    let mut glyf = Vec::new();
    let mut loca = Vec::with_capacity((NUM_GLYPHS + 1) * 4);
    let mut hmtx = Vec::with_capacity(NUM_GLYPHS * 4);

    let mut global_x_min = i16::MAX;
    let mut global_y_min = i16::MAX;
    let mut global_x_max = i16::MIN;
    let mut global_y_max = i16::MIN;
    let mut min_lsb = i16::MAX;
    let mut min_rsb = i16::MAX;
    let mut max_x_extent = i16::MIN;
    let mut max_points = 0u16;
    let mut max_contours = 0u16;

    let mut push_glyph = |contours: &[Vec<(i16, i16)>]| {
        let offset = u32::try_from(glyf.len()).unwrap_or(0);
        push_u32(&mut loca, offset);
        let (bytes, stats) = encode_simple_glyph(contours);
        glyf.extend_from_slice(&bytes);
        push_u16(&mut hmtx, ADVANCE_WIDTH);
        push_i16(&mut hmtx, stats.lsb);
        min_lsb = min_lsb.min(stats.lsb);
        min_rsb = min_rsb.min(stats.rsb);
        max_x_extent = max_x_extent.max(stats.x_extent);
        if stats.contours > 0 {
            global_x_min = global_x_min.min(stats.x_min);
            global_y_min = global_y_min.min(stats.y_min);
            global_x_max = global_x_max.max(stats.x_max);
            global_y_max = global_y_max.max(stats.y_max);
            max_points = max_points.max(stats.points);
            max_contours = max_contours.max(stats.contours);
        }
    };

    // Glyph 0: .notdef
    push_glyph(&notdef_contours());
    // Glyph 1: U+0020 space
    push_glyph(&[]);
    // Glyphs 2..=95: U+0021..=U+007E
    for rows in &ASCII_5X7 {
        push_glyph(&bitmap_contours(rows));
    }
    push_u32(&mut loca, u32::try_from(glyf.len()).unwrap_or(0));

    let tables: [([u8; 4], Vec<u8>); 10] = [
        (*b"OS/2", build_os2()),
        (*b"cmap", build_cmap()),
        (*b"glyf", glyf),
        (
            *b"head",
            build_head(global_x_min, global_y_min, global_x_max, global_y_max),
        ),
        (*b"hhea", build_hhea(min_lsb, min_rsb, max_x_extent)),
        (*b"hmtx", hmtx),
        (*b"loca", loca),
        (*b"maxp", build_maxp(max_points, max_contours)),
        (*b"name", build_name(family_name)),
        (*b"post", build_post()),
    ];

    let num_tables = tables.len();
    let header_len = 12 + num_tables * 16;
    let mut sfnt = Vec::with_capacity(header_len + 16_384);
    push_u32(&mut sfnt, 0x0001_0000); // sfntVersion (TrueType)
    push_u16(&mut sfnt, u16::try_from(num_tables).unwrap_or(10));
    push_u16(&mut sfnt, 128); // searchRange
    push_u16(&mut sfnt, 3); // entrySelector
    push_u16(&mut sfnt, 32); // rangeShift

    let mut cursor = header_len;
    let mut head_offset = None;
    for (tag, data) in &tables {
        let len = u32::try_from(data.len()).unwrap_or(0);
        let offset = u32::try_from(cursor).unwrap_or(0);
        if tag == b"head" {
            head_offset = Some(cursor);
        }
        sfnt.extend_from_slice(tag);
        push_u32(&mut sfnt, calc_checksum(data));
        push_u32(&mut sfnt, offset);
        push_u32(&mut sfnt, len);
        let padded_len = (data.len() + 3) & !3;
        cursor += padded_len;
    }

    for (_, data) in &tables {
        sfnt.extend_from_slice(data);
        pad4(&mut sfnt);
    }

    if let Some(off) = head_offset {
        let whole_checksum = calc_checksum(&sfnt);
        let adjustment = SFNT_CHECKSUM_MAGIC.wrapping_sub(whole_checksum);
        let adj_pos = off + 8;
        if let Some(slot) = sfnt.get_mut(adj_pos..adj_pos + 4) {
            slot.copy_from_slice(&adjustment.to_be_bytes());
        }
    }

    sfnt
}

#[cfg(all(test, feature = "worker"))]
mod tests {
    use super::*;
    use resvg::usvg::fontdb;

    #[test]
    fn fallback_sfnt_has_valid_checksum_and_registers_single_family() {
        let ttf = build_fallback_sans_ttf("Sharbh Sans");
        assert_eq!(calc_checksum(&ttf), SFNT_CHECKSUM_MAGIC);

        let mut db = fontdb::Database::new();
        db.load_font_data(ttf);
        let faces: Vec<_> = db.faces().collect();
        assert_eq!(faces.len(), 1);
        assert!(
            faces[0]
                .families
                .iter()
                .any(|(name, _)| name == "Sharbh Sans"),
            "expected Sharbh Sans family, got {:?}",
            faces[0].families
        );
    }

    #[test]
    fn fallback_sfnt_renders_distinct_ascii_glyphs() {
        let render = |ch: &str| {
            let svg = format!(
                r##"<svg width="64" height="32" viewBox="0 0 64 32"><text x="8" y="24" font-size="20" fill="#ff5500">{ch}</text></svg>"##
            );
            crate::svg_preview::render_svg_preview(svg.as_bytes(), 64, 32)
                .unwrap_or_else(|e| panic!("render '{ch}' svg: {e}"))
                .rgba_pixels
        };
        let a = render("A");
        let b = render("B");
        let space = render(" ");
        assert!(a.iter().any(|&v| v > 0), "expected pixels for 'A'");
        assert!(b.iter().any(|&v| v > 0), "expected pixels for 'B'");
        assert!(
            space.iter().all(|&v| v == 0),
            "expected blank pixels for space"
        );
        assert_ne!(a, b, "expected distinct glyph rasters for 'A' and 'B'");
    }
}
