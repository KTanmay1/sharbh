//! Pure-Rust bounded `.tar.gz`/`.tgz` and `.zip` extractor for standalone updates (`ADR-0043`).
//!
//! Replaces external `tar` and `unzip` subprocesses with streaming, `#![forbid(unsafe_code)]`
//! extraction enforcing entry count, total bytes, directory depth, decompression ratio,
//! collision, symlink, hardlink, BiDi/control, and POSIX mode sanitization checks.

use crate::audit::is_unsafe_path_char;
use flate2::read::GzDecoder;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

/// Maximum compressed release archive size (`256 MiB`).
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum cumulative extracted payload size (`512 MiB`).
pub const MAX_EXTRACTED_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum permitted nested directory depth inside an archive.
pub const MAX_STAGED_DEPTH: usize = 16;
/// Maximum number of archive entries permitted inside one release archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;

const MAX_ARCHIVE_DECOMPRESS_RATIO: u64 = 100;
const MIN_RATIO_BUDGET_BYTES: u64 = 1024 * 1024;
const MAX_PAX_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_LONGNAME_BYTES: usize = 4_096;
const MAX_TAR_HEADER_BLOCKS: usize = MAX_ARCHIVE_ENTRIES * 3;
const TAR_HEADER_OVERHEAD_BYTES: u64 = 16 * 1024 * 1024;
const TAR_BLOCK_BYTES: usize = 512;
const COPY_CHUNK_BYTES: usize = 32 * 1024;

fn sanitize_archive_label(raw: &str) -> String {
    const MAX_CHARS: usize = 128;
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || srx_proto::is_invisible_or_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn validate_staging_dst_dir(dst_dir: &Path) -> Result<(), String> {
    if dst_dir.as_os_str().is_empty()
        || dst_dir.to_string_lossy().chars().any(is_unsafe_path_char)
        || dst_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "unsafe staging directory '{}'",
            sanitize_archive_label(&dst_dir.to_string_lossy())
        ));
    }
    let meta = fs::symlink_metadata(dst_dir).map_err(|e| {
        format!(
            "cannot stat staging directory '{}': {e}",
            sanitize_archive_label(&dst_dir.to_string_lossy())
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("staging directory must be a real non-symlink directory".to_owned());
    }
    Ok(())
}

/// Streaming reader wrapper that fails closed once decompressed bytes exceed `limit`.
struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed stream exceeds ratio or size limit",
            ));
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment);
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates and normalizes an archive entry path.
///
/// Returns `Ok(None)` for bare root entries such as `"."` or `"./"`.
pub fn validate_archive_entry_path(raw: &str) -> Result<Option<String>, String> {
    if raw.is_empty()
        || raw.len() > MAX_LONGNAME_BYTES
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.chars().any(is_unsafe_path_char)
    {
        return Err(format!(
            "unsafe archive entry path '{}'",
            sanitize_archive_label(raw)
        ));
    }
    let mut parts = Vec::new();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            return Err(format!(
                "empty path segment in archive entry '{}'",
                sanitize_archive_label(raw)
            ));
        }
        if seg == "." {
            if parts.is_empty() {
                continue;
            }
            return Err(format!(
                "interior '.' segment rejected in archive entry '{}'",
                sanitize_archive_label(raw)
            ));
        }
        if seg == ".."
            || seg.starts_with(' ')
            || seg.ends_with(' ')
            || seg.ends_with('.')
            || is_windows_reserved_name(seg)
        {
            return Err(format!(
                "unsafe segment '{}' in archive entry '{}'",
                sanitize_archive_label(seg),
                sanitize_archive_label(raw)
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if parts.len() > MAX_STAGED_DEPTH {
        return Err(format!(
            "archive entry '{}' exceeds MAX_STAGED_DEPTH ({MAX_STAGED_DEPTH})",
            sanitize_archive_label(raw)
        ));
    }
    Ok(Some(parts.join("/")))
}

#[derive(Default)]
struct ArchivePathRegistry {
    seen_entries: BTreeSet<String>,
    dir_paths: BTreeSet<String>,
    file_paths: BTreeSet<String>,
    entry_count: usize,
}

impl ArchivePathRegistry {
    fn register(&mut self, rel: &str, is_dir: bool) -> Result<(), String> {
        self.entry_count = self.entry_count.saturating_add(1);
        if self.entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(format!(
                "archive exceeds MAX_ARCHIVE_ENTRIES ({MAX_ARCHIVE_ENTRIES})"
            ));
        }
        let folded = rel.to_ascii_lowercase();
        if !self.seen_entries.insert(folded.clone()) {
            return Err(format!("duplicate or case-colliding archive entry '{rel}'"));
        }
        let mut prefix = String::new();
        let parts: Vec<&str> = folded.split('/').collect();
        for (idx, seg) in parts.iter().enumerate() {
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if idx + 1 < parts.len() {
                if self.file_paths.contains(&prefix) {
                    return Err(format!(
                        "archive entry '{rel}' conflicts with existing file ancestor '{prefix}'"
                    ));
                }
                self.dir_paths.insert(prefix.clone());
            }
        }
        if is_dir {
            if self.file_paths.contains(&folded) {
                return Err(format!(
                    "archive directory '{rel}' conflicts with existing file"
                ));
            }
            self.dir_paths.insert(folded);
        } else {
            if self.dir_paths.contains(&folded) {
                return Err(format!(
                    "archive file '{rel}' conflicts with existing directory"
                ));
            }
            self.file_paths.insert(folded);
        }
        Ok(())
    }
}

fn open_archive_regular_nofollow(archive: &Path) -> Result<(File, u64), String> {
    if archive.as_os_str().is_empty()
        || archive.to_string_lossy().chars().any(is_unsafe_path_char)
        || archive
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("unsafe archive path '{}'", archive.display()));
    }
    let meta = fs::symlink_metadata(archive)
        .map_err(|e| format!("cannot stat archive '{}': {e}", archive.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("archive must be a regular non-symlink file".to_owned());
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(format!(
            "archive '{}' exceeds MAX_ARCHIVE_BYTES ({MAX_ARCHIVE_BYTES} bytes)",
            archive.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(archive)
        .map_err(|e| format!("cannot open archive '{}': {e}", archive.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened archive '{}': {e}", archive.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err("archive must be a regular non-symlink file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err("archive file changed during open".to_owned());
        }
    }
    Ok((file, opened_meta.len()))
}

fn ensure_safe_dir_chain(root: &Path, rel_dir: &str) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for seg in rel_dir.split('/') {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "refusing to traverse non-directory or symlink '{}'",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt as _;
                    builder.mode(0o755);
                }
                builder.create(&cur).map_err(|err| {
                    format!("cannot create staged directory '{}': {err}", cur.display())
                })?;
            }
            Err(e) => {
                return Err(format!("cannot stat staged path '{}': {e}", cur.display()));
            }
        }
    }
    Ok(cur)
}

fn create_staged_file_exclusive(
    root: &Path,
    rel_path: &str,
    executable: bool,
) -> Result<File, String> {
    let parent_dir = match rel_path.rsplit_once('/') {
        Some((parent, _)) => ensure_safe_dir_chain(root, parent)?,
        None => root.to_path_buf(),
    };
    let file_name = rel_path
        .rsplit_once('/')
        .map(|(_, name)| name)
        .unwrap_or(rel_path);
    let target = parent_dir.join(file_name);
    if fs::symlink_metadata(&target).is_ok() {
        return Err(format!(
            "refusing to overwrite existing staged entry '{rel_path}'"
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mode = if executable { 0o755 } else { 0o644 };
        opts.mode(mode)
            .custom_flags(crate::audit::unix_o_nofollow());
    }
    #[cfg(not(unix))]
    let _ = executable;
    opts.open(&target)
        .map_err(|e| format!("cannot create staged file '{rel_path}': {e}"))
}

fn stream_exact_to_file<R: Read>(
    reader: &mut R,
    file: &mut File,
    expected_len: u64,
    label: &str,
) -> Result<(), String> {
    let mut buf = [0u8; COPY_CHUNK_BYTES];
    let mut remaining = expected_len;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| format!("read error extracting '{label}': {e}"))?;
        if n == 0 {
            return Err(format!("truncated archive entry '{label}'"));
        }
        file.write_all(&buf[..n])
            .map_err(|e| format!("write error extracting '{label}': {e}"))?;
        remaining = remaining.saturating_sub(n as u64);
    }
    Ok(())
}

fn discard_exact<R: Read>(reader: &mut R, mut count: u64) -> Result<(), String> {
    let mut buf = [0u8; 4096];
    while count > 0 {
        let want = (count as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| format!("read error skipping tar padding: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while skipping tar padding".to_owned());
        }
        count = count.saturating_sub(n as u64);
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(
    reader: &mut R,
    buf: &mut [u8; TAR_BLOCK_BYTES],
) -> Result<bool, String> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .map_err(|e| format!("read error decoding tar header: {e}"))?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err("truncated 512-byte tar header block".to_owned());
        }
        filled += n;
    }
    Ok(true)
}

fn parse_tar_octal(slot: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(slot).map_err(|_| "invalid UTF-8 in tar octal field".to_owned())?;
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Ok(0);
    }
    if !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(format!(
            "invalid tar octal field '{}'",
            sanitize_archive_label(trimmed)
        ));
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| {
        format!(
            "invalid tar octal field '{}'",
            sanitize_archive_label(trimmed)
        )
    })
}

fn parse_tar_size(slot: &[u8; 12]) -> Result<u64, String> {
    if (slot[0] & 0x80) != 0 {
        if (slot[0] & 0x40) != 0 {
            return Err("negative GNU base-256 tar size rejected".to_owned());
        }
        if slot[1..4].iter().any(|&b| b != 0) || (slot[0] & 0x3F) != 0 {
            return Err("GNU base-256 tar size overflows u64".to_owned());
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&slot[4..12]);
        return Ok(u64::from_be_bytes(bytes));
    }
    parse_tar_octal(slot)
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK_BYTES]) -> Result<(), String> {
    let expected = parse_tar_octal(&hdr[148..156])?;
    let mut sum = 0u64;
    for (idx, &byte) in hdr.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += u64::from(b' ');
        } else {
            sum += u64::from(byte);
        }
    }
    if sum != expected {
        return Err(format!(
            "tar header checksum mismatch (expected {expected:#o}, computed {sum:#o})"
        ));
    }
    Ok(())
}

fn decode_cstr_field(field: &[u8]) -> Result<&str, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| "tar header contains invalid UTF-8".to_owned())
}

fn resolve_tar_path(
    hdr: &[u8; TAR_BLOCK_BYTES],
    pax_path: Option<String>,
    longname: Option<String>,
) -> Result<String, String> {
    if let Some(p) = pax_path {
        return Ok(p);
    }
    if let Some(l) = longname {
        return Ok(l);
    }
    let name = decode_cstr_field(&hdr[0..100])?;
    let prefix = decode_cstr_field(&hdr[345..500])?;
    if prefix.is_empty() {
        Ok(name.to_owned())
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    size: Option<u64>,
}

fn parse_pax_payload(payload: &[u8], is_global: bool) -> Result<PaxOverrides, String> {
    let mut out = PaxOverrides::default();
    let mut pos = 0usize;
    while pos < payload.len() {
        let rest = &payload[pos..];
        let Some(space_rel) = rest.iter().position(|&b| b == b' ') else {
            return Err("malformed PAX record: missing length delimiter".to_owned());
        };
        let len_str = std::str::from_utf8(&rest[..space_rel])
            .map_err(|_| "invalid PAX record length".to_owned())?;
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid PAX record length".to_owned());
        }
        let rec_len = len_str
            .parse::<usize>()
            .map_err(|_| "invalid PAX record length".to_owned())?;
        let next_pos = pos
            .checked_add(rec_len)
            .ok_or_else(|| "PAX record length overflow".to_owned())?;
        if rec_len <= space_rel + 2 || next_pos > payload.len() {
            return Err("truncated or malformed PAX record".to_owned());
        }
        let body = &rest[space_rel + 1..rec_len];
        let Some(kv) = body.strip_suffix(b"\n") else {
            return Err("PAX record missing trailing newline".to_owned());
        };
        if let Some(path_bytes) = kv.strip_prefix(b"path=") {
            if is_global {
                return Err("PAX global header must not define path=".to_owned());
            }
            if out.path.is_some() {
                return Err("duplicate PAX path= record rejected".to_owned());
            }
            let path_val = std::str::from_utf8(path_bytes)
                .map_err(|_| "PAX path= is not valid UTF-8".to_owned())?;
            if path_val.is_empty() || path_val.len() > MAX_LONGNAME_BYTES {
                return Err("PAX path= is empty or exceeds limit".to_owned());
            }
            out.path = Some(path_val.to_owned());
        } else if let Some(size_bytes) = kv.strip_prefix(b"size=") {
            if is_global {
                return Err("PAX global header must not define size=".to_owned());
            }
            if out.size.is_some() {
                return Err("duplicate PAX size= record rejected".to_owned());
            }
            let size_val = std::str::from_utf8(size_bytes)
                .map_err(|_| "invalid PAX size= record".to_owned())?;
            if size_val.is_empty() || !size_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid PAX size= record".to_owned());
            }
            let parsed = size_val
                .parse::<u64>()
                .map_err(|_| "invalid PAX size= record".to_owned())?;
            out.size = Some(parsed);
        } else if !kv.contains(&b'=') {
            return Err("malformed PAX record: missing '=' separator".to_owned());
        }
        pos = next_pos;
    }
    Ok(out)
}

fn read_bounded_tar_payload<R: Read>(
    reader: &mut R,
    size: u64,
    cap: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if size > cap as u64 {
        return Err(format!(
            "{label} payload ({size} bytes) exceeds cap ({cap})"
        ));
    }
    let mut buf = vec![0u8; size as usize];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("truncated {label} payload: {e}"))?;
    let pad = (TAR_BLOCK_BYTES as u64 - (size % TAR_BLOCK_BYTES as u64)) % TAR_BLOCK_BYTES as u64;
    if pad > 0 {
        discard_exact(reader, pad)?;
    }
    Ok(buf)
}

fn extract_tar_gz(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    let (file, archive_len) = open_archive_regular_nofollow(archive)?;
    let decoder = GzDecoder::new(BufReader::new(file));
    extract_tar_stream(decoder, archive_len, dst_dir)
}

fn extract_tar_zst(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    let (file, archive_len) = open_archive_regular_nofollow(archive)?;
    let decoder = ruzstd::decoding::StreamingDecoder::new(BufReader::new(file))
        .map_err(|e| format!("invalid zstd tar archive: {e}"))?;
    extract_tar_stream(decoder, archive_len, dst_dir)
}

fn extract_tar_stream<R: Read>(decoder: R, archive_len: u64, dst_dir: &Path) -> Result<(), String> {
    validate_staging_dst_dir(dst_dir)?;
    let max_decompressed = archive_len
        .saturating_mul(MAX_ARCHIVE_DECOMPRESS_RATIO)
        .clamp(
            MIN_RATIO_BUDGET_BYTES,
            MAX_EXTRACTED_TOTAL_BYTES.saturating_add(TAR_HEADER_OVERHEAD_BYTES),
        );
    let mut reader = BoundedReader::new(decoder, max_decompressed);

    let mut registry = ArchivePathRegistry::default();
    let mut total_extracted = 0u64;
    let mut header_blocks = 0usize;
    let mut hdr = [0u8; TAR_BLOCK_BYTES];
    let mut pending_pax: Option<PaxOverrides> = None;
    let mut pending_longname: Option<String> = None;
    let mut saw_zero_block = false;

    while read_exact_or_eof(&mut reader, &mut hdr)? {
        if hdr.iter().all(|&b| b == 0) {
            if saw_zero_block {
                break;
            }
            saw_zero_block = true;
            continue;
        }
        if saw_zero_block {
            return Err("unexpected tar entry after zero end-of-archive block".to_owned());
        }
        header_blocks = header_blocks.saturating_add(1);
        if header_blocks > MAX_TAR_HEADER_BLOCKS {
            return Err(format!(
                "tar archive exceeds MAX_TAR_HEADER_BLOCKS ({MAX_TAR_HEADER_BLOCKS})"
            ));
        }
        verify_tar_checksum(&hdr)?;

        let mut size_slot = [0u8; 12];
        size_slot.copy_from_slice(&hdr[124..136]);
        let header_size = parse_tar_size(&size_slot)?;
        let mode = parse_tar_octal(&hdr[100..108])?;
        let typeflag = hdr[156];

        match typeflag {
            b'x' => {
                if pending_pax.is_some() {
                    return Err("consecutive PAX extended headers rejected".to_owned());
                }
                let payload = read_bounded_tar_payload(
                    &mut reader,
                    header_size,
                    MAX_PAX_PAYLOAD_BYTES,
                    "PAX",
                )?;
                pending_pax = Some(parse_pax_payload(&payload, false)?);
            }
            b'g' => {
                if pending_pax.is_some() || pending_longname.is_some() {
                    return Err(
                        "PAX global header must not interrupt pending extended header".to_owned(),
                    );
                }
                let payload = read_bounded_tar_payload(
                    &mut reader,
                    header_size,
                    MAX_PAX_PAYLOAD_BYTES,
                    "PAX global",
                )?;
                let _ = parse_pax_payload(&payload, true)?;
            }
            b'L' => {
                if pending_longname.is_some() {
                    return Err("consecutive GNU LongName headers rejected".to_owned());
                }
                let payload = read_bounded_tar_payload(
                    &mut reader,
                    header_size,
                    MAX_LONGNAME_BYTES,
                    "GNU LongName",
                )?;
                let trimmed = match payload.iter().position(|&b| b == 0) {
                    Some(idx) => &payload[..idx],
                    None => &payload[..],
                };
                let name = std::str::from_utf8(trimmed)
                    .map_err(|_| "GNU LongName is not valid UTF-8".to_owned())?;
                if name.is_empty() {
                    return Err("empty GNU LongName rejected".to_owned());
                }
                pending_longname = Some(name.to_owned());
            }
            b'5' => {
                let pax = pending_pax.take();
                let longname = pending_longname.take();
                let effective_size = pax.as_ref().and_then(|p| p.size).unwrap_or(header_size);
                if effective_size != 0 {
                    return Err("tar directory entry must have zero size".to_owned());
                }
                let raw_path = resolve_tar_path(&hdr, pax.and_then(|p| p.path), longname)?;
                if let Some(rel) = validate_archive_entry_path(&raw_path)? {
                    registry.register(&rel, true)?;
                    ensure_safe_dir_chain(dst_dir, &rel)?;
                }
            }
            b'0' | 0 => {
                let pax = pending_pax.take();
                let longname = pending_longname.take();
                let effective_size = pax.as_ref().and_then(|p| p.size).unwrap_or(header_size);
                let raw_path = resolve_tar_path(&hdr, pax.and_then(|p| p.path), longname)?;
                if raw_path.ends_with('/') {
                    return Err(format!("regular tar entry ends with '/': '{raw_path}'"));
                }
                let Some(rel) = validate_archive_entry_path(&raw_path)? else {
                    return Err(format!(
                        "regular tar entry resolves to empty path: '{raw_path}'"
                    ));
                };
                registry.register(&rel, false)?;
                total_extracted = total_extracted
                    .checked_add(effective_size)
                    .ok_or_else(|| "extracted size overflow".to_owned())?;
                if total_extracted > MAX_EXTRACTED_TOTAL_BYTES {
                    return Err(format!(
                        "archive exceeds MAX_EXTRACTED_TOTAL_BYTES ({MAX_EXTRACTED_TOTAL_BYTES} bytes)"
                    ));
                }
                let executable = (mode & 0o100) != 0;
                let mut out = create_staged_file_exclusive(dst_dir, &rel, executable)?;
                stream_exact_to_file(&mut reader, &mut out, effective_size, &rel)?;
                let pad = (TAR_BLOCK_BYTES as u64 - (effective_size % TAR_BLOCK_BYTES as u64))
                    % TAR_BLOCK_BYTES as u64;
                if pad > 0 {
                    discard_exact(&mut reader, pad)?;
                }
            }
            other => {
                return Err(format!(
                    "tar entry with forbidden typeflag 0x{other:02x} rejected"
                ));
            }
        }
    }

    if pending_pax.is_some() || pending_longname.is_some() {
        return Err("dangling PAX or GNU LongName header at end of archive".to_owned());
    }
    Ok(())
}

fn extract_zip(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    validate_staging_dst_dir(dst_dir)?;
    let (file, archive_len) = open_archive_regular_nofollow(archive)?;
    let mut zip_archive = ZipArchive::new(file).map_err(|e| format!("invalid zip archive: {e}"))?;
    if zip_archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "zip archive exceeds MAX_ARCHIVE_ENTRIES ({MAX_ARCHIVE_ENTRIES})"
        ));
    }
    let max_ratio_bytes = archive_len
        .saturating_mul(MAX_ARCHIVE_DECOMPRESS_RATIO)
        .clamp(MIN_RATIO_BUDGET_BYTES, MAX_EXTRACTED_TOTAL_BYTES);

    let mut registry = ArchivePathRegistry::default();
    let mut declared_total = 0u64;
    let mut plan: Vec<(Option<String>, bool, u64, bool)> = Vec::with_capacity(zip_archive.len());
    for idx in 0..zip_archive.len() {
        let entry = zip_archive
            .by_index_raw(idx)
            .map_err(|e| format!("cannot inspect zip entry #{idx}: {e}"))?;
        let raw_name = entry
            .name()
            .map_err(|e| format!("invalid UTF-8 zip entry name at #{idx}: {e}"))?
            .into_owned();
        if entry.encrypted() {
            return Err(format!("encrypted zip entry '{raw_name}' rejected"));
        }
        let unix_mode = entry.unix_mode();
        if entry.is_symlink() || unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000) {
            return Err(format!("symlink zip entry '{raw_name}' rejected"));
        }
        if let Some(m) = unix_mode {
            let ft = m & 0o170000;
            if ft != 0 && ft != 0o100000 && ft != 0o040000 {
                return Err(format!(
                    "special zip entry '{raw_name}' (mode {m:#o}) rejected"
                ));
            }
        }
        let is_dir = entry.is_dir();
        if !is_dir && raw_name.ends_with('/') {
            return Err(format!("regular zip entry ends with '/': '{raw_name}'"));
        }
        let normalized = validate_archive_entry_path(&raw_name)?;
        if let Some(ref rel) = normalized {
            registry.register(rel, is_dir)?;
        } else if !is_dir {
            return Err(format!(
                "regular zip entry resolves to empty path: '{raw_name}'"
            ));
        }
        let declared_size = entry.size();
        if !is_dir {
            declared_total = declared_total
                .checked_add(declared_size)
                .ok_or_else(|| "zip declared size overflow".to_owned())?;
            if declared_total > MAX_EXTRACTED_TOTAL_BYTES {
                return Err(format!(
                    "zip archive exceeds MAX_EXTRACTED_TOTAL_BYTES ({MAX_EXTRACTED_TOTAL_BYTES} bytes)"
                ));
            }
            if declared_total > max_ratio_bytes {
                return Err(format!(
                    "zip archive exceeds decompression ratio cap ({MAX_ARCHIVE_DECOMPRESS_RATIO}:1)"
                ));
            }
        }
        let executable = unix_mode.is_some_and(|m| (m & 0o100) != 0);
        plan.push((normalized, is_dir, declared_size, executable));
    }

    let mut actual_total = 0u64;
    for (idx, (normalized, is_dir, declared_size, executable)) in plan.into_iter().enumerate() {
        let Some(rel) = normalized else {
            continue;
        };
        if is_dir {
            ensure_safe_dir_chain(dst_dir, &rel)?;
            continue;
        }
        let entry = zip_archive
            .by_index(idx)
            .map_err(|e| format!("cannot read zip entry '{rel}': {e}"))?;
        let remaining_budget = max_ratio_bytes.saturating_sub(actual_total);
        if declared_size > remaining_budget {
            return Err(format!(
                "zip entry '{rel}' exceeds remaining extraction budget"
            ));
        }
        let mut bounded = BoundedReader::new(entry, declared_size);
        let mut out = create_staged_file_exclusive(dst_dir, &rel, executable)?;
        let written = io::copy(&mut bounded, &mut out)
            .map_err(|e| format!("extract zip entry '{rel}' failed: {e}"))?;
        if written != declared_size {
            return Err(format!(
                "zip entry '{rel}' actual size ({written}) differs from declared ({declared_size})"
            ));
        }
        actual_total = actual_total.saturating_add(written);
        if actual_total > MAX_EXTRACTED_TOTAL_BYTES {
            return Err(format!(
                "zip archive exceeds MAX_EXTRACTED_TOTAL_BYTES ({MAX_EXTRACTED_TOTAL_BYTES} bytes)"
            ));
        }
    }
    Ok(())
}

/// Dispatches safe pure-Rust archive extraction by file extension.
pub fn extract_archive(archive: &Path, dst_dir: &Path) -> Result<(), String> {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name.starts_with('-') || archive.to_string_lossy().starts_with('-') {
        return Err("archive path must not start with '-'".to_owned());
    }
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        extract_tar_gz(archive, dst_dir)
    } else if name.ends_with(".tar.zst") {
        extract_tar_zst(archive, dst_dir)
    } else if name.ends_with(".zip") {
        extract_zip(archive, dst_dir)
    } else {
        Err(format!(
            "unsupported archive format '{}'",
            sanitize_archive_label(&archive.to_string_lossy())
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    fn tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-archive-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir tmp: {e}"));
        dir
    }

    fn push_tar_entry(buf: &mut Vec<u8>, name: &str, mode: u32, typeflag: u8, payload: &[u8]) {
        let mut hdr = [0u8; TAR_BLOCK_BYTES];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(100);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(payload);
        let pad = (TAR_BLOCK_BYTES - (payload.len() % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES;
        buf.resize(buf.len() + pad, 0);
    }

    fn write_tar_gz(path: &Path, tar_bytes: &[u8]) {
        let mut raw = tar_bytes.to_vec();
        raw.resize(raw.len() + TAR_BLOCK_BYTES * 2, 0);
        let file = File::create(path).unwrap_or_else(|e| panic!("create tar.gz: {e}"));
        let mut enc = GzEncoder::new(file, Compression::default());
        enc.write_all(&raw)
            .unwrap_or_else(|e| panic!("write tar.gz: {e}"));
        enc.finish()
            .unwrap_or_else(|e| panic!("finish tar.gz: {e}"));
    }

    fn write_zip_entries(path: &Path, entries: &[(&str, CompressionMethod, u32, &[u8], bool)]) {
        let file = File::create(path).unwrap_or_else(|e| panic!("create zip: {e}"));
        let mut writer = zip::ZipWriter::new(file);
        for &(name, method, mode, data, is_dir) in entries {
            let opts = SimpleFileOptions::default()
                .compression_method(method)
                .unix_permissions(mode);
            if is_dir {
                writer
                    .add_directory(name, opts)
                    .unwrap_or_else(|e| panic!("add zip dir: {e}"));
            } else {
                writer
                    .start_file(name, opts)
                    .unwrap_or_else(|e| panic!("start zip file: {e}"));
                writer
                    .write_all(data)
                    .unwrap_or_else(|e| panic!("write zip data: {e}"));
            }
        }
        writer
            .finish()
            .unwrap_or_else(|e| panic!("finish zip: {e}"));
    }

    #[test]
    fn extract_tar_gz_preserves_sanitized_modes_and_pax_paths() {
        let root = tmp_dir("tar-valid");
        let archive = root.join("release.tar.gz");
        let dst = root.join("stage");
        fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

        let mut tar = Vec::new();
        push_tar_entry(&mut tar, "./", 0o755, b'5', b"");
        push_tar_entry(&mut tar, "./bin/", 0o755, b'5', b"");
        push_tar_entry(&mut tar, "./bin/srx", 0o4755, b'0', b"#!/bin/sh\necho ok\n");
        let pax_target = "libexec/sharbh/deep/asset.txt";
        let pax_body = format!(" path={pax_target}\n");
        let mut pax_len = pax_body.len() + 2;
        let pax_rec = loop {
            let cand = format!("{pax_len}{pax_body}");
            if cand.len() == pax_len {
                break cand;
            }
            pax_len = cand.len();
        };
        let mut pax_bytes = pax_rec.into_bytes();
        let xattr_body = b" LIBARCHIVE.xattr.com.apple.provenance=\xff\xfe\n";
        let xattr_len = xattr_body.len() + 2;
        pax_bytes.extend_from_slice(format!("{xattr_len}").as_bytes());
        pax_bytes.extend_from_slice(xattr_body);
        push_tar_entry(&mut tar, "PaxHeaders.0/x", 0o644, b'x', &pax_bytes);
        push_tar_entry(&mut tar, "truncated-name", 0o644, b'0', b"hello pax");
        write_tar_gz(&archive, &tar);

        extract_archive(&archive, &dst).unwrap_or_else(|e| panic!("extract tar.gz: {e}"));
        assert_eq!(
            fs::read_to_string(dst.join("libexec/sharbh/deep/asset.txt"))
                .unwrap_or_else(|e| panic!("read pax: {e}")),
            "hello pax"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let bin_mode = fs::metadata(dst.join("bin/srx"))
                .unwrap_or_else(|e| panic!("stat bin/srx: {e}"))
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(bin_mode, 0o755);
            let data_mode = fs::metadata(dst.join("libexec/sharbh/deep/asset.txt"))
                .unwrap_or_else(|e| panic!("stat asset: {e}"))
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(data_mode, 0o644);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_zip_supports_stored_and_deflate_with_mode_sanitization() {
        let root = tmp_dir("zip-valid");
        let archive = root.join("release.zip");
        let dst = root.join("stage");
        fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

        write_zip_entries(
            &archive,
            &[
                ("bin/", CompressionMethod::Stored, 0o40755, b"", true),
                (
                    "bin/srx",
                    CompressionMethod::Deflated,
                    0o104755,
                    b"binary-payload-deflated-binary-payload-deflated",
                    false,
                ),
                (
                    "README.txt",
                    CompressionMethod::Stored,
                    0o100644,
                    b"readme-body",
                    false,
                ),
            ],
        );
        extract_archive(&archive, &dst).unwrap_or_else(|e| panic!("extract zip: {e}"));
        assert_eq!(
            fs::read_to_string(dst.join("README.txt"))
                .unwrap_or_else(|e| panic!("read readme: {e}")),
            "readme-body"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let bin_mode = fs::metadata(dst.join("bin/srx"))
                .unwrap_or_else(|e| panic!("stat zip bin: {e}"))
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(bin_mode, 0o755);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reject_traversal_symlinks_hardlinks_collisions_depth_and_zst() {
        let root = tmp_dir("rejects");
        let dst = root.join("stage");
        fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

        for bad in [
            "../escape",
            "bin/../../escape",
            "/etc/passwd",
            "C:evil.exe",
            "a\\b",
            "bin/CON.txt",
            "dir/bad\u{202E}name",
        ] {
            assert!(
                validate_archive_entry_path(bad).is_err(),
                "expected reject for {bad}"
            );
        }

        let deep = (0..=MAX_STAGED_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(validate_archive_entry_path(&deep).is_err());

        for (tag, flag) in [("sym", b'2'), ("hlink", b'1')] {
            let p = root.join(format!("{tag}.tar.gz"));
            let mut tar = Vec::new();
            push_tar_entry(&mut tar, "bin/evil", 0o777, flag, b"");
            write_tar_gz(&p, &tar);
            assert!(
                extract_archive(&p, &dst).is_err(),
                "expected tar reject {tag}"
            );
        }

        let col_tar = root.join("collide.tar.gz");
        let mut tar = Vec::new();
        push_tar_entry(&mut tar, "bin/srx", 0o755, b'0', b"a");
        push_tar_entry(&mut tar, "bin/Srx", 0o755, b'0', b"b");
        write_tar_gz(&col_tar, &tar);
        assert!(extract_archive(&col_tar, &dst).is_err());

        let sym_zip = root.join("sym.zip");
        {
            let file = File::create(&sym_zip).unwrap_or_else(|e| panic!("create sym.zip: {e}"));
            let mut writer = zip::ZipWriter::new(file);
            writer
                .add_symlink("bin/link", "target", SimpleFileOptions::default())
                .unwrap_or_else(|e| panic!("add symlink: {e}"));
            writer
                .finish()
                .unwrap_or_else(|e| panic!("finish sym.zip: {e}"));
        }
        assert!(extract_archive(&sym_zip, &dst).is_err());

        let col_zip = root.join("collide.zip");
        write_zip_entries(
            &col_zip,
            &[
                ("bin/srx", CompressionMethod::Stored, 0o100755, b"a", false),
                ("bin/Srx", CompressionMethod::Stored, 0o100755, b"b", false),
            ],
        );
        assert!(extract_archive(&col_zip, &dst).is_err());

        let trav_zip = root.join("trav.zip");
        write_zip_entries(
            &trav_zip,
            &[("../evil", CompressionMethod::Stored, 0o100644, b"x", false)],
        );
        assert!(extract_archive(&trav_zip, &dst).is_err());

        let zst_bad = root.join("bad.tar.zst");
        fs::write(&zst_bad, b"fake-zst").unwrap_or_else(|e| panic!("write zst: {e}"));
        assert!(extract_archive(&zst_bad, &dst).is_err());

        let zst_sym = root.join("sym.tar.zst");
        let mut sym_tar = Vec::new();
        push_tar_entry(&mut sym_tar, "bin/evil", 0o777, b'2', b"");
        sym_tar.resize(sym_tar.len() + TAR_BLOCK_BYTES * 2, 0);
        fs::write(&zst_sym, encode_zstd_raw_frame(&sym_tar))
            .unwrap_or_else(|e| panic!("write sym zst: {e}"));
        assert!(extract_archive(&zst_sym, &dst).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    fn encode_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
        // Window_Descriptor 0x38 => windowLog 17 => 128 KiB window (RFC 8878).
        let mut out = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
        if payload.is_empty() {
            out.extend_from_slice(&[0x01, 0x00, 0x00]);
            return out;
        }
        let max_block = 128 * 1024;
        let chunks: Vec<&[u8]> = payload.chunks(max_block).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let last = u32::from(idx + 1 == chunks.len());
            let hdr = last | ((chunk.len() as u32) << 3);
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn extract_tar_zst_preserves_sanitized_modes_and_rejects_bombs() {
        let root = tmp_dir("zst-valid");
        let dst = root.join("stage");
        fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

        let mut tar = Vec::new();
        push_tar_entry(&mut tar, "./bin/", 0o755, b'5', b"");
        push_tar_entry(
            &mut tar,
            "./bin/srx",
            0o4755,
            b'0',
            b"#!/bin/sh\necho zst\n",
        );
        let pax_body = b" path=libexec/sharbh/data.txt\n";
        let pax_rec = [format!("{}", pax_body.len() + 2).as_bytes(), pax_body].concat();
        push_tar_entry(&mut tar, "PaxHeaders.0/x", 0o644, b'x', &pax_rec);
        push_tar_entry(&mut tar, "trunc", 0o644, b'0', b"zst pax");
        tar.resize(tar.len() + TAR_BLOCK_BYTES * 2, 0);

        let valid = root.join("release.tar.zst");
        fs::write(&valid, encode_zstd_raw_frame(&tar))
            .unwrap_or_else(|e| panic!("write valid zst: {e}"));
        extract_archive(&valid, &dst).unwrap_or_else(|e| panic!("extract tar.zst: {e}"));
        assert_eq!(
            fs::read_to_string(dst.join("libexec/sharbh/data.txt"))
                .unwrap_or_else(|e| panic!("read zst pax: {e}")),
            "zst pax"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dst.join("bin/srx"))
                .unwrap_or_else(|e| panic!("stat zst bin: {e}"))
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o755);
        }

        let bomb = root.join("bomb.tar.zst");
        let mut bomb_hdr = Vec::new();
        let bomb_size = 2 * 1024 * 1024usize;
        // Build a valid tar header claiming 2 MiB payload, followed by RLE-compressed 'A' bytes.
        let mut hdr = [0u8; TAR_BLOCK_BYTES];
        hdr[..7].copy_from_slice(b"bin/big");
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{bomb_size:011o}\0").as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        bomb_hdr.extend_from_slice(&hdr);
        let mut bomb_zst = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
        let hdr_blk = (bomb_hdr.len() as u32) << 3;
        bomb_zst.extend_from_slice(&hdr_blk.to_le_bytes()[..3]);
        bomb_zst.extend_from_slice(&bomb_hdr);
        let mut remaining = bomb_size + TAR_BLOCK_BYTES * 2;
        while remaining > 0 {
            let block = remaining.min(128 * 1024);
            remaining -= block;
            let last = u32::from(remaining == 0);
            let blk = last | (1 << 1) | ((block as u32) << 3);
            bomb_zst.extend_from_slice(&blk.to_le_bytes()[..3]);
            bomb_zst.push(b'A');
        }
        fs::write(&bomb, bomb_zst).unwrap_or_else(|e| panic!("write bomb zst: {e}"));
        let Err(bomb_err) = extract_archive(&bomb, &dst) else {
            panic!("rle bomb must be rejected");
        };
        assert!(
            bomb_err.contains("ratio or size limit")
                || bomb_err.contains("MAX_EXTRACTED_TOTAL_BYTES"),
            "unexpected bomb error: {bomb_err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reject_tar_gz_and_zip_decompression_bombs() {
        let root = tmp_dir("bomb");
        let dst = root.join("stage");
        fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

        let zeros = vec![0u8; 2 * 1024 * 1024];

        let bomb_tar = root.join("bomb.tar.gz");
        let mut tar = Vec::new();
        push_tar_entry(&mut tar, "bin/big", 0o644, b'0', &zeros);
        write_tar_gz(&bomb_tar, &tar);
        assert!(extract_archive(&bomb_tar, &dst).is_err());

        let bomb_zip = root.join("bomb.zip");
        write_zip_entries(
            &bomb_zip,
            &[(
                "bin/big",
                CompressionMethod::Deflated,
                0o100644,
                &zeros,
                false,
            )],
        );
        assert!(extract_archive(&bomb_zip, &dst).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_signed_octal_pax_header_flood_and_sanitizes_errors() {
        let err = validate_archive_entry_path("bad\x1b[31m\u{202E}/bin")
            .err()
            .unwrap_or_default();
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\u{202E}'));

        let fmt_err = extract_archive(Path::new("bad\x1b[31m\u{202E}.rar"), Path::new("."))
            .err()
            .unwrap_or_default();
        assert!(!fmt_err.contains('\x1b'));
        assert!(!fmt_err.contains('\u{202E}'));

        assert!(parse_tar_octal(b"+755\0").is_err());
        assert!(parse_pax_payload(b"+12 path=a\n", false).is_err());
        assert!(parse_pax_payload(b"11 size=+1\n", false).is_err());

        let root = tmp_dir("header-flood");
        let archive = root.join("flood.tar.gz");
        let dst = root.join("stage");
        fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir stage: {e}"));
        let mut tar = Vec::with_capacity((MAX_TAR_HEADER_BLOCKS + 2) * TAR_BLOCK_BYTES);
        for _ in 0..=MAX_TAR_HEADER_BLOCKS {
            push_tar_entry(&mut tar, ".", 0o755, b'5', b"");
        }
        write_tar_gz(&archive, &tar);
        assert!(extract_archive(&archive, &dst).is_err());

        #[cfg(unix)]
        {
            let real_dir = root.join("real");
            let link_dir = root.join("link");
            fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
            std::os::unix::fs::symlink(&real_dir, &link_dir)
                .unwrap_or_else(|e| panic!("symlink dst: {e}"));
            let ok_arc = root.join("ok.tar.gz");
            let mut ok_tar = Vec::new();
            push_tar_entry(&mut ok_tar, "bin/srx", 0o755, b'0', b"ok");
            write_tar_gz(&ok_arc, &ok_tar);
            assert!(extract_archive(&ok_arc, &link_dir).is_err());
        }

        let _ = fs::remove_dir_all(&root);
    }
}
