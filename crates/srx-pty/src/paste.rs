//! Layer 0 drop/paste sanitization lifted into `srx-pty` (`design/apps.md` Wave 1B).
//!
//! Zero dependency on `srx-proto`, `srx-policy`, or `srx-kit`. Uses [`LinearFallbackRedactor`]
//! by default and accepts any host-supplied [`SecretRedactor`] (for example `srx-policy` in ADE mode).

use crate::hooks::{LinearFallbackRedactor, SecretRedactor, is_invisible_format};
use thiserror::Error;

/// Maximum accepted dropped or pasted file path length.
pub const MAX_DROPPED_PATH_BYTES: usize = 1_024;
/// Maximum dropped or pasted image byte size (`10 MiB`, `VER-SURF-59`).
pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Maximum dropped or pasted image width or height in pixels (`VER-SURF-59`).
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Byte threshold above which pasted plain text collapses into an attachment chip (`4 KiB`).
pub const LARGE_PASTE_CHIP_BYTES: usize = 4_096;

/// Sanitized plain-text clipboard result returned by [`DropPasteGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainTextSanitizeResult {
    pub text: String,
    pub collapsed_to_chip: bool,
    pub original_bytes: usize,
}

/// Sanitized drop or paste payload returned by [`DropPasteGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropPastePayload {
    Text(String),
    Path(String),
    Image {
        bytes: Vec<u8>,
        format: &'static str,
    },
}

/// Error returned by [`DropPasteGuard`] validation methods.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PasteGuardError {
    #[error("bracketed paste terminator rejected")]
    BracketedPasteTerminator,
    #[error("secret detected in pasted content")]
    SecretBlocked,
    #[error("empty clipboard payload")]
    EmptyPayload,
    #[error("{0}")]
    PathRejected(String),
    #[error("{0}")]
    ImageRejected(String),
}

/// Returns `true` if `input` embeds bracketed-paste framing (`ESC [ 200~` / `201~` or C1 `0x9B`).
pub fn has_bracketed_paste_terminator(input: &str) -> bool {
    input.contains("\x1b[201~")
        || input.contains("\x1b[200~")
        || input.contains("\u{009B}201~")
        || input.contains("\u{009B}200~")
}

/// Returns `true` when `input` contains raw CR or LF newlines.
pub fn has_unsafe_newline(input: &str) -> bool {
    input.contains('\n') || input.contains('\r')
}

/// Returns `true` for control or invisible Unicode characters rejected in dropped paths.
pub fn is_invisible_or_control(c: char) -> bool {
    c.is_control() || is_invisible_format(c)
}

/// Strips ANSI CSI/OSC sequences, 8-bit C1 CSI (`U+009B`), and non-whitespace C0/C1 controls.
///
/// Preserves `\n`, `\r`, `\t`, `<`, and `>`.
pub fn strip_ansi_c0_c1(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {
                    let _ = chars.next();
                }
            }
            continue;
        }
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if ch == '\u{009D}' {
            while let Some(c) = chars.next() {
                if c == '\x07' || c == '\u{009C}' {
                    break;
                }
                if c == '\x1b' && chars.peek().copied() == Some('\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(ch);
            continue;
        }
        let code = ch as u32;
        if code < 0x20 || code == 0x7F || (0x80..=0x9F).contains(&code) {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Strips Unicode bidirectional override and isolate controls while preserving emoji ZWJ sequences.
pub fn strip_bidi_controls(input: &str) -> String {
    input
        .chars()
        .filter(|&ch| ch == '\u{200D}' || !is_invisible_format(ch))
        .collect()
}

/// Strips HTML tags from clipboard `text/html` payloads before plain-text validation.
pub fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Removes JPEG EXIF/XMP `APP1` (`0xFFE1`) metadata segments.
pub fn strip_jpeg_exif(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8]) {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[0..2]);
    let mut i = 2;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let marker = bytes[i + 1];
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if i + 3 >= bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        let next = i.saturating_add(2).saturating_add(seg_len);
        if next > bytes.len() || seg_len < 2 {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if marker != 0xE1 {
            out.extend_from_slice(&bytes[i..next]);
        }
        i = next;
    }
    out
}

/// Checks whether a dropped path segment targets a sensitive secret or credential file.
pub fn is_sensitive_dropped_path(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| {
        let lower = seg.to_ascii_lowercase();
        lower == ".env"
            || lower.starts_with(".env.")
            || lower == ".ssh"
            || lower == ".git"
            || lower == ".aws"
            || lower == ".gnupg"
            || lower == ".npmrc"
            || lower == ".pypirc"
            || lower == ".netrc"
            || lower == "id_rsa"
            || lower == "id_ed25519"
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
    })
}

/// Enforces dotfile blocking, HTML/EXIF stripping, paste terminator blocking, and secret scanning.
#[derive(Debug, Default, Clone, Copy)]
pub struct DropPasteGuard;

impl DropPasteGuard {
    /// Creates a new drop/paste guard.
    pub const fn new() -> Self {
        Self
    }

    /// Returns `true` if unbracketed terminal paste contains raw `\r` or `\n` newlines.
    pub fn check_terminal_paste_newlines(&self, input: &str, bracketed_paste: bool) -> bool {
        !bracketed_paste && has_unsafe_newline(input)
    }

    /// Validates and sanitizes UTF-8 plain text using [`LinearFallbackRedactor`].
    pub fn sanitize_text(&self, input: &str) -> Result<DropPastePayload, PasteGuardError> {
        self.sanitize_text_with_redactor(input, &LinearFallbackRedactor)
    }

    /// Validates and sanitizes UTF-8 plain text with a host-supplied [`SecretRedactor`].
    pub fn sanitize_text_with_redactor(
        &self,
        input: &str,
        redactor: &dyn SecretRedactor,
    ) -> Result<DropPastePayload, PasteGuardError> {
        let res = self.sanitize_plain_text_with_redactor(input, redactor)?;
        Ok(DropPastePayload::Text(res.text))
    }

    /// Sanitizes plain-text clipboard input using [`LinearFallbackRedactor`].
    pub fn sanitize_plain_text(
        &self,
        input: &str,
    ) -> Result<PlainTextSanitizeResult, PasteGuardError> {
        self.sanitize_plain_text_with_redactor(input, &LinearFallbackRedactor)
    }

    /// Sanitizes plain-text clipboard input with a host-supplied [`SecretRedactor`].
    pub fn sanitize_plain_text_with_redactor(
        &self,
        input: &str,
        redactor: &dyn SecretRedactor,
    ) -> Result<PlainTextSanitizeResult, PasteGuardError> {
        if has_bracketed_paste_terminator(input) {
            return Err(PasteGuardError::BracketedPasteTerminator);
        }
        if redactor.redact_str(input).redacted_count > 0 {
            return Err(PasteGuardError::SecretBlocked);
        }
        let clean = strip_bidi_controls(&strip_ansi_c0_c1(input));
        Ok(PlainTextSanitizeResult {
            collapsed_to_chip: clean.len() > LARGE_PASTE_CHIP_BYTES,
            original_bytes: input.len(),
            text: clean,
        })
    }

    /// Sanitizes HTML clipboard input using [`LinearFallbackRedactor`].
    pub fn sanitize_html_clipboard(
        &self,
        html: &str,
    ) -> Result<PlainTextSanitizeResult, PasteGuardError> {
        self.sanitize_html_clipboard_with_redactor(html, &LinearFallbackRedactor)
    }

    /// Sanitizes HTML clipboard input with a host-supplied [`SecretRedactor`].
    pub fn sanitize_html_clipboard_with_redactor(
        &self,
        html: &str,
        redactor: &dyn SecretRedactor,
    ) -> Result<PlainTextSanitizeResult, PasteGuardError> {
        let stripped = strip_html_tags(html);
        self.sanitize_plain_text_with_redactor(&stripped, redactor)
    }

    /// Sanitizes mixed clipboard MIME payloads using [`LinearFallbackRedactor`].
    pub fn sanitize_clipboard_mime(
        &self,
        plain: Option<&str>,
        html: Option<&str>,
    ) -> Result<PlainTextSanitizeResult, PasteGuardError> {
        self.sanitize_clipboard_mime_with_redactor(plain, html, &LinearFallbackRedactor)
    }

    /// Sanitizes mixed clipboard MIME payloads with a host-supplied [`SecretRedactor`].
    pub fn sanitize_clipboard_mime_with_redactor(
        &self,
        plain: Option<&str>,
        html: Option<&str>,
        redactor: &dyn SecretRedactor,
    ) -> Result<PlainTextSanitizeResult, PasteGuardError> {
        if let Some(p) = plain {
            return self.sanitize_plain_text_with_redactor(p, redactor);
        }
        if let Some(h) = html {
            return self.sanitize_html_clipboard_with_redactor(h, redactor);
        }
        Err(PasteGuardError::EmptyPayload)
    }

    /// Validates a dropped file path against dotfiles, traversal, and built-in sensitive names.
    pub fn validate_path(&self, path: &str) -> Result<DropPastePayload, PasteGuardError> {
        self.validate_path_with_extra_filter(path, is_sensitive_dropped_path)
    }

    /// Validates a dropped file path with an additional host-supplied sensitivity predicate.
    pub fn validate_path_with_extra_filter<F>(
        &self,
        path: &str,
        is_sensitive: F,
    ) -> Result<DropPastePayload, PasteGuardError>
    where
        F: Fn(&str) -> bool,
    {
        if path.is_empty()
            || path.len() > MAX_DROPPED_PATH_BYTES
            || path.chars().any(is_invisible_or_control)
        {
            return Err(PasteGuardError::PathRejected(
                "dropped path empty, oversized, or contains control/BiDi characters".to_owned(),
            ));
        }
        for name in path.split(['/', '\\']) {
            if name == ".." || (name.starts_with('.') && name != ".") {
                return Err(PasteGuardError::PathRejected(format!(
                    "dotfile or traversal drop blocked: {name}"
                )));
            }
        }
        if is_sensitive(path) {
            return Err(PasteGuardError::PathRejected(format!(
                "sensitive path drop blocked: {path}"
            )));
        }
        Ok(DropPastePayload::Path(path.to_owned()))
    }

    /// Validates image dimensions (`<= 4096^2`), size (`<= 10 MiB`), and strips JPEG EXIF APP1.
    pub fn sanitize_image(
        &self,
        bytes: &[u8],
        width: u32,
        height: u32,
    ) -> Result<DropPastePayload, PasteGuardError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(PasteGuardError::ImageRejected(format!(
                "image exceeds 10 MiB cap: {} B",
                bytes.len()
            )));
        }
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(PasteGuardError::ImageRejected(format!(
                "image dimensions out of cap: {width}x{height}"
            )));
        }
        if bytes.starts_with(&[0xFF, 0xD8]) {
            return Ok(DropPastePayload::Image {
                bytes: strip_jpeg_exif(bytes),
                format: "jpeg",
            });
        }
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
                return Err(PasteGuardError::ImageRejected(
                    "truncated PNG IHDR header".to_owned(),
                ));
            }
            let ihdr_w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let ihdr_h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if ihdr_w == 0 || ihdr_h == 0 || ihdr_w > MAX_IMAGE_DIM || ihdr_h > MAX_IMAGE_DIM {
                return Err(PasteGuardError::ImageRejected(format!(
                    "PNG IHDR dimensions out of cap: {ihdr_w}x{ihdr_h}"
                )));
            }
            return Ok(DropPastePayload::Image {
                bytes: bytes.to_vec(),
                format: "png",
            });
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            return Ok(DropPastePayload::Image {
                bytes: bytes.to_vec(),
                format: "webp",
            });
        }
        Err(PasteGuardError::ImageRejected(
            "unsupported image signature".to_owned(),
        ))
    }
}

/// Validates pasted clipboard text with [`DropPasteGuard`] and applies optional DEC `?2004` framing.
pub fn format_pty_paste(raw: &str, bracketed_paste: bool) -> Result<String, String> {
    format_pty_paste_with_redactor(raw, bracketed_paste, &LinearFallbackRedactor)
}

/// Validates pasted clipboard text using a host-supplied [`SecretRedactor`].
pub fn format_pty_paste_with_redactor(
    raw: &str,
    bracketed_paste: bool,
    redactor: &dyn SecretRedactor,
) -> Result<String, String> {
    let guard = DropPasteGuard::new();
    let payload = guard
        .sanitize_text_with_redactor(raw, redactor)
        .map_err(|e| e.to_string())?;
    let DropPastePayload::Text(clean) = payload else {
        return Err("unsupported paste payload".to_owned());
    };
    if bracketed_paste {
        Ok(format!("\x1b[200~{clean}\x1b[201~"))
    } else {
        Ok(clean)
    }
}
