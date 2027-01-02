//! Target-gated secret-matcher facade keeping `srx-kit` Layer 0 and `wasm32`-clean without `cedar-policy`.

#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
pub use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};

#[cfg(not(all(not(target_arch = "wasm32"), feature = "kit-ade")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrubStatus {
    Clean,
    SecretFound { rule: &'static str },
}

#[cfg(not(all(not(target_arch = "wasm32"), feature = "kit-ade")))]
pub trait SecretMatcher: Send + Sync {
    fn scan(&self, bytes: &[u8]) -> ScrubStatus;
    fn redact(&self, input: &str) -> (String, u32);
}

#[cfg(not(all(not(target_arch = "wasm32"), feature = "kit-ade")))]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinearSecretMatcher;

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
const WASM_SECRET_PREFIXES: &[&[u8]] = &[
    b"AKIA",
    b"ASIA",
    b"hf_",
    b"srx_gw_",
    b"srx_hub_",
    b"srx_zen_",
    b"srx_go_",
    b"ghp_",
    b"gho_",
    b"ghs_",
    b"ghu_",
    b"ghr_",
    b"github_pat_",
    b"sk-ant-",
    b"sk-proj-",
    b"sk-",
    b"xoxb-",
    b"xoxp-",
    b"xoxa-",
    b"xoxs-",
    b"xoxr-",
    b"AIzaSy",
    b"glpat-",
    b"pypi-AgEI",
    b"whsec_",
    b"sk_live_",
    b"rk_live_",
];

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
const WASM_CASE_INSENSITIVE_SECRET_PREFIXES: &[&[u8]] = &[
    b"srx-rk1-",
    b"srx-pqc-sk1:",
    b"srx-pqc-wrap1:",
    b"srx-secret:",
    b"-----begin ",
    b"bearer ",
    b"bearer\t",
];

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_has_left_boundary(bytes: &[u8], start: usize, matched: &[u8]) -> bool {
    if matched.eq_ignore_ascii_case(b"srx-rk1-")
        || matched.eq_ignore_ascii_case(b"srx-pqc-sk1:")
        || matched.eq_ignore_ascii_case(b"srx-pqc-wrap1:")
        || matched.eq_ignore_ascii_case(b"srx-secret:")
    {
        return true;
    }
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    if matched == b"hf_" {
        return !prev.is_ascii_alphanumeric() && prev != b'_';
    }
    match matched.first() {
        Some(first) if first.is_ascii_alphanumeric() => !prev.is_ascii_alphanumeric(),
        _ => true,
    }
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_find_pem_end(bytes: &[u8], start: usize) -> usize {
    const MARKER: &[u8] = b"-----END ";
    if let Some(rel) = bytes[start..]
        .windows(MARKER.len())
        .position(|w| w.eq_ignore_ascii_case(MARKER))
    {
        let after = start + rel + MARKER.len();
        if let Some(tail) = bytes[after..].windows(5).position(|w| w == b"-----") {
            return after + tail + 5;
        }
    }
    bytes.len()
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_find_next_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let slice = &bytes[start..];
    for offset in 0..slice.len() {
        let rest = &slice[offset..];
        for &prefix in WASM_SECRET_PREFIXES {
            if rest.starts_with(prefix) {
                return Some((start + offset, start + offset + prefix.len()));
            }
        }
        for &prefix in WASM_CASE_INSENSITIVE_SECRET_PREFIXES {
            if rest.len() >= prefix.len() && rest[..prefix.len()].eq_ignore_ascii_case(prefix) {
                return Some((start + offset, start + offset + prefix.len()));
            }
        }
    }
    None
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_scan_rule(bytes: &[u8]) -> Option<&'static str> {
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let Some((abs_start, abs_end)) = wasm_find_next_secret(bytes, cursor) else {
            break;
        };
        let matched = &bytes[abs_start..abs_end];
        if !wasm_has_left_boundary(bytes, abs_start, matched) {
            cursor = abs_start + 1;
            continue;
        }
        let rule = if matched.eq_ignore_ascii_case(b"srx-rk1-") {
            "srx-recovery-kit"
        } else if matched.eq_ignore_ascii_case(b"srx-pqc-sk1:")
            || matched.eq_ignore_ascii_case(b"srx-pqc-wrap1:")
        {
            "srx-pqc-key"
        } else if matched.eq_ignore_ascii_case(b"srx-secret:") {
            "srx-secret"
        } else if matched.eq_ignore_ascii_case(b"-----begin ") {
            "private-key"
        } else if matched.eq_ignore_ascii_case(b"bearer ")
            || matched.eq_ignore_ascii_case(b"bearer\t")
        {
            "bearer-token"
        } else {
            match matched {
                b"AKIA" | b"ASIA" => "aws-access-key",
                p if p.starts_with(b"gh") => "github-token",
                _ => "api-key",
            }
        };
        return Some(rule);
    }
    None
}

const MAX_SCRUB_PREALLOC_BYTES: usize = 16_384;

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_skip_inline_csi_bytes(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = if pos + 1 < bytes.len()
        && ((bytes[pos] == 0x1b && bytes[pos + 1] == b'[')
            || (bytes[pos] == 0xC2 && bytes[pos + 1] == 0x9B))
    {
        pos + 2
    } else {
        return None;
    };
    while i < bytes.len() && (0x30..=0x3F).contains(&bytes[i]) {
        i += 1;
    }
    while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
        i += 1;
    }
    Some(i)
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_skip_inline_csi_run(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    while let Some(next) = wasm_skip_inline_csi_bytes(bytes, i) {
        i = next;
    }
    (i > pos).then_some(i)
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_find_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() {
        if wasm_is_token_byte(bytes[end]) {
            end += 1;
            continue;
        }
        if let Some(after_csi) = wasm_skip_inline_csi_run(bytes, end)
            && after_csi < bytes.len()
            && wasm_is_token_byte(bytes[after_csi])
        {
            end = after_csi;
            continue;
        }
        break;
    }
    end.max(start)
}

#[cfg(any(not(all(not(target_arch = "wasm32"), feature = "kit-ade")), test))]
fn wasm_redact(input: &str) -> (String, u32) {
    const REDACTION_TOKEN: &str = "[REDACTED:SRX]";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(MAX_SCRUB_PREALLOC_BYTES));
    let mut count: u32 = 0;
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let Some((abs_start, abs_end)) = wasm_find_next_secret(bytes, cursor) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let matched = &bytes[abs_start..abs_end];
        if !wasm_has_left_boundary(bytes, abs_start, matched) {
            out.push_str(&input[cursor..abs_start + 1]);
            cursor = abs_start + 1;
            continue;
        }
        out.push_str(&input[cursor..abs_start]);
        out.push_str(REDACTION_TOKEN);
        count = count.saturating_add(1);

        if matched.eq_ignore_ascii_case(b"-----begin ") {
            cursor = wasm_find_pem_end(bytes, abs_end);
        } else if matched.eq_ignore_ascii_case(b"bearer ")
            || matched.eq_ignore_ascii_case(b"bearer\t")
        {
            let mut end = abs_end;
            while end < bytes.len() && matches!(bytes[end], b' ' | b'\t') {
                end += 1;
            }
            cursor = wasm_find_token_end(bytes, end).max(abs_end);
        } else {
            cursor = wasm_find_token_end(bytes, abs_end).max(abs_end);
        }
    }
    (out, count)
}

#[cfg(not(all(not(target_arch = "wasm32"), feature = "kit-ade")))]
impl LinearSecretMatcher {
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(not(all(not(target_arch = "wasm32"), feature = "kit-ade")))]
impl SecretMatcher for LinearSecretMatcher {
    fn scan(&self, bytes: &[u8]) -> ScrubStatus {
        match wasm_scan_rule(bytes) {
            Some(rule) => ScrubStatus::SecretFound { rule },
            None => ScrubStatus::Clean,
        }
    }

    fn redact(&self, input: &str) -> (String, u32) {
        wasm_redact(input)
    }
}

pub(crate) use crate::hooks::is_invisible_format as is_bidi_or_invisible_control;

pub(crate) const REDACTION_MARKER: &str = "[REDACTED:SRX]";

fn skip_csi_sequence_inner(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    preserve_bare_tail: bool,
) {
    let mut saw_param_or_inter = false;
    while let Some(&next) = chars.peek() {
        if preserve_bare_tail {
            if next.is_ascii_digit() || matches!(next, ';' | '?') {
                saw_param_or_inter = true;
                let _ = chars.next();
                continue;
            }
            if saw_param_or_inter && ('@'..='~').contains(&next) {
                let _ = chars.next();
            }
            return;
        }
        if ('0'..='?').contains(&next) || (' '..='/').contains(&next) {
            saw_param_or_inter = true;
            let _ = chars.next();
            continue;
        }
        if ('@'..='~').contains(&next) {
            let _ = chars.next();
        }
        let _ = saw_param_or_inter;
        return;
    }
}

fn skip_optional_osc_param_header(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let mut probe = chars.clone();
    let mut digits = 0usize;
    while let Some(&next) = probe.peek() {
        if next.is_ascii_digit() {
            digits += 1;
            let _ = probe.next();
        } else {
            break;
        }
    }
    if digits > 0 && probe.peek() == Some(&';') {
        let _ = probe.next();
        *chars = probe;
    }
}

fn skip_terminated_or_osc_header(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    is_osc: bool,
    unterminated_string_tail: &mut bool,
) {
    if *unterminated_string_tail {
        if is_osc {
            skip_optional_osc_param_header(chars);
        }
        return;
    }
    let mut probe = chars.clone();
    while let Some(next) = probe.next() {
        if next == '\x07' || next == '\u{009C}' {
            *chars = probe;
            return;
        }
        if next == '\x1b' && probe.peek() == Some(&'\\') {
            let _ = probe.next();
            *chars = probe;
            return;
        }
    }
    *unterminated_string_tail = true;
    if is_osc {
        skip_optional_osc_param_header(chars);
    }
}

/// Strips 7-bit/8-bit ANSI/C1 escape sequences, `\0`, bidi controls, invisible format chars,
/// and non-whitespace control characters before secret redaction runs.
pub(crate) fn strip_unsafe_before_redact_mode(input: &str, preserve_bare_tail: bool) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_SCRUB_PREALLOC_BYTES));
    let mut chars = input.chars().peekable();
    let mut unterminated_string_tail = false;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_sequence_inner(&mut chars, preserve_bare_tail);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_terminated_or_osc_header(&mut chars, true, &mut unterminated_string_tail);
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_terminated_or_osc_header(&mut chars, false, &mut unterminated_string_tail);
                }
                Some(next) if !preserve_bare_tail && (' '..='/').contains(&next) => {
                    let _ = chars.next();
                    for tail in chars.by_ref() {
                        if ('0'..='~').contains(&tail) {
                            break;
                        }
                    }
                }
                Some(next) if !preserve_bare_tail && ('0'..='~').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            skip_csi_sequence_inner(&mut chars, preserve_bare_tail);
            continue;
        }
        if ch == '\u{009D}' {
            skip_terminated_or_osc_header(&mut chars, true, &mut unterminated_string_tail);
            continue;
        }
        if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            skip_terminated_or_osc_header(&mut chars, false, &mut unterminated_string_tail);
            continue;
        }
        if ch == '\0'
            || is_bidi_or_invisible_control(ch)
            || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
        {
            continue;
        }
        if ch.is_control() && !ch.is_whitespace() {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Strips 7-bit/8-bit ANSI/C1 escape sequences, `\0`, bidi controls, invisible format chars,
/// and non-whitespace control characters before secret redaction runs.
#[cfg(any(feature = "kit-shell", test))]
pub(crate) fn strip_unsafe_before_redact(input: &str) -> String {
    strip_unsafe_before_redact_mode(input, false)
}

fn strip_around_redacted_markers(input: &str, preserve_bare_tail: bool) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_SCRUB_PREALLOC_BYTES));
    let mut first = true;
    for segment in input.split(REDACTION_MARKER) {
        if !first {
            out.push_str(REDACTION_MARKER);
        }
        first = false;
        out.push_str(&strip_unsafe_before_redact_mode(
            segment,
            preserve_bare_tail,
        ));
    }
    out
}

fn finalize_csi_safe<M: SecretMatcher>(matcher: &M, text: &str, preserve_newlines: bool) -> String {
    let strip = |s: &str| {
        if preserve_newlines {
            crate::hooks::strip_unsafe_ui_chars_preserve_newlines(s)
        } else {
            crate::hooks::strip_unsafe_ui_chars(s)
        }
    };
    let collapsed = strip(text);
    let (redacted, _) = matcher.redact(&collapsed);
    let cleaned = strip(&redacted);
    let (re_redacted, re_count) = matcher.redact(&cleaned);
    if re_count > 0 {
        strip(&re_redacted)
    } else {
        cleaned
    }
}

fn scrub_text_csi_safe_mode<M: SecretMatcher>(
    matcher: &M,
    bounded: &str,
    preserve_newlines: bool,
) -> String {
    let std_pre = finalize_csi_safe(
        matcher,
        &strip_unsafe_before_redact_mode(bounded, false),
        preserve_newlines,
    );
    let soft_pre = finalize_csi_safe(
        matcher,
        &strip_unsafe_before_redact_mode(bounded, true),
        preserve_newlines,
    );
    let (raw_redacted, _) = matcher.redact(bounded);
    let raw_std = finalize_csi_safe(
        matcher,
        &strip_around_redacted_markers(&raw_redacted, false),
        preserve_newlines,
    );
    let raw_soft = finalize_csi_safe(
        matcher,
        &strip_around_redacted_markers(&raw_redacted, true),
        preserve_newlines,
    );

    let mut best_count = std_pre.matches(REDACTION_MARKER).count();
    let mut best = std_pre;
    for candidate in [soft_pre, raw_std, raw_soft] {
        let count = candidate.matches(REDACTION_MARKER).count();
        if count > best_count {
            best_count = count;
            best = candidate;
        }
    }
    best
}

/// Evaluates standard/soft CSI stripping before and after raw redaction and selects the
/// candidate with the highest `[REDACTED:SRX]` count (tie-breaking toward `std_pre`).
#[cfg(feature = "kit-ade")]
pub(crate) fn scrub_ui_text_csi_safe<M: SecretMatcher>(matcher: &M, bounded: &str) -> String {
    scrub_text_csi_safe_mode(matcher, bounded, false)
}

/// Multiline variant of [`scrub_ui_text_csi_safe`] that preserves `\n` for Markdown fences and
/// multiline PEM private-key blocks.
pub(crate) fn scrub_multiline_text_csi_safe<M: SecretMatcher>(
    matcher: &M,
    bounded: &str,
) -> String {
    scrub_text_csi_safe_mode(matcher, bounded, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_matcher_redacts_case_insensitive_recovery_kits_and_pqc_keys() {
        let rk_cases = [
            "SRX-RK1-ABCD1234",
            "srx-rk1-abcd1234",
            "Srx-Rk1-AbCd",
            "fooSRX-RK1-abcd",
            "foosrx-rk1-abcd",
        ];
        for sample in rk_cases {
            assert_eq!(
                wasm_scan_rule(sample.as_bytes()),
                Some("srx-recovery-kit"),
                "expected recovery-kit detection for {sample}"
            );
            let (redacted, count) = wasm_redact(sample);
            assert_eq!(count, 1, "expected 1 redaction for {sample}");
            assert!(
                !redacted.to_ascii_lowercase().contains("srx-rk1-"),
                "leaked marker in {redacted}"
            );
            assert!(
                redacted.contains("[REDACTED:SRX]"),
                "missing redaction token in {redacted}"
            );
        }

        let pqc_cases = [
            "SRX-PQC-SK1:DEADBEEF",
            "srx-pqc-sk1:deadbeef",
            "SRX-PQC-WRAP1:CAFEBABE",
            "srx-pqc-wrap1:cafebabe",
        ];
        for sample in pqc_cases {
            assert_eq!(
                wasm_scan_rule(sample.as_bytes()),
                Some("srx-pqc-key"),
                "expected pqc detection for {sample}"
            );
            let (redacted, count) = wasm_redact(sample);
            assert_eq!(count, 1, "expected 1 redaction for {sample}");
            assert!(
                !redacted.to_ascii_lowercase().contains("srx-pqc-"),
                "leaked pqc marker in {redacted}"
            );
            assert_eq!(redacted, "[REDACTED:SRX]");
        }

        for sample in ["embeddedSRX-PQC-SK1:abc123", "prefixsrx-pqc-wrap1:xyz789"] {
            assert_eq!(
                wasm_scan_rule(sample.as_bytes()),
                Some("srx-pqc-key"),
                "expected embedded pqc detection for {sample}"
            );
            let (redacted, count) = wasm_redact(sample);
            assert_eq!(count, 1, "expected 1 redaction for {sample}");
            assert!(
                !redacted.to_ascii_lowercase().contains("srx-pqc-"),
                "leaked embedded pqc marker in {redacted}"
            );
            assert!(
                redacted.contains("[REDACTED:SRX]"),
                "missing redaction token in {redacted}"
            );
        }

        let clean = "normal workspace status text";
        assert_eq!(wasm_scan_rule(clean.as_bytes()), None);
        let (redacted, count) = wasm_redact(clean);
        assert_eq!(count, 0);
        assert_eq!(redacted, clean);

        let pem = "-----begin private key-----\nwasmbody\n-----end private key-----";
        assert_eq!(wasm_scan_rule(pem.as_bytes()), Some("private-key"));
        assert!(!wasm_redact(pem).0.contains("wasmbody"));
        let srx = "srx-secret:abc123";
        assert_eq!(wasm_scan_rule(srx.as_bytes()), Some("srx-secret"));
        assert_eq!(wasm_redact(srx), ("[REDACTED:SRX]".to_owned(), 1));
        let bearer = "BeArEr wasm_tok_123";
        assert_eq!(wasm_scan_rule(bearer.as_bytes()), Some("bearer-token"));
        assert_eq!(wasm_redact(bearer), ("[REDACTED:SRX]".to_owned(), 1));
    }

    #[test]
    fn strips_unicode_tags_hangul_fillers_and_ansi_before_redact() {
        let raw = "ghp_\x1b[31m\u{E0001}\u{3164}1234567890abcdefghij1234567890123456\x1b[0m";
        let clean = strip_unsafe_before_redact(raw);
        assert_eq!(clean, "ghp_1234567890abcdefghij1234567890123456");
        let (redacted, count) = LinearSecretMatcher::new().redact(&clean);
        assert_eq!(count, 1);
        assert!(!redacted.contains("ghp_1234567890"));
    }
}
