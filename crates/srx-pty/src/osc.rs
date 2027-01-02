//! Bounded `4,096`-byte OSC parser for the `mux` Layer 1 daemon.

use crate::{AgentState, ByteOffset, MAX_OSC_PAYLOAD_BYTES, Osc133Mark, OscEvent, SeqId};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use subtle::ConstantTimeEq;

/// Maximum byte length accepted for an `OSC 7577` resume identifier.
const MAX_OSC7577_RESUME_ID_BYTES: usize = 256;

fn contains_bidi_control(text: &str) -> bool {
    text.chars().any(crate::is_invisible_format)
}

fn sanitize_osc_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect()
}

/// Pure-Rust OSC parser enforcing `MAX_OSC_PAYLOAD_BYTES` (`4,096 B`) before UTF-8 decode.
pub struct BoundedOscParser {
    session_cookie: [u8; 16],
    hmac_key: [u8; 32],
    scrubber: LinearSecretMatcher,
    pub truncated_osc_count: u64,
    pub dropped_unauth_7577: u64,
    pub dropped_unauth_7501: u64,
}

impl BoundedOscParser {
    /// Creates a bounded parser bound to one session cookie and `OSC 7577` HMAC key.
    pub fn new(session_cookie: [u8; 16], hmac_key: [u8; 32]) -> Self {
        Self {
            session_cookie,
            hmac_key,
            scrubber: LinearSecretMatcher::new(),
            truncated_osc_count: 0,
            dropped_unauth_7577: 0,
            dropped_unauth_7501: 0,
        }
    }

    /// Parses one raw OSC payload (between `ESC ]` and `BEL`/`ST`).
    pub fn parse_osc(&mut self, raw: &[u8], seq_id: SeqId, offset: ByteOffset) -> Option<OscEvent> {
        if raw.len() > MAX_OSC_PAYLOAD_BYTES {
            self.truncated_osc_count = self.truncated_osc_count.saturating_add(1);
            return None;
        }
        let text = std::str::from_utf8(raw).ok()?;
        let (code, body) = text.split_once(';')?;
        match code {
            "133" | "633" => parse_osc133(body, seq_id, offset),
            "7501" => self.parse_osc7501(body, seq_id),
            "7577" => self.parse_osc7577(body, seq_id),
            "7" => parse_osc7(body, seq_id),
            "99" => Some(self.parse_osc99(body, seq_id)),
            _ => None,
        }
    }

    fn parse_osc7501(&mut self, body: &str, seq_id: SeqId) -> Option<OscEvent> {
        if self.session_cookie == [0u8; 16] {
            self.dropped_unauth_7501 = self.dropped_unauth_7501.saturating_add(1);
            return None;
        }
        let mut parts = body.splitn(3, ';');
        let cookie_hex = parts.next()?;
        let state_str = parts.next()?;
        let detail = parts.next().map(|d| {
            let cleaned = sanitize_osc_text(d);
            self.scrubber.redact(&truncate_utf8(&cleaned, 512)).0
        });

        let cookie_bytes = decode_hex_16(cookie_hex)?;
        if !bool::from(cookie_bytes.ct_eq(&self.session_cookie)) {
            self.dropped_unauth_7501 = self.dropped_unauth_7501.saturating_add(1);
            return None;
        }
        let state = match state_str {
            "idle" => AgentState::Idle,
            "running" => AgentState::Running,
            "waiting_approval" => AgentState::WaitingApproval,
            "waiting_input" => AgentState::WaitingInput,
            "blocked" => AgentState::Blocked,
            "completed" => AgentState::Completed,
            "failed" => AgentState::Failed,
            _ => return None,
        };
        Some(OscEvent::Status7501 {
            seq_id,
            state,
            detail,
        })
    }

    fn parse_osc7577(&mut self, body: &str, seq_id: SeqId) -> Option<OscEvent> {
        if self.hmac_key == [0u8; 32] {
            self.dropped_unauth_7577 = self.dropped_unauth_7577.saturating_add(1);
            return None;
        }
        let (resume_id, mac_hex) = body.split_once(';')?;
        if resume_id.is_empty()
            || resume_id.len() > MAX_OSC7577_RESUME_ID_BYTES
            || resume_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
        {
            self.dropped_unauth_7577 = self.dropped_unauth_7577.saturating_add(1);
            return None;
        }
        let provided = decode_hex_32(mac_hex)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.hmac_key).ok()?;
        mac.update(resume_id.as_bytes());
        let expected = mac.finalize().into_bytes();
        let verified = bool::from(expected.as_slice().ct_eq(&provided));
        if !verified {
            self.dropped_unauth_7577 = self.dropped_unauth_7577.saturating_add(1);
            return None;
        }
        Some(OscEvent::Resume7577 {
            seq_id,
            token_verified: true,
            resume_id: resume_id.to_owned(),
        })
    }

    fn parse_osc99(&self, body: &str, seq_id: SeqId) -> OscEvent {
        let (raw_title, raw_body) = body.split_once(':').unwrap_or(("Sharbh", body));
        let clean_title = sanitize_osc_text(raw_title);
        let clean_body_raw = sanitize_osc_text(raw_body);
        let (title, _) = self.scrubber.redact(&truncate_utf8(&clean_title, 128));
        let (clean_body, _) = self.scrubber.redact(&truncate_utf8(&clean_body_raw, 512));
        OscEvent::Notification99 {
            seq_id,
            title,
            body: clean_body,
        }
    }

    /// Extracts all OSC payloads from an arbitrary byte stream, counting overflows.
    ///
    /// An OSC ends at `BEL`, `ST`, `CAN`, `SUB`, or a bare `ESC`, as the `vte` engine does.
    /// A `CAN`, `SUB`, or bare `ESC` stays in the stream, so the scan continues at that byte.
    pub fn scan_stream(
        &mut self,
        input: &[u8],
        seq_id: SeqId,
        base_offset: ByteOffset,
    ) -> Vec<OscEvent> {
        let mut events = Vec::new();
        let mut i = 0;
        while i + 1 < input.len() {
            let is_osc_intro = (input[i] == 0x1B && input[i + 1] == b']')
                || (input[i] == 0xC2 && input[i + 1] == 0x9D);
            if is_osc_intro {
                let start = i + 2;
                let mut end = start;
                let mut next = input.len();
                let mut terminated = false;
                while end < input.len() {
                    if input[end] == 0x07 {
                        next = end + 1;
                        terminated = true;
                        break;
                    }
                    if end + 1 < input.len()
                        && ((input[end] == 0x1B && input[end + 1] == b'\\')
                            || (input[end] == 0xC2 && input[end + 1] == 0x9C))
                    {
                        next = end + 2;
                        terminated = true;
                        break;
                    }
                    if input[end] == 0x18 || input[end] == 0x1A || input[end] == 0x1B {
                        next = end;
                        terminated = true;
                        break;
                    }
                    end += 1;
                }
                if terminated {
                    let payload = &input[start..end];
                    if let Some(ev) =
                        self.parse_osc(payload, seq_id, ByteOffset(base_offset.0 + i as u64))
                    {
                        events.push(ev);
                    }
                } else if input.len().saturating_sub(start) > MAX_OSC_PAYLOAD_BYTES {
                    self.truncated_osc_count = self.truncated_osc_count.saturating_add(1);
                }
                i = next;
                continue;
            }
            i += 1;
        }
        events
    }
}

fn parse_osc133(body: &str, seq_id: SeqId, command_offset: ByteOffset) -> Option<OscEvent> {
    let mark = match body.as_bytes().first()? {
        b'A' => Osc133Mark::PromptStart,
        b'B' => Osc133Mark::CommandStart,
        b'C' => Osc133Mark::CommandExecuted,
        b'D' => {
            let exit_code = body
                .strip_prefix("D;")
                .and_then(|s| s.split(';').next())
                .and_then(|s| s.parse::<i32>().ok());
            Osc133Mark::CommandFinished { exit_code }
        }
        _ => return None,
    };
    Some(OscEvent::Prompt133 {
        seq_id,
        mark,
        command_offset,
    })
}

fn parse_osc7(body: &str, seq_id: SeqId) -> Option<OscEvent> {
    if body.is_empty()
        || body.len() > 1024
        || body.chars().any(char::is_control)
        || contains_bidi_control(body)
        || body.contains('\\')
    {
        return None;
    }
    let path_valid = if body
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("file://"))
    {
        let rest = &body[7..];
        if let Some(slash_idx) = rest.find('/') {
            let authority = &rest[..slash_idx];
            let path_part = &rest[slash_idx..];
            let path_only = path_part.split(['?', '#']).next().unwrap_or(path_part);
            let path_lower = path_only.to_ascii_lowercase();
            (authority.is_empty() || authority.eq_ignore_ascii_case("localhost"))
                && !path_only.split('/').any(|s| s == "..")
                && !path_lower.contains("%2e")
                && !path_lower.contains("%2f")
                && !path_lower.contains("%5c")
                && !path_lower.contains("%00")
                && !path_lower.contains("%0d")
                && !path_lower.contains("%0a")
        } else {
            false
        }
    } else {
        body.starts_with('/') && !body.split('/').any(|s| s == "..")
    };
    if !path_valid {
        return None;
    }
    Some(OscEvent::WorkingDir7 {
        seq_id,
        path: body.to_owned(),
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn decode_hex_16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let b = hex.as_bytes();
    for i in 0..16 {
        out[i] = (hex_nibble(b[i * 2])? << 4) | hex_nibble(b[i * 2 + 1])?;
    }
    Some(out)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let b = hex.as_bytes();
    for i in 0..32 {
        out[i] = (hex_nibble(b[i * 2])? << 4) | hex_nibble(b[i * 2 + 1])?;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod osc_hardening_tests {
    use super::*;

    #[test]
    fn osc7_blocks_encoded_slashes_and_crlf() {
        assert!(parse_osc7("file:///tmp/dir%0d%0a", SeqId(1)).is_none());
        assert!(parse_osc7("file:///tmp/clean", SeqId(1)).is_some());
    }
}
