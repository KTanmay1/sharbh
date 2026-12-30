//! Desktop security guards: deep links, drop/paste, OSC 8 links, preview URLs, and safe previews.

use crate::workspace::is_sensitive_search_path;
use srx_kit::{SurfaceError, sanitize_mermaid_block};
use srx_policy::{
    LinearSecretMatcher, ScrubStatus, SecretMatcher, is_invisible_format, validate_relay_authority,
};
use srx_proto::EgressTier;

/// Maximum accepted `sharbh://v1/` deep link length (`INV-GUI-01`).
pub const MAX_DEEP_LINK_BYTES: usize = 2048;
/// Maximum accepted dropped or pasted file path length.
pub const MAX_DROPPED_PATH_BYTES: usize = 1_024;
/// Minimum inter-arrival spacing between accepted deep links in milliseconds (`INV-GUI-01`).
pub const DEEP_LINK_INTER_ARRIVAL_MS: u64 = 500;
/// Maximum exponential burst backoff between rejected deep links in milliseconds (`16 s`).
pub const DEEP_LINK_MAX_BACKOFF_MS: u64 = 16_000;
/// Minimum post-paint Safety Capsule dwell interval in milliseconds (`VER-SURF-27`).
pub const DEEP_LINK_MIN_DWELL_MS: u64 = 500;
/// Maximum decoded UTF-8 byte length for `srx://stage/*?q=` prefill payloads.
pub const MAX_STAGE_QUERY_BYTES: usize = 1024;
/// Maximum dropped or pasted image byte size (`10 MiB`, `VER-SURF-59`).
pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Maximum dropped or pasted image width or height in pixels (`VER-SURF-59`).
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Maximum Markdown preview byte size before auto-switching to raw text (`600 KiB`).
pub const MAX_MARKDOWN_PREVIEW_BYTES: usize = 600 * 1024;
/// Byte threshold above which pasted plain text collapses into an attachment chip (`4 KiB`).
pub const LARGE_PASTE_CHIP_BYTES: usize = 4_096;

/// Sanitized plain-text clipboard result returned by [`DropPasteGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainTextSanitizeResult {
    pub text: String,
    pub collapsed_to_chip: bool,
    pub original_bytes: usize,
}

/// Closed allowlist of `sharbh://v1/` and `srx://` deep-link verbs (`INV-GUI-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepLinkAction {
    OpenWorkspace {
        query: String,
    },
    OpenSession {
        query: String,
    },
    ReviewDiff {
        query: String,
    },
    ShowPlan {
        query: String,
    },
    StagePalette {
        query: String,
    },
    StagePrompt {
        query: String,
    },
    JoinThread {
        thread_id: String,
        relay_url: String,
        requires_confirmation: bool,
    },
}

impl DeepLinkAction {
    /// Returns the canonical [`srx_proto::LinkActionMode`] for this action.
    pub const fn mode(&self) -> srx_proto::LinkActionMode {
        match self {
            Self::OpenWorkspace { .. }
            | Self::OpenSession { .. }
            | Self::ReviewDiff { .. }
            | Self::ShowPlan { .. } => srx_proto::LinkActionMode::Open,
            Self::StagePalette { .. } | Self::StagePrompt { .. } => {
                srx_proto::LinkActionMode::Stage
            }
            Self::JoinThread { .. } => srx_proto::LinkActionMode::Confirm,
        }
    }
}

fn percent_decode_strict(raw: &str) -> Result<String, SurfaceError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: "malformed percent escape in deep link".to_owned(),
                });
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or_else(|| {
                SurfaceError::PreviewHostBlocked {
                    url: "invalid percent escape in deep link".to_owned(),
                }
            })?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or_else(|| {
                SurfaceError::PreviewHostBlocked {
                    url: "invalid percent escape in deep link".to_owned(),
                }
            })?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| SurfaceError::PreviewHostBlocked {
        url: "invalid UTF-8 in deep link query".to_owned(),
    })?;
    if decoded
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return Err(SurfaceError::PreviewHostBlocked {
            url: "decoded deep link contains control or BiDi characters".to_owned(),
        });
    }
    Ok(decoded)
}

fn parse_thread_deep_link(rest: &str, egress: EgressTier) -> Result<DeepLinkAction, SurfaceError> {
    if egress == EgressTier::AirgapLocal {
        return Err(SurfaceError::PreviewHostBlocked {
            url: "thread join blocked under AirgapLocal".to_owned(),
        });
    }
    let Some((thread_id, query)) = rest.split_once('?') else {
        return Err(SurfaceError::PreviewHostBlocked {
            url: "missing relay query parameter in srx://thread/ link".to_owned(),
        });
    };
    if thread_id.is_empty()
        || thread_id.len() > 64
        || !thread_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SurfaceError::PreviewHostBlocked {
            url: "invalid thread_id in srx://thread/ link".to_owned(),
        });
    }
    let mut relay_raw: Option<&str> = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "malformed query parameter in srx://thread/ link".to_owned(),
            });
        };
        if k != "relay" || v.is_empty() || relay_raw.is_some() {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "srx://thread/ requires exactly one relay= parameter".to_owned(),
            });
        }
        relay_raw = Some(v);
    }
    let Some(relay_encoded) = relay_raw else {
        return Err(SurfaceError::PreviewHostBlocked {
            url: "missing relay= parameter in srx://thread/ link".to_owned(),
        });
    };
    let decoded_relay = percent_decode_strict(relay_encoded)?;
    let validated = validate_relay_authority(&decoded_relay)
        .map_err(|e| SurfaceError::PreviewHostBlocked { url: e.to_string() })?;
    Ok(DeepLinkAction::JoinThread {
        thread_id: thread_id.to_owned(),
        relay_url: validated.canonical_url,
        requires_confirmation: true,
    })
}

/// Password-manager vault domains automatically blocked from browser navigation.
///
/// Mirrors `srx_webview::vault::DEFAULT_VAULT_BLOCKED_DOMAINS` verbatim.
pub const DEFAULT_VAULT_BLOCKED_DOMAINS: &[&str] = &[
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "passwords.google.com",
    "icloud.com",
    "proton.me",
];

/// Validates `sharbh://v1/` and `srx://` deep links with length cap, verb allowlist, and burst backoff.
#[derive(Debug, Default)]
pub struct DeepLinkGuard {
    last_accepted_ms: Option<u64>,
    next_allowed_ms: Option<u64>,
    rejection_strikes: u32,
}

impl DeepLinkGuard {
    /// Creates a fresh deep-link guard.
    pub fn new() -> Self {
        Self::default()
    }

    fn record_rejection(&mut self, now_ms: u64) {
        let exp = self.rejection_strikes.min(5);
        let wait = DEEP_LINK_INTER_ARRIVAL_MS
            .saturating_mul(1u64 << exp)
            .min(DEEP_LINK_MAX_BACKOFF_MS);
        self.rejection_strikes = self.rejection_strikes.saturating_add(1);
        self.next_allowed_ms = Some(now_ms.saturating_add(wait));
    }

    /// Parses and validates a deep link at `now_ms` (fail-closed `AirgapLocal` for `srx://thread/`).
    pub fn validate(&mut self, raw: &str, now_ms: u64) -> Result<DeepLinkAction, SurfaceError> {
        self.validate_with_egress(raw, now_ms, EgressTier::AirgapLocal)
    }

    /// Parses and validates a deep link at `now_ms` under the given [`EgressTier`].
    pub fn validate_with_egress(
        &mut self,
        raw: &str,
        now_ms: u64,
        egress: EgressTier,
    ) -> Result<DeepLinkAction, SurfaceError> {
        if let Some(next) = self.next_allowed_ms
            && now_ms < next
        {
            self.record_rejection(now_ms);
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link blocked by burst backoff".to_owned(),
            });
        }
        if let Some(prev) = self.last_accepted_ms
            && now_ms.saturating_sub(prev) < DEEP_LINK_INTER_ARRIVAL_MS
        {
            self.record_rejection(now_ms);
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link inter-arrival interval below 500 ms".to_owned(),
            });
        }
        let result = Self::parse_inner(raw, egress);
        match result {
            Ok(action) => {
                self.last_accepted_ms = Some(now_ms);
                self.next_allowed_ms = None;
                self.rejection_strikes = 0;
                Ok(action)
            }
            Err(err) => {
                self.record_rejection(now_ms);
                Err(err)
            }
        }
    }

    fn parse_inner(raw: &str, egress: EgressTier) -> Result<DeepLinkAction, SurfaceError> {
        if raw.len() > MAX_DEEP_LINK_BYTES {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link exceeds 2048 B cap".to_owned(),
            });
        }
        if raw
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "deep link contains control or BiDi characters".to_owned(),
            });
        }
        if raw
            .to_ascii_lowercase()
            .starts_with(srx_kit::SRX_REF_SCHEME)
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: "srx-ref:// is restricted to internal in-app jumps".to_owned(),
            });
        }
        if let Some(rest) = raw.strip_prefix("srx://thread/") {
            parse_thread_deep_link(rest, egress)
        } else if let Some(rest) = raw.strip_prefix("srx://stage/") {
            let Some((kind, query)) = rest.split_once('?') else {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: "srx://stage/ requires ?q= parameter".to_owned(),
                });
            };
            let mut raw_q: Option<&str> = None;
            for pair in query.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    return Err(SurfaceError::PreviewHostBlocked {
                        url: "malformed query parameter in srx://stage/ link".to_owned(),
                    });
                };
                if k == "q" {
                    if raw_q.is_some() {
                        return Err(SurfaceError::PreviewHostBlocked {
                            url: "duplicate q= parameter in srx://stage/ link".to_owned(),
                        });
                    }
                    raw_q = Some(v);
                }
            }
            let Some(q_enc) = raw_q else {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: "missing q= parameter in srx://stage/ link".to_owned(),
                });
            };
            let decoded = percent_decode_strict(q_enc)?;
            if decoded.len() > MAX_STAGE_QUERY_BYTES {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: "srx://stage/ query exceeds 1024 B cap".to_owned(),
                });
            }
            match kind {
                "palette" => Ok(DeepLinkAction::StagePalette { query: decoded }),
                "prompt" => Ok(DeepLinkAction::StagePrompt { query: decoded }),
                _ => Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                }),
            }
        } else if let Some(rest) = raw.strip_prefix("sharbh://v1/") {
            let (verb, query) = match rest.split_once('?') {
                Some((v, q)) => (v, q.to_owned()),
                None => (rest, String::new()),
            };
            match verb {
                "open-workspace" => Ok(DeepLinkAction::OpenWorkspace { query }),
                "open-session" => Ok(DeepLinkAction::OpenSession { query }),
                "review-diff" => Ok(DeepLinkAction::ReviewDiff { query }),
                "show-plan" => Ok(DeepLinkAction::ShowPlan { query }),
                _ => Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                }),
            }
        } else {
            Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            })
        }
    }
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

/// Enforces dotfile blocking, HTML/EXIF stripping, paste terminator blocking, and secret scanning.
#[derive(Debug, Default)]
pub struct DropPasteGuard;

impl DropPasteGuard {
    /// Creates a new drop/paste guard.
    pub const fn new() -> Self {
        Self
    }

    /// Validates and sanitizes dropped or pasted UTF-8 plain text (`INV-GUI-02`).
    ///
    /// Preserves angle brackets (`Vec<T>`, `a < b && c > d`, HTML comments in code) while
    /// rejecting bracketed-paste terminators, blocking secrets, and stripping ANSI/C0/C1/BiDi.
    pub fn sanitize_text(&self, input: &str) -> Result<DropPastePayload, SurfaceError> {
        let res = self.sanitize_plain_text(input)?;
        Ok(DropPastePayload::Text(res.text))
    }

    /// Sanitizes plain-text clipboard input, flagging pastes larger than [`LARGE_PASTE_CHIP_BYTES`].
    pub fn sanitize_plain_text(
        &self,
        input: &str,
    ) -> Result<PlainTextSanitizeResult, SurfaceError> {
        if has_bracketed_paste_terminator(input) {
            return Err(SurfaceError::Platform(
                "bracketed paste terminator rejected".to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(input.as_bytes()) {
            return Err(SurfaceError::SecretBlocked);
        }
        let clean = strip_bidi_controls(&strip_ansi_c0_c1(input));
        Ok(PlainTextSanitizeResult {
            collapsed_to_chip: clean.len() > LARGE_PASTE_CHIP_BYTES,
            original_bytes: input.len(),
            text: clean,
        })
    }

    /// Sanitizes HTML clipboard input by stripping HTML tags before plain-text checks.
    pub fn sanitize_html_clipboard(
        &self,
        html: &str,
    ) -> Result<PlainTextSanitizeResult, SurfaceError> {
        let stripped = strip_html_tags(html);
        self.sanitize_plain_text(&stripped)
    }

    /// Sanitizes mixed clipboard MIME payloads, always preferring `text/plain` over `text/html`.
    pub fn sanitize_clipboard_mime(
        &self,
        plain: Option<&str>,
        html: Option<&str>,
    ) -> Result<PlainTextSanitizeResult, SurfaceError> {
        if let Some(p) = plain {
            return self.sanitize_plain_text(p);
        }
        if let Some(h) = html {
            return self.sanitize_html_clipboard(h);
        }
        Err(SurfaceError::Platform("empty clipboard payload".to_owned()))
    }

    /// Re-scans text at submit time. Unredacted secret override is allowed only under `AirgapLocal`.
    pub fn validate_submit_text(
        &self,
        text: &str,
        egress: EgressTier,
        allow_secret_override: bool,
    ) -> Result<String, SurfaceError> {
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(text.as_bytes())
            && !(egress == EgressTier::AirgapLocal && allow_secret_override)
        {
            return Err(SurfaceError::SecretBlocked);
        }
        Ok(strip_bidi_controls(&strip_ansi_c0_c1(text)))
    }

    /// Validates a dropped file path and blocks sensitive dotfiles (`.env`, `.ssh`, `.git`) and traversal.
    pub fn validate_path(&self, path: &str) -> Result<DropPastePayload, SurfaceError> {
        if path.is_empty()
            || path.len() > MAX_DROPPED_PATH_BYTES
            || path.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(SurfaceError::Platform(
                "dropped path empty, oversized, or contains control/BiDi characters".to_owned(),
            ));
        }
        for name in path.split(['/', '\\']) {
            if name == ".." || (name.starts_with('.') && name != ".") {
                return Err(SurfaceError::Platform(format!(
                    "dotfile or traversal drop blocked: {name}"
                )));
            }
        }
        if is_sensitive_search_path(path) {
            return Err(SurfaceError::Platform(format!(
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
    ) -> Result<DropPastePayload, SurfaceError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(SurfaceError::Platform(format!(
                "image exceeds 10 MiB cap: {} B",
                bytes.len()
            )));
        }
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(SurfaceError::Platform(format!(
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
                return Err(SurfaceError::Platform(
                    "truncated PNG IHDR header".to_owned(),
                ));
            }
            let ihdr_w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let ihdr_h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if ihdr_w == 0 || ihdr_h == 0 || ihdr_w > MAX_IMAGE_DIM || ihdr_h > MAX_IMAGE_DIM {
                return Err(SurfaceError::Platform(format!(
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
        Err(SurfaceError::Platform(
            "unsupported image signature".to_owned(),
        ))
    }
}

/// Validates an embedded Outliner media asset, rejecting `.svg`/`.svgz` in `v0.1.0`
/// and enforcing `MAX_IMAGE_BYTES` (`10 MiB`) and `MAX_IMAGE_DIM` (`4096`).
pub fn validate_outliner_asset_bytes(
    rel_path: &str,
    bytes: &[u8],
    width: u32,
    height: u32,
) -> Result<DropPastePayload, SurfaceError> {
    let lower = rel_path.trim().to_ascii_lowercase();
    if lower.ends_with(".svg") || lower.ends_with(".svgz") {
        return Err(SurfaceError::Platform(
            "SVG embeds are disabled in v0.1.0 outliner".to_owned(),
        ));
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(64)]).to_ascii_lowercase();
    if head.trim_start().starts_with("<svg") || head.contains("<svg") {
        return Err(SurfaceError::Platform(
            "SVG embeds are disabled in v0.1.0 outliner".to_owned(),
        ));
    }
    DropPasteGuard.sanitize_image(bytes, width, height)
}

/// Classification of an approved OSC 8 hyperlink (`INV-SURF-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Osc8LinkKind {
    Https,
    Http,
    WorktreeFile,
    DeepLink,
}

/// Validated OSC 8 link result with Punycode and Bidi warning flag (`VER-SURF-58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc8LinkResult {
    pub kind: Osc8LinkKind,
    pub url: String,
    pub homograph_warning: bool,
}

/// Validates OSC 8 hyperlinks, blocking UNC/`smb://` and flagging Punycode/Bidi characters.
#[derive(Debug, Clone)]
pub struct Osc8LinkGuard {
    worktree_root: String,
}

impl Osc8LinkGuard {
    /// Creates a guard scoped to `worktree_root` for `file://` URLs.
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            worktree_root: worktree_root.into(),
        }
    }

    /// Validates an OSC 8 target URL (`INV-SURF-24`, `VER-SURF-58`).
    pub fn validate(&self, raw: &str) -> Result<Osc8LinkResult, SurfaceError> {
        if raw.len() > 4096
            || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
            || raw.chars().any(char::is_whitespace)
            || raw
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
            || has_encoded_control_or_invisible(raw)
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        }
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with(srx_kit::SRX_REF_SCHEME)
            || lower.starts_with("smb://")
            || lower.starts_with("file://\\\\")
            || lower.starts_with("file:////")
            || lower.starts_with("javascript:")
            || lower.starts_with("data:")
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        }
        let kind = if let Some(rest) = lower.strip_prefix("https://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::Https
        } else if let Some(rest) = lower.strip_prefix("http://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::Http
        } else if let Some(rest) = lower.strip_prefix("sharbh://v1/") {
            let verb = rest.split(['?', '#']).next().unwrap_or("");
            if !matches!(
                verb,
                "open-workspace" | "open-session" | "review-diff" | "show-plan"
            ) {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::DeepLink
        } else if let Some(path_part) = raw.strip_prefix("file://") {
            let path_lower = path_part.to_ascii_lowercase();
            if path_part.contains("..")
                || path_part.contains('\\')
                || path_lower.contains("%2e")
                || path_lower.contains("%2f")
                || path_lower.contains("%5c")
                || path_lower.contains("%00")
            {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            let root_trimmed = self.worktree_root.trim_end_matches('/');
            if root_trimmed.is_empty()
                || !(path_part == root_trimmed
                    || path_part
                        .strip_prefix(root_trimmed)
                        .is_some_and(|rest| rest.starts_with('/')))
            {
                return Err(SurfaceError::PreviewHostBlocked {
                    url: raw.to_owned(),
                });
            }
            Osc8LinkKind::WorktreeFile
        } else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: raw.to_owned(),
            });
        };

        let homograph_warning = lower.contains("xn--") || contains_bidi_control(raw);
        Ok(Osc8LinkResult {
            kind,
            url: raw.to_owned(),
            homograph_warning,
        })
    }
}

/// Validates worktree-isolated preview origins (`<branch>-<hash>.localhost`, `INV-GUI-07`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PreviewUrlGuard;

impl PreviewUrlGuard {
    /// Creates a new preview URL guard.
    pub const fn new() -> Self {
        Self
    }

    /// Accepts only `<branch>-<hash>.localhost` origins and blocks raw loopback/metadata hosts.
    pub fn validate(&self, url: &str) -> Result<String, SurfaceError> {
        if url.is_empty()
            || url.len() > MAX_DEEP_LINK_BYTES
            || url.contains('\\')
            || url
                .chars()
                .any(|c| srx_proto::is_invisible_or_control(c) || c.is_whitespace())
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let lower = url.to_ascii_lowercase();
        let after_scheme = if let Some(rest) = lower.strip_prefix("https://") {
            rest
        } else if let Some(rest) = lower.strip_prefix("http://") {
            rest
        } else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        };
        if has_url_path_traversal(after_scheme) {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let host = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
                {
                    return Err(SurfaceError::PreviewHostBlocked {
                        url: url.to_owned(),
                    });
                }
                h
            }
            None => authority,
        };
        if host.is_empty()
            || host == "127.0.0.1"
            || host == "0.0.0.0"
            || host == "localhost"
            || host == "169.254.169.254"
            || host.starts_with('[')
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let Some(sub) = host.strip_suffix(".localhost") else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        };
        let valid_label = !sub.is_empty()
            && sub.len() <= 63
            && !sub.starts_with('-')
            && !sub.ends_with('-')
            && sub.contains('-')
            && sub
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_label {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        Ok(url.to_owned())
    }

    /// Validates a general Browser URL under `srx-webview`'s SSRF and vault-domain rules.
    ///
    /// Allows worktree `<branch>-<hash>.localhost` previews (via [`Self::validate`]) and non-vault
    /// public `https://` URLs; blocks vault domains, raw IPs, private/metadata hosts, `file://`,
    /// `javascript:`, and cleartext external `http://`.
    pub fn validate_browser_url(
        &self,
        url: &str,
        extra_vault_blocked: &[String],
    ) -> Result<String, SurfaceError> {
        if url.is_empty()
            || url.len() > MAX_DEEP_LINK_BYTES
            || url.contains('\\')
            || url
                .chars()
                .any(|c| srx_proto::is_invisible_or_control(c) || c.is_whitespace())
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let lower = url.to_ascii_lowercase();
        let (is_https, after_scheme) = if let Some(rest) = lower.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = lower.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        };
        if has_url_path_traversal(after_scheme) {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let host = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
                {
                    return Err(SurfaceError::PreviewHostBlocked {
                        url: url.to_owned(),
                    });
                }
                h
            }
            None => authority,
        };
        let lower_host = host.trim_end_matches('.');
        if lower_host.is_empty() {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        if lower_host.ends_with(".localhost") {
            return self.validate(url);
        }
        let valid_dns_labels = lower_host.len() <= 253
            && lower_host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            });
        let last_label = lower_host.rsplit('.').next().unwrap_or("");
        let numeric_or_hex_tld = !last_label.is_empty()
            && (last_label.bytes().all(|b| b.is_ascii_digit())
                || last_label
                    .strip_prefix("0x")
                    .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())));
        let is_internal_host = matches!(
            lower_host,
            "localhost"
                | "metadata.google.internal"
                | "metadata.goog"
                | "metadata.azure.internal"
                | "instance-data"
                | "instance-data.ec2.internal"
        ) || [".local", ".internal", ".home.arpa", ".lan", ".intranet"]
            .iter()
            .any(|suffix| lower_host.ends_with(suffix));
        if !is_https
            || is_internal_host
            || numeric_or_hex_tld
            || !valid_dns_labels
            || lower_host.starts_with('[')
            || lower_host.parse::<std::net::IpAddr>().is_ok()
            || !lower_host.contains('.')
            || lower_host.starts_with('.')
            || !lower_host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        let matches_domain = |domain: &str| -> bool {
            let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty() {
                return false;
            }
            lower_host == d
                || lower_host
                    .strip_suffix(&d)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        };
        if DEFAULT_VAULT_BLOCKED_DOMAINS
            .iter()
            .copied()
            .any(matches_domain)
            || extra_vault_blocked
                .iter()
                .map(String::as_str)
                .any(matches_domain)
        {
            return Err(SurfaceError::PreviewHostBlocked {
                url: url.to_owned(),
            });
        }
        Ok(url.to_owned())
    }
}

/// Output produced by [`PreviewRenderer`] without `mupdf` or WebView runtimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewRenderOutput {
    Markdown {
        safe_text: String,
        mermaid_blocks: Vec<String>,
    },
    RawFallback {
        reason: String,
        bytes_len: usize,
    },
    ImageMeta {
        width: u32,
        height: u32,
        format: &'static str,
    },
    PdfHeader {
        version: String,
        bytes_len: usize,
    },
    Tabular {
        delimiter: srx_editor::TabularDelimiter,
        window: srx_editor::TabularWindow,
        file_truncated: bool,
    },
}

/// Safe pure-Rust preview renderer for Markdown, Mermaid, image headers, and PDF headers.
#[derive(Debug, Default, Clone, Copy)]
pub struct PreviewRenderer;

impl PreviewRenderer {
    /// Creates a new preview renderer.
    pub const fn new() -> Self {
        Self
    }

    /// Renders Markdown safely, switching to raw fallback above `600 KiB`.
    pub fn render_markdown(&self, markdown: &str) -> Result<PreviewRenderOutput, SurfaceError> {
        if markdown.len() > MAX_MARKDOWN_PREVIEW_BYTES {
            return Ok(PreviewRenderOutput::RawFallback {
                reason: "markdown exceeds 600 KiB preview cap".to_owned(),
                bytes_len: markdown.len(),
            });
        }
        let mut mermaid_blocks = Vec::new();
        let mut in_mermaid = false;
        let mut current = String::new();
        let mut text_out = String::new();

        for line in markdown.lines() {
            let trimmed = line.trim();
            if !in_mermaid && trimmed.to_ascii_lowercase().starts_with("```mermaid") {
                in_mermaid = true;
                current.clear();
                continue;
            }
            if in_mermaid && trimmed == "```" {
                in_mermaid = false;
                let cleaned = sanitize_mermaid_block(&current)?;
                mermaid_blocks.push(cleaned);
                continue;
            }
            if in_mermaid {
                current.push_str(line);
                current.push('\n');
            } else {
                text_out.push_str(&strip_html_tags(line));
                text_out.push('\n');
            }
        }
        if in_mermaid {
            let cleaned = sanitize_mermaid_block(&current)?;
            mermaid_blocks.push(cleaned);
        }
        Ok(PreviewRenderOutput::Markdown {
            safe_text: text_out,
            mermaid_blocks,
        })
    }

    /// Parses basic PNG header dimensions without decoding compressed pixel data.
    pub fn inspect_image_header(&self, bytes: &[u8]) -> Result<PreviewRenderOutput, SurfaceError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(SurfaceError::Platform(format!(
                "image exceeds 10 MiB cap: {} B",
                bytes.len()
            )));
        }
        if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            if &bytes[12..16] != b"IHDR" {
                return Err(SurfaceError::Platform("invalid PNG IHDR chunk".to_owned()));
            }
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
                return Err(SurfaceError::Platform(format!(
                    "PNG dimensions out of cap: {width}x{height}"
                )));
            }
            return Ok(PreviewRenderOutput::ImageMeta {
                width,
                height,
                format: "png",
            });
        }
        if bytes.starts_with(&[0xFF, 0xD8]) {
            return Ok(PreviewRenderOutput::ImageMeta {
                width: 0,
                height: 0,
                format: "jpeg",
            });
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            return Ok(PreviewRenderOutput::ImageMeta {
                width: 0,
                height: 0,
                format: "webp",
            });
        }
        Err(SurfaceError::Platform(
            "unrecognized image header".to_owned(),
        ))
    }

    /// Parses a `%PDF-1.x` or `%PDF-2.x` header in pure Rust without `mupdf`.
    pub fn inspect_pdf_header(&self, bytes: &[u8]) -> Result<PreviewRenderOutput, SurfaceError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(SurfaceError::Platform(format!(
                "PDF exceeds 10 MiB header cap: {} B",
                bytes.len()
            )));
        }
        if bytes.len() < 8 || !bytes.starts_with(b"%PDF-") {
            return Err(SurfaceError::Platform("invalid PDF header".to_owned()));
        }
        let ver_bytes = &bytes[5..8];
        let version = std::str::from_utf8(ver_bytes)
            .map_err(|_| SurfaceError::Platform("non-UTF8 PDF version".to_owned()))?
            .to_owned();
        if (!version.starts_with("1.") && !version.starts_with("2."))
            || !ver_bytes[2].is_ascii_digit()
        {
            return Err(SurfaceError::Platform(format!(
                "unsupported PDF version: {version}"
            )));
        }
        Ok(PreviewRenderOutput::PdfHeader {
            version,
            bytes_len: bytes.len(),
        })
    }
}

fn has_bracketed_paste_terminator(input: &str) -> bool {
    input.contains("\x1b[201~")
        || input.contains("\x1b[200~")
        || input.contains("\u{009B}201~")
        || input.contains("\u{009B}200~")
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
                    // CSI terminates on final byte in 0x40..=0x7E.
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    // OSC terminates on BEL (0x07) or ST (ESC \).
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
                    // Consume bare two-char escape sequences.
                    let _ = chars.next();
                }
            }
            continue;
        }
        if ch == '\u{009B}' {
            // 8-bit C1 CSI terminates on final byte in 0x40..=0x7E.
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if ch == '\u{009D}' {
            // 8-bit C1 OSC terminates on BEL or ST (U+009C or ESC \).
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

fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(srx_proto::unicode::is_bidi_override)
}

fn decode_percent_lossy_bytes(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn has_encoded_control_or_invisible(raw: &str) -> bool {
    if !raw.contains('%') {
        return false;
    }
    let decoded = decode_percent_lossy_bytes(raw);
    match std::str::from_utf8(&decoded) {
        Ok(s) => s.chars().any(|c| c.is_control() || is_invisible_format(c)),
        Err(_) => decoded
            .iter()
            .any(|&b| b < 0x20 || b == 0x7F || (0x80..=0x9F).contains(&b)),
    }
}

fn has_url_path_traversal(after_scheme: &str) -> bool {
    let before_qf = after_scheme.split(['?', '#']).next().unwrap_or("");
    let Some((_, path)) = before_qf.split_once('/') else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    if path.contains('\\') || lower.contains("%00") || lower.contains("%5c") {
        return true;
    }
    let decoded_bytes = decode_percent_lossy_bytes(&lower);
    let decoded = String::from_utf8_lossy(&decoded_bytes);
    decoded.split(['/', '\\']).any(|seg| seg == "..")
}

fn strip_html_tags(input: &str) -> String {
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

fn strip_jpeg_exif(bytes: &[u8]) -> Vec<u8> {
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
        // Start of Scan (0xDA) or End of Image (0xD9): copy remainder unchanged.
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
        // Drop APP1 (0xFFE1) which holds EXIF/XMP metadata.
        if marker != 0xE1 {
            out.extend_from_slice(&bytes[i..next]);
        }
        i = next;
    }
    out
}

#[cfg(test)]
mod browser_url_policy_tests {
    use super::*;

    #[test]
    fn browser_url_policy_allows_worktree_localhost_and_public_https_and_blocks_vault_and_ssrf() {
        let guard = PreviewUrlGuard::new();
        assert!(
            guard
                .validate_browser_url("https://main-abc123.localhost:3000/preview", &[])
                .is_ok()
        );
        assert!(
            guard
                .validate_browser_url("https://docs.rs/gpui/latest/gpui/", &[])
                .is_ok()
        );

        let blocked = [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>",
            "http://example.com/",
            "https://localhost/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/",
            "https://[::1]/",
            "https://metadata.google.internal/",
            "https://metadata.goog/",
            "https://metadata.azure.internal/",
            "https://instance-data.ec2.internal/",
            "https://0177.0.0.1/",
            "https://0x7f.0.0.1/",
            "https://0x7f.0x0.0x0.0x1/",
            "https://127.1/",
            "https://169.254.43518/",
            "https://printer.local/",
            "https://api.internal/",
            "https://router.home.arpa/",
            "https://nas.lan/",
            "https://wiki.intranet/",
            "https://-bad.example.com/",
            "https://bad-.example.com/",
            "https://example.com/\u{E0041}",
            "https://example.com/\u{200B}",
            "https://vault.1password.com/",
            "https://bitwarden.com/login",
            "https://user:pass@example.com/",
        ];
        for url in blocked {
            assert!(
                matches!(
                    guard.validate_browser_url(url, &[]),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "expected blocked URL: {url}"
            );
        }
        assert!(
            guard
                .validate_browser_url(
                    "https://corp-vault.example/",
                    &["corp-vault.example".to_owned()]
                )
                .is_err()
        );
    }

    #[test]
    fn sanitize_image_rejects_svg_and_oversized_assets() {
        assert!(
            validate_outliner_asset_bytes("assets/diagram.svg", b"<svg></svg>", 100, 100).is_err()
        );
        assert!(
            validate_outliner_asset_bytes("assets/diagram.svgz", b"\x1f\x8b", 100, 100).is_err()
        );
        assert!(
            validate_outliner_asset_bytes("assets/sneaky.png", b"<svg xmlns='x'/>", 10, 10)
                .is_err()
        );
        let mut png = Vec::from(&b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"[..]);
        png.extend_from_slice(&16u32.to_be_bytes());
        png.extend_from_slice(&16u32.to_be_bytes());
        assert!(validate_outliner_asset_bytes("assets/ok.png", &png, 16, 16).is_ok());
        assert!(
            validate_outliner_asset_bytes("assets/big.png", &png, MAX_IMAGE_DIM + 1, 16).is_err()
        );
        let huge = vec![0u8; MAX_IMAGE_BYTES + 1];
        assert!(validate_outliner_asset_bytes("assets/huge.png", &huge, 16, 16).is_err());
    }

    #[test]
    fn deep_link_and_osc8_guards_block_forged_srx_ref_uris() {
        let mut deep = DeepLinkGuard::new();
        let osc8 = Osc8LinkGuard::new("/tmp/repo");
        for forged in [
            "srx-ref://file/wt1/src/lib.rs",
            "SRX-REF://tool/review",
            "srx-ref://note/daily#b1",
        ] {
            assert!(
                matches!(
                    deep.validate_with_egress(forged, 1_000, EgressTier::InternetRelay),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "DeepLinkGuard must block `{forged}`"
            );
            assert!(
                matches!(
                    osc8.validate(forged),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "Osc8LinkGuard must block `{forged}`"
            );
        }
        for bad_osc8 in [
            "https://example.com/\u{202E}evil",
            "https://example.com/\u{009B}31m",
            "https://example.com/\u{3164}x",
            "https://example.com/\u{E0001}x",
        ] {
            assert!(
                matches!(
                    osc8.validate(bad_osc8),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "Osc8LinkGuard must block `{bad_osc8}`"
            );
        }
        assert!(matches!(
            deep.validate_with_egress(
                "sharbh://v1/open-workspace?\u{3164}x",
                2_000,
                EgressTier::InternetRelay,
            ),
            Err(SurfaceError::PreviewHostBlocked { .. })
        ));
    }

    #[test]
    fn drop_paste_preserves_angle_brackets_strips_ansi_bidi_and_enforces_submit_egress() {
        let guard = DropPasteGuard::new();

        // Plain text keeps generics, comparisons, and HTML comments verbatim.
        for sample in [
            "Result<Vec<T>, E>",
            "if a < b && c > d { ok }",
            "<!-- keep comment in plain text -->",
        ] {
            let res = guard
                .sanitize_plain_text(sample)
                .unwrap_or_else(|e| panic!("plain failed for {sample}: {e}"));
            assert_eq!(res.text, sample);
            assert!(!res.collapsed_to_chip);
        }

        // ANSI CSI, OSC, 8-bit C1 CSI, and BiDi overrides are stripped while \n/\t remain.
        let dirty = "hi\t\x1b[31mred\x1b[0m\n\x1b]8;;https://evil.example\x07link\x1b]8;;\x07\u{009B}1mB\u{202E}X\x00";
        let cleaned = guard
            .sanitize_plain_text(dirty)
            .unwrap_or_else(|e| panic!("clean failed: {e}"));
        assert_eq!(cleaned.text, "hi\tred\nlinkBX");

        // Mixed MIME always prefers text/plain over text/html.
        let mixed = guard
            .sanitize_clipboard_mime(Some("Vec<T>"), Some("<b>bold</b>"))
            .unwrap_or_else(|e| panic!("mixed failed: {e}"));
        assert_eq!(mixed.text, "Vec<T>");
        let html_only = guard
            .sanitize_clipboard_mime(None, Some("<b>bold</b> & <i>italic</i>"))
            .unwrap_or_else(|e| panic!("html failed: {e}"));
        assert_eq!(html_only.text, "bold & italic");
        assert!(guard.sanitize_clipboard_mime(None, None).is_err());

        // Large paste sets collapsed_to_chip.
        let big = "a".repeat(LARGE_PASTE_CHIP_BYTES + 1);
        let big_res = guard
            .sanitize_plain_text(&big)
            .unwrap_or_else(|e| panic!("big failed: {e}"));
        assert!(big_res.collapsed_to_chip);
        assert_eq!(big_res.original_bytes, LARGE_PASTE_CHIP_BYTES + 1);

        // Submit-time re-scan forbids unredacted secret override outside AirgapLocal.
        let secret = "AKIAIOSFODNN7EXAMPLE";
        assert_eq!(
            guard.validate_submit_text(secret, EgressTier::AirgapLocal, false),
            Err(SurfaceError::SecretBlocked)
        );
        assert_eq!(
            guard
                .validate_submit_text(secret, EgressTier::AirgapLocal, true)
                .ok()
                .as_deref(),
            Some(secret)
        );
        assert_eq!(
            guard.validate_submit_text(secret, EgressTier::InternetRelay, true),
            Err(SurfaceError::SecretBlocked)
        );
    }

    #[test]
    fn blocks_unicode_tags_osc8_userinfo_c1_and_preview_url_traversal() {
        let drop_guard = DropPasteGuard::new();
        assert!(drop_guard.validate_path("src/main\u{E0041}.rs").is_err());
        let cleaned = drop_guard
            .sanitize_plain_text("ok\u{E0041}\u{200B}👩\u{200D}💻")
            .unwrap_or_else(|e| panic!("sanitize_plain_text failed: {e}"));
        assert_eq!(cleaned.text, "ok👩\u{200D}💻");

        let osc8 = Osc8LinkGuard::new("/tmp/repo");
        for bad in [
            "https://user:pass@example.com/a",
            "http://admin@example.com",
            "https://example.com/\u{009B}31m",
            "https://example.com/%9b31m",
            "https://example.com/%c2%9b",
            "https://example.com/%c2%85",
            "https://example.com/%f3%a0%81%81",
        ] {
            assert!(
                matches!(
                    osc8.validate(bad),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "expected OSC 8 rejection for {bad:?}"
            );
        }
        assert!(osc8.validate("https://example.com/caf%C3%A9").is_ok());

        let preview = PreviewUrlGuard::new();
        assert!(
            preview
                .validate("http://main-abc.localhost:3000/preview")
                .is_ok()
        );
        assert!(
            preview
                .validate_browser_url("https://github.com/org/repo/compare/main...feat", &[])
                .is_ok()
        );
        for bad_preview in [
            "http://main-abc.localhost:3000/\u{E0041}",
            "http://main-abc.localhost:3000/../etc/passwd",
            "http://main-abc.localhost:3000/%2e%2e/secret",
            "http://main-abc.localhost:3000/a%2f..%2fb",
            "http://main-abc.localhost:3000/a%5cb",
            "http://main-abc.localhost:3000/a%00b",
        ] {
            assert!(
                matches!(
                    preview.validate(bad_preview),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "expected preview rejection for {bad_preview:?}"
            );
        }
        for bad_browser in [
            "https://example.com/a/../../b",
            "https://example.com/a%5cb",
            "https://example.com/a%00b",
            "https://example.com/%2e%2e/secret",
        ] {
            assert!(
                matches!(
                    preview.validate_browser_url(bad_browser, &[]),
                    Err(SurfaceError::PreviewHostBlocked { .. })
                ),
                "expected browser URL rejection for {bad_browser:?}"
            );
        }
    }

    #[test]
    fn adr0034_security_guards_reject_fillers_and_tag_chars() {
        assert!(contains_bidi_control("a\u{202E}b"));
        assert!(!contains_bidi_control("clean"));
        let guard = DropPasteGuard;
        assert!(guard.validate_path("docs/\u{3164}file.txt").is_err());
        assert!(guard.validate_path("docs/\u{E0001}file.txt").is_err());
    }
}
