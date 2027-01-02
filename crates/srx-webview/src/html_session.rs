//! Html session pool with a two-session cap and `120 s` idle reap (`ADR-0057`).

use crate::TrustRank;
use crate::quick::{HtmlPage, load_html_page};
use crate::types::WebviewError;
use std::collections::BTreeMap;

/// Maximum concurrent Html sessions per host.
pub const MAX_HTML_SESSIONS: usize = 2;
/// Idle reap timeout for Html sessions (`120 s`).
pub const HTML_IDLE_REAP_NS: i64 = 120 * 1_000_000_000;

/// One live CSS-only Html session.
#[derive(Clone, Debug)]
pub struct HtmlSession {
    pub session_id: String,
    pub url: String,
    pub origin: String,
    pub page: HtmlPage,
    pub last_activity_ns: i64,
}

/// Result of opening one Html session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlOpenOutcome {
    pub session_id: String,
    pub url: String,
    pub origin: String,
    pub title: String,
    pub extract: String,
    pub width: u32,
    pub height: u32,
    pub trust_rank: TrustRank,
}

/// Pool that stores up to [`MAX_HTML_SESSIONS`] Html sessions.
#[derive(Debug, Default)]
pub struct HtmlSessionPool {
    sessions: BTreeMap<String, HtmlSession>,
}

fn validate_session_id(session_id: &str) -> Result<(), WebviewError> {
    if session_id.is_empty()
        || session_id.len() > 64
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(WebviewError::Ipc("invalid Html session id".to_owned()));
    }
    Ok(())
}

impl HtmlSessionPool {
    /// Creates an empty Html session pool.
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
        }
    }

    /// Reaps any session idle for at least [`HTML_IDLE_REAP_NS`].
    pub fn reap_idle(&mut self, now_ns: i64) {
        self.sessions
            .retain(|_, slot| now_ns.saturating_sub(slot.last_activity_ns) < HTML_IDLE_REAP_NS);
    }

    /// Opens or replaces one Html session from already-fetched HTML bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn open_session(
        &mut self,
        session_id: &str,
        url: &str,
        origin: &str,
        html: &[u8],
        width: u32,
        height: u32,
        now_ns: i64,
    ) -> Result<HtmlOpenOutcome, WebviewError> {
        self.reap_idle(now_ns);
        validate_session_id(session_id)?;
        if !self.sessions.contains_key(session_id) && self.sessions.len() >= MAX_HTML_SESSIONS {
            return Err(WebviewError::HtmlRejected(format!(
                "Html session cap ({MAX_HTML_SESSIONS}) reached"
            )));
        }
        let page = load_html_page(html, width, height, 1)?;
        let outcome = HtmlOpenOutcome {
            session_id: session_id.to_owned(),
            url: url.to_owned(),
            origin: origin.to_owned(),
            title: page.title.clone(),
            extract: page.extract.clone(),
            width,
            height,
            trust_rank: page.trust_rank,
        };
        self.sessions.insert(
            session_id.to_owned(),
            HtmlSession {
                session_id: session_id.to_owned(),
                url: url.to_owned(),
                origin: origin.to_owned(),
                page,
                last_activity_ns: now_ns,
            },
        );
        Ok(outcome)
    }

    fn slot_mut(
        &mut self,
        session_id: &str,
        now_ns: i64,
    ) -> Result<&mut HtmlSession, WebviewError> {
        self.reap_idle(now_ns);
        self.sessions.get_mut(session_id).ok_or_else(|| {
            WebviewError::HtmlRejected(format!("Html session not found: {session_id}"))
        })
    }

    /// Returns the text extract for one live Html session.
    pub fn extract(
        &mut self,
        session_id: &str,
        now_ns: i64,
    ) -> Result<HtmlOpenOutcome, WebviewError> {
        let slot = self.slot_mut(session_id, now_ns)?;
        slot.last_activity_ns = now_ns;
        Ok(HtmlOpenOutcome {
            session_id: slot.session_id.clone(),
            url: slot.url.clone(),
            origin: slot.origin.clone(),
            title: slot.page.title.clone(),
            extract: slot.page.extract.clone(),
            width: slot.page.width,
            height: slot.page.height,
            trust_rank: slot.page.trust_rank,
        })
    }

    /// Returns the PNG screenshot for one live Html session.
    pub fn screenshot(&mut self, session_id: &str, now_ns: i64) -> Result<Vec<u8>, WebviewError> {
        let slot = self.slot_mut(session_id, now_ns)?;
        slot.last_activity_ns = now_ns;
        Ok(slot.page.png.clone())
    }

    /// Returns `@eN` refs for one live Html session.
    pub fn refs(
        &mut self,
        session_id: &str,
        now_ns: i64,
    ) -> Result<Vec<crate::types::ElementRef>, WebviewError> {
        let slot = self.slot_mut(session_id, now_ns)?;
        slot.last_activity_ns = now_ns;
        Ok(slot.page.refs.clone())
    }

    /// Closes one Html session and returns `true` when it existed.
    pub fn close_session(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &[u8] = b"<html><head><title>Guide</title></head><body><p>Hello</p></body></html>";

    #[test]
    fn session_cap_and_idle_reap() {
        let mut pool = HtmlSessionPool::new();
        pool.open_session(
            "s1",
            "https://docs.example.com/",
            "https://docs.example.com",
            PAGE,
            320,
            240,
            1_000,
        )
        .unwrap_or_else(|e| panic!("s1: {e}"));
        pool.open_session(
            "s2",
            "https://docs.example.com/",
            "https://docs.example.com",
            PAGE,
            320,
            240,
            1_000,
        )
        .unwrap_or_else(|e| panic!("s2: {e}"));
        let cap = pool.open_session(
            "s3",
            "https://docs.example.com/",
            "https://docs.example.com",
            PAGE,
            320,
            240,
            1_000,
        );
        assert!(cap.is_err());
        pool.reap_idle(1_000 + HTML_IDLE_REAP_NS);
        pool.open_session(
            "s3",
            "https://docs.example.com/",
            "https://docs.example.com",
            PAGE,
            320,
            240,
            1_000 + HTML_IDLE_REAP_NS,
        )
        .unwrap_or_else(|e| panic!("after reap: {e}"));
        assert!(pool.close_session("s3"));
    }
}
