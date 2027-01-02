//! Uniform `16 KiB` secret-scrubbed `stderr` ring buffer and process reap audit records
//! shared across confined MCP, LSP, DAP, and external ACP subprocess transports (`ADR-0035`).

use crate::scrub::StreamingSecretScrubber;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::VecDeque;
use std::io::Read;
use std::process::ChildStderr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Default maximum bytes retained in a child subprocess `stderr` ring buffer (`16 KiB`).
pub const MAX_STDERR_RING_BYTES: usize = 16 * 1024;
/// Minimum floor applied to any caller-supplied `stderr` ring capacity.
pub const MIN_STDERR_RING_BYTES: usize = 64;

const REDACTED_SPLIT_SECRET: &str = "[REDACTED:ENCODED_SECRET]";
const DRAIN_CHUNK_BYTES: usize = 4096;

/// Bounded ring buffer retaining secret-scrubbed `stderr` tail bytes from a child peer.
pub struct StderrRingBuffer {
    buf: VecDeque<u8>,
    max_bytes: usize,
    truncated_bytes: u64,
    redacted_count: u64,
    matcher: LinearSecretMatcher,
    stream: StreamingSecretScrubber,
}

impl Default for StderrRingBuffer {
    fn default() -> Self {
        Self::with_default_cap()
    }
}

impl std::fmt::Debug for StderrRingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StderrRingBuffer")
            .field("len", &self.buf.len())
            .field("max_bytes", &self.max_bytes)
            .field("truncated_bytes", &self.truncated_bytes)
            .field("redacted_count", &self.redacted_count)
            .finish()
    }
}

impl StderrRingBuffer {
    /// Creates a ring buffer capped at `max_bytes` (floored at [`MIN_STDERR_RING_BYTES`]).
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            max_bytes: max_bytes.max(MIN_STDERR_RING_BYTES),
            truncated_bytes: 0,
            redacted_count: 0,
            matcher: LinearSecretMatcher::new(),
            stream: StreamingSecretScrubber::new(),
        }
    }

    /// Creates a ring buffer with the `ADR-0035` default cap ([`MAX_STDERR_RING_BYTES`]).
    #[must_use]
    pub fn with_default_cap() -> Self {
        Self::new(MAX_STDERR_RING_BYTES)
    }

    /// Redacts inline and cross-chunk secrets, appends the sanitized bytes, and evicts oldest bytes past the cap.
    pub fn push_str(&mut self, text: &str) {
        let (redacted, plain_count) = self.matcher.redact(text);
        let split_count = match self.stream.push_chunk(text.as_bytes()) {
            ScrubStatus::SecretFound { match_count } => match_count,
            ScrubStatus::Clean => 0,
        };
        let to_store = if split_count > 0 && plain_count == 0 {
            self.truncated_bytes = self.truncated_bytes.saturating_add(self.buf.len() as u64);
            self.buf.clear();
            self.redacted_count = self
                .redacted_count
                .saturating_add(u64::from(split_count.max(1)));
            REDACTED_SPLIT_SECRET
        } else {
            self.redacted_count = self.redacted_count.saturating_add(u64::from(plain_count));
            redacted.as_str()
        };
        for &byte in to_store.as_bytes() {
            if self.buf.len() >= self.max_bytes {
                let _ = self.buf.pop_front();
                self.truncated_bytes = self.truncated_bytes.saturating_add(1);
            }
            self.buf.push_back(byte);
        }
    }

    /// Lossily converts `chunk` to UTF-8 and appends it through [`Self::push_str`].
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        let text = String::from_utf8_lossy(chunk);
        self.push_str(&text);
    }

    /// Returns the buffered scrubbed UTF-8 tail text.
    #[must_use]
    pub fn contents(&self) -> String {
        let bytes: Vec<u8> = self.buf.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Returns the number of bytes currently retained in the ring.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when the ring holds no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns total evicted bytes dropped past `max_bytes`.
    #[must_use]
    pub const fn truncated_bytes(&self) -> u64 {
        self.truncated_bytes
    }

    /// Returns total secret redactions applied.
    #[must_use]
    pub const fn redacted_count(&self) -> u64 {
        self.redacted_count
    }
}

/// Handle to a background thread draining a child subprocess `stderr` into a [`StderrRingBuffer`].
pub struct StderrDrainHandle {
    ring: Arc<Mutex<StderrRingBuffer>>,
    join: Option<JoinHandle<()>>,
}

impl StderrDrainHandle {
    /// Returns a shared handle to the live ring buffer.
    #[must_use]
    pub fn ring(&self) -> Arc<Mutex<StderrRingBuffer>> {
        Arc::clone(&self.ring)
    }

    /// Returns `(contents, truncated_bytes, redacted_count)` without joining the drain thread.
    #[must_use]
    pub fn snapshot(&self) -> (String, u64, u64) {
        self.ring
            .lock()
            .map(|r| (r.contents(), r.truncated_bytes(), r.redacted_count()))
            .unwrap_or_default()
    }

    /// Joins the background drain thread after child exit and returns `(contents, truncated_bytes, redacted_count)`.
    #[must_use]
    pub fn finish(mut self) -> (String, u64, u64) {
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        self.snapshot()
    }
}

/// Spawns a named background reader thread draining `stderr` into a secret-scrubbed [`StderrRingBuffer`].
#[must_use]
pub fn spawn_stderr_ring_drain(mut stderr: ChildStderr, max_bytes: usize) -> StderrDrainHandle {
    let ring = Arc::new(Mutex::new(StderrRingBuffer::new(max_bytes)));
    let writer_ring = Arc::clone(&ring);
    let join = std::thread::Builder::new()
        .name("srx-stderr-ring".to_owned())
        .spawn(move || {
            let mut chunk = [0u8; DRAIN_CHUNK_BYTES];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = writer_ring.lock() {
                            guard.push_bytes(&chunk[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .ok();
    StderrDrainHandle { ring, join }
}

/// Reason a confined subprocess tree was reaped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxReapReason {
    NormalExit,
    Timeout,
    OperatorCancel,
    PolicyViolation,
    CrashRecovery,
    Shutdown,
}

/// Uniform audit record emitted whenever a confined subprocess tree is reaped (`ADR-0035`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProcessReapRecord {
    pub peer_id: String,
    pub instance_id: String,
    pub pid: u32,
    pub started_ns: i64,
    pub reaped_ns: i64,
    pub reason: SandboxReapReason,
    pub stderr_tail: String,
    pub stderr_truncated_bytes: u64,
    pub stderr_redacted_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_ring_buffer_caps_16k_and_scrubs_inline_and_split_secrets() {
        let mut ring = StderrRingBuffer::with_default_cap();
        let big = "a".repeat(MAX_STDERR_RING_BYTES + 2500);
        ring.push_str(&big);
        assert_eq!(ring.len(), MAX_STDERR_RING_BYTES);
        assert_eq!(ring.truncated_bytes(), 2500);
        assert_eq!(ring.redacted_count(), 0);

        let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        ring.push_str(&format!(" err token={fake_gh}\n"));
        assert!(!ring.contents().contains(&fake_gh));
        assert!(ring.redacted_count() >= 1);

        // Split-chunk secret across two calls must also be redacted.
        let mut split_ring = StderrRingBuffer::with_default_cap();
        let fake_sk = format!("{}{}", "sk-", "proj-1234567890abcdefghijklmnop");
        let mid = fake_sk.len() / 2;
        split_ring.push_str(&format!("prefix {}", &fake_sk[..mid]));
        split_ring.push_str(&format!("{} suffix", &fake_sk[mid..]));
        assert!(!split_ring.contents().contains(&fake_sk));
        assert!(split_ring.contents().contains(REDACTED_SPLIT_SECRET));
        assert!(split_ring.redacted_count() >= 1);
    }

    #[test]
    fn sandbox_process_reap_record_roundtrips_json() {
        let rec = SandboxProcessReapRecord {
            peer_id: "lsp:rust-analyzer".to_owned(),
            instance_id: "inst-42".to_owned(),
            pid: 1234,
            started_ns: 100,
            reaped_ns: 250,
            reason: SandboxReapReason::Shutdown,
            stderr_tail: "clean exit".to_owned(),
            stderr_truncated_bytes: 0,
            stderr_redacted_count: 1,
        };
        let encoded = serde_json::to_string(&rec).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<SandboxProcessReapRecord>(&encoded).ok(),
            Some(rec)
        );
    }
}
