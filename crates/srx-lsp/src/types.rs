//! Shared LSP worker types moved from `srx-index`.

use async_trait::async_trait;
use thiserror::Error;

/// Default LRU language-server memory pool budget (`400 MiB`).
pub const DEFAULT_LSP_BUDGET_BYTES: u64 = 400 * 1024 * 1024;
/// Hard ceiling for LRU language-server memory pool budget (`2 GiB`).
pub const MAX_LSP_BUDGET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum tracked entries inside [`crate::lsp::DefaultLspPool`].
pub const MAX_LSP_ENTRIES: usize = 1_024;

/// LRU manager for per-worktree language server processes.
#[async_trait]
pub trait LspPool: Send + Sync + 'static {
    async fn touch(&self, language: &str, worktree_id: &str) -> Result<(), LspError>;
    async fn evict_lru_to_budget(&self, max_bytes: u64) -> Result<u32, LspError>;
    fn total_rss_bytes(&self) -> u64;
}

/// Errors emitted by the LSP worker.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LspError {
    #[error("sqlite failure: {detail}")]
    Storage { detail: String },
    #[error("lsp budget exceeded")]
    LspBudgetExceeded,
    #[error("invalid LSP input: {0}")]
    InvalidInput(String),
    #[error("secret detected in transcript import; redacted write aborted")]
    SecretBlocked,
}
