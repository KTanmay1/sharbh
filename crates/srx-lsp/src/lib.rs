#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Daily-loop language-server worker.
//!
//! `PATH` discovery, the language registry, the sandboxed stdio client, and the
//! session pool live in this crate.

pub mod client;
pub mod language;
pub mod lsp;
pub mod path;
pub mod pool;
pub mod types;

/// Crate identity for the `srx-lsp` worker.
pub const WORKER_NAME: &str = "srx-lsp";

// Daily-loop editor types stay linked for host buffer identity.
use srx_editor as _;

pub use client::{
    InMemoryLspTransport, LspClient, LspCodeAction, LspCodeLens, LspColorInfo, LspCompletionItem,
    LspDiagnostic, LspDiagnosticSeverity, LspDocumentSymbol, LspFoldingRange, LspHierarchyItem,
    LspHover, LspInlayHint, LspLocation, LspMessage, LspPoolSessionTracker, LspPosition, LspRange,
    LspRpcError, LspSemanticTokens, LspServerCapabilities, LspServerSpec, LspSignatureHelp,
    LspSignatureInfo, LspTextEdit, LspTransport, LspWorkspaceEdit, LspWorkspaceSymbol,
    MAX_LSP_COMPLETIONS, MAX_LSP_DIAGNOSTIC_DOCS, MAX_LSP_DIAGNOSTICS_PER_DOC, MAX_LSP_FRAME_BYTES,
    MAX_LSP_HEADER_LINE_BYTES, MAX_LSP_HEADERS, MAX_LSP_SYMBOLS, SandboxedLspTransport,
    StdioLspTransport, classify_lsp_message, decode_lsp_frame, encode_lsp_frame,
};
pub use language::{
    BUILTIN_LANGUAGES, LanguageConfig, MAX_TOOLCHAIN_MANIFEST_BYTES, ToolchainInfo,
    ToolchainSelector, detect_language, language_by_id,
};
pub use lsp::DefaultLspPool;
pub use path::{
    CALLER_PATH_REFUSED, PATH_MISS, discover_path_server, discover_path_server_in,
    refuse_caller_command,
};
pub use pool::LspSessionManager;
pub use types::{LspError, LspPool};
