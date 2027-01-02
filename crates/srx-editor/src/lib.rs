//! Headless pure-Rust rope editor facade re-exporting `granth` (`ADR-0056`), plus optional
//! `srx-proto` ADE bridges under `ade` and SQLite host worker under `worker`.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

#[cfg(feature = "ade")]
pub mod ade_bridge;
#[cfg(feature = "worker")]
pub mod host_store;
#[cfg(feature = "ade")]
mod outliner_ade;

#[cfg(not(target_arch = "wasm32"))]
pub use granth::fs_source;
#[cfg(all(feature = "grammars", not(target_arch = "wasm32")))]
pub use granth::syntax;
pub use granth::{
    buffer, diff, editing, folding, formatter, height, history, hooks, ide, json_edit, macros,
    markdown, math, modal, modeline, multibuffer, notebook, offsets, paged, search, session,
    tabular, test_explorer, tokens, undo_tree,
};

pub mod outliner {
    #[cfg(feature = "ade")]
    pub use crate::outliner_ade::project_query_table;
    pub use granth::outliner::*;
}

pub use granth::*;
