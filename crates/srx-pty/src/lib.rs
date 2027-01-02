#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Persistent workspace-group terminal multiplexer, bounded OSC parser, and re-exported Layer 0 `shankh`.

#[cfg(any(feature = "mux", test))]
pub(crate) use shankh::hooks::is_invisible_format;
pub use shankh::{hooks, images, paste, viewport, vt_core};

#[cfg(feature = "mux")]
mod actor;
#[cfg(feature = "mux")]
mod explorer;
#[cfg(feature = "mux")]
mod osc;
#[cfg(feature = "mux")]
mod server;
#[cfg(feature = "mux")]
mod shell_init;
mod types;
#[cfg(all(feature = "mux", not(target_arch = "wasm32")))]
mod vt;

#[cfg(feature = "mux")]
pub use actor::{
    ActorCommand, COMPOSER_QUIESCENCE_NS, ComposerGuard, DualChannelStatus,
    HOOK_SILENCE_FALLBACK_NS, HibernationState, ReplayBuffer, ReplayV2Slice, VtActorHandle,
    build_stdin_wait_prompt, evaluate_fenced_write,
};
#[cfg(feature = "mux")]
pub use explorer::{
    MAX_OUTPUT_CHANNEL_LINES, MAX_OUTPUT_CHANNELS, MAX_OUTPUT_LINE_BYTES, MAX_PROCESS_ENTRIES,
    OutputChannelKind, OutputChannelRegistry, OutputChannelRing, OutputLogLevel, OutputLogLine,
    ProcessEntry, ProcessExplorerModel, ProcessRole, ProcessSortKey,
};
#[cfg(feature = "mux")]
pub use osc::BoundedOscParser;
#[cfg(all(feature = "mux", unix))]
pub use server::UnixPtyServer;
#[cfg(feature = "mux")]
pub use server::{
    AttachSessionRequest, DEFAULT_REPLAY_CAP_BYTES, KillGroupResponse, MAX_GROUP_SESSIONS,
    MAX_IDEMPOTENCY_KEYS, PtyGroupState, ResizeSessionRequest, dedup_capacity_refusals_total,
    encode_manifests, negotiate_protocol_version, verify_reconnect_handshake,
};
pub use shankh::images::{
    InlineImageStore, MAX_SINGLE_IMAGE_BYTES, MAX_STORED_IMAGES, StoredImage,
};
pub use shankh::osc::{EscapeGuard, Osc8Verdict, validate_osc8_link};
#[cfg(feature = "mux")]
pub use shell_init::{ShellKind, generate_shell_init};
pub use types::*;
#[cfg(all(feature = "mux", not(target_arch = "wasm32")))]
pub use vt::{AlacrittyBackendFactory, AlacrittyVtBackend, VtBackend, VtBackendFactory};
#[cfg(all(feature = "mux", not(target_arch = "wasm32"), feature = "ghostty-vt"))]
pub use vt::{GhosttyBackendFactory, GhosttyVtBackend};

#[cfg(test)]
mod invisible_format_tests {
    use super::is_invisible_format;

    #[test]
    fn blocks_hangul_filler_and_invisible_format_chars() {
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{115F}'));
        assert!(is_invisible_format('\u{1160}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(is_invisible_format('\u{200B}'));
        assert!(is_invisible_format('\u{202E}'));
        assert!(!is_invisible_format('a'));
        assert!(!is_invisible_format(' '));
    }
}
