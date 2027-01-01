#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Self-hosted blind-TLS SNI relay, proxy dialer, and E2E push-box hub (`srx-relay`).

pub mod bridge;
pub mod config;
pub mod edge_ingress;
pub mod gateway;
pub mod h3_wt;
mod pins;
pub mod proxy;
pub mod push;
pub mod sni;

pub(crate) use srx_proto::unicode::is_invisible_format;

use thiserror::Error;

pub use bridge::{
    BRIDGE_READ_TIMEOUT, BotBridgeEvent, BotBridgePlatform, BridgeConfig, BridgeRequest,
    BridgeResponse, MAX_BOT_BRIDGE_QUEUE, MAX_BOT_PAYLOAD_BYTES, MAX_BRIDGE_CONNS,
    MAX_BRIDGE_FRAME_BYTES, UpstreamProxy, parse_host_port, serve_bridge,
};
pub use config::{MAX_ALLOWED_CLIENT_HELLO_BYTES, MAX_ALLOWED_HANDSHAKE_TIMEOUT_MS, RelayConfig};
pub use edge_ingress::{
    EDGE_INGRESS_CONFIG_FILENAME, EdgeIngressEndpointEntry, EdgeIngressTable,
    MAX_EDGE_INGRESS_CONFIG_BYTES, MAX_EDGE_INGRESS_ENDPOINTS, MAX_EDGE_WEBHOOK_BODY_BYTES,
    RELAY_ARRIVAL_DOMAIN, RelayArrivalAttestation, WEBHOOK_CHUNK_FRAME_MAGIC,
    build_relayed_webhook_payload_json, encode_webhook_chunk_frame,
    parse_and_authorize_webhook_path, sign_relay_arrival_attestation,
    verify_relay_arrival_attestation,
};
pub use gateway::{
    GatewayConfig, MAX_CONCURRENT_SVG_VALIDATIONS, MAX_P256_NONCES_PER_DEVICE,
    MAX_SSE_HUB_SUBSCRIBER_BYTES, MEDIA_STREAM_SLICE_BYTES, compute_websocket_accept,
    dedup_capacity_refusals_total, relay_midbody_teardowns_total, serve_gateway,
};
pub use h3_wt::{
    CAPSULE_CLOSE_WEBTRANSPORT_SESSION, CAPSULE_DRAIN_WEBTRANSPORT_SESSION, H3_ALPN,
    H3_FRAME_CANCEL_PUSH, H3_FRAME_DATA, H3_FRAME_GOAWAY, H3_FRAME_HEADERS, H3_FRAME_MAX_PUSH_ID,
    H3_FRAME_SETTINGS, H3_SETTING_ENABLE_CONNECT_PROTOCOL, H3_SETTING_H3_DATAGRAM,
    H3_SETTING_MAX_FIELD_SECTION_SIZE, H3_SETTING_QPACK_BLOCKED_STREAMS,
    H3_SETTING_QPACK_MAX_TABLE_CAPACITY, H3_SETTING_WEBTRANSPORT_MAX_SESSIONS, H3Frame,
    MAX_H3_FRAME_BYTES, MAX_H3_SETTINGS_ENTRIES, MAX_QUIC_VARINT, MAX_WT_CLOSE_REASON_BYTES,
    MAX_WT_DATAGRAM_BYTES, MAX_WT_QUARTER_STREAM_ID, MAX_WT_TABLE_SESSIONS, WebTransportCapsule,
    WebTransportConnectRequest, WebTransportDatagram, WebTransportPolicy, WebTransportSessionEntry,
    WebTransportSessionState, WebTransportSessionTable, WebTransportUdpConfig,
    bind_webtransport_udp, decode_h3_frame, decode_quic_varint, decode_wt_capsule,
    decode_wt_datagram, default_webtransport_h3_settings, encode_h3_frame, encode_quic_varint,
    encode_wt_capsule, encode_wt_datagram, recv_webtransport_udp_datagram,
    validate_webtransport_handshake,
};
#[cfg(feature = "quic-quinn")]
pub use h3_wt::{
    bind_quic_h3_endpoint, build_quic_h3_client_config, build_quic_h3_server_config,
    recv_quic_wt_datagram, send_quic_wt_datagram,
};
pub use proxy::{connect_via_http_proxy, connect_via_socks5_domain};
pub use push::{
    BlindMailbox, BlindMailboxEnvelope, BridgeSession, CHALLENGE_TTL_NS, EncryptedPushBox,
    INCOMPLETE_CHUNK_TTL_NS, InMemoryRelayHub, IncompleteChunkTracker, MAILBOX_SEGMENT_MAGIC,
    MAILBOX_SEGMENT_MAGIC_V2, MAILBOX_SEGMENT_WINDOW_NS, MAX_DEVICE_QUEUE_LEN, MAX_HUB_BOXES,
    MAX_INFLIGHT_CHUNK_SETS_PER_RECIPIENT, MAX_INLINE_REPLIES, MAX_MAILBOX_CIPHERTEXT_BYTES,
    MAX_MAILBOX_ENVELOPES, MAX_MAILBOX_GLOBAL_BYTES, MAX_MAILBOX_PER_RECIPIENT,
    MAX_MAILBOX_PER_RECIPIENT_V3, MAX_MAILBOX_SEEN_IDS, MAX_PAIRING_NONCES, MAX_PAIRING_TTL_NS,
    MAX_PENDING_CHALLENGES, MAX_PUSH_BOX_BYTES, MAX_PUSH_BOX_TTL_NS, MAX_RATE_LIMIT_CLIENTS,
    MAX_RECIPIENT_SEEN_IDS, MAX_REPLY_NONCES, MAX_SSE_RING_BYTES, MAX_SSE_RING_FRAMES,
    MAX_SSE_SUBSCRIBERS, MAX_WEBHOOK_CHUNK_NET_BYTES, MAX_WEBHOOK_CHUNKS, PairingRateLimiter,
    PeekedEnvelope, PushEventKind, RelayPushTransport, SegmentedMailboxStore, SseFanoutHub,
    SseReplayOutcome, WebhookChunkMeta, clear_event_signing_bytes, clear_event_signing_bytes_v2,
    format_resync_required_frame, pairing_ticket_signing_bytes, push_box_aad,
    push_box_signing_bytes, reassemble_webhook_chunks, relay_slow_consumer_drops_total,
    seal_push_box, seal_push_box_x25519, split_webhook_chunks, verify_push_box_envelope,
};
pub use sni::{
    BlindTlsRelayServer, DEFAULT_PREVIEW_RELOAD_INTERVAL_MS, MAX_LOADED_PREVIEW_ROUTES,
    MAX_PREVIEW_LEASES_STATE_BYTES, MAX_PREVIEW_RELOAD_INTERVAL_MS, MAX_SNI_ROUTES,
    MIN_PREVIEW_RELOAD_INTERVAL_MS, PREVIEW_LEASES_STATE_FILE, PreviewSyncStats,
    build_test_client_hello, build_test_pqc_client_hello, is_valid_opaque_preview_sni,
    load_preview_routes_from_state_dir, parse_client_hello_sni, validate_preview_base_domain,
    validate_sni_hostname,
};

/// Typed errors emitted by `srx-relay` (`specs/collab.md` Section 6.2).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RelayError {
    #[error("push box exceeds 2,600-byte ceiling: {bytes}")]
    PushBoxTooLarge { bytes: usize },
    #[error("Ed25519 challenge proof rejected")]
    ChallengeFailed,
    #[error("replayed or expired nonce rejected")]
    NonceReplayed,
    #[error("subscriber exceeded byte backpressure ceiling")]
    BackpressureExceeded,
    #[error("inline reply cannot approve non-reversible action")]
    InlineApprovalForbidden,
    #[error("airgap policy blocked relay socket")]
    AirgapBlocked,
    #[error("invalid relay configuration: {detail}")]
    ConfigInvalid { detail: String },
    #[error("relay IO failed: {0}")]
    Io(String),
}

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
