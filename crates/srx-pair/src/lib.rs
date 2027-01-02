#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! LAN TLS front.
//!
//! This crate owns the durable host key, host cert, and QR payload.
//! Daily-loop routes stay on `srx-web`. Pair records stay in `srxd`.

pub mod collect;
pub mod forward;
pub mod phone;
pub mod tls;

/// Crate identity for the `srx-pair` worker.
pub const WORKER_NAME: &str = "srx-pair";

/// Default LAN TLS bind after explicit `srx pair lan`.
pub const LAN_BIND: &str = "0.0.0.0:7443";

/// Loopback bind used when LAN opt-in is absent.
pub const LOOPBACK_BIND: &str = "127.0.0.1:7443";

/// Loopback `srx-web` origin that LAN browser HTTP forwards to.
pub const WEB_LOOPBACK: &str = "127.0.0.1:3773";

/// Fail-closed sentence when LAN serve starts without `srx pair lan`.
pub const LAN_OPT_IN_REQUIRED: &str = "LAN TLS stays closed until srx pair lan.";

/// Fail-closed sentence when a pinned fingerprint does not match the host cert.
pub const FINGERPRINT_MISMATCH: &str =
    "Host certificate fingerprint mismatch. Pair again from the host pair screen.";

pub use forward::{forward_http_to_web, forward_phone_frame, looks_like_http};
pub use tls::{
    HostTlsMaterial, cert_sha256, client_config, ensure_host_tls, host_server_name, load_host_tls,
    pin_fingerprint, qr_payload, server_config,
};
