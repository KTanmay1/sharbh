//! Typed errors for the origin-isolated `srx-web` surface (`specs/surfaces.md` §6.8).

use thiserror::Error;

/// Fail-closed error variants mapped to `SRX-WEB-E01..E05` and HTTP status codes.
#[derive(Debug, Error)]
pub enum WebError {
    /// Browser lacks `crossOriginIsolated` (`COOP`/`COEP`) or `WebCrypto`.
    #[error("SRX-WEB-E01: Origin isolation is missing. Run loopback srx-tui or srx-ui instead.")]
    OriginIsolationMissing,
    /// Ticket or `/r/<slug>` is expired (`> 120 s`), replayed, rate-limited, or malformed.
    #[error("SRX-WEB-E02: Pairing ticket rejected: {0}")]
    PairingTicketRejected(String),
    /// Relay URL violates Worker `connect-src` allowlist or `AirgapLocal` closure.
    #[error("SRX-WEB-E03: Relay connection blocked: {0}")]
    RelayConnectBlocked(String),
    /// `Noise IK/XX` handshake or `SAS` confirmation failed.
    #[error("SRX-WEB-E04: Inner E2EE handshake failed: {0}")]
    InnerE2eeHandshakeFailed(String),
    /// Camera permission denied or stream initialization failed.
    #[error("SRX-WEB-E05: Camera access aborted: {0}. Paste the PairingTicket JSON manually.")]
    CameraAccessAborted(String),
    /// Request headers or body exceeded configured limits.
    #[error("Payload too large: {0}")]
    PayloadTooLarge(String),
    /// Request was malformed or exceeded bounds.
    #[error("Bad request: {0}")]
    BadRequest(String),
    /// Endpoint requires a valid ephemeral session token.
    #[error("Unauthorized: {0}")]
    Unauthorized(String),
    /// Static asset path escaped the confined root directory.
    #[error("Forbidden: {0}")]
    Forbidden(String),
    /// Request body failed semantic or secret-scrubbing validation (HTTP 422).
    #[error("Unprocessable entity: {0}")]
    UnprocessableEntity(String),
    /// Conflict or duplicate request decision (HTTP 409).
    #[error("Conflict: {0}")]
    Conflict(String),
    /// Pending queue or rate limit reached (HTTP 429).
    #[error("Too many requests: {0}")]
    TooManyRequests(String),
    /// Policy engine error.
    #[error("Policy error: {0}")]
    Policy(String),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The local `srxd` daemon is not reachable on `client.sock` (HTTP 503). The message is
    /// plain, operator-facing text; the socket path and system error stay in the server log.
    #[error("{0}")]
    ServiceUnavailable(String),
}

impl WebError {
    /// Returns the normative `SRX-WEB-*` error code when applicable.
    pub fn code(&self) -> &'static str {
        match self {
            Self::OriginIsolationMissing => "SRX-WEB-E01",
            Self::PairingTicketRejected(_) => "SRX-WEB-E02",
            Self::RelayConnectBlocked(_) => "SRX-WEB-E03",
            Self::InnerE2eeHandshakeFailed(_) => "SRX-WEB-E04",
            Self::CameraAccessAborted(_) => "SRX-WEB-E05",
            Self::PayloadTooLarge(_) => "SRX-WEB-PAYLOAD-TOO-LARGE",
            Self::BadRequest(_) => "SRX-WEB-BAD-REQUEST",
            Self::Unauthorized(_) => "SRX-WEB-UNAUTHORIZED",
            Self::Forbidden(_) => "SRX-WEB-FORBIDDEN",
            Self::UnprocessableEntity(_) => "SRX-WEB-UNPROCESSABLE",
            Self::Conflict(_) => "SRX-WEB-CONFLICT",
            Self::TooManyRequests(_) => "SRX-WEB-RATE-LIMITED",
            Self::Policy(_) => "SRX-WEB-POLICY",
            Self::Io(_) => "SRX-WEB-IO",
            Self::ServiceUnavailable(_) => "SRX-WEB-UNAVAILABLE",
        }
    }

    /// Maps this error to an HTTP status code.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::OriginIsolationMissing | Self::BadRequest(_) => 400,
            Self::PayloadTooLarge(_) => 413,
            Self::PairingTicketRejected(_) | Self::Unauthorized(_) => 401,
            Self::RelayConnectBlocked(_)
            | Self::InnerE2eeHandshakeFailed(_)
            | Self::Forbidden(_) => 403,
            Self::CameraAccessAborted(_) | Self::Conflict(_) => 409,
            Self::UnprocessableEntity(_) => 422,
            Self::TooManyRequests(_) => 429,
            Self::Policy(_) | Self::Io(_) => 500,
            Self::ServiceUnavailable(_) => 503,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WebError;

    #[test]
    fn service_unavailable_is_plain_503_without_socket_path() {
        // The daemon-connect chokepoint maps every connect failure to this plain variant.
        let err = WebError::ServiceUnavailable(
            "srxd is not available. If it does not run, start it on this machine with: srx daemon start".to_owned(),
        );
        assert_eq!(err.code(), "SRX-WEB-UNAVAILABLE");
        assert_eq!(err.http_status(), 503);
        let shown = err.to_string();
        // The page text names the next step and never the socket path or a system errno.
        assert!(
            shown.contains("srx daemon start"),
            "message must name the next step"
        );
        assert!(
            !shown.contains("client.sock"),
            "socket path must stay in the log"
        );
        assert!(!shown.contains(".srx"), "state path must stay in the log");
        assert!(
            !shown.to_lowercase().contains("errno"),
            "system error must stay in the log"
        );
    }
}
