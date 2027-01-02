//! Split-tier browser takeover & `Mandrh` viewport wire DTOs (`ADR-0037`, `0x0DA0..=0x0DA5`).

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

pub use crate::version::rpc_kind::{
    CMD_VIEWPORT_FRAME_PULL, CMD_VIEWPORT_INPUT_SEND, CMD_VIEWPORT_SESSION_CLOSE,
    CMD_VIEWPORT_SESSION_OPEN, CMD_VIEWPORT_TAKEOVER_REQUEST, CMD_VIEWPORT_TAKEOVER_RESUME,
    VIEWPORT_RANGE_END, VIEWPORT_RANGE_START,
};

/// Maximum UTF-8 bytes allowed in a viewport input payload.
pub const MAX_VIEWPORT_INPUT_PAYLOAD_BYTES: usize = 4_096;

/// Execution tier selected for an interactive browser viewport session (`ADR-0037`, `ADR-0057`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewportTierDto {
    Static,
    Html,
    TierA,
    TierB,
}

impl ViewportTierDto {
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::Static => "Static",
            Self::Html => "Html",
            Self::TierA => "TierA",
            Self::TierB => "TierB",
        }
    }
}

/// Interactive human takeover state reported over `VIEWPORT_RANGE` RPCs (`ADR-0037`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ViewportTakeoverStateDto {
    AgentActive,
    HumanTakeoverRequested { requested_ns: i64, expires_ns: i64 },
    HumanTakeoverActive,
    Closed,
}

/// Request payload for `CMD_VIEWPORT_SESSION_OPEN` (`0x0DA0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportSessionOpenReq {
    pub session_id: String,
    pub url: String,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default)]
    pub actor_role: Option<String>,
    #[serde(default)]
    pub surface_kind: Option<crate::SurfaceKind>,
}

/// Summary DTO representing one active interactive viewport session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportSessionDto {
    pub session_id: String,
    pub tier: ViewportTierDto,
    pub origin: String,
    pub width: u32,
    pub height: u32,
    pub frame_seq: u64,
    pub state: ViewportTakeoverStateDto,
}

/// Request payload for `CMD_VIEWPORT_FRAME_PULL` (`0x0DA1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportFramePullReq {
    pub session_id: String,
    #[serde(default)]
    pub actor_role: Option<String>,
    #[serde(default)]
    pub surface_kind: Option<crate::SurfaceKind>,
}

/// Validated QOI-encoded dirty rectangle streamed from `srxd` (`0x0DA1`, `ADR-0037`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportDirtyTileDto {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    /// Raw QOI (`qoif`) bytes for this dirty tile.
    pub qoi_bytes: Vec<u8>,
}

impl Drop for ViewportDirtyTileDto {
    fn drop(&mut self) {
        self.qoi_bytes.fill(0);
    }
}

/// Response payload for `CMD_VIEWPORT_FRAME_PULL` (`0x0DA1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportFramePullResp {
    pub session: ViewportSessionDto,
    pub dirty_rect_count: usize,
    pub byte_len: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tiles: Vec<ViewportDirtyTileDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png_bytes: Option<Vec<u8>>,
}

/// Request payload for `CMD_VIEWPORT_INPUT_SEND` (`0x0DA2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportInputSendReq {
    pub session_id: String,
    pub kind: String,
    pub payload_json: String,
    #[serde(default)]
    pub actor_role: Option<String>,
    #[serde(default)]
    pub surface_kind: Option<crate::SurfaceKind>,
}

/// Response payload for `CMD_VIEWPORT_INPUT_SEND` (`0x0DA2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportInputSendResp {
    pub session: ViewportSessionDto,
    pub accepted_kind: String,
}

/// Request payload for `CMD_VIEWPORT_TAKEOVER_REQUEST` (`0x0DA3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportTakeoverReq {
    pub session_id: String,
    /// When `false`, requests takeover (`300 s` TTL); when `true`, accepts an active request.
    #[serde(default)]
    pub accept: bool,
    #[serde(default)]
    pub actor_role: Option<String>,
    #[serde(default)]
    pub surface_kind: Option<crate::SurfaceKind>,
}

/// Request payload for `CMD_VIEWPORT_TAKEOVER_RESUME` (`0x0DA4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportTakeoverResumeReq {
    pub session_id: String,
    #[serde(default)]
    pub actor_role: Option<String>,
    #[serde(default)]
    pub surface_kind: Option<crate::SurfaceKind>,
}

/// Request payload for `CMD_VIEWPORT_SESSION_CLOSE` (`0x0DA5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportSessionCloseReq {
    pub session_id: String,
    #[serde(default)]
    pub actor_role: Option<String>,
    #[serde(default)]
    pub surface_kind: Option<crate::SurfaceKind>,
}

/// Response payload for `CMD_VIEWPORT_SESSION_CLOSE` (`0x0DA5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportSessionCloseResp {
    pub session_id: String,
    pub closed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn viewport_dtos_roundtrip_and_deny_unknown_fields() {
        let open = ViewportSessionOpenReq {
            session_id: "vp-1".to_string(),
            url: "https://portal.example.com/app".to_string(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_string()),
            surface_kind: Some(crate::SurfaceKind::DesktopGui),
        };
        let raw = match serde_json::to_string(&open) {
            Ok(s) => s,
            Err(e) => panic!("ser open: {e}"),
        };
        let back: ViewportSessionOpenReq = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => panic!("de open: {e}"),
        };
        assert_eq!(back, open);
        assert_eq!(ViewportTierDto::Html.as_cedar_str(), "Html");
        assert!(
            serde_json::from_str::<ViewportSessionOpenReq>(
                r#"{"session_id":"a","url":"https://x.test","extra":1}"#
            )
            .is_err()
        );

        let dto = ViewportSessionDto {
            session_id: "vp-1".to_string(),
            tier: ViewportTierDto::TierA,
            origin: "https://portal.example.com".to_string(),
            width: 1280,
            height: 720,
            frame_seq: 3,
            state: ViewportTakeoverStateDto::HumanTakeoverRequested {
                requested_ns: 10,
                expires_ns: 310,
            },
        };
        let raw_dto = match serde_json::to_string(&dto) {
            Ok(s) => s,
            Err(e) => panic!("ser dto: {e}"),
        };
        let back_dto: ViewportSessionDto = match serde_json::from_str(&raw_dto) {
            Ok(v) => v,
            Err(e) => panic!("de dto: {e}"),
        };
        assert_eq!(back_dto, dto);
        assert!(
            serde_json::from_str::<ViewportInputSendReq>(
                r#"{"session_id":"a","kind":"click","payload_json":"{}","bogus":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn frame_pull_resp_legacy_compat_and_tile_png_roundtrip() {
        let legacy_json = r#"{"session":{"session_id":"vp-1","tier":"TierA","origin":"https://portal.example.com","width":1280,"height":720,"frame_seq":1,"state":"AgentActive"},"dirty_rect_count":1,"byte_len":68}"#;
        let legacy: ViewportFramePullResp = match serde_json::from_str(legacy_json) {
            Ok(v) => v,
            Err(e) => panic!("de legacy frame pull: {e}"),
        };
        assert!(legacy.tiles.is_empty());
        assert!(legacy.png_bytes.is_none());
        assert_eq!(legacy.dirty_rect_count, 1);
        assert_eq!(legacy.byte_len, 68);

        let full = ViewportFramePullResp {
            session: legacy.session,
            dirty_rect_count: 1,
            byte_len: 23,
            tiles: alloc::vec![ViewportDirtyTileDto {
                x: 0,
                y: 0,
                width: 4,
                height: 4,
                qoi_bytes: alloc::vec![b'q', b'o', b'i', b'f', 0, 0, 0, 4, 0, 0, 0, 4],
            }],
            png_bytes: Some(alloc::vec![137, 80, 78, 71]),
        };
        let encoded = match serde_json::to_string(&full) {
            Ok(s) => s,
            Err(e) => panic!("ser full frame pull: {e}"),
        };
        let decoded: ViewportFramePullResp = match serde_json::from_str(&encoded) {
            Ok(v) => v,
            Err(e) => panic!("de full frame pull: {e}"),
        };
        assert_eq!(decoded, full);
        assert!(
            serde_json::from_str::<ViewportDirtyTileDto>(
                r#"{"x":0,"y":0,"width":4,"height":4,"qoi_bytes":[1,2],"extra":true}"#
            )
            .is_err()
        );
    }
}
