//! CLI commands for split-tier browser takeover viewports (`srx viewport`, `ADR-0037`).
//!
//! Zero `L1 -> L4` dependency; communicates with `srxd` over `LocalRpcClient` (`0x0DA0..=0x0DA5`).

use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use srx_proto::{
    CMD_VIEWPORT_FRAME_PULL, CMD_VIEWPORT_SESSION_CLOSE, CMD_VIEWPORT_SESSION_OPEN,
    CMD_VIEWPORT_TAKEOVER_REQUEST, CMD_VIEWPORT_TAKEOVER_RESUME, SurfaceKind, ViewportFramePullReq,
    ViewportFramePullResp, ViewportSessionCloseReq, ViewportSessionCloseResp, ViewportSessionDto,
    ViewportSessionOpenReq, ViewportTakeoverReq, ViewportTakeoverResumeReq,
};
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum BrowserAction {
    /// Open an interactive split-tier viewport session via `srxd`.
    Open {
        #[arg(long)]
        id: String,
        #[arg(long)]
        url: String,
        #[arg(long)]
        width: Option<u32>,
        #[arg(long)]
        height: Option<u32>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Pull one bounded dirty-rect frame descriptor from `srxd`.
    Pull {
        #[arg(long)]
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Request or accept human takeover for an active viewport session.
    Takeover {
        #[arg(long)]
        id: String,
        #[arg(long)]
        accept: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resume agent control after human takeover completes.
    Resume {
        #[arg(long)]
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Close an active interactive viewport session.
    Close {
        #[arg(long)]
        id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn build_open_req(
    session_id: String,
    url: String,
    width: Option<u32>,
    height: Option<u32>,
) -> Result<ViewportSessionOpenReq, String> {
    if session_id.is_empty() || session_id.len() > 64 {
        return Err("session_id must be 1..=64 bytes".to_owned());
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("url must start with http:// or https://".to_owned());
    }
    Ok(ViewportSessionOpenReq {
        session_id,
        url,
        width,
        height,
        actor_role: Some("Operator".to_owned()),
        surface_kind: Some(SurfaceKind::Cli),
    })
}

#[cfg(unix)]
fn viewport_rpc<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    state_dir: &Path,
    kind: u16,
    req: &Req,
) -> Result<Resp, String> {
    let sock = state_dir.join("client.sock");
    let mut client = srx_proto::LocalRpcClient::connect_with_caps(
        &sock,
        srx_proto::SocketPlane::Client,
        srx_proto::CapFlags::BROWSER_VIEWPORT_V1.bits(),
    )
    .map_err(|e| format!("connect srxd ({}): {e}", sock.display()))?;
    if client.negotiated_caps() & srx_proto::CapFlags::BROWSER_VIEWPORT_V1.bits() == 0 {
        return Err("srxd does not advertise BROWSER_VIEWPORT_V1".to_owned());
    }
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let raw = client.call_raw(kind, body).map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn viewport_rpc<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    _state_dir: &Path,
    _kind: u16,
    _req: &Req,
) -> Result<Resp, String> {
    Err("srx viewport RPC requires Unix domain sockets".to_owned())
}

pub fn handle_browser_command(action: BrowserAction, global_json: bool) -> Result<(), String> {
    match action {
        BrowserAction::Open {
            id,
            url,
            width,
            height,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let req = build_open_req(id, url, width, height)?;
            let resp: ViewportSessionDto = viewport_rpc(&sd, CMD_VIEWPORT_SESSION_OPEN, &req)?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                json || global_json,
                &format!(
                    "Opened viewport '{}' tier={:?} origin={}",
                    resp.session_id, resp.tier, resp.origin
                ),
            )
        }
        BrowserAction::Pull {
            id,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: ViewportFramePullResp = viewport_rpc(
                &sd,
                CMD_VIEWPORT_FRAME_PULL,
                &ViewportFramePullReq {
                    session_id: id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(SurfaceKind::Cli),
                },
            )?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                json || global_json,
                &format!(
                    "Viewport '{}' frame_seq={} rects={}",
                    resp.session.session_id, resp.session.frame_seq, resp.dirty_rect_count
                ),
            )
        }
        BrowserAction::Takeover {
            id,
            accept,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: ViewportSessionDto = viewport_rpc(
                &sd,
                CMD_VIEWPORT_TAKEOVER_REQUEST,
                &ViewportTakeoverReq {
                    session_id: id,
                    accept,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(SurfaceKind::Cli),
                },
            )?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                json || global_json,
                &format!("Viewport '{}' state={:?}", resp.session_id, resp.state),
            )
        }
        BrowserAction::Resume {
            id,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: ViewportSessionDto = viewport_rpc(
                &sd,
                CMD_VIEWPORT_TAKEOVER_RESUME,
                &ViewportTakeoverResumeReq {
                    session_id: id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(SurfaceKind::Cli),
                },
            )?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                json || global_json,
                &format!("Viewport '{}' resumed {:?}", resp.session_id, resp.state),
            )
        }
        BrowserAction::Close {
            id,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: ViewportSessionCloseResp = viewport_rpc(
                &sd,
                CMD_VIEWPORT_SESSION_CLOSE,
                &ViewportSessionCloseReq {
                    session_id: id,
                    actor_role: Some("Operator".to_owned()),
                    surface_kind: Some(SurfaceKind::Cli),
                },
            )?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                json || global_json,
                &format!("Viewport '{}' closed={}", resp.session_id, resp.closed),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_open_req_validates_id_and_http_scheme() {
        assert!(build_open_req("".to_owned(), "https://a.test".to_owned(), None, None).is_err());
        assert!(
            build_open_req(
                "vp-1".to_owned(),
                "file:///etc/passwd".to_owned(),
                None,
                None
            )
            .is_err()
        );
        let ok = build_open_req(
            "vp-1".to_owned(),
            "https://portal.example.com".to_owned(),
            Some(1280),
            Some(720),
        );
        assert!(ok.is_ok());
    }
}
