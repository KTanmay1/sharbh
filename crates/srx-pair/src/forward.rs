//! LAN browser reverse proxy and phone-frame forward.

use crate::WEB_LOOPBACK;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROXY_BYTES: usize = 64 * 1024;
const MAX_HTTP_PROXY_BYTES: usize = 1024 * 1024;

/// Reverse-proxies one LAN browser HTTP request to loopback `srx-web`.
pub fn forward_http_to_web(request: &[u8]) -> Result<Vec<u8>, String> {
    if request.len() > MAX_HTTP_PROXY_BYTES {
        return Err("LAN browser request exceeds 1 MiB.".to_owned());
    }
    let mut upstream =
        TcpStream::connect(WEB_LOOPBACK).map_err(|e| format!("connect loopback srx-web: {e}"))?;
    upstream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("web read timeout: {e}"))?;
    upstream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("web write timeout: {e}"))?;
    upstream
        .write_all(request)
        .map_err(|e| format!("write loopback srx-web: {e}"))?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len().saturating_add(n) > MAX_HTTP_PROXY_BYTES {
                    return Err("loopback srx-web response exceeds 1 MiB.".to_owned());
                }
                resp.extend_from_slice(&buf[..n]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(format!("read loopback srx-web: {e}")),
        }
    }
    Ok(resp)
}

/// Forwards one phone or tablet session frame to local `srxd` IPC.
pub fn forward_phone_frame(state_dir: &Path, frame: &[u8]) -> Result<Vec<u8>, String> {
    if frame.len() > MAX_PROXY_BYTES {
        return Err("phone frame exceeds 64 KiB.".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let sock = state_dir.join("client.sock");
        let mut stream =
            UnixStream::connect(&sock).map_err(|e| format!("connect srxd client.sock: {e}"))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|e| format!("srxd read timeout: {e}"))?;
        stream
            .write_all(frame)
            .map_err(|e| format!("write srxd frame: {e}"))?;
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| format!("read srxd frame: {e}"))?;
        Ok(resp)
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        Err("Windows phone-frame forward uses the Named Pipe client plane.".to_owned())
    }
}

/// Returns `true` when `bytes` looks like an HTTP request start.
#[must_use]
pub fn looks_like_http(bytes: &[u8]) -> bool {
    bytes.starts_with(b"GET ")
        || bytes.starts_with(b"POST ")
        || bytes.starts_with(b"HEAD ")
        || bytes.starts_with(b"PUT ")
}
