//! Transport selection for `srx-agent run`: a running loopback endpoint, or an HTTPS
//! provider behind a private `srx-proxy`.

use crate::parse_flag;
use srx_agent::{HttpsRoute, LoopbackProxyTransport, RouteProxy, WireProtocol};
use srx_proto::{EgressTier, SessionId};
use std::io::Read;
use std::path::PathBuf;

const ROUTE_ONLY: [&str; 3] = ["--credential", "--egress", "--proxy-bin"];
const LOOPBACK_ONLY: [&str; 4] = ["--host", "--port", "--upstream-host", "--receipt-stdin"];
const MAX_RECEIPT_STDIN_BYTES: u64 = 128;

struct ScrubbedBytes(Vec<u8>);

impl Drop for ScrubbedBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

fn present(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| {
        a.strip_prefix(flag)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
    })
}

/// Builds the run transport. Keep the returned proxy handle alive for the whole run.
pub(crate) async fn transport_from_args(
    args: &[String],
) -> Result<(Option<RouteProxy>, LoopbackProxyTransport), String> {
    let provider = parse_flag(args, "--provider")?;
    let base_url = parse_flag(args, "--base-url")?;
    if provider.is_none() && base_url.is_none() {
        if let Some(flag) = ROUTE_ONLY.iter().find(|f| present(args, f)) {
            return Err(format!("{flag} requires --provider or --base-url"));
        }
        return Ok((None, loopback(args)?));
    }
    if let Some(flag) = LOOPBACK_ONLY.iter().find(|f| present(args, f)) {
        return Err(format!(
            "{flag} cannot be combined with --provider or --base-url"
        ));
    }
    let route = match (provider, base_url) {
        (Some(_), Some(_)) => Err("--provider and --base-url are mutually exclusive".to_owned()),
        (Some(_), None) if present(args, "--protocol") => {
            Err("--protocol applies to --base-url; a --provider fixes it".to_owned())
        }
        (Some(name), None) => HttpsRoute::preset(name).map_err(|e| e.to_string()),
        (None, Some(url)) => {
            HttpsRoute::from_base_url(url, protocol(args)?).map_err(|e| e.to_string())
        }
        (None, None) => Err("missing --provider or --base-url".to_owned()),
    }?;
    let egress = egress(args)?;
    let credential = parse_flag(args, "--credential")?
        .ok_or_else(|| "missing required --credential <keychain://service/account>".to_owned())?;
    let route = route
        .with_credential(credential)
        .map_err(|e| e.to_string())?
        .with_egress(egress);
    let mut session = [0u8; 16];
    getrandom::fill(&mut session).map_err(|_| "session id generation failed".to_owned())?;
    let (proxy, transport) = RouteProxy::spawn(&route, &proxy_bin(args)?, SessionId(session))
        .await
        .map_err(|e| e.to_string())?;
    Ok((Some(proxy), transport))
}

fn protocol(args: &[String]) -> Result<WireProtocol, String> {
    let raw = parse_flag(args, "--protocol")?.unwrap_or("openai");
    WireProtocol::parse_slug(raw).ok_or_else(|| format!("unknown --protocol '{raw}'"))
}

/// The operator ceiling for provider traffic. It never widens tool egress.
fn egress(args: &[String]) -> Result<EgressTier, String> {
    match parse_flag(args, "--egress")? {
        None | Some("airgap-local") => Ok(EgressTier::AirgapLocal),
        Some("lan-vpn-mesh") => Ok(EgressTier::LanVpnMesh),
        Some("internet-relay") => Ok(EgressTier::InternetRelay),
        Some(_) => {
            Err("invalid --egress; use airgap-local, lan-vpn-mesh, or internet-relay".to_owned())
        }
    }
}

/// `--proxy-bin`, else the `srx-proxy` installed beside this binary. `PATH` is not searched.
fn proxy_bin(args: &[String]) -> Result<PathBuf, String> {
    if let Some(path) = parse_flag(args, "--proxy-bin")? {
        return Ok(PathBuf::from(path));
    }
    let name = if cfg!(windows) {
        "srx-proxy.exe"
    } else {
        "srx-proxy"
    };
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(name)))
        .ok_or_else(|| "cannot locate srx-proxy; pass --proxy-bin".to_owned())
}

fn loopback(args: &[String]) -> Result<LoopbackProxyTransport, String> {
    let host = parse_flag(args, "--host")?.unwrap_or("127.0.0.1");
    let port_raw =
        parse_flag(args, "--port")?.ok_or_else(|| "missing required --port".to_owned())?;
    let port: u16 = port_raw
        .parse()
        .map_err(|_| format!("invalid --port '{port_raw}'"))?;
    let mut transport = LoopbackProxyTransport::new(host, port)
        .map_err(|e| e.to_string())?
        .with_protocol(protocol(args)?);
    if let Some(up_host) = parse_flag(args, "--upstream-host")? {
        transport = transport
            .with_upstream_host(up_host)
            .map_err(|e| e.to_string())?;
    }
    if let Some(req_path) = parse_flag(args, "--request-path")? {
        transport = transport
            .with_request_path(req_path)
            .map_err(|e| e.to_string())?;
    }
    if args.iter().any(|a| a == "--receipt-stdin") {
        let mut seed = read_receipt_stdin_bounded(std::io::stdin().lock())?;
        transport = transport.with_receipt_seed(seed);
        seed.fill(0);
        std::hint::black_box(&seed);
    }
    Ok(transport)
}

fn read_receipt_stdin_bounded<R: Read>(reader: R) -> Result<[u8; 32], String> {
    let mut raw = ScrubbedBytes(Vec::new());
    reader
        .take(MAX_RECEIPT_STDIN_BYTES + 1)
        .read_to_end(&mut raw.0)
        .map_err(|e| format!("read --receipt-stdin: {e}"))?;
    if raw.0.len() as u64 > MAX_RECEIPT_STDIN_BYTES {
        return Err(format!(
            "--receipt-stdin exceeds {MAX_RECEIPT_STDIN_BYTES} bytes"
        ));
    }
    let text = std::str::from_utf8(&raw.0)
        .map_err(|_| "--receipt-stdin must be valid UTF-8".to_owned())?;
    receipt_seed(text.trim())
}

fn receipt_seed(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--receipt-stdin requires 64 hex characters".to_owned());
    }
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid --receipt-stdin hex".to_owned())?;
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn receipt_stdin_is_bounded_and_validated() {
        let valid = format!("{}\n", "ab".repeat(32));
        assert_eq!(
            read_receipt_stdin_bounded(Cursor::new(valid)),
            Ok([0xab; 32])
        );
        assert!(read_receipt_stdin_bounded(Cursor::new("a".repeat(129))).is_err());
        assert!(read_receipt_stdin_bounded(Cursor::new("abcd")).is_err());
        assert!(read_receipt_stdin_bounded(Cursor::new("zz".repeat(32))).is_err());
    }

    #[test]
    fn loopback_accepts_request_path_and_rejects_traversal() {
        let ok_or: Vec<String> = [
            "--port",
            "8080",
            "--request-path",
            "/api/v1/chat/completions",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(loopback(&ok_or).is_ok());

        let ok_gem: Vec<String> = [
            "--port",
            "8080",
            "--request-path",
            "/v1beta/openai/chat/completions",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(loopback(&ok_gem).is_ok());

        let bad: Vec<String> = ["--port", "8080", "--request-path", "/v1/../secret"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(loopback(&bad).is_err());
    }
}
