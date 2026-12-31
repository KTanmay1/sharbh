//! Bounded, loopback-only model-list query for a local inference engine.
//!
//! The live chat turn calls this only when the session model is the internal
//! `sharbh-local-default` sentinel. It reads the model list from the same
//! loopback address the turn uses, so `srxd` can pick a model the engine
//! serves instead of sending a name no engine knows.
//!
//! The engine answer is untrusted. This module caps the bytes it reads, caps
//! the model count, and sanitizes every model name. It never copies a server
//! error body.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
const IO_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_RESP_BYTES: usize = 256 * 1024;
const MAX_MODELS: usize = 8;
const MAX_NAME_CHARS: usize = 96;
const MAX_MODEL_ID_CHARS: usize = 128;

/// Outcome of a model-list query against a local engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModelListOutcome {
    /// The engine listed one or more usable local models (sanitized and capped).
    Models(Vec<String>),
    /// An Ollama engine answered but lists no usable local model.
    EmptyOllama,
    /// No usable list answer. The caller keeps the earlier behavior.
    Unavailable,
}

/// Maps a validated loopback host to its IP. The caller already limits the host
/// to a loopback name, so a miss means a caller bug, not external input.
fn loopback_ip(host: &str) -> Option<IpAddr> {
    match host {
        "127.0.0.1" | "localhost" => Some(IpAddr::from([127, 0, 0, 1])),
        "::1" => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        _ => None,
    }
}

/// Reads one small HTTP/1.0 GET body from a loopback engine. It caps total
/// bytes, times out on a slow server, and de-chunks a chunked body.
fn http_get(ip: IpAddr, port: u16, path: &str) -> Option<(u16, Vec<u8>)> {
    let addr = SocketAddr::new(ip, port);
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    let host_hdr = match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > MAX_RESP_BYTES {
                    return None;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(raw.get(..split)?).ok()?;
    let status_line = head.lines().next()?;
    let code = status_line
        .strip_prefix("HTTP/1.0 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.1 "))?
        .split(' ')
        .next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code.parse().ok()?;
    let body = raw.get(split.saturating_add(4)..)?.to_vec();
    let lower_head = head.to_ascii_lowercase();
    let body = if lower_head.contains("transfer-encoding") && lower_head.contains("chunked") {
        dechunk(&body)?
    } else {
        body
    };
    Some((status, body))
}

/// Decodes a simple chunked body. It rejects a malformed or oversized stream.
fn dechunk(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let pos = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_hex = std::str::from_utf8(rest.get(..pos)?).ok()?;
        let size_hex = size_hex.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        rest = rest.get(pos.saturating_add(2)..)?;
        if size == 0 {
            break;
        }
        let chunk = rest.get(..size)?;
        out.extend_from_slice(chunk);
        if out.len() > MAX_RESP_BYTES {
            return None;
        }
        rest = rest.get(size.saturating_add(2)..)?;
    }
    Some(out)
}

/// Returns a sanitized model name, or `None` when the name holds control,
/// invisible, or whitespace characters. The name must match the form `srxd`
/// accepts as a model id, so the picked model is always a safe `--model` value.
fn sanitize_model_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || srx_proto::is_invisible_format(c))
    {
        return None;
    }
    // A cut name is another model, so skip a name that is too long.
    if trimmed.chars().count() > MAX_MODEL_ID_CHARS {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Returns a short, display-safe form of a requested model name for an error
/// message. It drops control and invisible characters and caps the length.
pub(crate) fn sanitize_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !srx_proto::is_invisible_format(*c))
        .take(MAX_NAME_CHARS)
        .collect()
}

/// `true` when the name looks like an embedding-only model, which cannot answer
/// a chat turn.
fn is_embedding_name(name: &str) -> bool {
    name.to_ascii_lowercase().contains("embed")
}

fn push_unique(out: &mut Vec<String>, name: String) {
    if !out.contains(&name) && out.len() < MAX_MODELS {
        out.push(name);
    }
}

/// Parses an Ollama `/api/tags` body. It skips remote, `:cloud`, and embedding
/// entries, matching the local-only rule in `adr/0011-inference.md`.
fn parse_ollama_tags(body: &[u8]) -> Option<Vec<String>> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let models = val.get("models")?.as_array()?;
    let mut out = Vec::new();
    for m in models {
        if m.get("remote_host").is_some_and(|v| !v.is_null()) {
            continue;
        }
        let Some(name) = m.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(":cloud") || lower.ends_with(":latest-cloud") {
            continue;
        }
        let Some(clean) = sanitize_model_name(name) else {
            continue;
        };
        if is_embedding_name(&clean) {
            continue;
        }
        push_unique(&mut out, clean);
    }
    Some(out)
}

/// Parses an OpenAI-compatible `/v1/models` body (LM Studio, llama-server,
/// vLLM, and Ollama's compatibility route).
fn parse_openai_models(body: &[u8]) -> Option<Vec<String>> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let data = val.get("data")?.as_array()?;
    let mut out = Vec::new();
    for m in data {
        let Some(id) = m.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(clean) = sanitize_model_name(id) else {
            continue;
        };
        if is_embedding_name(&clean) {
            continue;
        }
        push_unique(&mut out, clean);
    }
    Some(out)
}

/// Queries the model list of a local engine on a loopback address. It tries the
/// Ollama `/api/tags` route first for its richer local-only filter, then the
/// OpenAI-compatible `/v1/models` route.
pub(crate) fn query_local_models(host: &str, port: u16) -> ModelListOutcome {
    let Some(ip) = loopback_ip(host) else {
        return ModelListOutcome::Unavailable;
    };
    if let Some((200, body)) = http_get(ip, port, "/api/tags")
        && let Some(models) = parse_ollama_tags(&body)
    {
        if models.is_empty() {
            return ModelListOutcome::EmptyOllama;
        }
        return ModelListOutcome::Models(models);
    }
    if let Some((200, body)) = http_get(ip, port, "/v1/models")
        && let Some(models) = parse_openai_models(&body)
    {
        // Some servers answer a chat but list no model, so an empty list decides nothing.
        if !models.is_empty() {
            return ModelListOutcome::Models(models);
        }
    }
    ModelListOutcome::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ollama_tags_keeps_local_and_drops_cloud_and_embed() {
        let body = br#"{"models":[
            {"name":"llama3.2:latest"},
            {"name":"gpt-oss:cloud"},
            {"name":"nomic-embed-text:latest"},
            {"name":"qwen2.5-coder:7b","remote_host":"example.com"},
            {"name":"mistral:7b"}
        ]}"#;
        let got = parse_ollama_tags(body).unwrap();
        assert_eq!(
            got,
            vec!["llama3.2:latest".to_owned(), "mistral:7b".to_owned()]
        );
    }

    #[test]
    fn parse_ollama_tags_empty_when_only_cloud_or_embed() {
        let body = br#"{"models":[{"name":"gpt-oss:cloud"},{"name":"nomic-embed-text:latest"}]}"#;
        assert_eq!(parse_ollama_tags(body).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn parse_openai_models_reads_ids_and_drops_embed() {
        let body = br#"{"object":"list","data":[{"id":"qwen2.5-coder-7b-instruct"},{"id":"text-embedding-3-small"}]}"#;
        assert_eq!(
            parse_openai_models(body).unwrap(),
            vec!["qwen2.5-coder-7b-instruct".to_owned()]
        );
    }

    #[test]
    fn sanitize_model_name_rejects_whitespace_and_control() {
        assert!(sanitize_model_name("llama 3").is_none());
        assert!(sanitize_model_name("llama\u{0007}3").is_none());
        assert_eq!(
            sanitize_model_name("  llama3.2:latest  ").as_deref(),
            Some("llama3.2:latest")
        );
    }

    #[test]
    fn model_count_is_capped() {
        let names: Vec<String> = (0..20).map(|i| format!("{{\"name\":\"m{i}\"}}")).collect();
        let body = format!("{{\"models\":[{}]}}", names.join(",")).into_bytes();
        assert_eq!(parse_ollama_tags(&body).unwrap().len(), MAX_MODELS);
    }

    #[test]
    fn dechunk_decodes_a_simple_stream() {
        let body = b"19\r\n{\"models\":[{\"name\":\"x\"}]}\r\n0\r\n\r\n";
        let decoded = dechunk(body).unwrap();
        assert_eq!(parse_ollama_tags(&decoded).unwrap(), vec!["x".to_owned()]);
    }

    #[test]
    fn query_local_models_reads_a_live_loopback_ollama() {
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let body = br#"{"models":[{"name":"llama3.2:latest"},{"name":"nomic-embed-text:latest"}]}"#;
                let resp = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        let got = query_local_models("127.0.0.1", port);
        let _ = handle.join();
        assert_eq!(
            got,
            ModelListOutcome::Models(vec!["llama3.2:latest".to_owned()])
        );
    }

    #[test]
    fn query_local_models_reports_empty_ollama() {
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let body = br#"{"models":[]}"#;
                let resp = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        let got = query_local_models("127.0.0.1", port);
        let _ = handle.join();
        assert_eq!(got, ModelListOutcome::EmptyOllama);
    }
}
