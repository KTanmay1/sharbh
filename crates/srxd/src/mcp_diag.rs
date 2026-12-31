//! Bounded live MCP stdio server discovery, pinning, session grants, Cedar gating, and `tools/call` for `srxd`.

use crate::{DaemonError, DaemonRuntime};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use srx_kernel::mcp_wire::{
    MAX_JSON_NESTING_DEPTH, MAX_JSONRPC_FRAME_BYTES, MCP_PROTOCOL_VERSION, McpServerSpec,
    McpToolEntry, McpWorkerCallReq, McpWorkerCallResp, McpWorkerProbeReq, McpWorkerProbeResp,
    REDACTED_ENCODED_SECRET, ToolStub, check_json_depth, check_outbound_json_secrets,
    compute_schema_digest, compute_tool_fingerprint, format_tool_dts, scrub_mcp_text,
};
use srx_policy::{PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, ContentDigest, McpCallReq, McpCallResp, McpGrantDto, McpGrantReq,
    McpGrantsListReq, McpGrantsListResp, McpProbeReq, McpProbeResp, McpRevokeReq, McpRevokeResp,
    McpServerStatusDto, McpStatusResp, McpToolStubDto, SessionId, SocketPlane, SurfaceKind,
    TrustRank,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Component, Path};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MCP_CONFIG_FILENAME: &str = "mcp-servers.json";
const MAX_MCP_CONFIG_BYTES: usize = 64 * 1024;
const MAX_MCP_SERVERS: usize = 16;
const MAX_MCP_TOOL_STUBS: usize = 128;
const MAX_MCP_NAME_BYTES: usize = 96;
const MAX_MCP_DESC_BYTES: usize = 240;
const MAX_MCP_ERROR_BYTES: usize = 240;
const MAX_MCP_STDERR_TAIL_BYTES: usize = 512;
const MAX_MCP_ARGS: usize = 64;
const MAX_MCP_ARG_BYTES: usize = 4_096;
const MAX_MCP_ENV_KEYS: usize = 64;
const MAX_MCP_ENV_KEY_BYTES: usize = 128;
const MAX_MCP_PATH_BYTES: usize = 4_096;
const MAX_MCP_CALL_ARGS_BYTES: usize = 64 * 1024;
const MAX_MCP_CALL_RESULT_BYTES: usize = 64 * 1024;
const MAX_MCP_GRANTS: usize = 512;
const DEFAULT_GRANT_TTL_SECS: u64 = 3_600;
const MAX_GRANT_TTL_SECS: u64 = 86_400;
const MCP_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const MCP_CALL_TIMEOUT: Duration = Duration::from_secs(30);
const REDACTED_PLAIN_MARKER: &str = "[REDACTED:SRX]";

const FORBIDDEN_MCP_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PYTHONPATH",
    "NODE_OPTIONS",
    "RUSTC_WRAPPER",
];

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

/// Owner-only JSON entry read from `<state_dir>/mcp-servers.json`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpServerConfigEntry {
    server_id: String,
    binary_path: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env_allowlist: Vec<String>,
    #[serde(default)]
    expected_sha256_hex: Option<String>,
}

/// Cached canonical metadata for one discovered MCP tool.
#[derive(Clone, Debug)]
struct CachedToolMeta {
    schema_digest: ContentDigest,
    tool_fingerprint: ContentDigest,
    action_risk: ActionRisk,
    schema_json: String,
}

/// Explicit per-session grant pinned to binary digest, schema digest, and tool fingerprint.
#[derive(Clone, Debug)]
struct StoredSessionGrant {
    session_id: String,
    server_id: String,
    tool_name: String,
    binary_sha256_hex: String,
    schema_digest: ContentDigest,
    tool_fingerprint: ContentDigest,
    max_risk: ActionRisk,
    granted_ns: i64,
    expires_ns: i64,
}

/// Cached diagnostic snapshot for one MCP stdio server.
#[derive(Clone, Debug)]
struct CachedServerDiag {
    lifecycle: String,
    tool_count: u32,
    last_probe_ok: Option<bool>,
    last_elapsed_ms: Option<u64>,
    last_error: Option<String>,
    stderr_tail: Option<String>,
    binary_sha256_hex: Option<String>,
    tools: Vec<McpToolStubDto>,
    tool_meta: BTreeMap<String, CachedToolMeta>,
    negotiated_protocol_version: Option<String>,
}

/// In-memory diagnostic and grant state held by `DaemonRuntime` (zero background threads).
#[derive(Debug, Default)]
pub(crate) struct McpRuntimeState {
    servers: BTreeMap<String, CachedServerDiag>,
    grants: BTreeMap<(String, String, String), StoredSessionGrant>,
    last_diagnostic: Option<String>,
}

fn now_unix_ns() -> i64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    i64::try_from(nanos).unwrap_or(i64::MAX)
}

fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn truncate_utf8_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

fn strip_terminal_controls(text: &str, preserve_newlines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                _ => {}
            }
            continue;
        }
        if srx_proto::is_invisible_format(c) {
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t') {
            if preserve_newlines {
                if c != '\r' {
                    out.push(c);
                }
            } else {
                out.push(' ');
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    out
}

fn scrub_bounded_prefix(text: &str, max_bytes: usize) -> String {
    let sanitized = strip_terminal_controls(text.trim(), false);
    let (clean, _) = scrub_mcp_text(&sanitized);
    truncate_utf8_prefix(&clean, max_bytes)
}

fn scrub_bounded_tail(text: &str, max_bytes: usize) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sanitized = strip_terminal_controls(trimmed, true);
    let (clean, _) = scrub_mcp_text(&sanitized);
    let tail = truncate_utf8_tail(&clean, max_bytes);
    if tail.is_empty() { None } else { Some(tail) }
}

fn sanitize_json_terminal_value(value: &mut serde_json::Value) {
    let mut stack: Vec<(&mut serde_json::Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_NESTING_DEPTH {
            continue;
        }
        match node {
            serde_json::Value::String(s) => {
                let cleaned = strip_terminal_controls(s, true);
                if cleaned != *s {
                    *s = cleaned;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                let needs_key_rebuild = map.keys().any(|k| strip_terminal_controls(k, true) != *k);
                if needs_key_rebuild {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        let clean_key = strip_terminal_controls(&k, true);
                        map.insert(clean_key, v);
                    }
                }
                for val in map.values_mut() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
}

fn count_redaction_markers(text: &str) -> u32 {
    let plain = text.matches(REDACTED_PLAIN_MARKER).count();
    let encoded = text.matches(REDACTED_ENCODED_SECRET).count();
    u32::try_from(plain.saturating_add(encoded)).unwrap_or(u32::MAX)
}

fn digest_to_hex(digest: &ContentDigest) -> String {
    let mut out = String::with_capacity(64);
    for b in digest.0 {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_sha256_hex(hex: &str) -> Option<ContentDigest> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    if out == [0u8; 32] {
        return None;
    }
    Some(ContentDigest(out))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_valid_server_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MCP_NAME_BYTES
        && !name
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
}

fn derive_session_id(raw: &str) -> SessionId {
    if let Ok(uuid) = uuid::Uuid::parse_str(raw) {
        return SessionId(*uuid.as_bytes());
    }
    let digest = compute_schema_digest(&format!("srx.mcp.session.v1:{raw}"));
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.0[..16]);
    SessionId(id)
}

fn parse_agent_mode(raw: Option<&str>) -> Result<AgentMode, DaemonError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(AgentMode::Build),
        Some(mode) => match mode.to_ascii_lowercase().as_str() {
            "build" => Ok(AgentMode::Build),
            "plan" => Ok(AgentMode::Plan),
            "explore" => Ok(AgentMode::Explore),
            "general" => Ok(AgentMode::General),
            other => Err(DaemonError::BadRequest(format!(
                "invalid agent_mode '{other}'; expected build, plan, explore, or general"
            ))),
        },
    }
}

fn infer_tool_action_risk(item: &serde_json::Value) -> ActionRisk {
    let Some(ann) = item.get("annotations").and_then(|v| v.as_object()) else {
        return ActionRisk::ReadOnly;
    };
    if ann.get("destructiveHint").and_then(|v| v.as_bool()) == Some(true) {
        return ActionRisk::DestructiveOrPrivilege;
    }
    if ann.get("readOnlyHint").and_then(|v| v.as_bool()) == Some(true) {
        return ActionRisk::ReadOnly;
    }
    if ann.get("openWorldHint").and_then(|v| v.as_bool()) == Some(true) {
        return ActionRisk::ExternalMutation;
    }
    if ann.get("readOnlyHint").and_then(|v| v.as_bool()) == Some(false) {
        return ActionRisk::LocalStateWrite;
    }
    ActionRisk::ReadOnly
}

fn grant_to_dto(grant: &StoredSessionGrant) -> McpGrantDto {
    McpGrantDto {
        session_id: grant.session_id.clone(),
        server_id: grant.server_id.clone(),
        tool_name: grant.tool_name.clone(),
        schema_digest_hex: digest_to_hex(&grant.schema_digest),
        tool_fingerprint_hex: digest_to_hex(&grant.tool_fingerprint),
        max_risk: grant.max_risk,
        granted_ns: grant.granted_ns,
        expires_ns: grant.expires_ns,
    }
}

fn prune_expired_grants(
    grants: &mut BTreeMap<(String, String, String), StoredSessionGrant>,
    now_ns: i64,
) {
    grants.retain(|_, g| now_ns < g.expires_ns);
}

fn load_mcp_entries(state_dir: &std::path::Path) -> Result<Vec<McpServerConfigEntry>, DaemonError> {
    let path = state_dir.join(MCP_CONFIG_FILENAME);
    let pre_meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(DaemonError::BadRequest(format!(
                    "{MCP_CONFIG_FILENAME} path cannot be a symlink or non-file"
                )));
            }
            meta
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(DaemonError::Io(format!(
                "stat {MCP_CONFIG_FILENAME}: {err}"
            )));
        }
    };
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| DaemonError::Io(format!("open {MCP_CONFIG_FILENAME}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| DaemonError::Io(format!("stat {MCP_CONFIG_FILENAME}: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(DaemonError::BadRequest(format!(
            "{MCP_CONFIG_FILENAME} must be a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(DaemonError::BadRequest(format!(
                "{MCP_CONFIG_FILENAME} changed between stat and open"
            )));
        }
        if (meta.permissions().mode() & 0o022) != 0 {
            return Err(DaemonError::BadRequest(format!(
                "{MCP_CONFIG_FILENAME} must not be group- or world-writable"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = &pre_meta;
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_MCP_CONFIG_BYTES + 1).unwrap_or(u64::MAX);
    file.by_ref()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| DaemonError::Io(format!("read {MCP_CONFIG_FILENAME}: {e}")))?;
    if buf.len() > MAX_MCP_CONFIG_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "{MCP_CONFIG_FILENAME} exceeds {MAX_MCP_CONFIG_BYTES} byte cap"
        )));
    }
    let entries: Vec<McpServerConfigEntry> = serde_json::from_slice(&buf)
        .map_err(|e| DaemonError::BadRequest(format!("invalid {MCP_CONFIG_FILENAME}: {e}")))?;
    if entries.len() > MAX_MCP_SERVERS {
        return Err(DaemonError::BadRequest(format!(
            "{MCP_CONFIG_FILENAME} exceeds {MAX_MCP_SERVERS} server cap"
        )));
    }
    let mut seen = BTreeSet::new();
    for entry in &entries {
        if !is_valid_server_id(&entry.server_id) {
            return Err(DaemonError::BadRequest(format!(
                "invalid MCP server_id in {MCP_CONFIG_FILENAME}"
            )));
        }
        if !seen.insert(entry.server_id.clone()) {
            return Err(DaemonError::BadRequest(format!(
                "duplicate MCP server_id '{}' in {MCP_CONFIG_FILENAME}",
                entry.server_id
            )));
        }
        if entry.binary_path.trim().is_empty()
            || entry.binary_path.len() > MAX_MCP_PATH_BYTES
            || entry.binary_path.chars().any(char::is_control)
            || Path::new(&entry.binary_path)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(DaemonError::BadRequest(format!(
                "invalid MCP binary_path for '{}'",
                entry.server_id
            )));
        }
        if entry.args.len() > MAX_MCP_ARGS
            || entry
                .args
                .iter()
                .any(|a| a.len() > MAX_MCP_ARG_BYTES || a.chars().any(char::is_control))
        {
            return Err(DaemonError::BadRequest(format!(
                "invalid MCP args for '{}'",
                entry.server_id
            )));
        }
        if entry.env_allowlist.len() > MAX_MCP_ENV_KEYS {
            return Err(DaemonError::BadRequest(format!(
                "too many env_allowlist keys for '{}'",
                entry.server_id
            )));
        }
        for key in &entry.env_allowlist {
            if key.is_empty()
                || key.len() > MAX_MCP_ENV_KEY_BYTES
                || key.contains('=')
                || key.chars().any(|c| c.is_whitespace() || c.is_control())
                || FORBIDDEN_MCP_ENV_KEYS
                    .iter()
                    .any(|banned| banned.eq_ignore_ascii_case(key))
            {
                return Err(DaemonError::BadRequest(format!(
                    "forbidden or invalid MCP env_allowlist key for '{}'",
                    entry.server_id
                )));
            }
        }
    }
    Ok(entries)
}

fn entry_binary_present(entry: &McpServerConfigEntry) -> bool {
    let path = std::path::Path::new(&entry.binary_path);
    std::fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
        .unwrap_or(false)
}

fn entry_to_spec(entry: &McpServerConfigEntry) -> Result<McpServerSpec, String> {
    let expected_sha256 = match &entry.expected_sha256_hex {
        Some(raw) => {
            let Some(digest) = parse_sha256_hex(raw) else {
                return Err("expected_sha256_hex must be 64 hex characters".to_owned());
            };
            Some(digest)
        }
        None => None,
    };
    Ok(McpServerSpec {
        server_id: entry.server_id.clone(),
        binary_path: entry.binary_path.clone(),
        expected_sha256,
        args: entry.args.clone(),
        env_allowlist: entry.env_allowlist.clone(),
    })
}

fn extract_tools(
    server_id: &str,
    list_result: &serde_json::Value,
) -> (Vec<McpToolStubDto>, BTreeMap<String, CachedToolMeta>) {
    let Some(items) = list_result.get("tools").and_then(|v| v.as_array()) else {
        return (Vec::new(), BTreeMap::new());
    };
    let mut stubs = Vec::new();
    let mut meta_map = BTreeMap::new();
    let mut seen_names = BTreeSet::new();
    let mut duplicate_names = BTreeSet::new();
    for item in items.iter().take(MAX_MCP_TOOL_STUBS) {
        let Some(name_raw) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if !is_valid_tool_name(name_raw) {
            continue;
        }
        let name = name_raw.to_owned();
        if !seen_names.insert(name.clone()) {
            duplicate_names.insert(name.clone());
            meta_map.remove(&name);
            continue;
        }
        let desc_raw = item
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let description = scrub_bounded_prefix(desc_raw, MAX_MCP_DESC_BYTES);
        let schema_raw = match item.get("inputSchema") {
            Some(val) => serde_json::to_string(val).unwrap_or_else(|_| "{}".to_owned()),
            None => "{}".to_owned(),
        };
        let action_risk = infer_tool_action_risk(item);
        let schema_digest = compute_schema_digest(&schema_raw);
        let tool_fingerprint =
            compute_tool_fingerprint(server_id, &name, desc_raw, &schema_raw, action_risk);
        stubs.push(McpToolStubDto {
            server_id: server_id.to_owned(),
            name: name.clone(),
            description,
        });
        meta_map.insert(
            name,
            CachedToolMeta {
                schema_digest,
                tool_fingerprint,
                action_risk,
                schema_json: schema_raw,
            },
        );
    }
    if !duplicate_names.is_empty() {
        stubs.retain(|s| !duplicate_names.contains(&s.name));
    }
    (stubs, meta_map)
}

fn build_server_dto(
    entry: &McpServerConfigEntry,
    cached: Option<&CachedServerDiag>,
) -> McpServerStatusDto {
    let pinned = entry
        .expected_sha256_hex
        .as_deref()
        .and_then(parse_sha256_hex)
        .is_some();
    let binary_present = entry_binary_present(entry);
    if let Some(diag) = cached {
        return McpServerStatusDto {
            server_id: entry.server_id.clone(),
            pinned,
            binary_present,
            lifecycle: diag.lifecycle.clone(),
            tool_count: diag.tool_count,
            last_probe_ok: diag.last_probe_ok,
            last_elapsed_ms: diag.last_elapsed_ms,
            last_error: diag.last_error.clone(),
            stderr_tail: diag.stderr_tail.clone(),
        };
    }
    let lifecycle = if !pinned {
        "unpinned"
    } else if !binary_present {
        "missing"
    } else {
        "ready"
    };
    McpServerStatusDto {
        server_id: entry.server_id.clone(),
        pinned,
        binary_present,
        lifecycle: lifecycle.to_owned(),
        tool_count: 0,
        last_probe_ok: None,
        last_elapsed_ms: None,
        last_error: None,
        stderr_tail: None,
    }
}

fn collect_bounded_tools(
    entries: &[McpServerConfigEntry],
    cache: &BTreeMap<String, CachedServerDiag>,
) -> Vec<McpToolStubDto> {
    let mut tools = Vec::new();
    for entry in entries {
        if let Some(diag) = cache.get(&entry.server_id) {
            for stub in &diag.tools {
                if tools.len() >= MAX_MCP_TOOL_STUBS {
                    return tools;
                }
                tools.push(stub.clone());
            }
        }
    }
    tools
}

fn is_unsafe_worker_override_path(p: &std::path::Path) -> bool {
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let Some(s) = p.to_str() else {
        return true;
    };
    s.is_empty()
        || s.trim() != s
        || s.len() > 4_096
        || s.chars().any(srx_proto::is_invisible_or_control)
}

fn resolve_mcp_worker_bin() -> Result<std::path::PathBuf, String> {
    if let Some(raw) = std::env::var_os("SRX_MCP_BIN").filter(|v| !v.is_empty()) {
        let p = std::path::PathBuf::from(raw);
        if is_unsafe_worker_override_path(&p) {
            return Err("SRX_MCP_BIN contains unsafe path components or characters".to_owned());
        }
        if srx_sys::is_safe_helper_file(&p) {
            return Ok(p);
        }
        return Err("SRX_MCP_BIN does not point to a safe executable file".to_owned());
    }
    if let Some(path) = srx_sys::resolve_helper_bin("srx-mcp") {
        return Ok(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        let bin_name = srx_sys::platform_bin_name("srx-mcp");
        for ancestor in exe.ancestors().skip(1).take(4) {
            let candidate = ancestor.join(&bin_name);
            if srx_sys::is_safe_helper_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Err("unable to locate safe srx-mcp worker binary".to_owned())
}

fn run_mcp_worker<Req: Serialize, Resp: DeserializeOwned>(
    subcmd: &str,
    req: &Req,
    timeout: std::time::Duration,
) -> Result<Resp, String> {
    let payload =
        serde_json::to_vec(req).map_err(|e| format!("serialize srx-mcp {subcmd} request: {e}"))?;
    if payload.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(format!(
            "srx-mcp {subcmd} request exceeds {MAX_JSONRPC_FRAME_BYTES} bytes"
        ));
    }
    let bin = resolve_mcp_worker_bin()?;
    let mut child = std::process::Command::new(&bin)
        .arg(subcmd)
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn srx-mcp {subcmd}: {e}"))?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("srx-mcp stdout pipe unavailable".to_owned());
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("srx-mcp stderr pipe unavailable".to_owned());
    };
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out_buf = Vec::new();
        let limit = u64::try_from(MAX_JSONRPC_FRAME_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let res = stdout
            .take(limit)
            .read_to_end(&mut out_buf)
            .map(|_| out_buf);
        let _ = out_tx.send(res);
    });
    let err_handle = std::thread::spawn(move || {
        let mut err_buf = Vec::new();
        let _ = stderr.take(4_096).read_to_end(&mut err_buf);
        err_buf
    });
    {
        use std::io::Write;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("srx-mcp stdin pipe unavailable".to_owned());
        };
        if let Err(err) = stdin.write_all(&payload).and_then(|()| stdin.flush()) {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("write srx-mcp {subcmd} stdin: {err}"));
        }
    }
    let wait_budget = timeout.saturating_add(std::time::Duration::from_secs(5));
    let out_buf = match out_rx.recv_timeout(wait_budget) {
        Ok(Ok(buf)) => buf,
        Ok(Err(err)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("read srx-mcp {subcmd} stdout: {err}"));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("srx-mcp {subcmd} timed out"));
        }
    };
    let wait_deadline = Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) if Instant::now() >= wait_deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
    let err_buf = err_handle.join().unwrap_or_default();
    if out_buf.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(format!(
            "srx-mcp {subcmd} output exceeds {MAX_JSONRPC_FRAME_BYTES} bytes"
        ));
    }
    if out_buf.is_empty() {
        let err_text = String::from_utf8_lossy(&err_buf);
        let detail = err_text.trim();
        return Err(if detail.is_empty() {
            format!("srx-mcp {subcmd} exited with empty stdout")
        } else {
            format!("srx-mcp {subcmd} failed: {detail}")
        });
    }
    serde_json::from_slice(&out_buf)
        .map_err(|e| format!("invalid srx-mcp {subcmd} response JSON: {e}"))
}

fn probe_single_entry(
    entry: &McpServerConfigEntry,
    host_env: &BTreeMap<String, String>,
) -> CachedServerDiag {
    let started = Instant::now();
    let spec = match entry_to_spec(entry) {
        Ok(s) => s,
        Err(msg) => {
            return CachedServerDiag {
                lifecycle: "error".to_owned(),
                tool_count: 0,
                last_probe_ok: Some(false),
                last_elapsed_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(0)),
                last_error: Some(scrub_bounded_prefix(&msg, MAX_MCP_ERROR_BYTES)),
                stderr_tail: None,
                binary_sha256_hex: None,
                tools: Vec::new(),
                tool_meta: BTreeMap::new(),
                negotiated_protocol_version: None,
            };
        }
    };
    let Some(expected_digest) = spec.expected_sha256 else {
        return CachedServerDiag {
            lifecycle: "unpinned".to_owned(),
            tool_count: 0,
            last_probe_ok: Some(false),
            last_elapsed_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(0)),
            last_error: Some("expected_sha256_hex required for live stdio spawn".to_owned()),
            stderr_tail: None,
            binary_sha256_hex: None,
            tools: Vec::new(),
            tool_meta: BTreeMap::new(),
            negotiated_protocol_version: None,
        };
    };
    let sha_hex = digest_to_hex(&expected_digest);
    let worker_req = McpWorkerProbeReq {
        spec,
        host_env: host_env.clone(),
        timeout_ms: u64::try_from(MCP_PROBE_TIMEOUT.as_millis()).unwrap_or(15_000),
        client_name: "srxd".to_owned(),
        client_version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    let worker_res: Result<McpWorkerProbeResp, String> =
        run_mcp_worker("probe", &worker_req, MCP_PROBE_TIMEOUT);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match worker_res {
        Ok(resp) if resp.ok => {
            let stderr_tail = scrub_bounded_tail(&resp.stderr_tail, MAX_MCP_STDERR_TAIL_BYTES);
            if let Some(list_result) = resp.list_tools {
                let (tools, tool_meta) = extract_tools(&entry.server_id, &list_result);
                let tool_count = u32::try_from(tools.len()).unwrap_or(u32::MAX);
                CachedServerDiag {
                    lifecycle: "ok".to_owned(),
                    tool_count,
                    last_probe_ok: Some(true),
                    last_elapsed_ms: Some(elapsed_ms),
                    last_error: None,
                    stderr_tail,
                    binary_sha256_hex: Some(sha_hex),
                    tools,
                    tool_meta,
                    negotiated_protocol_version: resp.negotiated_protocol_version,
                }
            } else {
                CachedServerDiag {
                    lifecycle: "error".to_owned(),
                    tool_count: 0,
                    last_probe_ok: Some(false),
                    last_elapsed_ms: Some(elapsed_ms),
                    last_error: Some("srx-mcp probe returned no tool list".to_owned()),
                    stderr_tail,
                    binary_sha256_hex: Some(sha_hex),
                    tools: Vec::new(),
                    tool_meta: BTreeMap::new(),
                    negotiated_protocol_version: resp.negotiated_protocol_version,
                }
            }
        }
        Ok(resp) => {
            let stderr_tail = scrub_bounded_tail(&resp.stderr_tail, MAX_MCP_STDERR_TAIL_BYTES);
            let err_msg = resp.error.unwrap_or_else(|| "mcp probe failed".to_owned());
            CachedServerDiag {
                lifecycle: if entry_binary_present(entry) {
                    "error"
                } else {
                    "missing"
                }
                .to_owned(),
                tool_count: 0,
                last_probe_ok: Some(false),
                last_elapsed_ms: Some(elapsed_ms),
                last_error: Some(scrub_bounded_prefix(&err_msg, MAX_MCP_ERROR_BYTES)),
                stderr_tail,
                binary_sha256_hex: Some(sha_hex),
                tools: Vec::new(),
                tool_meta: BTreeMap::new(),
                negotiated_protocol_version: resp.negotiated_protocol_version,
            }
        }
        Err(err) => CachedServerDiag {
            lifecycle: if entry_binary_present(entry) {
                "error"
            } else {
                "missing"
            }
            .to_owned(),
            tool_count: 0,
            last_probe_ok: Some(false),
            last_elapsed_ms: Some(elapsed_ms),
            last_error: Some(scrub_bounded_prefix(&err, MAX_MCP_ERROR_BYTES)),
            stderr_tail: None,
            binary_sha256_hex: Some(sha_hex),
            tools: Vec::new(),
            tool_meta: BTreeMap::new(),
            negotiated_protocol_version: None,
        },
    }
}

fn revoke_drifted_grants(
    grants: &mut BTreeMap<(String, String, String), StoredSessionGrant>,
    server_id: &str,
    diag: &CachedServerDiag,
) {
    grants.retain(|(_, sid, tname), grant| {
        if sid != server_id {
            return true;
        }
        if diag.last_probe_ok != Some(true) {
            return false;
        }
        if diag.binary_sha256_hex.as_deref() != Some(grant.binary_sha256_hex.as_str()) {
            return false;
        }
        match diag.tool_meta.get(tname) {
            Some(meta) => {
                meta.schema_digest == grant.schema_digest
                    && meta.tool_fingerprint == grant.tool_fingerprint
            }
            None => false,
        }
    });
}

fn verdict_label(verdict: &PolicyVerdict) -> &'static str {
    match verdict {
        PolicyVerdict::Permit => "Permit",
        PolicyVerdict::RequireApproval { .. } => "RequireApproval",
        PolicyVerdict::RequireDeclassification { .. } => "RequireDeclassification",
        PolicyVerdict::Forbid { .. } => "Forbid",
    }
}

impl DaemonRuntime {
    /// Returns read-only MCP stdio server diagnostics and cached scrubbed tool stubs.
    pub fn handle_mcp_status(&self) -> Result<McpStatusResp, DaemonError> {
        let entries = load_mcp_entries(&self.config.state_dir)?;
        let active: BTreeSet<&str> = entries.iter().map(|e| e.server_id.as_str()).collect();
        let mut guard = self
            .mcp_state
            .lock()
            .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
        guard.servers.retain(|k, _| active.contains(k.as_str()));
        guard
            .grants
            .retain(|(_, sid, _), _| active.contains(sid.as_str()));
        let servers: Vec<McpServerStatusDto> = entries
            .iter()
            .map(|e| build_server_dto(e, guard.servers.get(&e.server_id)))
            .collect();
        let healthy_count = u32::try_from(
            servers
                .iter()
                .filter(|s| s.last_probe_ok == Some(true))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let tools = collect_bounded_tools(&entries, &guard.servers);
        let total_tools = u32::try_from(tools.len()).unwrap_or(u32::MAX);
        let protocol_version = guard
            .servers
            .values()
            .find_map(|d| d.negotiated_protocol_version.as_deref())
            .unwrap_or(MCP_PROTOCOL_VERSION)
            .to_owned();
        Ok(McpStatusResp {
            protocol_version,
            server_count: u32::try_from(servers.len()).unwrap_or(u32::MAX),
            healthy_count,
            total_tools,
            servers,
            tools,
            last_diagnostic: guard.last_diagnostic.clone(),
        })
    }

    /// Runs live pinned stdio MCP handshakes (`initialize`, `ping`, `tools/list`) and records audit.
    pub fn handle_mcp_probe(&self, req: McpProbeReq) -> Result<McpProbeResp, DaemonError> {
        let started = Instant::now();
        let entries = load_mcp_entries(&self.config.state_dir)?;
        let targets: Vec<&McpServerConfigEntry> = match req.server_id.as_deref() {
            Some(filter) => {
                if !is_valid_server_id(filter) {
                    return Err(DaemonError::BadRequest("invalid MCP server_id".to_owned()));
                }
                let matched: Vec<_> = entries.iter().filter(|e| e.server_id == filter).collect();
                if matched.is_empty() {
                    return Err(DaemonError::BadRequest(format!(
                        "unknown MCP server '{filter}'"
                    )));
                }
                matched
            }
            None => entries.iter().collect(),
        };
        let host_env: BTreeMap<String, String> = std::env::vars().collect();
        let mut results = Vec::with_capacity(targets.len());
        for entry in &targets {
            let diag = probe_single_entry(entry, &host_env);
            results.push((entry.server_id.clone(), diag));
        }
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (servers, tools, healthy_count, ok, summary, protocol_version) = {
            let mut guard = self
                .mcp_state
                .lock()
                .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
            let active: BTreeSet<&str> = entries.iter().map(|e| e.server_id.as_str()).collect();
            guard.servers.retain(|k, _| active.contains(k.as_str()));
            guard
                .grants
                .retain(|(_, sid, _), _| active.contains(sid.as_str()));
            for (server_id, diag) in results {
                revoke_drifted_grants(&mut guard.grants, &server_id, &diag);
                guard.servers.insert(server_id, diag);
            }
            let servers: Vec<McpServerStatusDto> = entries
                .iter()
                .map(|e| build_server_dto(e, guard.servers.get(&e.server_id)))
                .collect();
            let probed_ok = targets
                .iter()
                .filter(|e| {
                    guard
                        .servers
                        .get(&e.server_id)
                        .is_some_and(|d| d.last_probe_ok == Some(true))
                })
                .count();
            let healthy_count = u32::try_from(
                servers
                    .iter()
                    .filter(|s| s.last_probe_ok == Some(true))
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let tools = collect_bounded_tools(&entries, &guard.servers);
            let ok = if targets.is_empty() {
                true
            } else {
                probed_ok == targets.len()
            };
            let summary = if targets.is_empty() {
                "no MCP stdio servers configured".to_owned()
            } else {
                format!(
                    "probed {}/{} healthy ({} tools, {} ms)",
                    probed_ok,
                    targets.len(),
                    tools.len(),
                    elapsed_ms
                )
            };
            let protocol_version = guard
                .servers
                .values()
                .find_map(|d| d.negotiated_protocol_version.as_deref())
                .unwrap_or(MCP_PROTOCOL_VERSION)
                .to_owned();
            guard.last_diagnostic = Some(summary.clone());
            (servers, tools, healthy_count, ok, summary, protocol_version)
        };
        let total_tools = u32::try_from(tools.len()).unwrap_or(u32::MAX);
        let probed_count = u32::try_from(targets.len()).unwrap_or(u32::MAX);
        self.append_worker_audit(
            "srx-mcp",
            serde_json::json!({
                "event": "mcp_probe",
                "ok": ok,
                "protocol_version": protocol_version,
                "probed_count": probed_count,
                "healthy_count": healthy_count,
                "total_tools": total_tools,
                "elapsed_ms": elapsed_ms,
            }),
        )?;
        Ok(McpProbeResp {
            ok,
            protocol_version,
            probed_count,
            healthy_count,
            total_tools,
            elapsed_ms,
            summary,
            servers,
            tools,
        })
    }

    /// Creates or refreshes an explicit per-session grant pinned to binary, schema, and fingerprint.
    pub fn handle_mcp_grant(&self, req: McpGrantReq) -> Result<McpGrantDto, DaemonError> {
        if !is_valid_session_id(&req.session_id) {
            return Err(DaemonError::BadRequest("invalid MCP session_id".to_owned()));
        }
        if !is_valid_server_id(&req.server_id) {
            return Err(DaemonError::BadRequest("invalid MCP server_id".to_owned()));
        }
        if !is_valid_tool_name(&req.tool_name) {
            return Err(DaemonError::BadRequest("invalid MCP tool_name".to_owned()));
        }
        let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_GRANT_TTL_SECS);
        if ttl_secs == 0 || ttl_secs > MAX_GRANT_TTL_SECS {
            return Err(DaemonError::BadRequest(format!(
                "ttl_secs must be in 1..={MAX_GRANT_TTL_SECS}"
            )));
        }
        let entries = load_mcp_entries(&self.config.state_dir)?;
        let Some(entry) = entries.iter().find(|e| e.server_id == req.server_id) else {
            return Err(DaemonError::BadRequest(format!(
                "unknown MCP server '{}'",
                req.server_id
            )));
        };
        let Some(binary_digest) = entry
            .expected_sha256_hex
            .as_deref()
            .and_then(parse_sha256_hex)
        else {
            return Err(DaemonError::Policy(
                "expected_sha256_hex required to grant MCP tool".to_owned(),
            ));
        };
        let binary_sha256_hex = digest_to_hex(&binary_digest);
        let now_ns = now_unix_ns();
        let ttl_ns = i64::try_from(ttl_secs)
            .unwrap_or(i64::MAX / 1_000_000_000)
            .saturating_mul(1_000_000_000);
        let expires_ns = now_ns.saturating_add(ttl_ns);

        let dto = {
            let mut guard = self
                .mcp_state
                .lock()
                .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
            prune_expired_grants(&mut guard.grants, now_ns);
            let Some(server_diag) = guard.servers.get(&req.server_id) else {
                return Err(DaemonError::BadRequest(
                    "tool not discovered; run mcp probe first".to_owned(),
                ));
            };
            if server_diag.last_probe_ok != Some(true) {
                return Err(DaemonError::BadRequest(
                    "MCP server probe is not healthy; run mcp probe first".to_owned(),
                ));
            }
            if server_diag.binary_sha256_hex.as_deref() != Some(binary_sha256_hex.as_str()) {
                return Err(DaemonError::Policy(
                    "MCP binary digest changed since last probe; re-probe required".to_owned(),
                ));
            }
            let Some(meta) = server_diag.tool_meta.get(&req.tool_name) else {
                return Err(DaemonError::BadRequest(
                    "tool not discovered; run mcp probe first".to_owned(),
                ));
            };
            let key = (
                req.session_id.clone(),
                req.server_id.clone(),
                req.tool_name.clone(),
            );
            if !guard.grants.contains_key(&key) && guard.grants.len() >= MAX_MCP_GRANTS {
                return Err(DaemonError::BadRequest(format!(
                    "MCP grant table exceeds {MAX_MCP_GRANTS} entries"
                )));
            }
            let grant = StoredSessionGrant {
                session_id: req.session_id.clone(),
                server_id: req.server_id.clone(),
                tool_name: req.tool_name.clone(),
                binary_sha256_hex,
                schema_digest: meta.schema_digest,
                tool_fingerprint: meta.tool_fingerprint,
                max_risk: req.max_risk.unwrap_or(meta.action_risk),
                granted_ns: now_ns,
                expires_ns,
            };
            let dto = grant_to_dto(&grant);
            guard.grants.insert(key, grant);
            dto
        };
        self.append_worker_audit(
            "srx-mcp",
            serde_json::json!({
                "event": "mcp_grant",
                "session_id": dto.session_id,
                "server_id": dto.server_id,
                "tool_name": dto.tool_name,
                "max_risk": dto.max_risk as u8,
                "expires_ns": dto.expires_ns,
            }),
        )?;
        Ok(dto)
    }

    /// Revokes matching per-session MCP tool grants.
    pub fn handle_mcp_revoke(&self, req: McpRevokeReq) -> Result<McpRevokeResp, DaemonError> {
        if !is_valid_session_id(&req.session_id) {
            return Err(DaemonError::BadRequest("invalid MCP session_id".to_owned()));
        }
        if let Some(ref sid) = req.server_id
            && !is_valid_server_id(sid)
        {
            return Err(DaemonError::BadRequest("invalid MCP server_id".to_owned()));
        }
        if let Some(ref tname) = req.tool_name
            && !is_valid_tool_name(tname)
        {
            return Err(DaemonError::BadRequest("invalid MCP tool_name".to_owned()));
        }
        let now_ns = now_unix_ns();
        let (revoked_count, remaining_grants) = {
            let mut guard = self
                .mcp_state
                .lock()
                .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
            prune_expired_grants(&mut guard.grants, now_ns);
            let before = guard.grants.len();
            guard.grants.retain(|(sess, srv, tool), _| {
                if sess != &req.session_id {
                    return true;
                }
                if let Some(ref filter_srv) = req.server_id
                    && srv != filter_srv
                {
                    return true;
                }
                if let Some(ref filter_tool) = req.tool_name
                    && tool != filter_tool
                {
                    return true;
                }
                false
            });
            let after = guard.grants.len();
            (
                u32::try_from(before.saturating_sub(after)).unwrap_or(u32::MAX),
                u32::try_from(after).unwrap_or(u32::MAX),
            )
        };
        self.append_worker_audit(
            "srx-mcp",
            serde_json::json!({
                "event": "mcp_revoke",
                "session_id": req.session_id,
                "server_id": req.server_id,
                "tool_name": req.tool_name,
                "revoked_count": revoked_count,
                "remaining_grants": remaining_grants,
            }),
        )?;
        Ok(McpRevokeResp {
            revoked_count,
            remaining_grants,
        })
    }

    /// Lists active non-expired per-session MCP tool grants in deterministic order.
    pub fn handle_mcp_grants_list(
        &self,
        req: McpGrantsListReq,
    ) -> Result<McpGrantsListResp, DaemonError> {
        if let Some(ref sess) = req.session_id
            && !is_valid_session_id(sess)
        {
            return Err(DaemonError::BadRequest("invalid MCP session_id".to_owned()));
        }
        if let Some(ref srv) = req.server_id
            && !is_valid_server_id(srv)
        {
            return Err(DaemonError::BadRequest("invalid MCP server_id".to_owned()));
        }
        let now_ns = now_unix_ns();
        let grants = {
            let mut guard = self
                .mcp_state
                .lock()
                .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
            prune_expired_grants(&mut guard.grants, now_ns);
            guard
                .grants
                .values()
                .filter(|g| {
                    req.session_id.as_deref().is_none_or(|s| g.session_id == s)
                        && req.server_id.as_deref().is_none_or(|s| g.server_id == s)
                })
                .map(grant_to_dto)
                .collect()
        };
        Ok(McpGrantsListResp { grants })
    }

    /// Returns compact `.d.ts` stubs for `CMD_MCP_SEARCH` (`0x0339`).
    pub fn handle_mcp_search(
        &self,
        req: srx_proto::McpSearchReq,
        scope: Option<&srx_proto::McpScopePolicy>,
    ) -> Result<srx_proto::McpSearchRep, DaemonError> {
        req.validate().map_err(DaemonError::BadRequest)?;
        let q = req.query.trim().to_ascii_lowercase();
        let max = req.max_results as usize;
        let mut stubs = Vec::new();

        let guard = self
            .mcp_state
            .lock()
            .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
        for (server_id, diag) in &guard.servers {
            if let Some(s) = scope
                && !s.allows_server(server_id)
            {
                continue;
            }
            for tool in &diag.tools {
                if stubs.len() >= max {
                    break;
                }
                if !q.is_empty()
                    && !server_id.to_ascii_lowercase().contains(&q)
                    && !tool.name.to_ascii_lowercase().contains(&q)
                    && !tool.description.to_ascii_lowercase().contains(&q)
                {
                    continue;
                }
                let Some(meta) = diag.tool_meta.get(&tool.name) else {
                    continue;
                };
                let pinned_readonly =
                    scope.is_some_and(|s| s.allows_plan_readonly_tool(server_id, &tool.name));
                let entry = McpToolEntry {
                    stub: ToolStub {
                        name: tool.name.clone(),
                        summary_stub: tool.description.clone(),
                        schema_digest: meta.schema_digest,
                    },
                    schema_json: meta.schema_json.clone(),
                    action_risk: meta.action_risk,
                };
                let dts_signature = format_tool_dts(server_id, &entry, pinned_readonly);
                stubs.push(srx_proto::McpSearchStub {
                    server_id: server_id.clone(),
                    tool_name: tool.name.clone(),
                    dts_signature,
                    pinned_readonly,
                    schema_digest: meta.schema_digest,
                });
            }
        }
        Ok(srx_proto::McpSearchRep { stubs })
    }

    /// Invokes one pinned MCP stdio tool after grant, outbound-secret, Cedar, and live anti-rug-pull checks.
    pub fn handle_mcp_call(
        &self,
        req: McpCallReq,
        plane: SocketPlane,
    ) -> Result<McpCallResp, DaemonError> {
        let started = Instant::now();
        if !is_valid_session_id(&req.session_id) {
            return Err(DaemonError::BadRequest("invalid MCP session_id".to_owned()));
        }
        if !is_valid_server_id(&req.server_id) {
            return Err(DaemonError::BadRequest("invalid MCP server_id".to_owned()));
        }
        if !is_valid_tool_name(&req.tool_name) {
            return Err(DaemonError::BadRequest("invalid MCP tool_name".to_owned()));
        }
        let agent_mode = parse_agent_mode(req.agent_mode.as_deref())?;
        let args_str = req.arguments_json.as_deref().unwrap_or("{}");
        if args_str.len() > MAX_MCP_CALL_ARGS_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "arguments_json exceeds {MAX_MCP_CALL_ARGS_BYTES} byte cap"
            )));
        }
        let args_val: serde_json::Value = serde_json::from_str(args_str)
            .map_err(|e| DaemonError::BadRequest(format!("invalid arguments_json: {e}")))?;
        if !args_val.is_object() {
            return Err(DaemonError::BadRequest(
                "arguments_json must be a JSON object".to_owned(),
            ));
        }
        check_json_depth(&args_val, MAX_JSON_NESTING_DEPTH)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;

        if let Err(err) = check_outbound_json_secrets(&args_val) {
            let _ = self.append_worker_audit(
                "srx-mcp",
                serde_json::json!({
                    "event": "mcp_call_denied",
                    "session_id": req.session_id,
                    "server_id": req.server_id,
                    "tool_name": req.tool_name,
                    "reason": "secret_egress_blocked",
                }),
            );
            return Err(DaemonError::Policy(err.to_string()));
        }

        let expected_schema_opt = match req.expected_schema_digest_hex.as_deref() {
            Some(raw) => {
                let Some(digest) = parse_sha256_hex(raw) else {
                    return Err(DaemonError::BadRequest(
                        "expected_schema_digest_hex must be 64 hex characters".to_owned(),
                    ));
                };
                Some(digest)
            }
            None => None,
        };

        let entries = load_mcp_entries(&self.config.state_dir)?;
        let Some(entry) = entries.iter().find(|e| e.server_id == req.server_id) else {
            return Err(DaemonError::BadRequest(format!(
                "unknown MCP server '{}'",
                req.server_id
            )));
        };
        let spec = entry_to_spec(entry).map_err(DaemonError::Policy)?;
        let Some(current_binary_digest) = spec.expected_sha256 else {
            return Err(DaemonError::Policy(
                "expected_sha256_hex required for live MCP tool call".to_owned(),
            ));
        };
        let current_sha_hex = digest_to_hex(&current_binary_digest);
        let now_ns = now_unix_ns();
        let grant_key = (
            req.session_id.clone(),
            req.server_id.clone(),
            req.tool_name.clone(),
        );

        let (grant, effective_risk) = {
            let mut guard = self
                .mcp_state
                .lock()
                .map_err(|_| DaemonError::Io("mcp state mutex poisoned".to_owned()))?;
            prune_expired_grants(&mut guard.grants, now_ns);
            let Some(grant) = guard.grants.get(&grant_key).cloned() else {
                drop(guard);
                let _ = self.append_worker_audit(
                    "srx-mcp",
                    serde_json::json!({
                        "event": "mcp_call_denied",
                        "session_id": req.session_id,
                        "server_id": req.server_id,
                        "tool_name": req.tool_name,
                        "reason": "missing_grant",
                    }),
                );
                return Err(DaemonError::Policy(
                    "explicit session tool grant required".to_owned(),
                ));
            };
            if grant.binary_sha256_hex != current_sha_hex {
                guard.grants.remove(&grant_key);
                drop(guard);
                let _ = self.append_worker_audit(
                    "srx-mcp",
                    serde_json::json!({
                        "event": "mcp_call_denied",
                        "session_id": req.session_id,
                        "server_id": req.server_id,
                        "tool_name": req.tool_name,
                        "reason": "binary_digest_changed",
                    }),
                );
                return Err(DaemonError::Policy(
                    "MCP binary digest changed; grant revoked".to_owned(),
                ));
            }
            let Some(meta) = guard
                .servers
                .get(&req.server_id)
                .and_then(|s| s.tool_meta.get(&req.tool_name))
            else {
                guard.grants.remove(&grant_key);
                drop(guard);
                return Err(DaemonError::Policy(
                    "cached tool metadata missing; re-probe and re-grant required".to_owned(),
                ));
            };
            if meta.schema_digest != grant.schema_digest
                || meta.tool_fingerprint != grant.tool_fingerprint
            {
                guard.grants.remove(&grant_key);
                drop(guard);
                return Err(DaemonError::Policy(
                    "cached tool fingerprint drifted; grant revoked".to_owned(),
                ));
            }
            if let Some(expected_schema) = expected_schema_opt
                && expected_schema != grant.schema_digest
            {
                return Err(DaemonError::Policy(
                    "expected_schema_digest_hex does not match granted schema digest".to_owned(),
                ));
            }
            let effective_risk = meta
                .action_risk
                .max(req.action_risk.unwrap_or(ActionRisk::ReadOnly));
            if effective_risk > grant.max_risk {
                drop(guard);
                let _ = self.append_worker_audit(
                    "srx-mcp",
                    serde_json::json!({
                        "event": "mcp_call_denied",
                        "session_id": req.session_id,
                        "server_id": req.server_id,
                        "tool_name": req.tool_name,
                        "reason": "risk_exceeded",
                    }),
                );
                return Err(DaemonError::Policy(
                    "effective tool risk exceeds granted max_risk".to_owned(),
                ));
            }
            (grant, effective_risk)
        };

        let session_uuid = derive_session_id(&req.session_id);
        let effective_human_approved = if plane == SocketPlane::Worker {
            false
        } else {
            req.human_approved
        };
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: bytes_to_hex(&session_uuid.0),
            action: "CallMcp".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("{}:{}", req.server_id, req.tool_name),
            context: PolicyContext {
                session_id: session_uuid,
                autonomy_mode: self.axes.autonomy,
                sandbox_tier: self.axes.sandbox,
                egress_tier: self.axes.egress,
                agent_mode,
                tainted_by_untrusted_read: req.tainted_by_untrusted_read
                    || req.action_consumes_tainted_input,
                action_consumes_tainted_input: req.action_consumes_tainted_input,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::ToolOutput,
                action_risk: effective_risk,
                human_approved: effective_human_approved,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: Some(compute_schema_digest(args_str)),
                declassification: None,
            },
        };
        let decision =
            if let Some(org_deny) = self.evaluate_org_runtime_gate_action("CallMcp", now_ns) {
                org_deny
            } else {
                let pol = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Io("policy lock poisoned".to_owned()))?;
                pol.evaluate(&policy_req, now_ns)
                    .map_err(|e| DaemonError::Policy(e.to_string()))?
            };
        if decision.verdict != PolicyVerdict::Permit {
            let _ = self.append_worker_audit(
                "srx-mcp",
                serde_json::json!({
                    "event": "mcp_call_denied",
                    "session_id": req.session_id,
                    "server_id": req.server_id,
                    "tool_name": req.tool_name,
                    "verdict": verdict_label(&decision.verdict),
                    "policies": decision.determining_policy_ids,
                }),
            );
            return Err(DaemonError::Policy(format!(
                "Cedar denied CallMcp: {:?} ({:?})",
                decision.verdict, decision.determining_policy_ids
            )));
        }

        let host_env: BTreeMap<String, String> = std::env::vars().collect();
        let worker_req = McpWorkerCallReq {
            spec,
            host_env,
            timeout_ms: u64::try_from(MCP_CALL_TIMEOUT.as_millis()).unwrap_or(30_000),
            client_name: "srxd".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            tool_name: req.tool_name.clone(),
            arguments: args_val,
            expected_schema_digest: grant.schema_digest,
            expected_tool_fingerprint: grant.tool_fingerprint,
            expected_action_risk: grant.max_risk,
        };
        let worker_resp: McpWorkerCallResp = run_mcp_worker("call", &worker_req, MCP_CALL_TIMEOUT)
            .map_err(|e| DaemonError::Io(scrub_bounded_prefix(&e, MAX_MCP_ERROR_BYTES)))?;
        if worker_resp.rug_pull_blocked {
            if let Ok(mut guard) = self.mcp_state.lock() {
                guard.grants.remove(&grant_key);
            }
            let _ = self.append_worker_audit(
                "srx-mcp",
                serde_json::json!({
                    "event": "mcp_rug_pull_blocked",
                    "session_id": req.session_id,
                    "server_id": req.server_id,
                    "tool_name": req.tool_name,
                }),
            );
            return Err(DaemonError::Policy(
                "tool fingerprint drifted during live call; grant revoked".to_owned(),
            ));
        }
        if !worker_resp.call_attempted {
            let msg = worker_resp
                .error
                .unwrap_or_else(|| "mcp worker pre-call failed".to_owned());
            return Err(DaemonError::Io(scrub_bounded_prefix(
                &msg,
                MAX_MCP_ERROR_BYTES,
            )));
        }
        let stderr_tail = scrub_bounded_tail(&worker_resp.stderr_tail, MAX_MCP_STDERR_TAIL_BYTES);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let schema_digest_hex = digest_to_hex(&grant.schema_digest);
        let tool_fingerprint_hex = digest_to_hex(&grant.tool_fingerprint);

        let (ok, raw_result_json, error_msg) = match worker_resp.rpc_response {
            Some(resp) => {
                if let Some(err) = resp.error {
                    let msg = format!("{}: {}", err.code, err.message);
                    (
                        false,
                        "{}".to_owned(),
                        Some(scrub_bounded_prefix(&msg, MAX_MCP_ERROR_BYTES)),
                    )
                } else {
                    let mut result_val = resp.result.unwrap_or(serde_json::Value::Null);
                    sanitize_json_terminal_value(&mut result_val);
                    let encoded =
                        serde_json::to_string(&result_val).unwrap_or_else(|_| "null".to_owned());
                    (true, encoded, None)
                }
            }
            None => {
                let err_msg = worker_resp
                    .error
                    .unwrap_or_else(|| "mcp call failed".to_owned());
                (
                    false,
                    "{}".to_owned(),
                    Some(scrub_bounded_prefix(&err_msg, MAX_MCP_ERROR_BYTES)),
                )
            }
        };

        let prior_markers = count_redaction_markers(&raw_result_json);
        let (clean_json, fresh_redactions) = scrub_mcp_text(&raw_result_json);
        let redacted_secrets = prior_markers.saturating_add(fresh_redactions);
        let truncated = clean_json.len() > MAX_MCP_CALL_RESULT_BYTES;
        let result_json = if truncated {
            truncate_utf8_prefix(&clean_json, MAX_MCP_CALL_RESULT_BYTES)
        } else {
            clean_json
        };

        self.append_worker_audit(
            "srx-mcp",
            serde_json::json!({
                "event": "mcp_call",
                "ok": ok,
                "server_id": req.server_id,
                "tool_name": req.tool_name,
                "session_id": req.session_id,
                "policy_verdict": "Permit",
                "elapsed_ms": elapsed_ms,
                "redacted_secrets": redacted_secrets,
                "truncated": truncated,
            }),
        )?;

        Ok(McpCallResp {
            ok,
            server_id: req.server_id,
            tool_name: req.tool_name,
            session_id: req.session_id,
            schema_digest_hex,
            tool_fingerprint_hex,
            trust_rank: TrustRank::ToolOutput,
            policy_verdict: "Permit".to_owned(),
            result_json,
            truncated,
            redacted_secrets,
            elapsed_ms,
            error: error_msg,
            stderr_tail,
        })
    }
}

#[cfg(test)]
mod worker_ipc_tests {
    use super::*;

    #[test]
    fn worker_override_path_rejects_parent_dir_and_invisible_chars() {
        assert!(!is_unsafe_worker_override_path(std::path::Path::new(
            "/usr/local/bin/srx-mcp"
        )));
        for bad in [
            "",
            " /usr/local/bin/srx-mcp",
            "/tmp/../bin/srx-mcp",
            "/tmp/srx-mcp\n",
            "/tmp/srx-\u{202E}mcp",
            "/tmp/srx-\u{E0061}mcp",
        ] {
            assert!(
                is_unsafe_worker_override_path(std::path::Path::new(bad)),
                "expected unsafe override path rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn run_mcp_worker_rejects_oversized_request_before_spawning() {
        let oversized = serde_json::json!({ "blob": "a".repeat(MAX_JSONRPC_FRAME_BYTES + 16) });
        let res: Result<serde_json::Value, String> =
            run_mcp_worker("probe", &oversized, std::time::Duration::from_secs(1));
        assert!(res.is_err());
    }

    #[test]
    fn adr0034_mcp_diag_guards_cover_fillers_separators_and_tag_chars() {
        for ch in ['\u{034F}', '\u{115F}', '\u{17B4}', '\u{180E}', '\u{FFA0}'] {
            let bad = format!("/tmp/srx-{ch}mcp");
            assert!(
                is_unsafe_worker_override_path(std::path::Path::new(&bad)),
                "expected override path rejected for U+{:04X}",
                ch as u32
            );
        }
        assert_eq!(
            strip_terminal_controls("a\u{180E}\u{3164}\u{FFA0}\u{202E}\u{E0061}\n\tb", true),
            "a\n\tb"
        );
    }

    #[test]
    fn load_mcp_entries_hardens_regular_file_checks() {
        let dir = std::env::temp_dir().join(format!("srxd-mcp-load-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        // Missing file returns empty list.
        let empty = load_mcp_entries(&dir).unwrap_or_else(|e| panic!("missing config: {e}"));
        assert!(empty.is_empty());

        // Valid owner-only regular JSON file loads cleanly.
        let cfg = dir.join(MCP_CONFIG_FILENAME);
        std::fs::write(&cfg, "[]").unwrap_or_else(|e| panic!("write: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600))
                .unwrap_or_else(|e| panic!("chmod 0600: {e}"));
        }
        let loaded = load_mcp_entries(&dir).unwrap_or_else(|e| panic!("valid config: {e}"));
        assert!(loaded.is_empty());

        // Group-writable regular file is rejected on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o620))
                .unwrap_or_else(|e| panic!("chmod 0620: {e}"));
            assert!(load_mcp_entries(&dir).is_err());
        }

        // Symlink config is rejected on Unix.
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&cfg);
            let target = dir.join("real-mcp.json");
            std::fs::write(&target, "[]").unwrap_or_else(|e| panic!("write target: {e}"));
            std::os::unix::fs::symlink(&target, &cfg).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(load_mcp_entries(&dir).is_err());
            let _ = std::fs::remove_file(&cfg);
        }

        // Directory at config path is rejected.
        let _ = std::fs::remove_file(&cfg);
        std::fs::create_dir_all(&cfg).unwrap_or_else(|e| panic!("mkdir cfg: {e}"));
        assert!(load_mcp_entries(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
