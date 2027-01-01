//! `srx-mcp remote`: connect to one remote `StreamableHTTP` server and call one tool.
//!
//! The egress tier gates the connection (default `airgap`, which refuses it). Cedar authorizes the
//! `tools/call`. The command grants only the named tool, for one call. The server output is
//! untrusted.

use ed25519_dalek::SigningKey;
use srx_mcp::{
    ManagedServerConfig, McpCallAuthRequest, McpError, McpManager, McpScopePolicy, McpServerSpec,
    McpTransportKind, RemoteMcpEndpoint, RemoteMcpTransport, ToolGrant,
};
use srx_proto::{
    ActionRisk, ConfigLayer, ContentDigest, EgressTier, SandboxTier, SessionId,
    is_invisible_or_control,
};
use srx_sandbox::{LocalSandboxProvider, PinnedAllowRule};
use srx_sys::SystemClock;
use std::collections::BTreeMap;
use std::time::Duration;

const SERVER_ID: &str = "remote";

pub(crate) const HELP: &str = "\
srx-mcp remote - call one tool on a remote StreamableHTTP MCP server

USAGE:
  srx-mcp remote --url https://host[:port]/path --tool <name> --egress lan|internet
      [--args <json-object>] [--credential keychain://<service>/<account>]
      [--oauth-slot-ref keychain://<service>/<account>]
      [--risk read-only|local-reversible|local-state-write|network-read|external-mutation|destructive]
      [--mode build|plan|explore] [--pin <tool-fingerprint>] [--json]

The default egress tier is airgap, which refuses the connection.
The default risk is external-mutation.
--pin refuses the call if the URL, the tool definition, or the risk differs from an earlier call.

Limits:
  The only credential source is the OS keychain (keychain://). Do not put a secret in --args.
  The proxy refuses private LAN, loopback, and link-local addresses, also with --egress lan.

The command needs the srx-proxy helper binary next to srx-mcp or in SRX_LIBEXEC_DIR.";

struct DialOpts {
    endpoint: RemoteMcpEndpoint,
    oauth_slot_ref: Option<String>,
    tool: String,
    args: String,
    egress: EgressTier,
    mode: String,
    risk: ActionRisk,
    pin: Option<ContentDigest>,
    json: bool,
}

/// Splits an `https` URL into host, port, and path. `validate_remote_endpoint` checks the parts.
fn parse_url(url: &str) -> Result<(String, u16, String), String> {
    let bad = |why: &str| format!("invalid --url: {why}");
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| bad("it must start with https://"))?;
    if rest.contains(['@', '?', '#']) {
        return Err(bad(
            "user information, query, and fragment are not supported",
        ));
    }
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => (
            host,
            port.parse::<u16>()
                .map_err(|_| bad("the port is not a number"))?,
        ),
        _ => (authority, 443),
    };
    if host.is_empty() {
        return Err(bad("the host is empty"));
    }
    Ok((host.to_owned(), port, path.to_owned()))
}

fn parse_digest(hex: &str) -> Result<ContentDigest, String> {
    let bad = || "--pin needs 64 hexadecimal characters".to_owned();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(ContentDigest(out))
}

fn hex(digest: ContentDigest) -> String {
    digest.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_risk(raw: &str) -> Result<ActionRisk, String> {
    Ok(match raw {
        "read-only" => ActionRisk::ReadOnly,
        "local-reversible" => ActionRisk::LocalReversible,
        "local-state-write" => ActionRisk::LocalStateWrite,
        "network-read" => ActionRisk::NetworkRead,
        "external-mutation" => ActionRisk::ExternalMutation,
        "destructive" => ActionRisk::DestructiveOrPrivilege,
        _ => return Err("invalid --risk; see srx-mcp remote --help".to_owned()),
    })
}

fn parse_flags(flags: &[String]) -> Result<DialOpts, String> {
    let mut json = false;
    let mut values = BTreeMap::new();
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        let name = match flag.as_str() {
            "--url" | "--tool" | "--args" | "--credential" | "--oauth-slot-ref" | "--egress"
            | "--mode" | "--risk" | "--pin" => flag.as_str(),
            // A mistyped flag can carry a secret, so print the option name only.
            other if other.starts_with("--") => {
                let option = other.split('=').next().unwrap_or_default();
                return Err(format!("unknown remote option: {option}"));
            }
            _ => return Err("unexpected argument; see srx-mcp remote --help".to_owned()),
        };
        let value = flags
            .next()
            .ok_or_else(|| format!("missing value for {name}"))?;
        if values.insert(name, value.clone()).is_some() {
            return Err(format!("duplicate flag {name}"));
        }
    }
    let url = values
        .remove("--url")
        .ok_or_else(|| "remote needs --url <https-url>".to_owned())?;
    let tool = values
        .remove("--tool")
        .ok_or_else(|| "remote needs --tool <name>".to_owned())?;
    let egress = match values.remove("--egress").as_deref() {
        None | Some("airgap") => EgressTier::AirgapLocal,
        Some("lan") => EgressTier::LanVpnMesh,
        Some("internet") => EgressTier::InternetRelay,
        Some(_) => return Err("invalid --egress; expected airgap, lan, or internet".to_owned()),
    };
    let mode = values
        .remove("--mode")
        .unwrap_or_else(|| "build".to_owned());
    if !matches!(mode.as_str(), "build" | "plan" | "explore") {
        return Err("invalid --mode; expected build, plan, or explore".to_owned());
    }
    let oauth_slot_ref = values.remove("--oauth-slot-ref");
    let credential_slot = values
        .remove("--credential")
        .or_else(|| oauth_slot_ref.clone())
        .unwrap_or_default();
    let (host, port, path) = parse_url(&url)?;
    let endpoint = RemoteMcpEndpoint {
        scheme: "https".to_owned(),
        host: host.clone(),
        port,
        path_prefix: path.clone(),
        // `connect_remote` replaces this placeholder with the address of its private proxy.
        proxy_listen_addr: "127.0.0.1:9".to_owned(),
        allow_rule: PinnedAllowRule {
            scheme: "https".to_owned(),
            host,
            path_prefix: path,
            credential_slot,
            account_handle_header: None,
            require_cedar_permit: true,
            max_redirects: 0,
        },
    };
    Ok(DialOpts {
        endpoint,
        oauth_slot_ref,
        tool,
        args: values.remove("--args").unwrap_or_else(|| "{}".to_owned()),
        egress,
        mode,
        risk: values
            .remove("--risk")
            .map_or(Ok(ActionRisk::ExternalMutation), |raw| parse_risk(&raw))?,
        pin: values
            .remove("--pin")
            .map(|raw| parse_digest(&raw))
            .transpose()?,
        json,
    })
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| "random generator failed".to_owned())?;
    Ok(bytes)
}

/// Lets Cedar and the grant table judge one `tools/call`, then prints the scrubbed result.
fn call(
    manager: &McpManager,
    transport: &RemoteMcpTransport,
    scope: &McpScopePolicy,
    opts: &DialOpts,
) -> Result<(), String> {
    let text = |e: McpError| e.to_string();
    let tool = transport
        .find_tool(&opts.tool)
        .map_err(text)?
        .ok_or_else(|| format!("remote server has no tool '{}'", opts.tool))?;
    let schema = tool
        .get("inputSchema")
        .ok_or_else(|| "remote tool has no inputSchema".to_owned())?
        .to_string();
    // The fingerprint covers this stub, so a pin binds the URL and the whole tool entry.
    let definition = format!(
        "{}:{}{}\n{tool}",
        opts.endpoint.host, opts.endpoint.port, opts.endpoint.path_prefix
    );
    let stub = manager
        .register_tool(
            SERVER_ID,
            opts.tool.as_str(),
            format!(
                "remote {}",
                hex(ContentDigest::compute(definition.as_bytes()))
            ),
            schema,
            opts.risk,
        )
        .map_err(text)?;
    let fingerprint = manager
        .tool_fingerprint(SERVER_ID, &opts.tool)
        .ok_or_else(|| "tool fingerprint is missing".to_owned())?;
    manager
        .grant_tool(ToolGrant {
            session_id: scope.session_id,
            server_id: SERVER_ID.to_owned(),
            tool_name: opts.tool.clone(),
            schema_digest: stub.schema_digest,
            tool_fingerprint: fingerprint,
            max_risk: opts.risk,
            granted_ns: 0,
            expires_ns: None,
        })
        .map_err(text)?;
    let mut request = McpCallAuthRequest::new(scope, SERVER_ID, &opts.tool, stub.schema_digest, 0);
    request.egress_tier = opts.egress;
    request.expected_tool_fingerprint = opts.pin;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    let out = runtime
        .block_on(manager.invoke_tool(transport, &request, &opts.args))
        .map_err(text)?;

    let failed = serde_json::from_str::<serde_json::Value>(&out.content)
        .is_ok_and(|result| result["isError"] == true);
    let content: String = out
        .content
        .chars()
        .filter(|c| !is_invisible_or_control(*c))
        .collect();
    let trust = format!("{:?}", out.trust_rank);
    if opts.json {
        let report = serde_json::json!({
            "tool": opts.tool,
            "ok": !failed,
            "trust_rank": trust,
            "redacted_secrets": out.redacted_secrets,
            "tool_fingerprint": hex(fingerprint),
            "content": content,
        });
        println!("{report}");
    } else {
        println!(
            "srx mcp remote: ok={} tool={} trust={trust} redacted={} fingerprint={}\n{content}",
            !failed,
            opts.tool,
            out.redacted_secrets,
            hex(fingerprint)
        );
    }
    if failed {
        return Err("the remote tool reported an error".to_owned());
    }
    Ok(())
}

fn dial(opts: &DialOpts) -> Result<(), String> {
    let text = |e: McpError| e.to_string();
    // No caller holds the signing key, so no receipt can declassify data in this process.
    let unused_key = SigningKey::from_bytes(&random()?)
        .verifying_key()
        .to_bytes();
    let manager = McpManager::with_default_policy(
        Box::new(LocalSandboxProvider::new(false)),
        Box::new(SystemClock),
        unused_key,
    )
    .map_err(text)?;
    let scope = McpScopePolicy {
        session_id: SessionId(random()?),
        mode: opts.mode.clone(),
        allowed_servers: std::iter::once(SERVER_ID.to_owned()).collect(),
        config_layer: ConfigLayer::UserGlobal,
        plan_readonly_allowlist: Vec::new(),
    };
    manager
        .register_managed_server(ManagedServerConfig {
            spec: McpServerSpec {
                server_id: SERVER_ID.to_owned(),
                binary_path: "/remote".to_owned(),
                expected_sha256: None,
                args: Vec::new(),
                env_allowlist: Vec::new(),
            },
            transport: McpTransportKind::StreamableHttp(Box::new(opts.endpoint.clone())),
            worktree_root: ".".to_owned(),
            read_only_mounts: Vec::new(),
            requested_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: opts.egress,
            require_binary_digest: false,
            verify_binary_on_disk: false,
            tier3_override: None,
            wall_timeout: Duration::from_secs(30),
            memory_limit_bytes: 64 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
        })
        .map_err(text)?;
    manager
        .attach_and_start_server(&scope, SERVER_ID, false, &BTreeMap::new())
        .map_err(text)?;
    let proxy = srx_sys::resolve_helper_bin("srx-proxy")
        .ok_or_else(|| "helper binary 'srx-proxy' not found next to srx-mcp".to_owned())?;
    if let Some(ref slot_ref) = opts.oauth_slot_ref {
        let plan = srx_mcp::prepare_proxy_oauth_refresh_for_endpoint(
            slot_ref,
            &opts.endpoint,
            opts.egress,
            None,
        )
        .map_err(text)?;
        match srx_mcp::invoke_proxy_oauth_refresh(&proxy, &plan).map_err(text)? {
            srx_mcp::ProxyOAuthRefreshOutcome::Refreshed => {}
            srx_mcp::ProxyOAuthRefreshOutcome::LockTimeout => {
                return Err("OAuth refresh lock busy (EX_TEMPFAIL 75); retry shortly".to_owned());
            }
            srx_mcp::ProxyOAuthRefreshOutcome::ReauthRequired => {
                return Err(
                    "OAuth refresh grant rejected (exit 2); re-authentication required".to_owned(),
                );
            }
        }
    }
    let transport = manager
        .connect_remote(scope.session_id, SERVER_ID, &proxy)
        .map_err(text)?;
    call(&manager, &transport, &scope, opts)
}

pub(crate) fn run_remote(flags: &[String]) -> Result<(), String> {
    if flags.iter().any(|f| f == "--help" || f == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    dial(&parse_flags(flags)?)
        // Server text can reach an error message, and the message goes to a terminal.
        .map_err(|msg| {
            msg.chars()
                .filter(|c| !is_invisible_or_control(*c))
                .collect()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_splits_into_host_port_and_path() -> Result<(), String> {
        let parts = |h: &str, p: u16, path: &str| (h.to_owned(), p, path.to_owned());
        assert_eq!(
            parse_url("https://mcp.example.com")?,
            parts("mcp.example.com", 443, "/")
        );
        assert_eq!(
            parse_url("https://mcp.example.com:8443/a/b")?,
            parts("mcp.example.com", 8443, "/a/b")
        );
        assert_eq!(
            parse_url("https://[2001:db8::1]/mcp")?,
            parts("[2001:db8::1]", 443, "/mcp")
        );
        assert_eq!(
            parse_url("https://[2001:db8::1]:9/mcp")?,
            parts("[2001:db8::1]", 9, "/mcp")
        );
        for bad in [
            "http://mcp.example.com/",
            "https://",
            "https://:443/",
            "https://user:pw@mcp.example.com/",
            "https://mcp.example.com/?token=x",
            "https://mcp.example.com/#x",
            "https://mcp.example.com:70000/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn flags_default_fail_closed_and_refuse_junk() -> Result<(), String> {
        let flags = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let base = ["--url", "https://mcp.example.com/mcp", "--tool", "echo"];

        let opts = parse_flags(&flags(&base))?;

        assert_eq!(opts.egress, EgressTier::AirgapLocal);
        assert_eq!(opts.risk, ActionRisk::ExternalMutation);
        assert_eq!(opts.args, "{}");
        for extra in [
            &["--egress", "wan"][..],
            &["--risk", "none"],
            &["--mode", "yolo"],
            &["--pin", "abc"],
            &["--tool", "again"],
            &["--args"],
            &["--token", "x"],
        ] {
            let mut list = base.to_vec();
            list.extend_from_slice(extra);
            assert!(parse_flags(&flags(&list)).is_err(), "{extra:?}");
        }
        assert!(parse_flags(&flags(&base[..2])).is_err());
        assert!(parse_flags(&flags(&base[2..])).is_err());
        Ok(())
    }

    #[test]
    fn oauth_slot_ref_defaults_credential_slot_and_rejects_duplicate() -> Result<(), String> {
        let flags = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let ok = parse_flags(&flags(&[
            "--url",
            "https://mcp.example.com/mcp",
            "--tool",
            "echo",
            "--egress",
            "internet",
            "--oauth-slot-ref",
            "keychain://srx/mcp-oauth",
        ]))?;
        assert_eq!(
            ok.oauth_slot_ref.as_deref(),
            Some("keychain://srx/mcp-oauth")
        );
        assert_eq!(
            ok.endpoint.allow_rule.credential_slot,
            "keychain://srx/mcp-oauth"
        );
        let dup = parse_flags(&flags(&[
            "--url",
            "https://mcp.example.com/mcp",
            "--tool",
            "echo",
            "--oauth-slot-ref",
            "keychain://srx/a",
            "--oauth-slot-ref",
            "keychain://srx/b",
        ]));
        assert!(dup.is_err());
        Ok(())
    }
}
