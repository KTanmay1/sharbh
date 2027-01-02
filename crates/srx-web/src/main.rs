#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Out-of-process `srx-web` worker binary (`serve` and `pair-ticket`).
//!
//! Keeps `srx` (`L1`) decoupled from `srx-web` (`L3`).

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use srx_proto::EgressTier;
    use srx_web::{
        WebAuthState, WebSecurityConfig, WebServer, is_loopback_bind, system_now_ns,
        validate_config,
    };
    use std::path::PathBuf;
    use std::process::ExitCode;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BannerMode {
        Web,
        T3,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ServeArgs {
        bind: String,
        root: Option<PathBuf>,
        workspace: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        relay_urls: Vec<String>,
        egress: String,
        allow_remote: bool,
        banner: BannerMode,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct PairTicketArgs {
        ttl_secs: u64,
        relay_hint: Option<String>,
        json: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum ParsedCmd {
        Serve(ServeArgs),
        PairTicket(PairTicketArgs),
        Help,
        Version,
    }

    fn print_help() {
        println!("srx-web - Local web and pairing server for Sharbh");
        println!();
        println!("USAGE:");
        println!("  srx-web serve [OPTIONS]");
        println!("  srx-web pair-ticket [OPTIONS]");
        println!("  srx-web --help");
        println!("  srx-web --version");
        println!();
        println!("SERVE OPTIONS:");
        println!("  --bind <addr:port>     Listen address (default: 127.0.0.1:8080)");
        println!("  --root <path>          Static asset root directory");
        println!("  --workspace <path>     Workspace root directory");
        println!("  --state-dir <path>     Daemon state directory");
        println!("  --relay-url <url>      Relay URL (repeatable)");
        println!("  --egress <tier>        airgap-local, lan-vpn-mesh, or internet-relay");
        println!("  --allow-remote         Permit non-loopback bind");
        println!("  --banner <web|t3>      Startup banner mode (default: web)");
        println!();
        println!("PAIR-TICKET OPTIONS:");
        println!("  --ttl-secs <seconds>   Ticket lifetime in seconds (default: 300)");
        println!("  --relay-hint <url>     Optional relay URL hint");
        println!("  --json                 Print JSON output");
    }

    fn parse_egress(raw: &str) -> Result<EgressTier, String> {
        match raw {
            "AirgapLocal" | "airgap-local" | "airgap_local" | "airgap" => {
                Ok(EgressTier::AirgapLocal)
            }
            "LanVpnMesh" | "lan-vpn-mesh" | "lan_vpn_mesh" | "lan" => Ok(EgressTier::LanVpnMesh),
            "InternetRelay" | "internet-relay" | "internet_relay" | "internet" => {
                Ok(EgressTier::InternetRelay)
            }
            other => Err(format!("unknown egress tier: {other}")),
        }
    }

    fn next_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
        *idx += 1;
        args.get(*idx)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    }

    fn parse_cli_args(args: &[String]) -> Result<ParsedCmd, String> {
        let Some(sub) = args.first().map(String::as_str) else {
            return Ok(ParsedCmd::Help);
        };
        let mut idx = 1usize;
        match sub {
            "--help" | "-h" | "help" => Ok(ParsedCmd::Help),
            "--version" | "-V" => Ok(ParsedCmd::Version),
            "serve" => {
                let mut bind = "127.0.0.1:8080".to_owned();
                let mut root = None;
                let mut workspace = None;
                let mut state_dir = None;
                let mut relay_urls = Vec::new();
                let mut egress = "airgap-local".to_owned();
                let mut allow_remote = false;
                let mut banner = BannerMode::Web;
                while idx < args.len() {
                    match args[idx].as_str() {
                        "--bind" => bind = next_value(args, &mut idx, "--bind")?,
                        "--root" => {
                            root = Some(PathBuf::from(next_value(args, &mut idx, "--root")?))
                        }
                        "--workspace" => {
                            workspace =
                                Some(PathBuf::from(next_value(args, &mut idx, "--workspace")?))
                        }
                        "--state-dir" => {
                            state_dir =
                                Some(PathBuf::from(next_value(args, &mut idx, "--state-dir")?))
                        }
                        "--relay-url" => {
                            relay_urls.push(next_value(args, &mut idx, "--relay-url")?)
                        }
                        "--egress" => egress = next_value(args, &mut idx, "--egress")?,
                        "--allow-remote" => allow_remote = true,
                        "--banner" => {
                            let val = next_value(args, &mut idx, "--banner")?;
                            banner = match val.as_str() {
                                "web" => BannerMode::Web,
                                "t3" => BannerMode::T3,
                                other => return Err(format!("unknown --banner mode: {other}")),
                            };
                        }
                        "--help" | "-h" => return Ok(ParsedCmd::Help),
                        other => return Err(format!("unknown serve flag: {other}")),
                    }
                    idx += 1;
                }
                Ok(ParsedCmd::Serve(ServeArgs {
                    bind,
                    root,
                    workspace,
                    state_dir,
                    relay_urls,
                    egress,
                    allow_remote,
                    banner,
                }))
            }
            "pair-ticket" => {
                let mut ttl_secs = 300u64;
                let mut relay_hint = None;
                let mut json = false;
                while idx < args.len() {
                    match args[idx].as_str() {
                        "--ttl-secs" => {
                            let raw = next_value(args, &mut idx, "--ttl-secs")?;
                            ttl_secs = raw
                                .parse::<u64>()
                                .map_err(|e| format!("invalid --ttl-secs '{raw}': {e}"))?;
                        }
                        "--relay-hint" => {
                            relay_hint = Some(next_value(args, &mut idx, "--relay-hint")?)
                        }
                        "--json" => json = true,
                        "--help" | "-h" => return Ok(ParsedCmd::Help),
                        other => return Err(format!("unknown pair-ticket flag: {other}")),
                    }
                    idx += 1;
                }
                Ok(ParsedCmd::PairTicket(PairTicketArgs {
                    ttl_secs,
                    relay_hint,
                    json,
                }))
            }
            other => Err(format!(
                "unknown srx-web subcommand '{other}'; expected serve or pair-ticket"
            )),
        }
    }

    fn run_serve(args: ServeArgs) -> Result<(), String> {
        let egress_tier = parse_egress(&args.egress)?;
        let workspace_dir = args.workspace.or_else(|| std::env::current_dir().ok());
        let ws_label = workspace_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_owned());
        let daemon_label = args
            .state_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "standalone".to_owned());
        let cfg = WebSecurityConfig {
            bind: args.bind.clone(),
            root_dir: args.root,
            workspace_dir,
            state_dir: args.state_dir,
            relay_urls: args.relay_urls,
            egress: egress_tier,
            allow_remote: args.allow_remote,
            surface_config_path: if is_loopback_bind(&args.bind) {
                srx_kit::user_global_surface_config_path()
            } else {
                None
            },
        };
        validate_config(&cfg).map_err(|e| e.to_string())?;
        let server = WebServer::bind(cfg).map_err(|e| e.to_string())?;
        let addr = server.local_addr();
        match args.banner {
            BannerMode::Web => {
                println!(
                    "srx-web listening on http://{addr}/ (COOP/COEP, Document CSP connect-src 'self', egress={egress_tier:?}, workspace={ws_label}, daemon={daemon_label})"
                );
            }
            BannerMode::T3 => {
                println!(
                    "srx control plane listening on http://{addr}/ (egress={}, state_dir={daemon_label})",
                    args.egress
                );
            }
        }
        server.serve_forever().map_err(|e| e.to_string())
    }

    fn run_pair_ticket(args: PairTicketArgs) -> Result<(), String> {
        let mut auth = WebAuthState::new();
        let now = system_now_ns();
        let ticket = auth
            .mint_ticket(args.ttl_secs, args.relay_hint, now)
            .map_err(|e| e.to_string())?;
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&ticket).map_err(|e| e.to_string())?
            );
        } else {
            println!("host_node_id: {}", auth.host_node_id_hex());
            println!("expires_ns:   {}", ticket.expires_ns);
            println!("surface:      {:?}", ticket.intended_surface);
            println!("max_role:     {:?}", ticket.max_role);
            println!(
                "ticket_json:  {}",
                serde_json::to_string(&ticket).map_err(|e| e.to_string())?
            );
        }
        Ok(())
    }

    pub fn entry() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let res = parse_cli_args(&args).and_then(|cmd| match cmd {
            ParsedCmd::Serve(s) => run_serve(s),
            ParsedCmd::PairTicket(p) => run_pair_ticket(p),
            ParsedCmd::Help => {
                print_help();
                Ok(())
            }
            ParsedCmd::Version => {
                println!("srx-web {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
        });
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn s(items: &[&str]) -> Vec<String> {
            items.iter().map(|v| (*v).to_owned()).collect()
        }

        #[test]
        fn parses_pair_ticket_and_serve_args() -> Result<(), String> {
            let pair = parse_cli_args(&s(&[
                "pair-ticket",
                "--ttl-secs",
                "120",
                "--relay-hint",
                "https://relay.example",
                "--json",
            ]))?;
            assert_eq!(
                pair,
                ParsedCmd::PairTicket(PairTicketArgs {
                    ttl_secs: 120,
                    relay_hint: Some("https://relay.example".to_owned()),
                    json: true,
                })
            );

            let serve = parse_cli_args(&s(&[
                "serve",
                "--bind",
                "127.0.0.1:0",
                "--egress",
                "LanVpnMesh",
                "--relay-url",
                "https://r1.example",
                "--allow-remote",
                "--banner",
                "t3",
            ]))?;
            assert_eq!(
                serve,
                ParsedCmd::Serve(ServeArgs {
                    bind: "127.0.0.1:0".to_owned(),
                    root: None,
                    workspace: None,
                    state_dir: None,
                    relay_urls: vec!["https://r1.example".to_owned()],
                    egress: "LanVpnMesh".to_owned(),
                    allow_remote: true,
                    banner: BannerMode::T3,
                })
            );
            assert!(parse_cli_args(&s(&["unknown"])).is_err());
            assert_eq!(parse_cli_args(&s(&[]))?, ParsedCmd::Help);
            assert_eq!(parse_cli_args(&s(&["--help"]))?, ParsedCmd::Help);
            assert_eq!(parse_cli_args(&s(&["-h"]))?, ParsedCmd::Help);
            assert_eq!(parse_cli_args(&s(&["help"]))?, ParsedCmd::Help);
            assert_eq!(parse_cli_args(&s(&["serve", "--help"]))?, ParsedCmd::Help);
            assert_eq!(
                parse_cli_args(&s(&["pair-ticket", "-h"]))?,
                ParsedCmd::Help
            );
            assert_eq!(parse_cli_args(&s(&["--version"]))?, ParsedCmd::Version);
            assert_eq!(parse_cli_args(&s(&["-V"]))?, ParsedCmd::Version);
            Ok(())
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    native::entry()
}
