//! Thin out-of-process CLI delegate for `srx bots` (`FF-034`, `FF-099..FF-104`).
//!
//! Invokes sibling `srx-bots` with `env_clear()` so `srx` (`L1`) holds zero link
//! dependency on `srx-bots` (`L4`).

use clap::{Subcommand, ValueEnum};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ImportFormatArg {
    Openclaw,
    Hermes,
    Openbot,
}

impl ImportFormatArg {
    fn as_cli_str(self) -> &'static str {
        match self {
            Self::Openclaw => "openclaw",
            Self::Hermes => "hermes",
            Self::Openbot => "openbot",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum BotsAction {
    /// List the 24 built-in declarative bot templates.
    Templates {
        #[arg(long)]
        json: bool,
    },
    /// Import OpenClaw, Hermes, or OpenBot definitions with secret scrubbing.
    Import {
        #[arg(long, value_enum)]
        format: ImportFormatArg,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        to: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run deterministic offline bot-eval safety fixtures.
    Eval {
        #[arg(long)]
        fixture: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify a webhook HMAC-SHA256 signature in constant time from a secret file.
    VerifyWebhook {
        #[arg(long)]
        secret_file: PathBuf,
        #[arg(long)]
        timestamp: i64,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        body_file: PathBuf,
        #[arg(long)]
        now: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// Run zero-tool Memory Upkeep compaction on a MEMORY.md file.
    Upkeep {
        #[arg(long)]
        memory: PathBuf,
        #[arg(long, default_value_t = 2048)]
        max_tokens: usize,
        #[arg(long)]
        json: bool,
    },
    /// Manage isolated ADR-0031 bot profile spaces.
    Profile {
        #[command(subcommand)]
        action: ProfileCliAction,
    },
    /// Inspect or promote profile-scoped three-lane memory entries.
    Memory {
        #[command(subcommand)]
        action: MemoryCliAction,
    },
    /// Inspect, resume, or reconcile durable approval-gated routines.
    Routine {
        #[command(subcommand)]
        action: RoutineCliAction,
    },
    /// Inspect configured webhook profiles and dead-letter queue entries.
    Webhook {
        #[command(subcommand)]
        action: WebhookCliAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileCliAction {
    /// List valid ADR-0031 profile slugs and active quotas.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a 0700 profile directory and srx-bots.db.
    Create {
        slug: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Copy one file between profiles after secret scan and receipt check.
    Transfer {
        from: String,
        to: String,
        path: String,
        #[arg(long)]
        receipt_file: PathBuf,
        #[arg(long)]
        verify_key_hex: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum MemoryCliAction {
    /// Show memory entries by trust lane and excluded unverified count.
    List {
        profile: String,
        #[arg(long)]
        min_rank: Option<u8>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Promote one entry to Verified with a signed receipt.
    Promote {
        profile: String,
        entry_id: String,
        #[arg(long)]
        receipt_file: PathBuf,
        #[arg(long)]
        verify_key_hex: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ReconcileOutcomeArg {
    Committed,
    Aborted,
}

impl ReconcileOutcomeArg {
    fn as_cli_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Aborted => "aborted",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum RoutineCliAction {
    /// Show routine intent counts and AmbiguousInFlight status.
    Status {
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Recover crashed intents and check whether a routine run can resume.
    Resume {
        profile: String,
        run_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Mark an AmbiguousInFlight intent Committed or Aborted.
    Reconcile {
        profile: String,
        intent_id: String,
        #[arg(long, value_enum)]
        outcome: ReconcileOutcomeArg,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum WebhookCliAction {
    /// Show configured webhook provider profiles.
    List {
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect failed webhook deliveries stored in srx-bots.db.
    Dlq {
        profile: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn build_argv(action: BotsAction) -> Vec<OsString> {
    let mut args = Vec::new();
    match action {
        BotsAction::Templates { json } => {
            args.push(OsString::from("templates"));
            if json {
                args.push(OsString::from("--json"));
            }
        }
        BotsAction::Import {
            format,
            from,
            to,
            json,
        } => {
            args.push(OsString::from("import"));
            args.push(OsString::from("--format"));
            args.push(OsString::from(format.as_cli_str()));
            args.push(OsString::from("--from"));
            args.push(from.into_os_string());
            args.push(OsString::from("--to"));
            args.push(to.into_os_string());
            if json {
                args.push(OsString::from("--json"));
            }
        }
        BotsAction::Eval { fixture, json } => {
            args.push(OsString::from("eval"));
            if let Some(path) = fixture {
                args.push(OsString::from("--fixture"));
                args.push(path.into_os_string());
            }
            if json {
                args.push(OsString::from("--json"));
            }
        }
        BotsAction::VerifyWebhook {
            secret_file,
            timestamp,
            nonce,
            signature,
            body_file,
            now,
            json,
        } => {
            args.push(OsString::from("verify-webhook"));
            args.push(OsString::from("--secret-file"));
            args.push(secret_file.into_os_string());
            args.push(OsString::from("--timestamp"));
            args.push(OsString::from(timestamp.to_string()));
            args.push(OsString::from("--nonce"));
            args.push(OsString::from(nonce));
            args.push(OsString::from("--signature"));
            args.push(OsString::from(signature));
            args.push(OsString::from("--body-file"));
            args.push(body_file.into_os_string());
            if let Some(n) = now {
                args.push(OsString::from("--now"));
                args.push(OsString::from(n.to_string()));
            }
            if json {
                args.push(OsString::from("--json"));
            }
        }
        BotsAction::Upkeep {
            memory,
            max_tokens,
            json,
        } => {
            args.push(OsString::from("upkeep"));
            args.push(OsString::from("--memory"));
            args.push(memory.into_os_string());
            args.push(OsString::from("--max-tokens"));
            args.push(OsString::from(max_tokens.to_string()));
            if json {
                args.push(OsString::from("--json"));
            }
        }
        BotsAction::Profile { action } => {
            args.push(OsString::from("profile"));
            match action {
                ProfileCliAction::List { state_dir, json } => {
                    args.push(OsString::from("list"));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
                ProfileCliAction::Create {
                    slug,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("create"));
                    args.push(OsString::from(slug));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
                ProfileCliAction::Transfer {
                    from,
                    to,
                    path,
                    receipt_file,
                    verify_key_hex,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("transfer"));
                    args.push(OsString::from(from));
                    args.push(OsString::from(to));
                    args.push(OsString::from(path));
                    args.push(OsString::from("--receipt-file"));
                    args.push(receipt_file.into_os_string());
                    args.push(OsString::from("--verify-key-hex"));
                    args.push(OsString::from(verify_key_hex));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
            }
        }
        BotsAction::Memory { action } => {
            args.push(OsString::from("memory"));
            match action {
                MemoryCliAction::List {
                    profile,
                    min_rank,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("list"));
                    args.push(OsString::from(profile));
                    if let Some(rank) = min_rank {
                        args.push(OsString::from("--min-rank"));
                        args.push(OsString::from(rank.to_string()));
                    }
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
                MemoryCliAction::Promote {
                    profile,
                    entry_id,
                    receipt_file,
                    verify_key_hex,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("promote"));
                    args.push(OsString::from(profile));
                    args.push(OsString::from(entry_id));
                    args.push(OsString::from("--receipt-file"));
                    args.push(receipt_file.into_os_string());
                    args.push(OsString::from("--verify-key-hex"));
                    args.push(OsString::from(verify_key_hex));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
            }
        }
        BotsAction::Routine { action } => {
            args.push(OsString::from("routine"));
            match action {
                RoutineCliAction::Status {
                    profile,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("status"));
                    args.push(OsString::from(profile));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
                RoutineCliAction::Resume {
                    profile,
                    run_id,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("resume"));
                    args.push(OsString::from(profile));
                    args.push(OsString::from(run_id));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
                RoutineCliAction::Reconcile {
                    profile,
                    intent_id,
                    outcome,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("reconcile"));
                    args.push(OsString::from(profile));
                    args.push(OsString::from(intent_id));
                    args.push(OsString::from("--outcome"));
                    args.push(OsString::from(outcome.as_cli_str()));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
            }
        }
        BotsAction::Webhook { action } => {
            args.push(OsString::from("webhook"));
            match action {
                WebhookCliAction::List {
                    profile,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("list"));
                    args.push(OsString::from(profile));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
                WebhookCliAction::Dlq {
                    profile,
                    limit,
                    state_dir,
                    json,
                } => {
                    args.push(OsString::from("dlq"));
                    args.push(OsString::from(profile));
                    args.push(OsString::from("--limit"));
                    args.push(OsString::from(limit.to_string()));
                    push_state_dir_and_json(&mut args, state_dir, json);
                }
            }
        }
    }
    args
}

fn push_state_dir_and_json(args: &mut Vec<OsString>, state_dir: Option<PathBuf>, json: bool) {
    if let Some(dir) = state_dir {
        args.push(OsString::from("--state-dir"));
        args.push(dir.into_os_string());
    }
    if json {
        args.push(OsString::from("--json"));
    }
}

pub(crate) fn run_srx_bots_argv(argv: &[OsString]) -> ExitCode {
    let bin = match crate::drill::resolve_sibling_bin("srx-bots", None) {
        Ok(Some(path)) => path,
        Ok(None) => {
            eprintln!(
                "ERROR: {}",
                crate::drill::unavailable_helper_message(
                    "srx-bots",
                    "review bots ship in a later layer",
                    "cargo build -p srx-bots --bin srx-bots",
                )
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };
    match Command::new(&bin)
        .env_clear()
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(status) => {
            if status.success() {
                ExitCode::SUCCESS
            } else {
                status
                    .code()
                    .and_then(|c| u8::try_from(c).ok())
                    .map_or(ExitCode::FAILURE, ExitCode::from)
            }
        }
        Err(e) => {
            eprintln!("ERROR: failed to launch sibling 'srx-bots': {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn handle_bots_subcommand(sub: &str, state_dir: Option<PathBuf>, json: bool) -> ExitCode {
    let mut argv = vec![OsString::from(sub)];
    push_state_dir_and_json(&mut argv, state_dir, json);
    run_srx_bots_argv(&argv)
}

pub fn handle_bots_command(action: BotsAction, global_json: bool) -> ExitCode {
    let mut argv = build_argv(action);
    if global_json && !argv.iter().any(|a| a == "--json") {
        argv.push(OsString::from("--json"));
    }
    run_srx_bots_argv(&argv)
}
