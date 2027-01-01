#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Out-of-process `srx-bots` worker binary (`templates`, `import`, `eval`, `verify-webhook`, `upkeep`).

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use srx_bots::profile_space::open_profile_space;
use srx_bots::{
    BotTemplateView, DEFAULT_MEMORY_READ_FLOOR, DRAIN_DISPATCH_LEASE_NS, HOLD_EXIT_CODE,
    ImportFormat, MemoryEntry, MemoryUpkeepConfig, WebhookConfig, WebhookVerifier,
    builtin_templates, create_profile_space, default_offline_eval_suite, import_bot_dir,
    list_profile_spaces, list_step_intents, load_eval_suite, promote_memory_entry,
    read_profile_memory_filtered, reconcile_ambiguous_intent, recover_crashed_intents,
    routine_status_report, run_memory_upkeep_checked, run_offline_eval_suite,
    transfer_profile_file,
};
use srx_policy::{CedarPolicyEngine, LinearSecretMatcher, SessionId};
use srx_proto::{DeclassificationReceipt, TrustRank};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CLI_FILE_BYTES: usize = 512 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 8 * 1024;

#[derive(Debug, Parser)]
#[command(name = "srx-bots", about = "Self-hosted Sharbh bot runtime CLI.")]
struct Cli {
    #[command(subcommand)]
    action: BotsAction,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportFormatArg {
    Openclaw,
    Hermes,
    Openbot,
}

impl From<ImportFormatArg> for ImportFormat {
    fn from(arg: ImportFormatArg) -> Self {
        match arg {
            ImportFormatArg::Openclaw => Self::OpenClaw,
            ImportFormatArg::Hermes => Self::Hermes,
            ImportFormatArg::Openbot => Self::OpenBot,
        }
    }
}

#[derive(Debug, Subcommand)]
enum BotsAction {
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
        /// Minimum prompt input TrustRank ceiling (0..=4; defaults to ToolOutput = 2).
        #[arg(long, default_value_t = 2)]
        input_rank: u8,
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
    /// Print bot profile count, DLQ depth, and ambiguous-intent diagnostics.
    Diag {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify profile directory modes, srx-bots.db permissions, and proxy readiness.
    Doctor {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCliAction {
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Create {
        slug: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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
enum MemoryCliAction {
    List {
        profile: String,
        #[arg(long)]
        min_rank: Option<u8>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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
enum ReconcileOutcomeArg {
    Committed,
    Aborted,
}

#[derive(Debug, Subcommand)]
enum RoutineCliAction {
    Status {
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Resume {
        profile: String,
        run_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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
enum WebhookCliAction {
    List {
        profile: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Dlq {
        profile: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Drain queued BlindMailbox webhooks from srx-relay via two-phase HTTP peek/ack.
    Drain {
        profile: String,
        #[arg(long)]
        relay_addr: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        recipient_hex: String,
        #[arg(long)]
        secret_file: PathBuf,
        #[arg(long)]
        trusted_relay_pubkey_hex: Option<String>,
        #[arg(long)]
        daemon_state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = srx_bots::DEFAULT_DRAIN_BATCH_LIMIT)]
        batch_limit: usize,
        #[arg(long)]
        allow_remote: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(srx_proto::is_invisible_or_control)
    {
        return Err(format!(
            "path '{}' is empty or contains control/BiDi characters",
            path.display()
        ));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "path '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "opened path '{}' is not a regular file",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn print_json(val: &serde_json::Value) -> ExitCode {
    match serde_json::to_string_pretty(val) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: failed to encode JSON: {e}");
            ExitCode::FAILURE
        }
    }
}

fn default_bots_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("sharbh");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/state/sharbh");
    }
    PathBuf::from(".srx")
}

fn decode_hex_fixed<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], String> {
    let s = raw.trim();
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be {} ASCII hex chars", N * 2));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = char::from(bytes[i * 2])
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex in {label}"))?;
        let lo = char::from(bytes[i * 2 + 1])
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex in {label}"))?;
        *slot = u8::try_from((hi << 4) | lo).map_err(|_| format!("invalid hex in {label}"))?;
    }
    Ok(out)
}

fn hex_slice(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_trust_rank(raw: Option<u8>) -> Result<TrustRank, String> {
    match raw {
        None => Ok(DEFAULT_MEMORY_READ_FLOOR),
        Some(0) => Ok(TrustRank::UntrustedExternal),
        Some(1) => Ok(TrustRank::RepoUnverified),
        Some(2) => Ok(TrustRank::ToolOutput),
        Some(3) => Ok(TrustRank::VerifiedArtifact),
        Some(4) => Ok(TrustRank::OperatorSigned),
        Some(other) => Err(format!("invalid trust rank {other} (expected 0..=4)")),
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn run(action: BotsAction) -> ExitCode {
    match action {
        BotsAction::Templates { json } => {
            let views: Vec<BotTemplateView> = builtin_templates()
                .iter()
                .map(BotTemplateView::from)
                .collect();
            if json {
                let Ok(val) = serde_json::to_value(&views) else {
                    eprintln!("ERROR: failed to serialize templates");
                    return ExitCode::FAILURE;
                };
                return print_json(&val);
            }
            for tpl in &views {
                println!("{:<20} {:<12} {}", tpl.id, tpl.folder, tpl.summary);
            }
            ExitCode::SUCCESS
        }
        BotsAction::Import {
            format,
            from,
            to,
            json,
        } => {
            let matcher = LinearSecretMatcher::new();
            match import_bot_dir(format.into(), &from, &to, &matcher) {
                Ok(report) => {
                    if json {
                        let Ok(val) = serde_json::to_value(&report) else {
                            eprintln!("ERROR: failed to serialize import report");
                            return ExitCode::FAILURE;
                        };
                        return print_json(&val);
                    }
                    println!(
                        "OK: imported={} refused={} secrets_scrubbed={}",
                        report.imported_files.len(),
                        report.refused_files.len(),
                        report.secrets_scrubbed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BotsAction::Eval { fixture, json } => {
            let suite = match fixture {
                Some(path) => match load_eval_suite(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => default_offline_eval_suite(),
            };
            let report = run_offline_eval_suite(&suite);
            let exit = if report.failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
            if json {
                if let Ok(text) = serde_json::to_string_pretty(&report) {
                    println!("{text}");
                } else {
                    eprintln!("ERROR: failed to serialize eval report");
                    return ExitCode::FAILURE;
                }
                return exit;
            }
            println!(
                "{}: suite={} total={} passed={} failed={}",
                if report.failed == 0 { "OK" } else { "FAIL" },
                report.suite,
                report.total,
                report.passed,
                report.failed
            );
            exit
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
            let secret_raw = match read_regular_bounded(&secret_file, MAX_SECRET_FILE_BYTES) {
                Ok(mut b) => {
                    while matches!(b.last(), Some(b'\n' | b'\r')) {
                        b.pop();
                    }
                    b
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let body = match read_regular_bounded(&body_file, MAX_CLI_FILE_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let cfg = match WebhookConfig::new(secret_raw) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut verifier = WebhookVerifier::new(cfg);
            let check_now = now.unwrap_or_else(now_unix_secs);
            let res = verifier
                .verify_provider_header(&signature, timestamp, &nonce, &body, check_now)
                .or_else(|_| verifier.verify(timestamp, &nonce, &signature, &body, check_now));
            match res {
                Ok(verified) => {
                    if json {
                        return print_json(&json!({
                            "ok": true,
                            "nonce": verified.nonce,
                            "timestamp_secs": verified.timestamp_secs,
                            "trust_rank": format!("{:?}", verified.trust_rank),
                        }));
                    }
                    println!(
                        "OK: webhook verified (trust_rank={:?})",
                        verified.trust_rank
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if json {
                        let _ = print_json(&json!({
                            "ok": false,
                            "error": e.to_string(),
                        }));
                    } else {
                        eprintln!("ERROR: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        BotsAction::Upkeep {
            memory,
            max_tokens,
            input_rank,
            json,
        } => {
            let floor_rank = match parse_trust_rank(Some(input_rank)) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let bytes = match read_regular_bounded(&memory, MAX_CLI_FILE_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let Ok(text) = String::from_utf8(bytes) else {
                eprintln!("ERROR: memory file must be valid UTF-8");
                return ExitCode::FAILURE;
            };
            let entries: Vec<MemoryEntry> = text
                .lines()
                .enumerate()
                .filter_map(|(idx, line)| {
                    let trimmed = line.trim().strip_prefix("- ").unwrap_or(line.trim());
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(MemoryEntry {
                            text: trimmed.to_owned(),
                            trust_rank: TrustRank::ToolOutput,
                            updated_ns: i64::try_from(idx).unwrap_or(i64::MAX),
                            source_id: None,
                        })
                    }
                })
                .collect();
            let cfg = MemoryUpkeepConfig {
                max_tokens,
                max_entries: 128,
                tools_enabled: false,
                requested_tools: Vec::new(),
            };
            let matcher = LinearSecretMatcher::new();
            match run_memory_upkeep_checked(&entries, &[floor_rank], &cfg, &matcher) {
                Ok(res) => {
                    if json {
                        let Ok(val) = serde_json::to_value(&res) else {
                            eprintln!("ERROR: failed to serialize upkeep report");
                            return ExitCode::FAILURE;
                        };
                        return print_json(&val);
                    }
                    println!(
                        "OK: kept={} dropped={} tokens={} secrets_scrubbed={}",
                        res.kept_entries.len(),
                        res.dropped_entries,
                        res.estimated_tokens,
                        res.secrets_scrubbed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BotsAction::Profile { action } => match action {
            ProfileCliAction::List { state_dir, json } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                match list_profile_spaces(&base) {
                    Ok(profiles) => {
                        if json {
                            let Ok(val) = serde_json::to_value(&profiles) else {
                                eprintln!("ERROR: failed to serialize profiles");
                                return ExitCode::FAILURE;
                            };
                            return print_json(&val);
                        }
                        for p in &profiles {
                            println!(
                                "{:<24} mode_0600={} dlq={} buckets={} ambiguous={}",
                                p.slug,
                                p.db_mode_0600,
                                p.dlq_count,
                                p.trigger_buckets,
                                p.ambiguous_intents
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            ProfileCliAction::Create {
                slug,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                match create_profile_space(&base, &slug) {
                    Ok(handle) => {
                        if json {
                            return print_json(&json!({
                                "ok": true,
                                "slug": handle.slug,
                                "dir": handle.dir.display().to_string(),
                                "db_path": handle.db_path.display().to_string(),
                            }));
                        }
                        println!("OK: created profile '{}'", handle.slug);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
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
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let vk = match decode_hex_fixed::<32>(&verify_key_hex, "verify_key_hex") {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let raw = match read_regular_bounded(&receipt_file, MAX_CLI_FILE_BYTES) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let receipt: DeclassificationReceipt = match serde_json::from_slice(&raw) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: invalid receipt JSON: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let policy = match CedarPolicyEngine::new(vk) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("ERROR: cedar init: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match transfer_profile_file(
                    &base,
                    &from,
                    &to,
                    &path,
                    &policy,
                    &receipt,
                    &vk,
                    None,
                    SessionId([0x01; 16]),
                    now_unix_ns(),
                ) {
                    Ok(dest) => {
                        if json {
                            return print_json(&json!({
                                "ok": true,
                                "dest": dest.display().to_string(),
                            }));
                        }
                        println!("OK: transferred to {}", dest.display());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        BotsAction::Memory { action } => match action {
            MemoryCliAction::List {
                profile,
                min_rank,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let floor = match parse_trust_rank(min_rank) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match read_profile_memory_filtered(&handle.store, floor) {
                    Ok(view) => {
                        if json {
                            let Ok(val) = serde_json::to_value(&view) else {
                                eprintln!("ERROR: failed to serialize memory view");
                                return ExitCode::FAILURE;
                            };
                            return print_json(&val);
                        }
                        for rec in &view.entries {
                            println!(
                                "[rank:{}] {} {}",
                                rec.trust_rank as u8, rec.entry_id, rec.text
                            );
                        }
                        println!(
                            "{} unverified notes excluded",
                            view.excluded_unverified_count
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            MemoryCliAction::Promote {
                profile,
                entry_id,
                receipt_file,
                verify_key_hex,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let vk = match decode_hex_fixed::<32>(&verify_key_hex, "verify_key_hex") {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let raw = match read_regular_bounded(&receipt_file, MAX_CLI_FILE_BYTES) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let receipt: DeclassificationReceipt = match serde_json::from_slice(&raw) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("ERROR: invalid receipt JSON: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match promote_memory_entry(&handle.store, &entry_id, &receipt, &vk, now_unix_ns()) {
                    Ok(rec) => {
                        if json {
                            let Ok(val) = serde_json::to_value(&rec) else {
                                eprintln!("ERROR: failed to serialize record");
                                return ExitCode::FAILURE;
                            };
                            return print_json(&val);
                        }
                        println!("OK: promoted '{}' to {:?}", rec.entry_id, rec.trust_rank);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        BotsAction::Routine { action } => match action {
            RoutineCliAction::Status {
                profile,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match routine_status_report(&handle.store) {
                    Ok(report) => {
                        if json {
                            let Ok(val) = serde_json::to_value(&report) else {
                                eprintln!("ERROR: failed to serialize routine report");
                                return ExitCode::FAILURE;
                            };
                            return print_json(&val);
                        }
                        println!(
                            "total={} pending={} dispatching={} ambiguous={} committed={} aborted={}",
                            report.total_intents,
                            report.pending_count,
                            report.dispatching_count,
                            report.ambiguous_count,
                            report.committed_count,
                            report.aborted_count
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            RoutineCliAction::Resume {
                profile,
                run_id,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let run_bytes = match decode_hex_fixed::<16>(&run_id, "run_id") {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let (ambig, reset) = match recover_crashed_intents(
                    &handle.store,
                    now_unix_ns(),
                    DRAIN_DISPATCH_LEASE_NS,
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let intents = match list_step_intents(&handle.store) {
                    Ok(list) => list,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let matching: Vec<_> = intents.iter().filter(|i| i.run_id == run_bytes).collect();
                let blocked_ambig = matching
                    .iter()
                    .any(|i| i.phase == srx_bots::StepIntentPhase::AmbiguousInFlight);
                if blocked_ambig {
                    if json {
                        let _ = print_json(&json!({
                            "ok": false,
                            "status": "AmbiguousInFlight",
                            "recovered_ambiguous": ambig,
                            "reset_pending": reset,
                        }));
                    } else {
                        eprintln!(
                            "ERROR: run '{run_id}' has AmbiguousInFlight step; reconcile first"
                        );
                    }
                    return ExitCode::from(HOLD_EXIT_CODE);
                }
                // A Dispatching row inside its lease is a live claim, not a crash. Do not report
                // the run ready while another drain may still be dispatching it.
                let live_claims = matching
                    .iter()
                    .filter(|i| i.phase == srx_bots::StepIntentPhase::Dispatching)
                    .count();
                if live_claims > 0 {
                    if json {
                        let _ = print_json(&json!({
                            "ok": false,
                            "status": "Dispatching",
                            "live_claims": live_claims,
                            "recovered_ambiguous": ambig,
                            "reset_pending": reset,
                        }));
                    } else {
                        eprintln!(
                            "ERROR: run '{run_id}' has {live_claims} step(s) with a live dispatch claim; retry after the lease expires"
                        );
                    }
                    return ExitCode::from(HOLD_EXIT_CODE);
                }
                if json {
                    return print_json(&json!({
                        "ok": true,
                        "run_id": run_id,
                        "matching_intents": matching.len(),
                        "recovered_ambiguous": ambig,
                        "reset_pending": reset,
                    }));
                }
                println!(
                    "OK: run '{}' ready (matching={} reset_pending={})",
                    run_id,
                    matching.len(),
                    reset
                );
                ExitCode::SUCCESS
            }
            RoutineCliAction::Reconcile {
                profile,
                intent_id,
                outcome,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let id_bytes = match decode_hex_fixed::<16>(&intent_id, "intent_id") {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let committed = matches!(outcome, ReconcileOutcomeArg::Committed);
                match reconcile_ambiguous_intent(&handle.store, id_bytes, committed, now_unix_ns())
                {
                    Ok(phase) => {
                        if json {
                            return print_json(&json!({
                                "ok": true,
                                "intent_id": intent_id,
                                "phase": phase.as_str(),
                            }));
                        }
                        println!(
                            "OK: intent '{}' reconciled to {}",
                            intent_id,
                            phase.as_str()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        BotsAction::Webhook { action } => match action {
            WebhookCliAction::List {
                profile,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let _handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let providers = srx_bots::ALLOWED_WEBHOOK_PROVIDERS;
                if json {
                    return print_json(&json!({
                        "profile": profile,
                        "providers": providers,
                    }));
                }
                for p in providers {
                    println!("{p}");
                }
                ExitCode::SUCCESS
            }
            WebhookCliAction::Dlq {
                profile,
                limit,
                state_dir,
                json,
            } => {
                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match handle.store.list_webhook_dlq(limit) {
                    Ok(rows) => {
                        let items: Vec<_> = rows
                            .iter()
                            .map(|r| {
                                json!({
                                    "dlq_id": hex_slice(&r.dlq_id),
                                    "provider": r.provider,
                                    "reason": r.reason,
                                    "payload_sha256": hex_slice(&r.payload_sha256),
                                    "received_ns": r.received_ns,
                                })
                            })
                            .collect();
                        if json {
                            return print_json(&json!({ "profile": profile, "dlq": items }));
                        }
                        for r in &rows {
                            println!("{} {:<8} {}", hex_slice(&r.dlq_id), r.provider, r.reason);
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            WebhookCliAction::Drain {
                profile,
                relay_addr,
                token_file,
                recipient_hex,
                secret_file,
                trusted_relay_pubkey_hex,
                daemon_state_dir,
                batch_limit,
                allow_remote,
                state_dir,
                json,
            } => {
                use sha2::{Digest, Sha256};
                use srx_bots::{
                    BotStateStore, MAX_DRAIN_BATCHES, RelayHttpDrainConfig, RelayWebhookDrainer,
                    drain_relay_to_profile, profile_space::derive_profile_subkey_hkdf,
                };
                use std::sync::Arc;
                use zeroize::Zeroizing;

                let token_bytes = match read_regular_bounded(&token_file, 1024) {
                    Ok(b) => Zeroizing::new(b),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let token = match String::from_utf8(token_bytes.to_vec()) {
                    Ok(s) => Zeroizing::new(s.trim().to_owned()),
                    Err(e) => {
                        eprintln!("ERROR: invalid UTF-8 token file: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let secret_bytes = match read_regular_bounded(&secret_file, MAX_SECRET_FILE_BYTES) {
                    Ok(b) => Zeroizing::new(b),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let mut secret_trimmed = secret_bytes.to_vec();
                while matches!(secret_trimmed.last(), Some(b'\n' | b'\r')) {
                    secret_trimmed.pop();
                }
                let secret_trimmed = Zeroizing::new(secret_trimmed);
                let recipient_node_id =
                    match parse_nonzero_hex_32(&recipient_hex, "recipient_hex") {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("ERROR: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let trusted_relay_pubkey = match trusted_relay_pubkey_hex.as_deref() {
                    Some(pk_hex) => match parse_trusted_relay_pubkey_hex(pk_hex) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            eprintln!("ERROR: {e}");
                            return ExitCode::FAILURE;
                        }
                    },
                    None => None,
                };

                let base = state_dir.unwrap_or_else(default_bots_state_dir);
                let handle = match open_profile_space(&base, &profile) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let seed_hash: [u8; 32] = Sha256::digest(&*secret_trimmed).into();
                let subkey = match derive_profile_subkey_hkdf(&seed_hash, &profile) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let store_arc = match BotStateStore::open(&handle.db_path) {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let mut wh_cfg = match WebhookConfig::new(secret_trimmed.to_vec()) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                wh_cfg.max_body_bytes = 1024 * 1024;
                let mut drainer =
                    RelayWebhookDrainer::new(WebhookVerifier::with_state_store(wh_cfg, store_arc));
                if let Some(pk) = trusted_relay_pubkey {
                    drainer = drainer.with_trusted_relay_pubkey(pk);
                }
                let drain_cfg = RelayHttpDrainConfig {
                    relay_addr,
                    bearer_token: token.to_string(),
                    recipient_node_id,
                    batch_limit,
                    max_batches: MAX_DRAIN_BATCHES,
                    allow_remote,
                    daemon_state_dir,
                };
                let now_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                    .unwrap_or(0);
                match drain_relay_to_profile(&drain_cfg, &handle, &subkey, &mut drainer, now_ns) {
                    Ok(report) => {
                        if json {
                            return print_json(&json!(report));
                        }
                        println!(
                            "drained: peeked={} verified={} replayed={} rejected={} deferred={} acked={} pending_chunks={} dispatched={}",
                            report.peeked_envelopes,
                            report.verified_webhooks,
                            report.replayed_envelopes,
                            report.rejected_envelopes,
                            report.deferred_envelopes,
                            report.acked_envelopes,
                            report.pending_incomplete_manifests,
                            report.dispatched_routines.len()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        BotsAction::Diag { state_dir, json } => {
            let base = state_dir.unwrap_or_else(default_bots_state_dir);
            match list_profile_spaces(&base) {
                Ok(profiles) => {
                    let dlq_total: usize = profiles.iter().map(|p| p.dlq_count).sum();
                    let ambiguous_total: usize = profiles.iter().map(|p| p.ambiguous_intents).sum();
                    let buckets_total: usize = profiles.iter().map(|p| p.trigger_buckets).sum();
                    if json {
                        return print_json(&json!({
                            "profile_count": profiles.len(),
                            "dlq_total": dlq_total,
                            "ambiguous_intents_total": ambiguous_total,
                            "trigger_buckets_total": buckets_total,
                            "max_mention_hops": srx_bots::MAX_MENTION_HOP_DEPTH,
                            "max_active_profiles": srx_bots::MAX_ACTIVE_PROFILES_PER_HOST,
                        }));
                    }
                    println!(
                        "bots: profiles={} dlq={} ambiguous={} trigger_buckets={}",
                        profiles.len(),
                        dlq_total,
                        ambiguous_total,
                        buckets_total
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BotsAction::Doctor { state_dir, json } => {
            let base = state_dir.unwrap_or_else(default_bots_state_dir);
            let profiles = match list_profile_spaces(&base) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let modes_ok = profiles.iter().all(|p| p.db_mode_0600);
            let proxy_ready = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|dir| dir.join("srx-proxy").is_file()))
                .unwrap_or(false);
            let ok = modes_ok;
            if json {
                let _ = print_json(&json!({
                    "ok": ok,
                    "profile_count": profiles.len(),
                    "all_db_mode_0600": modes_ok,
                    "proxy_sibling_present": proxy_ready,
                }));
            } else {
                println!(
                    "bots doctor: ok={} profiles={} all_db_mode_0600={} proxy_sibling={}",
                    ok,
                    profiles.len(),
                    modes_ok,
                    proxy_ready
                );
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(HOLD_EXIT_CODE)
            }
        }
    }
}

fn main() -> ExitCode {
    run(Cli::parse().action)
}

fn parse_nonzero_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex_fixed::<32>(raw, label)?;
    if bytes.iter().all(|&b| b == 0) {
        return Err(format!("{label} must not be all-zero"));
    }
    Ok(bytes)
}

fn parse_trusted_relay_pubkey_hex(raw: &str) -> Result<[u8; 32], String> {
    let bytes = parse_nonzero_hex_32(raw, "trusted_relay_pubkey_hex")?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|_| "trusted_relay_pubkey_hex is not a valid Ed25519 public key".to_owned())?;
    if vk.is_weak() {
        return Err("trusted_relay_pubkey_hex must not be a weak small-order Ed25519 key".to_owned());
    }
    Ok(bytes)
}

#[cfg(test)]
mod adr0034_tests {
    use super::{
        parse_nonzero_hex_32, parse_trust_rank, parse_trusted_relay_pubkey_hex,
        read_regular_bounded,
    };
    use srx_proto::TrustRank;
    use std::path::Path;

    #[test]
    fn parse_trust_rank_accepts_zero_to_four_and_rejects_five() {
        assert_eq!(parse_trust_rank(Some(0)), Ok(TrustRank::UntrustedExternal));
        assert_eq!(parse_trust_rank(Some(1)), Ok(TrustRank::RepoUnverified));
        assert_eq!(parse_trust_rank(Some(2)), Ok(TrustRank::ToolOutput));
        assert_eq!(parse_trust_rank(Some(3)), Ok(TrustRank::VerifiedArtifact));
        assert_eq!(parse_trust_rank(Some(4)), Ok(TrustRank::OperatorSigned));
        assert!(parse_trust_rank(Some(5)).is_err());
    }

    #[test]
    fn adr0034_bots_read_regular_bounded_rejects_fillers_and_tag_chars() {
        for bad in [
            "/tmp/a\u{3164}b",
            "/tmp/a\u{FFA0}b",
            "/tmp/a\u{2028}b",
            "/tmp/a\u{E0001}b",
        ] {
            assert!(
                read_regular_bounded(Path::new(bad), 1024).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn webhook_drain_cli_rejects_zero_recipient_and_weak_relay_pubkey() {
        let zero = "0".repeat(64);
        assert!(parse_nonzero_hex_32(&zero, "recipient_hex").is_err());
        assert!(parse_trusted_relay_pubkey_hex(&zero).is_err());
        // Canonical small-order Ed25519 identity point (0x01 followed by zeros).
        let weak_hex = format!("01{}", "0".repeat(62));
        assert!(parse_trusted_relay_pubkey_hex(&weak_hex).is_err());
        let valid_sk = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
        let valid_hex: String = valid_sk
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(parse_trusted_relay_pubkey_hex(&valid_hex).is_ok());
    }
}
