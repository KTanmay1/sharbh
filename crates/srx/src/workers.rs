//! Out-of-process `srx-index`, `srx-verify`, and `srx-relay` CLI subcommands over `srxd` RPC.

use crate::client::rpc_call_empty;
use crate::ship::{ShipRequest, ShipTools};
use crate::{default_state_dir, print_or_json};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_policy::ship::seal;
use srx_proto::{
    CMD_INDEX_STATUS, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS,
    ContentDigest, Disposition, HOLD_EXIT_CODE, IndexStatusResp, Oid, RelayProbeResp,
    RelayStatusResp, RepoHashAlgo, SocketPlane, VerifySelfTestResp, VerifyStatusResp,
};
use srx_store::KernelStore;
use srx_vcs::{GixVcsReader, RangeScanBudget, RangeScanOutcome, VcsReader};
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use uuid::Uuid;

/// Maximum permitted byte size for one preventive assurance CAS evidence blob (`4 MiB`).
pub const MAX_CAS_EVIDENCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Subcommand)]
pub enum IndexAction {
    /// Query status of the out-of-process srx-index worker via srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Serve the pure-Rust LSP 3.18 server over stdin/stdout via srx-index.
    LspServe {
        #[arg(long)]
        daemon_state_dir: Option<PathBuf>,
    },
    /// Inspect a binary .scip index file via srx-index.
    ScipInspect {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum VerifyAction {
    /// Query status of the out-of-process srx-verify worker via srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the out-of-process srx-verify self-test via srxd.
    SelfTest {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the offline 4-layer security containment proof (`sharbh.attack-proof/v1`).
    Drill(Box<crate::drill::VerifyDrillArgs>),
    /// Verify an offline V-INV-21 in-toto v1 + DSSE PR receipt.
    PrReceipt(Box<crate::audit::VerifyPrReceiptArgs>),
    /// Run the preventive assurance gate (`SRX-ASSURE-05..08`) for commit/PR boundaries.
    Gate(Box<VerifyGateArgs>),
    /// Evaluate 1..=8 isolated experiment worktree arms in parallel via srx-oracle.
    Experiment {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        suite: String,
        /// Repeatable `<arm_id>=<workspace_dir>` candidate arm entries (1..=8).
        #[arg(long = "arm", required = true)]
        arms: Vec<String>,
        #[arg(long)]
        cmd: String,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long)]
        eval_utc: Option<String>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        max_output_bytes: Option<u64>,
        #[arg(long)]
        json: bool,
    },
}

/// CLI arguments for `srx verify gate`.
#[derive(Debug, Args)]
pub struct VerifyGateArgs {
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    #[arg(long)]
    pub base: Option<String>,
    #[arg(long)]
    pub head: Option<String>,
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    #[arg(long, requires = "sarif", requires = "trust_root")]
    pub attestation: Option<PathBuf>,
    #[arg(long, requires = "attestation")]
    pub trust_root: Option<PathBuf>,
    #[arg(long)]
    pub tree_oid: Option<String>,
    #[arg(long)]
    pub replay_db: Option<PathBuf>,
    #[arg(long = "wasm")]
    pub wasm: Vec<PathBuf>,
    #[arg(long, requires = "signing_key")]
    pub bundle_out: Option<PathBuf>,
    #[arg(long)]
    pub signing_key: Option<PathBuf>,
    #[arg(long, default_value = "org-gate-1")]
    pub key_id: String,
    /// Optional directory to emit BLAKE3-addressed evidence blobs (`0600` on Unix).
    #[arg(long)]
    pub cas_dir: Option<PathBuf>,
    /// Optional state directory whose `srx-kernel.db` pins emitted CAS evidence digests.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[command(flatten)]
    pub ship: ShipArgs,
    #[arg(long)]
    pub json: bool,
}

/// Holdout flags of `srx verify gate`. With them the verdict needs a passing
/// `srx-verify` receipt and a passing `srx-oracle` receipt. Without them the
/// verdict stays below `Ship`.
#[derive(Debug, Default, Args)]
pub struct ShipArgs {
    /// `srx-oracle` database with a registered suite budget.
    #[arg(long, requires_all = ["oracle_suite", "oracle_task", "oracle_cmd"])]
    pub oracle_db: Option<PathBuf>,
    /// Holdout suite ID.
    #[arg(long, requires = "oracle_db")]
    pub oracle_suite: Option<String>,
    /// Task ID that owns the probe budget.
    #[arg(long, requires = "oracle_db")]
    pub oracle_task: Option<String>,
    /// Holdout program. `srx-oracle` runs it in the repo with a minimal `PATH`.
    #[arg(long, requires = "oracle_db")]
    pub oracle_cmd: Option<String>,
    /// One argument of the holdout program. Repeat the flag for more arguments.
    #[arg(
        long = "oracle-arg",
        requires = "oracle_db",
        allow_hyphen_values = true
    )]
    pub oracle_args: Vec<String>,
    /// Holdout time limit in milliseconds.
    #[arg(long, requires = "oracle_db", default_value_t = DEFAULT_PROBE_TIMEOUT_MS,
          value_parser = clap::value_parser!(u64).range(1..=300_000))]
    pub oracle_timeout_ms: u64,
}

const DEFAULT_PROBE_TIMEOUT_MS: u64 = 30_000;

/// Metadata for one BLAKE3-addressed evidence blob emitted by `srx verify gate --cas-dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasEvidencePin {
    pub control_id: String,
    pub kind: String,
    pub blake3_hex: String,
    pub bytes: u64,
}

/// Single control evaluation entry inside [`VerifyGateReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateControlResult {
    pub control_id: String,
    pub outcome: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_cas_blake3: Option<String>,
}

/// The candidate tree that the receipts cover, and the holdout that judged it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipSubject {
    pub tree_sha384: String,
    pub suite_id: String,
    pub task_id: String,
    pub holdout_cmd: String,
    /// BLAKE3 of the holdout arguments. Arguments can hold secrets.
    pub holdout_args_blake3: String,
}

impl ShipSubject {
    fn new(tree: &[u8], suite: &str, task: &str, cmd: &str, args: &[String]) -> Self {
        let mut hasher = blake3::Hasher::new();
        for arg in args {
            hasher.update(&(arg.len() as u64).to_le_bytes());
            hasher.update(arg.as_bytes());
        }
        Self {
            tree_sha384: tree.iter().map(|byte| format!("{byte:02x}")).collect(),
            suite_id: suite.to_owned(),
            task_id: task.to_owned(),
            holdout_cmd: cmd.to_owned(),
            holdout_args_blake3: hasher.finalize().to_hex().to_string(),
        }
    }
}

/// Structured output emitted by `srx verify gate --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyGateReport {
    pub schema_ver: u32,
    pub disposition: Disposition,
    pub controls: Vec<GateControlResult>,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_cas_pins: Vec<CasEvidencePin>,
    /// Present when the gate ran with holdout flags and could hash the tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ShipSubject>,
}

#[derive(Debug, Subcommand)]
pub enum RelayAction {
    /// Query status of the out-of-process srx-relay worker via srxd.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Probe the out-of-process srx-relay bridge via srxd.
    Probe {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify HTTP/3 and WebTransport framing via srx-relay.
    H3Check {
        #[arg(long)]
        json: bool,
    },
    /// Validate FF-003 wildcard HTTPS preview routes fail-closed via srx-relay.
    PreviewCheck {
        #[arg(long)]
        zone: String,
        #[arg(long = "route")]
        routes: Vec<String>,
        /// Optional state directory containing `ff003-forwards.json` active preview leases.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional backend IP used for leases loaded from `--state-dir` (defaults to loopback).
        #[arg(long)]
        backend_ip: Option<String>,
    },
}

/// Subcommands for `srx computer` (delegating to `srx-computer`).
#[derive(Debug, Subcommand)]
pub enum ComputerAction {
    /// Run the `srx-computer` default-off, `INV-GUI-10`, chord, Cedar, and overlay self-test.
    SelfTest,
    /// Emit a sample `srx-computer` overlay scene with `INV-GUI-10` redaction masks.
    OverlayDemo {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProtocolsAction {
    /// Probe installed out-of-process protocol helper binaries.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Run live self-checks across all protocol helper binaries.
    Check {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        require_all: bool,
    },
    /// Serve A2A v1.0 JSON-RPC tasks over stdin/stdout via srx-agent.
    A2aServe {
        #[arg(long)]
        daemon_state_dir: Option<PathBuf>,
    },
    /// Verify AG-UI SSE framing and secret scrubbing via srx-agent.
    AgUiCheck {
        #[arg(long)]
        daemon_state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify DAP framing and eval guards via srx-debug-worker.
    DapCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify HTTP/3 and WebTransport framing via srx-relay.
    H3Check {
        #[arg(long)]
        json: bool,
    },
    /// Verify MCP Apps ui:// HTML frame and bridge checks via srx-webview.
    McpUiCheck,
    /// Fetch the live sanitized protocol surface state from srxd.
    Surface {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Ingest a sanitized A2A task, AG-UI event, or LSP diagnostic into srxd.
    Ingest {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        a2a_id: Option<String>,
        #[arg(long)]
        a2a_summary: Option<String>,
        #[arg(long)]
        ag_ui_run: Option<String>,
        #[arg(long)]
        lsp_uri: Option<String>,
        #[arg(long)]
        lsp_message: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Clear projected LSP diagnostics for a URI inside srxd.
    ClearLsp {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        uri: String,
        #[arg(long)]
        json: bool,
    },
    /// Verify pure-Rust Git 3.0 binary reftable parsing (in-memory or directory).
    ReftableCheck {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify WASI 0.3 dual-world negotiation and ambient host denial via srx-wit.
    WasiCheck {
        #[arg(long)]
        json: bool,
    },
    /// Run a live bidirectional ACP v1 client probe via srx-agent against srx acp or a target binary.
    AcpProbe {
        #[arg(long)]
        bin: Option<PathBuf>,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify pure-Rust SARIF 2.1.0 ingestion and path-traversal rejection via srx-verify.
    SarifCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify opt-in OTLP semconv-genai-dev mapping and secret scrubbing via srx-telemetry.
    OtlpCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify LSP 3.18 BiDi quick-fix, completion, and binary SCIP decoding via srx-index.
    LspCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify MCP 2025-11-25 negotiation, app-control, and fail-closed guards via srx-mcp.
    McpCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify OAuth 2.1 PKCE S256, RFC 9728 metadata, and RFC 8707 audience binding via srx-sandbox.
    OauthCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify all 6 LLM WireProtocol codecs, SSE deltas, and traceparent derivation via srx-llm.
    LlmCheck {
        #[arg(long)]
        json: bool,
    },
    /// Verify resolve-then-pin bin-locks.toml TOFU custody and drift rejection via srx-sandbox.
    BinLocksCheck {
        #[arg(long)]
        json: bool,
    },
    /// Manage operator-local bin-locks.toml binary pins (list, pin, verify).
    BinLocks {
        #[command(subcommand)]
        action: BinLocksAction,
    },
    /// Verify unified human interaction queue provenance, grants, and fail-closed guards.
    QueueCheck {
        #[arg(long)]
        json: bool,
    },
    /// Inspect and decide unified human interaction queue entries on srxd.
    Queue {
        #[command(subcommand)]
        action: QueueAction,
    },
}

/// Subcommands for `srx protocols queue`.
#[derive(Debug, Subcommand)]
pub enum QueueAction {
    /// List unified human interaction queue items and active session grant count.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        pending_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Enqueue a Cedar, ACP, MCP elicitation, or MCP sampling interaction into srxd.
    Enqueue {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        id: String,
        #[arg(long)]
        session: String,
        #[arg(long)]
        source: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        fingerprint: String,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        cedar_forbidden: bool,
        #[arg(long)]
        fail_if_non_interactive: bool,
        #[arg(long)]
        json: bool,
    },
    /// Decide a pending human interaction queue item in srxd.
    Decide {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        id: String,
        #[arg(long)]
        decision: String,
        #[arg(long, default_value = "operator")]
        actor: String,
        #[arg(long)]
        answer_json: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx protocols bin-locks`.
#[derive(Debug, Subcommand)]
pub enum BinLocksAction {
    /// List pinned entries stored in bin-locks.toml.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve symlinks on --path and record an explicit SHA-256 pin in bin-locks.toml.
    Pin {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        tool_id: String,
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        read_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify one pinned entry (or all entries) with strict O_NOFOLLOW checks.
    Verify {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        tool_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

const PROTOCOL_HELPER_BINS: &[&str] = &[
    "srx-index",
    "srx-agent",
    "srx-debug-worker",
    "srx-relay",
    "srx-webview",
    "srx-mcp",
    "srx-wasm",
    "srx-telemetry",
    "srx-llm",
];

fn validate_cli_path_arg(path: &Path, label: &str) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.trim() != raw {
        return Err(format!("{label} must be a non-empty trimmed path"));
    }
    if raw.chars().any(srx_proto::is_invisible_or_control) {
        return Err(format!("{label} contains control or invisible characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{label} must not contain parent traversal"));
    }
    Ok(raw.into_owned())
}

fn exec_sibling_helper(bin_name: &str, args: &[String]) -> Result<ExitCode, String> {
    let bin = srx_sys::resolve_helper_bin(bin_name)
        .ok_or_else(|| format!("helper binary '{bin_name}' not found next to srx"))?;
    let status = Command::new(&bin)
        .args(args)
        .status()
        .map_err(|e| format!("failed to launch '{bin_name}': {e}"))?;
    if status.success() {
        return Ok(ExitCode::SUCCESS);
    }
    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1);
    Ok(ExitCode::from(code))
}

fn collect_protocol_helper_status() -> serde_json::Value {
    let mut helpers = serde_json::Map::new();
    let mut available = 0usize;
    for &name in PROTOCOL_HELPER_BINS {
        let found = srx_sys::resolve_helper_bin(name).is_some();
        if found {
            available = available.saturating_add(1);
        }
        helpers.insert(name.to_owned(), serde_json::Value::Bool(found));
    }
    serde_json::json!({
        "helpers": helpers,
        "available": available,
        "total": PROTOCOL_HELPER_BINS.len(),
    })
}

const MAX_WORKER_HUMAN_FIELD_BYTES: usize = 512;

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_worker_human_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_WORKER_HUMAN_FIELD_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() || is_invisible_or_bidi(ch) {
            if matches!(ch, '\n' | '\r' | '\t') && !out.ends_with(' ') {
                if out.len() + 1 > MAX_WORKER_HUMAN_FIELD_BYTES {
                    break;
                }
                out.push(' ');
            }
            continue;
        }
        let ch_len = ch.len_utf8();
        if out.len() + ch_len > MAX_WORKER_HUMAN_FIELD_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn format_index_status_human(resp: &IndexStatusResp) -> String {
    format!(
        "srx index status: worker_found={} db_present={} chunks={} vecs={} ({})",
        resp.worker_found,
        resp.db_present,
        resp.chunks,
        resp.vecs,
        sanitize_worker_human_field(&resp.status_line)
    )
}

fn format_verify_status_human(resp: &VerifyStatusResp) -> String {
    let version = resp
        .worker_version
        .as_deref()
        .map(sanitize_worker_human_field)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_owned());
    format!(
        "srx verify status: worker_found={} version={} cache_db={} advisory_db={}",
        resp.worker_found, version, resp.cache_db_present, resp.advisory_db_present
    )
}

fn format_verify_self_test_human(resp: &VerifySelfTestResp) -> String {
    format!(
        "srx verify self-test: ok={} worker_found={} elapsed_ms={} ({})",
        resp.ok,
        resp.worker_found,
        resp.elapsed_ms,
        sanitize_worker_human_field(&resp.summary)
    )
}

fn format_relay_status_human(resp: &RelayStatusResp) -> String {
    let version = resp
        .worker_version
        .as_deref()
        .map(sanitize_worker_human_field)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_owned());
    format!(
        "srx relay status: worker_found={} version={} egress={:?} relay_allowed={} paired_devices={}",
        resp.worker_found, version, resp.egress_tier, resp.relay_allowed, resp.paired_devices
    )
}

fn format_relay_probe_human(resp: &RelayProbeResp) -> String {
    format!(
        "srx relay probe: ok={} worker_found={} egress={:?} ({})",
        resp.ok,
        resp.worker_found,
        resp.egress_tier,
        sanitize_worker_human_field(&resp.summary)
    )
}

fn emit_worker_output<T: serde::Serialize>(
    resp: &T,
    json: bool,
    human: &str,
) -> Result<(), String> {
    let val = serde_json::to_value(resp).map_err(|e| e.to_string())?;
    print_or_json(&val, json, human)
}

pub fn cmd_index(action: IndexAction) -> Result<ExitCode, String> {
    match action {
        IndexAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: IndexStatusResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_INDEX_STATUS)?;
            let human = format_index_status_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        IndexAction::LspServe { daemon_state_dir } => {
            let mut args = vec!["lsp-serve".to_owned()];
            if let Some(dir) = daemon_state_dir {
                args.push("--daemon-state-dir".to_owned());
                args.push(validate_cli_path_arg(&dir, "--daemon-state-dir")?);
            }
            exec_sibling_helper("srx-index", &args)
        }
        IndexAction::ScipInspect { file, json } => {
            let safe_path = validate_cli_path_arg(&file, "--file")?;
            let mut args = vec!["scip-inspect".to_owned(), "--file".to_owned(), safe_path];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-index", &args)
        }
    }
}

const MAX_ORACLE_SUITE_BYTES: usize = 128;
const MAX_ORACLE_ARM_ID_BYTES: usize = 64;
const MAX_ORACLE_CMD_BYTES: usize = 512;
const MAX_ORACLE_CMD_ARGS: usize = 64;
const MAX_ORACLE_CMD_ARG_BYTES: usize = 4_096;
const MAX_ORACLE_EVAL_UTC_BYTES: usize = 64;
const MAX_ORACLE_TIMEOUT_MS: u64 = 3_600_000;
const MAX_ORACLE_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RELAY_ZONE_BYTES: usize = 253;
const MAX_RELAY_ROUTE_BYTES: usize = 512;

#[allow(clippy::too_many_arguments)]
fn build_oracle_experiment_args(
    db: &Path,
    suite: &str,
    arms: &[String],
    cmd: &str,
    cmd_args: &[String],
    eval_utc: Option<&str>,
    timeout_ms: Option<u64>,
    max_output_bytes: Option<u64>,
    json: bool,
) -> Result<Vec<String>, String> {
    let db_str = validate_cli_path_arg(db, "--db")?;
    if suite.is_empty()
        || suite.len() > MAX_ORACLE_SUITE_BYTES
        || suite != suite.trim()
        || suite.starts_with('-')
        || suite
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err("invalid --suite identifier".to_owned());
    }
    if arms.is_empty() || arms.len() > 8 {
        return Err("--arm count must be between 1 and 8".to_owned());
    }
    if cmd.is_empty()
        || cmd.len() > MAX_ORACLE_CMD_BYTES
        || cmd != cmd.trim()
        || cmd.starts_with('-')
        || cmd.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err("invalid --cmd program".to_owned());
    }
    if cmd_args.len() > MAX_ORACLE_CMD_ARGS {
        return Err(format!(
            "too many --arg entries (max {MAX_ORACLE_CMD_ARGS})"
        ));
    }
    let mut out = vec![
        "experiment".to_owned(),
        "--db".to_owned(),
        db_str,
        "--suite".to_owned(),
        suite.to_owned(),
    ];
    let mut seen_arms = std::collections::BTreeSet::new();
    for arm in arms {
        let Some((arm_id, dir)) = arm.split_once('=') else {
            return Err("invalid --arm: expected <arm_id>=<dir>".to_owned());
        };
        if arm_id.is_empty()
            || arm_id.len() > MAX_ORACLE_ARM_ID_BYTES
            || arm_id != arm_id.trim()
            || arm_id.starts_with('-')
            || arm_id
                .chars()
                .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
        {
            return Err("invalid --arm id".to_owned());
        }
        if !seen_arms.insert(arm_id) {
            return Err("duplicate --arm id".to_owned());
        }
        let dir_clean = validate_cli_path_arg(Path::new(dir), "--arm dir")?;
        out.push("--arm".to_owned());
        out.push(format!("{arm_id}={dir_clean}"));
    }
    out.push("--cmd".to_owned());
    out.push(cmd.to_owned());
    for a in cmd_args {
        if a.len() > MAX_ORACLE_CMD_ARG_BYTES || a.chars().any(srx_proto::is_invisible_or_control) {
            return Err("invalid --arg value".to_owned());
        }
        out.push("--arg".to_owned());
        out.push(a.clone());
    }
    if let Some(ts) = eval_utc {
        if ts.is_empty()
            || ts.len() > MAX_ORACLE_EVAL_UTC_BYTES
            || ts != ts.trim()
            || ts.starts_with('-')
            || ts
                .chars()
                .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
        {
            return Err("invalid --eval-utc value".to_owned());
        }
        out.push("--eval-utc".to_owned());
        out.push(ts.to_owned());
    }
    if let Some(ms) = timeout_ms {
        if ms == 0 || ms > MAX_ORACLE_TIMEOUT_MS {
            return Err(format!(
                "--timeout-ms must be between 1 and {MAX_ORACLE_TIMEOUT_MS}"
            ));
        }
        out.push("--timeout-ms".to_owned());
        out.push(ms.to_string());
    }
    if let Some(bytes) = max_output_bytes {
        if bytes == 0 || bytes > MAX_ORACLE_OUTPUT_BYTES {
            return Err(format!(
                "--max-output-bytes must be between 1 and {MAX_ORACLE_OUTPUT_BYTES}"
            ));
        }
        out.push("--max-output-bytes".to_owned());
        out.push(bytes.to_string());
    }
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn build_relay_preview_check_args(
    zone: &str,
    routes: &[String],
    state_dir: Option<&Path>,
    backend_ip: Option<&str>,
) -> Result<Vec<String>, String> {
    if zone.is_empty()
        || zone.len() > MAX_RELAY_ZONE_BYTES
        || zone != zone.trim()
        || zone.starts_with('-')
        || !zone.contains('.')
        || zone
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err("invalid --zone domain".to_owned());
    }
    if routes.len() > 64 {
        return Err("too many --route entries (max 64)".to_owned());
    }
    let mut seen_snis = std::collections::BTreeSet::new();
    let mut out = vec![
        "serve".to_owned(),
        "--preview-zone".to_owned(),
        zone.to_owned(),
    ];
    for r in routes {
        if r.is_empty()
            || r.len() > MAX_RELAY_ROUTE_BYTES
            || r != r.trim()
            || r.starts_with('-')
            || r.chars()
                .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
        {
            return Err("invalid --route entry".to_owned());
        }
        let Some((sni, target)) = r.split_once('=') else {
            return Err("invalid --route entry: expected <sni>=<host:port>".to_owned());
        };
        if sni.is_empty() || target.is_empty() {
            return Err("invalid --route entry: expected <sni>=<host:port>".to_owned());
        }
        if !seen_snis.insert(sni.to_ascii_lowercase()) {
            return Err("duplicate --route SNI".to_owned());
        }
        out.push("--preview-route".to_owned());
        out.push(r.clone());
    }
    if let Some(dir) = state_dir {
        if dir.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("invalid --state-dir: parent traversal '..' is forbidden".to_owned());
        }
        let dir_str = dir
            .to_str()
            .ok_or_else(|| "invalid --state-dir: path must be valid UTF-8".to_owned())?;
        if dir_str.is_empty()
            || dir_str != dir_str.trim()
            || dir_str.starts_with('-')
            || dir_str.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err("invalid --state-dir path".to_owned());
        }
        out.push("--preview-state-dir".to_owned());
        out.push(dir_str.to_owned());
    }
    if let Some(ip_raw) = backend_ip {
        if ip_raw.is_empty() || ip_raw.parse::<std::net::IpAddr>().is_err() {
            return Err("invalid --backend-ip address".to_owned());
        }
        out.push("--preview-backend-ip".to_owned());
        out.push(ip_raw.to_owned());
    }
    out.push("--dry-run".to_owned());
    Ok(out)
}

fn build_computer_args(action: &ComputerAction) -> Vec<String> {
    match action {
        ComputerAction::SelfTest => vec!["--self-test".to_owned()],
        ComputerAction::OverlayDemo { json } => {
            let mut args = vec!["overlay-demo".to_owned()];
            if *json {
                args.push("--json".to_owned());
            }
            args
        }
    }
}

pub fn cmd_computer(action: ComputerAction) -> Result<ExitCode, String> {
    let args = build_computer_args(&action);
    exec_sibling_helper("srx-computer", &args)
}

pub fn cmd_verify(action: VerifyAction) -> Result<ExitCode, String> {
    match action {
        VerifyAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: VerifyStatusResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_VERIFY_STATUS)?;
            let human = format_verify_status_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        VerifyAction::SelfTest { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: VerifySelfTestResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_VERIFY_SELF_TEST)?;
            let human = format_verify_self_test_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(if resp.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        VerifyAction::Drill(args) => crate::drill::run_verify_drill(*args),
        VerifyAction::PrReceipt(args) => crate::audit::cmd_verify_pr_receipt(*args),
        VerifyAction::Gate(args) => run_verify_gate(*args),
        VerifyAction::Experiment {
            db,
            suite,
            arms,
            cmd,
            args,
            eval_utc,
            timeout_ms,
            max_output_bytes,
            json,
        } => {
            let cli_args = build_oracle_experiment_args(
                &db,
                &suite,
                &arms,
                &cmd,
                &args,
                eval_utc.as_deref(),
                timeout_ms,
                max_output_bytes,
                json,
            )?;
            exec_sibling_helper("srx-oracle", &cli_args)
        }
    }
}

pub fn cmd_relay(action: RelayAction) -> Result<ExitCode, String> {
    match action {
        RelayAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: RelayStatusResp =
                rpc_call_empty(&dir, SocketPlane::Client, CMD_RELAY_STATUS)?;
            let human = format_relay_status_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        RelayAction::Probe { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: RelayProbeResp = rpc_call_empty(&dir, SocketPlane::Client, CMD_RELAY_PROBE)?;
            let human = format_relay_probe_human(&resp);
            emit_worker_output(&resp, json, &human)?;
            Ok(if resp.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        RelayAction::H3Check { json } => {
            let mut args = vec!["h3-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-relay", &args)
        }
        RelayAction::PreviewCheck {
            zone,
            routes,
            state_dir,
            backend_ip,
        } => {
            let args = build_relay_preview_check_args(
                &zone,
                &routes,
                state_dir.as_deref(),
                backend_ip.as_deref(),
            )?;
            exec_sibling_helper("srx-relay", &args)
        }
    }
}

pub(crate) fn sanitize_probe_line(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    text.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !srx_proto::is_invisible_or_control(*c))
        .take(200)
        .collect()
}

fn run_reftable_check(path: Option<&Path>) -> Result<serde_json::Value, String> {
    if let Some(dir) = path {
        srx_sys::validate_clean_dir_path(dir, "reftable path").map_err(|e| e.to_string())?;
        let stack =
            srx_vcs::ReftableStack::load_from_reftable_dir(dir).map_err(|e| e.to_string())?;
        let head_oid = stack
            .resolve_ref("HEAD")
            .map_err(|e| e.to_string())?
            .map(|o| srx_vcs::oid_to_hex(&o));
        return Ok(serde_json::json!({
            "status": "ok",
            "mode": "dir",
            "algo": format!("{:?}", stack.algo()),
            "head_oid": head_oid,
        }));
    }
    let rep = srx_vcs::verify_git3_reftable_roundtrip().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "status": "ok",
        "mode": "self_test",
        "version": rep.version,
        "algo": format!("{:?}", rep.algo),
        "ref_count": rep.ref_count,
        "head_oid": rep.head_oid_hex,
    }))
}

fn build_acp_probe_args(
    bin: Option<&Path>,
    extra_args: &[String],
    cwd: Option<&Path>,
    prompt: Option<&str>,
    json: bool,
) -> Result<Vec<String>, String> {
    let target = match bin {
        Some(p) => {
            let _ = validate_cli_path_arg(p, "--bin")?;
            std::fs::canonicalize(p)
                .map_err(|e| format!("canonicalize --bin {}: {e}", p.display()))?
        }
        None => {
            let exe = std::env::current_exe().map_err(|e| format!("resolve current exe: {e}"))?;
            std::fs::canonicalize(&exe)
                .map_err(|e| format!("canonicalize current exe {}: {e}", exe.display()))?
        }
    };
    let cwd_str = match cwd {
        Some(c) => validate_cli_path_arg(c, "--cwd")?,
        None => "/tmp".to_owned(),
    };
    let prompt_str = prompt.unwrap_or("hello acp");
    let mut out = vec![
        "acp-client-probe".to_owned(),
        "--bin".to_owned(),
        target.to_string_lossy().into_owned(),
    ];
    if bin.is_none() && extra_args.is_empty() {
        out.push("--arg".to_owned());
        out.push("acp".to_owned());
    } else {
        for arg in extra_args {
            out.push("--arg".to_owned());
            out.push(arg.clone());
        }
    }
    out.push("--cwd".to_owned());
    out.push(cwd_str);
    out.push("--prompt".to_owned());
    out.push(prompt_str.to_owned());
    if json {
        out.push("--json".to_owned());
    }
    Ok(out)
}

fn run_oauth_check() -> Result<serde_json::Value, String> {
    let pkce = srx_sandbox::PkceChallenge::generate().map_err(|e| e.to_string())?;
    if pkce.method() != srx_sandbox::PKCE_METHOD_S256 {
        return Err("PKCE method must be S256".to_owned());
    }
    if !srx_sandbox::verify_pkce_s256(pkce.verifier(), pkce.challenge()) {
        return Err("PKCE S256 valid verifier failed verification".to_owned());
    }
    let wrong_verifier = "a".repeat(43);
    if srx_sandbox::verify_pkce_s256(&wrong_verifier, pkce.challenge()) {
        return Err("PKCE S256 accepted wrong verifier".to_owned());
    }

    let valid_meta = br#"{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}"#;
    let allowed_issuers = vec!["https://auth.example.com".to_owned()];
    if srx_sandbox::parse_and_validate_rfc9728_metadata(
        valid_meta,
        "https://mcp.example.com",
        &allowed_issuers,
        srx_proto::EgressTier::AirgapLocal,
    )
    .is_ok()
    {
        return Err("RFC 9728 metadata validation did not block AirgapLocal".to_owned());
    }
    let ssrf_meta = br#"{"resource":"https://mcp.example.com/mcp","authorization_servers":["http://127.0.0.1:8080"]}"#;
    if srx_sandbox::parse_and_validate_rfc9728_metadata(
        ssrf_meta,
        "https://mcp.example.com",
        &allowed_issuers,
        srx_proto::EgressTier::InternetRelay,
    )
    .is_ok()
    {
        return Err("RFC 9728 metadata validation did not block loopback SSRF issuer".to_owned());
    }
    let parsed_meta = srx_sandbox::parse_and_validate_rfc9728_metadata(
        valid_meta,
        "https://mcp.example.com",
        &allowed_issuers,
        srx_proto::EgressTier::InternetRelay,
    )
    .map_err(|e| format!("valid RFC 9728 metadata rejected: {e}"))?;
    if parsed_meta.authorization_servers != allowed_issuers {
        return Err("RFC 9728 authorization_servers mismatch".to_owned());
    }

    let auth_url = srx_sandbox::build_oauth_authorize_url(
        "https://auth.example.com/authorize",
        "srx-cli",
        "http://127.0.0.1:43123/cb",
        "https://mcp.example.com/mcp",
        "mcp:read",
        &pkce,
    )
    .map_err(|e| format!("valid OAuth authorize URL rejected: {e}"))?;
    if !auth_url.contains("code_challenge_method=S256") || !auth_url.contains("resource=") {
        return Err("OAuth authorize URL missing S256 challenge or RFC 8707 resource".to_owned());
    }
    if srx_sandbox::build_oauth_authorize_url(
        "https://auth.example.com/authorize",
        "srx-cli",
        "http://127.0.0.1:43123/cb",
        "https://mcp.example.com/mcp?leak=1",
        "mcp:read",
        &pkce,
    )
    .is_ok()
    {
        return Err("OAuth authorize URL did not reject query-smuggled resource".to_owned());
    }

    let mut vault = srx_sandbox::OAuthTokenVault::new();
    let token = srx_sandbox::BoundAccessToken::new(
        "tok-batch27",
        "https://mcp.example.com",
        "https://auth.example.com",
        "mcp:read",
        1_000,
    )
    .map_err(|e| format!("bound token rejected: {e}"))?;
    vault
        .store_token(token)
        .map_err(|e| format!("store bound token failed: {e}"))?;
    let _ = vault
        .resolve_for_request(
            "https://mcp.example.com",
            "https://auth.example.com",
            "mcp:read",
            500,
        )
        .map_err(|e| format!("expected bound token resolution: {e}"))?;
    if vault
        .resolve_for_request(
            "https://evil.example.com",
            "https://auth.example.com",
            "mcp:read",
            500,
        )
        .is_ok()
    {
        return Err("RFC 8707 vault allowed cross-audience replay".to_owned());
    }
    if vault
        .resolve_for_request(
            "https://mcp.example.com",
            "https://auth.example.com",
            "mcp:read",
            2_000,
        )
        .is_ok()
    {
        return Err("RFC 8707 vault allowed expired token".to_owned());
    }

    Ok(serde_json::json!({
        "status": "ok",
        "pkce_method": srx_sandbox::PKCE_METHOD_S256,
        "airgap_blocked": true,
        "ssrf_blocked": true,
        "rfc9728_valid": true,
        "audience_bound": true
    }))
}

fn run_bin_locks_check() -> Result<serde_json::Value, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("srx-bin-locks-chk-{}-{stamp}", std::process::id()));
    let _ = srx_sys::remove_dir_all_nofollow(&dir, "bin-locks check dir");
    let result = (|| -> Result<serde_json::Value, String> {
        let bin_dir = srx_sys::ensure_clean_dir(&dir.join("bin"), "bin-locks check bin")
            .map_err(|e| format!("mkdir bin: {e}"))?;
        use srx_sys::OsFs;
        srx_sys::NativeFs
            .write_atomic_under(&bin_dir, "helper", b"bin-locks-v1")
            .map_err(|e| format!("write helper: {e}"))?;
        let real_bin = dir.join("bin").join("helper");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod helper: {e}"))?;
        }
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        let policy = srx_sandbox::BinLockPolicy {
            tool_id: "lsp:check".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        let mut store = srx_sandbox::BinLockStore::load(&lock_path).map_err(|e| e.to_string())?;
        let first = store
            .resolve_or_verify(&policy, &real_bin, 1)
            .map_err(|e| format!("TOFU auto-pin failed: {e}"))?;
        if !matches!(first, srx_sandbox::PinVerifyOutcome::AutoPinned(_)) {
            return Err("expected AutoPinned outcome on first run".to_owned());
        }
        store
            .save(&lock_path)
            .map_err(|e| format!("save bin-locks.toml failed: {e}"))?;
        let mut reloaded = srx_sandbox::BinLockStore::load(&lock_path)
            .map_err(|e| format!("reload bin-locks.toml failed: {e}"))?;
        let second = reloaded
            .resolve_or_verify(&policy, &real_bin, 2)
            .map_err(|e| format!("verify pinned binary failed: {e}"))?;
        if !matches!(second, srx_sandbox::PinVerifyOutcome::Verified(_)) {
            return Err("expected Verified outcome on reloaded store".to_owned());
        }
        let repo_policy = srx_sandbox::BinLockPolicy {
            tool_id: "repo:untrusted".to_owned(),
            provenance: srx_sandbox::ToolProvenance::RepoDeclared,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        if reloaded
            .resolve_or_verify(&repo_policy, &real_bin, 3)
            .is_ok()
        {
            return Err("bin-locks allowed unpinned repo-declared tool".to_owned());
        }
        srx_sys::NativeFs
            .write_atomic_under(&bin_dir, "helper", b"bin-locks-v2-drift")
            .map_err(|e| format!("overwrite helper: {e}"))?;
        if reloaded.resolve_or_verify(&policy, &real_bin, 4).is_ok() {
            return Err("bin-locks did not detect binary SHA-256 drift".to_owned());
        }
        Ok(serde_json::json!({
            "status": "ok",
            "schema_version": srx_sandbox::BIN_LOCKS_SCHEMA_VERSION,
            "tofu_auto_pinned": true,
            "repo_blocked": true,
            "drift_blocked": true,
        }))
    })();
    let _ = srx_sys::remove_dir_all_nofollow(&dir, "bin-locks check dir");
    result
}

fn parse_interaction_source(
    raw: &str,
    name: Option<&str>,
) -> Result<srx_proto::InteractionSource, String> {
    let label = name.unwrap_or("unknown").to_owned();
    match raw.trim().to_ascii_lowercase().as_str() {
        "cedar" | "cedar-policy" | "cedar_policy" => Ok(srx_proto::InteractionSource::CedarPolicy),
        "acp" | "acp-permission" | "acp_permission" | "acp-agent" | "acp_agent" => {
            Ok(srx_proto::InteractionSource::AcpAgent { agent_name: label })
        }
        "mcp-elicitation" | "mcp_elicitation" | "elicitation" => {
            Ok(srx_proto::InteractionSource::McpElicitation { server_name: label })
        }
        "mcp-sampling" | "mcp_sampling" | "sampling" => {
            Ok(srx_proto::InteractionSource::McpSampling { server_name: label })
        }
        other => Err(format!(
            "unknown interaction source '{other}'; expected cedar, acp-permission, mcp-elicitation, or mcp-sampling"
        )),
    }
}

fn parse_interaction_decision(raw: &str) -> Result<srx_proto::InteractionDecisionKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow-once" | "allow_once" => Ok(srx_proto::InteractionDecisionKind::AllowOnce),
        "allow-always" | "allow_always" => Ok(srx_proto::InteractionDecisionKind::AllowAlways),
        "deny" => Ok(srx_proto::InteractionDecisionKind::Deny),
        other => Err(format!(
            "unknown interaction decision '{other}'; expected allow-once, allow-always, or deny"
        )),
    }
}

fn run_interaction_queue_check() -> Result<serde_json::Value, String> {
    let mut queue = srx_proto::HumanInteractionQueue::default();
    let (cedar, _) = queue.enqueue(srx_proto::InteractionEnqueueReq {
        id: "chk-cedar".to_owned(),
        session_id: "s1".to_owned(),
        source: srx_proto::InteractionSource::CedarPolicy,
        tool_fingerprint: "fp-a".to_owned(),
        summary: "policy gate".to_owned(),
        cedar_forbidden: false,
        non_interactive: false,
    });
    if cedar.provenance_badge != "[Policy: Cedar]" {
        return Err("unexpected Cedar provenance badge".to_owned());
    }
    let (acp, _) = queue.enqueue(srx_proto::InteractionEnqueueReq {
        id: "chk-acp".to_owned(),
        session_id: "s1".to_owned(),
        source: srx_proto::InteractionSource::AcpAgent {
            agent_name: "clau[spoof]de".to_owned(),
        },
        tool_fingerprint: "fp-b".to_owned(),
        summary: "agent prompt".to_owned(),
        cedar_forbidden: false,
        non_interactive: false,
    });
    if acp.provenance_badge != "[ACP Agent: clauspoofde]" {
        return Err("ACP badge spoofing defense failed".to_owned());
    }
    let denied_ni = queue.decide(srx_proto::InteractionDecideReq {
        id: "chk-acp".to_owned(),
        decision: srx_proto::InteractionDecisionKind::AllowAlways,
        actor: "bot".to_owned(),
        non_interactive: true,
        answer_json: None,
    });
    if denied_ni.as_ref().map(|i| i.status)
        != Some(srx_proto::InteractionStatus::DeniedNonInteractive)
    {
        return Err("non-interactive interaction did not fail closed".to_owned());
    }
    let (elicit, _) = queue.enqueue(srx_proto::InteractionEnqueueReq {
        id: "chk-elicit".to_owned(),
        session_id: "s1".to_owned(),
        source: srx_proto::InteractionSource::McpElicitation {
            server_name: "github".to_owned(),
        },
        tool_fingerprint: "fp-elicit".to_owned(),
        summary: "elicit".to_owned(),
        cedar_forbidden: false,
        non_interactive: false,
    });
    if elicit.provenance_badge != "[MCP: github]" {
        return Err("unexpected MCP elicitation provenance badge".to_owned());
    }
    let _ = queue.decide(srx_proto::InteractionDecideReq {
        id: "chk-elicit".to_owned(),
        decision: srx_proto::InteractionDecisionKind::AllowAlways,
        actor: "operator".to_owned(),
        non_interactive: false,
        answer_json: None,
    });
    let (forbid, _) = queue.enqueue(srx_proto::InteractionEnqueueReq {
        id: "chk-forbid".to_owned(),
        session_id: "s1".to_owned(),
        source: srx_proto::InteractionSource::McpSampling {
            server_name: "github".to_owned(),
        },
        tool_fingerprint: "fp-elicit".to_owned(),
        summary: "blocked by cedar".to_owned(),
        cedar_forbidden: true,
        non_interactive: false,
    });
    if forbid.status != srx_proto::InteractionStatus::DeniedCedarForbid {
        return Err("allow_always grant overrode Cedar forbid".to_owned());
    }
    Ok(serde_json::json!({
        "status": "ok",
        "provenance_sanitized": true,
        "non_interactive_blocked": true,
        "cedar_forbid_overrides_grant": true,
    }))
}

fn run_sarif_check() -> Result<serde_json::Value, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("srx-sarif-check-{}-{stamp}", std::process::id()));
    let _ = srx_sys::remove_dir_all_nofollow(&dir, "sarif check dir");
    let result = (|| -> Result<serde_json::Value, String> {
        let src_dir = srx_sys::ensure_clean_dir(&dir.join("src"), "sarif check src")
            .map_err(|e| format!("mkdir src: {e}"))?;
        use srx_sys::OsFs;
        srx_sys::NativeFs
            .write_atomic_under(&src_dir, "lib.rs", b"pub fn ok() {}\n")
            .map_err(|e| format!("write src/lib.rs: {e}"))?;
        let root =
            srx_sys::ConfinedDir::open(&dir).map_err(|e| format!("open confined dir: {e}"))?;
        let zero_oid = Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        };
        let valid_payload = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "srx-lint",
                        "version": "0.0.1",
                        "rules": [{ "id": "SRX001" }]
                    }
                },
                "results": [{
                    "ruleId": "SRX001",
                    "level": "error",
                    "message": { "text": "detected finding" },
                    "partialFingerprints": {
                        "primaryLocationLineHash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/lib.rs" },
                            "region": { "startLine": 1, "startColumn": 1 }
                        }
                    }]
                }]
            }]
        });
        let valid_bytes = serde_json::to_vec(&valid_payload).map_err(|e| e.to_string())?;
        let report = srx_verify::ingest_sarif_bytes(&valid_bytes, &root, &zero_oid, 0, None)
            .map_err(|e| format!("valid SARIF ingest failed: {e}"))?;
        if report.findings.len() != 1 {
            return Err(format!(
                "expected 1 SARIF finding, got {}",
                report.findings.len()
            ));
        }

        let bad_payload = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "srx-lint",
                        "version": "0.0.1",
                        "rules": [{ "id": "SRX001" }]
                    }
                },
                "results": [{
                    "ruleId": "SRX001",
                    "level": "error",
                    "message": { "text": "escape attempt" },
                    "partialFingerprints": {
                        "primaryLocationLineHash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "../escape.rs" },
                            "region": { "startLine": 1, "startColumn": 1 }
                        }
                    }]
                }]
            }]
        });
        let bad_bytes = serde_json::to_vec(&bad_payload).map_err(|e| e.to_string())?;
        if srx_verify::ingest_sarif_bytes(&bad_bytes, &root, &zero_oid, 0, None).is_ok() {
            return Err("SARIF traversal URI ../escape.rs was not blocked".to_owned());
        }
        Ok(serde_json::json!({
            "status": "ok",
            "schema": "2.1.0",
            "findings": 1,
            "traversal_blocked": true,
        }))
    })();
    let _ = srx_sys::remove_dir_all_nofollow(&dir, "sarif check dir");
    result
}

fn collect_protocols_check_report(require_all: bool) -> (bool, serde_json::Value) {
    const CHECKS: &[(&str, &str, &[&str])] = &[
        ("ag_ui", "srx-agent", &["ag-ui-check", "--json"]),
        ("dap", "srx-debug-worker", &["--self-test", "--json"]),
        ("h3_wt", "srx-relay", &["h3-check", "--json"]),
        ("mcp_ui", "srx-webview", &["--self-test"]),
        ("wasi_03", "srx-wasm", &["wasi-check", "--json"]),
        ("otlp", "srx-telemetry", &["otlp-check", "--json"]),
        ("lsp_scip", "srx-index", &["lsp-check", "--json"]),
        ("mcp_2025", "srx-mcp", &["mcp-check", "--json"]),
        ("llm_dialects", "srx-llm", &["dialect-check", "--json"]),
    ];
    let mut checks = serde_json::Map::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut missing = 0usize;
    let mut ok = true;

    for &(key, bin_name, probe_args) in CHECKS {
        let Some(bin) = srx_sys::resolve_helper_bin(bin_name) else {
            missing = missing.saturating_add(1);
            if require_all {
                ok = false;
            }
            checks.insert(
                key.to_owned(),
                serde_json::json!({ "status": "missing", "helper": bin_name }),
            );
            continue;
        };
        match Command::new(&bin).args(probe_args).output() {
            Ok(output) if output.status.success() => {
                passed = passed.saturating_add(1);
                checks.insert(
                    key.to_owned(),
                    serde_json::json!({ "status": "pass", "helper": bin_name }),
                );
            }
            Ok(output) => {
                failed = failed.saturating_add(1);
                ok = false;
                let detail = if !output.stderr.is_empty() {
                    sanitize_probe_line(&output.stderr)
                } else {
                    sanitize_probe_line(&output.stdout)
                };
                checks.insert(
                    key.to_owned(),
                    serde_json::json!({ "status": "fail", "helper": bin_name, "detail": detail }),
                );
            }
            Err(err) => {
                failed = failed.saturating_add(1);
                ok = false;
                checks.insert(
                    key.to_owned(),
                    serde_json::json!({
                        "status": "fail",
                        "helper": bin_name,
                        "detail": sanitize_probe_line(err.to_string().as_bytes()),
                    }),
                );
            }
        }
    }

    match run_reftable_check(None) {
        Ok(_) => {
            passed = passed.saturating_add(1);
            checks.insert(
                "git3_reftable".to_owned(),
                serde_json::json!({ "status": "pass", "helper": "in-process" }),
            );
        }
        Err(err) => {
            failed = failed.saturating_add(1);
            ok = false;
            checks.insert(
                "git3_reftable".to_owned(),
                serde_json::json!({
                    "status": "fail",
                    "helper": "in-process",
                    "detail": sanitize_probe_line(err.as_bytes()),
                }),
            );
        }
    }

    match run_sarif_check() {
        Ok(_) => {
            passed = passed.saturating_add(1);
            checks.insert(
                "sarif_21".to_owned(),
                serde_json::json!({ "status": "pass", "helper": "in-process" }),
            );
        }
        Err(err) => {
            failed = failed.saturating_add(1);
            ok = false;
            checks.insert(
                "sarif_21".to_owned(),
                serde_json::json!({
                    "status": "fail",
                    "helper": "in-process",
                    "detail": sanitize_probe_line(err.as_bytes()),
                }),
            );
        }
    }

    match run_oauth_check() {
        Ok(_) => {
            passed = passed.saturating_add(1);
            checks.insert(
                "oauth_21".to_owned(),
                serde_json::json!({ "status": "pass", "helper": "in-process" }),
            );
        }
        Err(err) => {
            failed = failed.saturating_add(1);
            ok = false;
            checks.insert(
                "oauth_21".to_owned(),
                serde_json::json!({
                    "status": "fail",
                    "helper": "in-process",
                    "detail": sanitize_probe_line(err.as_bytes()),
                }),
            );
        }
    }

    match run_bin_locks_check() {
        Ok(_) => {
            passed = passed.saturating_add(1);
            checks.insert(
                "bin_locks".to_owned(),
                serde_json::json!({ "status": "pass", "helper": "in-process" }),
            );
        }
        Err(err) => {
            failed = failed.saturating_add(1);
            ok = false;
            checks.insert(
                "bin_locks".to_owned(),
                serde_json::json!({
                    "status": "fail",
                    "helper": "in-process",
                    "detail": sanitize_probe_line(err.as_bytes()),
                }),
            );
        }
    }

    match run_interaction_queue_check() {
        Ok(_) => {
            passed = passed.saturating_add(1);
            checks.insert(
                "interaction_queue".to_owned(),
                serde_json::json!({ "status": "pass", "helper": "in-process" }),
            );
        }
        Err(err) => {
            failed = failed.saturating_add(1);
            ok = false;
            checks.insert(
                "interaction_queue".to_owned(),
                serde_json::json!({
                    "status": "fail",
                    "helper": "in-process",
                    "detail": sanitize_probe_line(err.as_bytes()),
                }),
            );
        }
    }

    match srx_sys::resolve_helper_bin("srx-agent") {
        None => {
            missing = missing.saturating_add(1);
            if require_all {
                ok = false;
            }
            checks.insert(
                "acp_bidir".to_owned(),
                serde_json::json!({ "status": "missing", "helper": "srx-agent" }),
            );
        }
        Some(bin) => {
            match build_acp_probe_args(None, &[], Some(Path::new("/tmp")), Some("hello acp"), true)
            {
                Err(err) => {
                    failed = failed.saturating_add(1);
                    ok = false;
                    checks.insert(
                        "acp_bidir".to_owned(),
                        serde_json::json!({
                            "status": "fail",
                            "helper": "srx-agent",
                            "detail": sanitize_probe_line(err.as_bytes()),
                        }),
                    );
                }
                Ok(probe_args) => match Command::new(&bin).args(&probe_args).output() {
                    Ok(output) if output.status.success() => {
                        passed = passed.saturating_add(1);
                        checks.insert(
                            "acp_bidir".to_owned(),
                            serde_json::json!({ "status": "pass", "helper": "srx-agent" }),
                        );
                    }
                    Ok(output) => {
                        failed = failed.saturating_add(1);
                        ok = false;
                        let detail = if !output.stderr.is_empty() {
                            sanitize_probe_line(&output.stderr)
                        } else {
                            sanitize_probe_line(&output.stdout)
                        };
                        checks.insert(
                        "acp_bidir".to_owned(),
                        serde_json::json!({ "status": "fail", "helper": "srx-agent", "detail": detail }),
                    );
                    }
                    Err(err) => {
                        failed = failed.saturating_add(1);
                        ok = false;
                        checks.insert(
                            "acp_bidir".to_owned(),
                            serde_json::json!({
                                "status": "fail",
                                "helper": "srx-agent",
                                "detail": sanitize_probe_line(err.to_string().as_bytes()),
                            }),
                        );
                    }
                },
            }
        }
    }

    let val = serde_json::json!({
        "ok": ok,
        "passed": passed,
        "failed": failed,
        "missing": missing,
        "checks": checks,
    });
    (ok, val)
}

fn run_protocols_check(json: bool, require_all: bool) -> Result<ExitCode, String> {
    let (ok, val) = collect_protocols_check_report(require_all);
    let human = format!(
        "srx protocols check: ok={ok} passed={} failed={} missing={}",
        val["passed"], val["failed"], val["missing"]
    );
    print_or_json(&val, json, &human)?;
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Runs `srx doctor --protocols` combining helper availability, 15 protocol checks, and `bin-locks.toml`.
pub fn cmd_doctor_protocols(state_dir: &Path, json: bool) -> Result<ExitCode, String> {
    let helpers = collect_protocol_helper_status();
    let (checks_ok, checks) = collect_protocols_check_report(false);
    let lock_path = state_dir.join(srx_sandbox::BIN_LOCKS_FILENAME);
    let present = lock_path.exists();
    let (bin_locks_ok, bin_locks) = match srx_sandbox::BinLockStore::load(&lock_path) {
        Ok(store) => (
            true,
            serde_json::json!({
                "ok": true,
                "present": present,
                "schema_version": store.schema_version,
                "pinned_count": store.entries().len(),
            }),
        ),
        Err(err) => (
            false,
            serde_json::json!({
                "ok": false,
                "present": present,
                "schema_version": srx_sandbox::BIN_LOCKS_SCHEMA_VERSION,
                "pinned_count": 0,
                "error": sanitize_probe_line(err.to_string().as_bytes()),
            }),
        ),
    };
    let ok = checks_ok && bin_locks_ok;
    let total_checks = checks["passed"].as_u64().unwrap_or(0)
        + checks["failed"].as_u64().unwrap_or(0)
        + checks["missing"].as_u64().unwrap_or(0);
    let val = serde_json::json!({
        "ok": ok,
        "helpers": helpers,
        "checks": checks,
        "bin_locks": bin_locks,
    });
    let human = format!(
        "srx doctor --protocols: ok={ok} helpers={}/{} checks={}/{} bin_locks={}",
        val["helpers"]["available"],
        val["helpers"]["total"],
        val["checks"]["passed"],
        total_checks,
        val["bin_locks"]["pinned_count"]
    );
    print_or_json(&val, json, &human)?;
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn unix_secs_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn bin_lock_entry_json(entry: &srx_sandbox::BinLockEntry) -> serde_json::Value {
    serde_json::json!({
        "tool_id": entry.tool_id,
        "canonical_path": entry.canonical_path.to_string_lossy(),
        "sha256": entry.sha256,
        "pinned_at_secs": entry.pinned_at_secs,
        "read_only": entry.read_only,
        "auto_pinned": entry.auto_pinned,
    })
}

fn run_bin_locks_list(state_dir: &Path) -> Result<serde_json::Value, String> {
    let lock_path = state_dir.join(srx_sandbox::BIN_LOCKS_FILENAME);
    let store = srx_sandbox::BinLockStore::load(&lock_path).map_err(|e| e.to_string())?;
    let entries: Vec<serde_json::Value> =
        store.entries().values().map(bin_lock_entry_json).collect();
    Ok(serde_json::json!({
        "schema_version": store.schema_version,
        "count": entries.len(),
        "entries": entries,
    }))
}

fn run_bin_locks_pin(
    state_dir: &Path,
    tool_id: &str,
    path: &Path,
    read_only: bool,
    now_secs: u64,
) -> Result<serde_json::Value, String> {
    let safe_path = validate_cli_path_arg(path, "--path")?;
    let lock_path = state_dir.join(srx_sandbox::BIN_LOCKS_FILENAME);
    let mut store = srx_sandbox::BinLockStore::load(&lock_path).map_err(|e| e.to_string())?;
    let entry = store
        .pin_explicit(tool_id, Path::new(&safe_path), read_only, now_secs)
        .map_err(|e| e.to_string())?;
    store.save(&lock_path).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "status": "pinned",
        "entry": bin_lock_entry_json(&entry),
    }))
}

fn run_bin_locks_verify(
    state_dir: &Path,
    tool_id: Option<&str>,
) -> Result<(bool, serde_json::Value), String> {
    let lock_path = state_dir.join(srx_sandbox::BIN_LOCKS_FILENAME);
    let store = srx_sandbox::BinLockStore::load(&lock_path).map_err(|e| e.to_string())?;
    let mut checked = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::new();
    let targets: Vec<&srx_sandbox::BinLockEntry> = if let Some(id) = tool_id {
        let Some(entry) = store.entries().get(id) else {
            return Err(format!("tool_id '{id}' not found in bin-locks.toml"));
        };
        vec![entry]
    } else {
        store.entries().values().collect()
    };
    for entry in targets {
        checked = checked.saturating_add(1);
        match srx_sandbox::verify_canonical_binary_nofollow(&entry.canonical_path, &entry.sha256) {
            Ok(()) => results.push(serde_json::json!({
                "tool_id": entry.tool_id,
                "status": "pass",
            })),
            Err(err) => {
                failed = failed.saturating_add(1);
                results.push(serde_json::json!({
                    "tool_id": entry.tool_id,
                    "status": "fail",
                    "detail": sanitize_probe_line(err.to_string().as_bytes()),
                }));
            }
        }
    }
    let ok = failed == 0;
    Ok((
        ok,
        serde_json::json!({
            "ok": ok,
            "checked": checked,
            "failed": failed,
            "results": results,
        }),
    ))
}

fn cmd_bin_locks(action: BinLocksAction) -> Result<ExitCode, String> {
    match action {
        BinLocksAction::List { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let val = run_bin_locks_list(&dir)?;
            let human = format!(
                "srx protocols bin-locks list: count={} schema_version={}",
                val["count"], val["schema_version"]
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        BinLocksAction::Pin {
            state_dir,
            tool_id,
            path,
            read_only,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let val = run_bin_locks_pin(&dir, &tool_id, &path, read_only, unix_secs_now())?;
            let human = format!(
                "srx protocols bin-locks pin: tool_id={} sha256={}",
                val["entry"]["tool_id"].as_str().unwrap_or("unknown"),
                val["entry"]["sha256"].as_str().unwrap_or("unknown")
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        BinLocksAction::Verify {
            state_dir,
            tool_id,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let (ok, val) = run_bin_locks_verify(&dir, tool_id.as_deref())?;
            let human = format!(
                "srx protocols bin-locks verify: ok={ok} checked={} failed={}",
                val["checked"], val["failed"]
            );
            print_or_json(&val, json, &human)?;
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

fn cmd_queue(action: QueueAction) -> Result<ExitCode, String> {
    match action {
        QueueAction::List {
            state_dir,
            session,
            pending_only,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::InteractionListReq {
                session_id: session,
                pending_only,
            };
            let resp: srx_proto::InteractionQueueSnapshotResp = crate::client::rpc_call(
                &dir,
                SocketPlane::Client,
                srx_proto::CMD_INTERACTION_LIST,
                &req,
            )?;
            let human = format!(
                "srx protocols queue list: items={} active_grants={}",
                resp.items.len(),
                resp.active_grants
            );
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        QueueAction::Enqueue {
            state_dir,
            id,
            session,
            source,
            name,
            fingerprint,
            summary,
            cedar_forbidden,
            fail_if_non_interactive,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let non_interactive = fail_if_non_interactive && !std::io::stdin().is_terminal();
            let req = srx_proto::InteractionEnqueueReq {
                id,
                session_id: session,
                source: parse_interaction_source(&source, name.as_deref())?,
                tool_fingerprint: fingerprint,
                summary,
                cedar_forbidden,
                non_interactive,
            };
            let resp: srx_proto::InteractionItemResp = crate::client::rpc_call(
                &dir,
                SocketPlane::Client,
                srx_proto::CMD_INTERACTION_ENQUEUE,
                &req,
            )?;
            let human = format!(
                "srx protocols queue enqueue: id={} badge={} status={}",
                resp.item.id,
                resp.item.provenance_badge,
                resp.item.status.as_label()
            );
            emit_worker_output(&resp, json, &human)?;
            Ok(if non_interactive && !resp.item.status.is_allowed() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        QueueAction::Decide {
            state_dir,
            id,
            decision,
            actor,
            answer_json,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let kind = parse_interaction_decision(&decision)?;
            let non_interactive = !std::io::stdin().is_terminal();
            let req = srx_proto::InteractionDecideReq {
                id,
                decision: kind,
                actor,
                non_interactive,
                answer_json,
            };
            let resp: srx_proto::InteractionItemResp = crate::client::rpc_call(
                &dir,
                SocketPlane::Client,
                srx_proto::CMD_INTERACTION_DECIDE,
                &req,
            )?;
            let human = format!(
                "srx protocols queue decide: id={} badge={} status={}",
                resp.item.id,
                resp.item.provenance_badge,
                resp.item.status.as_label()
            );
            emit_worker_output(&resp, json, &human)?;
            let blocked_allow =
                kind != srx_proto::InteractionDecisionKind::Deny && !resp.item.status.is_allowed();
            Ok(if blocked_allow {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

pub fn cmd_protocols(action: ProtocolsAction) -> Result<ExitCode, String> {
    match action {
        ProtocolsAction::Status { json } => {
            let val = collect_protocol_helper_status();
            let human = format!(
                "srx protocols status: available={}/{}",
                val["available"], val["total"]
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::Check { json, require_all } => run_protocols_check(json, require_all),
        ProtocolsAction::A2aServe { daemon_state_dir } => {
            let mut args = vec!["a2a-serve".to_owned()];
            if let Some(dir) = daemon_state_dir {
                args.push("--daemon-state-dir".to_owned());
                args.push(validate_cli_path_arg(&dir, "--daemon-state-dir")?);
            }
            exec_sibling_helper("srx-agent", &args)
        }
        ProtocolsAction::AgUiCheck {
            daemon_state_dir,
            json,
        } => {
            let mut args = vec!["ag-ui-check".to_owned()];
            if let Some(dir) = daemon_state_dir {
                args.push("--daemon-state-dir".to_owned());
                args.push(validate_cli_path_arg(&dir, "--daemon-state-dir")?);
            }
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-agent", &args)
        }
        ProtocolsAction::DapCheck { json } => {
            let mut args = vec!["--self-test".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-debug-worker", &args)
        }
        ProtocolsAction::H3Check { json } => {
            let mut args = vec!["h3-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-relay", &args)
        }
        ProtocolsAction::McpUiCheck => {
            exec_sibling_helper("srx-webview", &["--self-test".to_owned()])
        }
        ProtocolsAction::Surface { state_dir, json } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: srx_proto::ProtocolSurfaceSnapshotResp = rpc_call_empty(
                &dir,
                SocketPlane::Client,
                srx_proto::CMD_PROTOCOL_SURFACE_GET,
            )?;
            let human = format_protocol_surface_summary(&resp.state);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::Ingest {
            state_dir,
            a2a_id,
            a2a_summary,
            ag_ui_run,
            lsp_uri,
            lsp_message,
            json,
        } => {
            if a2a_id.is_none() && ag_ui_run.is_none() && lsp_uri.is_none() {
                return Err(
                    "srx protocols ingest requires at least one of --a2a-id, --ag-ui-run, or --lsp-uri"
                        .to_owned(),
                );
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::ProtocolSurfaceIngestReq {
                a2a_task: a2a_id.map(|id| srx_proto::A2aTaskSummary {
                    id,
                    context_id: "cli".to_owned(),
                    status: srx_proto::A2aTaskStatus::Submitted,
                    trust_rank: srx_proto::TrustRank::UntrustedExternal,
                    summary: a2a_summary.unwrap_or_default(),
                }),
                ag_ui_event: ag_ui_run.map(|run_id| srx_proto::AgUiSurfaceEvent::RunStarted {
                    thread_id: "cli".to_owned(),
                    run_id,
                }),
                lsp_diag: lsp_uri.map(|uri| srx_proto::LspDiagSummary {
                    uri,
                    line: 0,
                    character: 0,
                    severity: 2,
                    code: None,
                    message: lsp_message.unwrap_or_default(),
                }),
            };
            let resp: srx_proto::ProtocolSurfaceSnapshotResp = crate::client::rpc_call(
                &dir,
                SocketPlane::Client,
                srx_proto::CMD_PROTOCOL_SURFACE_INGEST,
                &req,
            )?;
            let human = format_protocol_surface_summary(&resp.state);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::ClearLsp {
            state_dir,
            uri,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = srx_proto::ProtocolSurfaceClearLspReq { uri };
            let resp: srx_proto::ProtocolSurfaceSnapshotResp = crate::client::rpc_call(
                &dir,
                SocketPlane::Client,
                srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP,
                &req,
            )?;
            let human = format_protocol_surface_summary(&resp.state);
            emit_worker_output(&resp, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::ReftableCheck { path, json } => {
            let val = run_reftable_check(path.as_deref())?;
            let human = format!(
                "srx protocols reftable-check: status={} mode={} algo={}",
                val["status"].as_str().unwrap_or("unknown"),
                val["mode"].as_str().unwrap_or("unknown"),
                val["algo"].as_str().unwrap_or("unknown"),
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::WasiCheck { json } => {
            let mut args = vec!["wasi-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-wasm", &args)
        }
        ProtocolsAction::AcpProbe {
            bin,
            args,
            cwd,
            prompt,
            json,
        } => {
            let probe_args = build_acp_probe_args(
                bin.as_deref(),
                &args,
                cwd.as_deref(),
                prompt.as_deref(),
                json,
            )?;
            exec_sibling_helper("srx-agent", &probe_args)
        }
        ProtocolsAction::SarifCheck { json } => {
            let val = run_sarif_check()?;
            let human = format!(
                "srx protocols sarif-check: status={} schema={} findings={} traversal_blocked={}",
                val["status"].as_str().unwrap_or("unknown"),
                val["schema"].as_str().unwrap_or("unknown"),
                val["findings"].as_u64().unwrap_or(0),
                val["traversal_blocked"].as_bool().unwrap_or(false),
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::OtlpCheck { json } => {
            let mut args = vec!["otlp-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-telemetry", &args)
        }
        ProtocolsAction::LspCheck { json } => {
            let mut args = vec!["lsp-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-index", &args)
        }
        ProtocolsAction::McpCheck { json } => {
            let mut args = vec!["mcp-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-mcp", &args)
        }
        ProtocolsAction::OauthCheck { json } => {
            let val = run_oauth_check()?;
            let human = format!(
                "srx protocols oauth-check: status={} pkce={} airgap_blocked={} ssrf_blocked={} audience_bound={}",
                val["status"].as_str().unwrap_or("unknown"),
                val["pkce_method"].as_str().unwrap_or("unknown"),
                val["airgap_blocked"].as_bool().unwrap_or(false),
                val["ssrf_blocked"].as_bool().unwrap_or(false),
                val["audience_bound"].as_bool().unwrap_or(false),
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::LlmCheck { json } => {
            let mut args = vec!["dialect-check".to_owned()];
            if json {
                args.push("--json".to_owned());
            }
            exec_sibling_helper("srx-llm", &args)
        }
        ProtocolsAction::BinLocksCheck { json } => {
            let val = run_bin_locks_check()?;
            let human = format!(
                "srx protocols bin-locks-check: status={} schema={} tofu={} repo_blocked={} drift_blocked={}",
                val["status"].as_str().unwrap_or("unknown"),
                val["schema_version"].as_u64().unwrap_or(0),
                val["tofu_auto_pinned"].as_bool().unwrap_or(false),
                val["repo_blocked"].as_bool().unwrap_or(false),
                val["drift_blocked"].as_bool().unwrap_or(false),
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::BinLocks { action } => cmd_bin_locks(action),
        ProtocolsAction::QueueCheck { json } => {
            let val = run_interaction_queue_check()?;
            let human = format!(
                "srx protocols queue-check: status={} provenance_sanitized={} non_interactive_blocked={} cedar_forbid_overrides_grant={}",
                val["status"].as_str().unwrap_or("unknown"),
                val["provenance_sanitized"].as_bool().unwrap_or(false),
                val["non_interactive_blocked"].as_bool().unwrap_or(false),
                val["cedar_forbid_overrides_grant"]
                    .as_bool()
                    .unwrap_or(false),
            );
            print_or_json(&val, json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        ProtocolsAction::Queue { action } => cmd_queue(action),
    }
}

fn format_protocol_surface_summary(state: &srx_proto::ProtocolSurfaceState) -> String {
    format!(
        "srx protocols surface: a2a={} ag_ui={} lsp_diags={}",
        state.a2a_tasks.len(),
        state.ag_ui_events.len(),
        state.lsp_diags.len()
    )
}

fn escalate_disposition(current: &mut Disposition, next: Disposition) {
    match (*current, next) {
        (Disposition::Block, _) => {}
        (_, Disposition::Block) => *current = Disposition::Block,
        (Disposition::Hold, _) => {}
        (_, Disposition::Hold) => *current = Disposition::Hold,
        _ => {}
    }
}

fn check_inline_detector_liveness() -> bool {
    let dup_ok =
        srx_policy::parse_json_no_duplicate_keys(br#"{"a":1,"a":2}"#, srx_policy::MAX_JSON_DEPTH)
            .is_err();
    let clean_ok =
        srx_policy::parse_json_no_duplicate_keys(br#"{"a":1}"#, srx_policy::MAX_JSON_DEPTH).is_ok();
    let bidi_ok = srx_policy::has_forbidden_unicode(
        "x\u{202E}y",
        srx_policy::UnicodeScanMode::StrictIdentifier,
    );
    let matcher = srx_policy::LinearSecretMatcher::default();
    let clean_secret_ok = matcher.find_matches(b"ordinary text").is_empty();
    let planted = format!("{}{}", "ghp_", "0123456789abcdef012345");
    let planted_secret_ok = !matcher.find_matches(planted.as_bytes()).is_empty();
    dup_ok && clean_ok && bidi_ok && clean_secret_ok && planted_secret_ok
}

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

pub(crate) fn validate_cas_dir_path(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("--cas-dir path cannot be empty".to_owned());
    }
    let text = dir.to_string_lossy();
    if text.chars().any(char::is_control)
        || srx_policy::has_forbidden_unicode(&text, srx_policy::UnicodeScanMode::StrictIdentifier)
    {
        return Err(
            "CAS directory path contains control, invisible, or BiDi characters".to_owned(),
        );
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("CAS directory path must not traverse '..'".to_owned());
    }
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink in CAS directory path: {}",
                    ancestor.display()
                ));
            }
            if ancestor == dir && !meta.file_type().is_dir() {
                return Err("CAS directory path must be a directory".to_owned());
            }
        }
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    validate_cas_dir_path(dir)?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("create directory {} failed: {e}", dir.display()))?;
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("stat directory {} failed: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("target directory must be a real non-symlink directory".to_owned());
    }
    Ok(())
}

fn write_cas_evidence_blob(
    cas_dir: &Path,
    payload: &[u8],
) -> Result<(ContentDigest, String), String> {
    if payload.len() > MAX_CAS_EVIDENCE_BYTES {
        return Err(format!(
            "CAS evidence blob exceeds {MAX_CAS_EVIDENCE_BYTES} bytes"
        ));
    }
    ensure_private_dir(cas_dir)?;
    let digest = ContentDigest::compute(payload);
    let hex = blake3::Hash::from_bytes(digest.0).to_hex().to_string();
    let target = cas_dir.join(&hex);
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(
                    "existing CAS evidence entry must be a regular non-symlink file".to_owned(),
                );
            }
            let existing = crate::audit::read_bounded_nofollow(
                &target,
                MAX_CAS_EVIDENCE_BYTES as u64,
                false,
                "CAS evidence blob",
            )?;
            if ContentDigest::compute(&existing) != digest {
                return Err(format!(
                    "existing CAS evidence blob {hex} failed BLAKE3 integrity check"
                ));
            }
            return Ok((digest, hex));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("stat CAS evidence blob failed: {err}")),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&target)
        .map_err(|e| format!("create CAS evidence blob failed: {e}"))?;
    file.write_all(payload)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write CAS evidence blob failed: {e}"))?;
    Ok((digest, hex))
}

fn write_gate_bundle(
    report: &VerifyGateReport,
    out_path: &Path,
    signing_key_path: &Path,
    key_id: &str,
) -> Result<(), String> {
    let rows: Vec<Value> = report
        .controls
        .iter()
        .map(|c| {
            let mut assure = json!({
                "schema_ver": 1,
                "control_id": c.control_id,
                "outcome": c.outcome,
            });
            if let Some(ref b3) = c.evidence_cas_blake3
                && let Some(obj) = assure.as_object_mut()
            {
                obj.insert("evidence_cas_blake3".to_owned(), json!(b3));
            }
            json!({
                "srx_assure_v1": assure,
                "detail": c.detail,
            })
        })
        .collect();
    let rows_jcs = srx_kernel::to_jcs(&Value::Array(rows.clone())).map_err(|e| e.to_string())?;
    let rows_sha256 = srx_policy::sha256_hex_lower(rows_jcs.as_bytes());
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "srx-verify-gate",
            "digest": { "sha256": rows_sha256 },
        }],
        "predicateType": "https://sharbh.dev/attestation/audit-export/v1",
        "predicate": {
            "rows": rows,
            "gate_report": report,
        },
    });
    let statement_jcs = srx_kernel::to_jcs(&statement).map_err(|e| e.to_string())?;
    let mut key_bytes = crate::audit::read_bounded_nofollow(
        signing_key_path,
        crate::audit::MAX_SIGNING_KEY_BYTES,
        true,
        "--signing-key",
    )?;
    let seed_res = crate::audit::decode_signing_seed(&key_bytes);
    key_bytes.fill(0);
    std::hint::black_box(&key_bytes);
    let mut seed = seed_res?;
    let sign_res = srx_policy::sign_dsse_envelope_from_seed(
        "application/vnd.in-toto+json",
        statement_jcs.as_bytes(),
        key_id,
        &seed,
    );
    seed.fill(0);
    std::hint::black_box(&seed);
    let (envelope, verifying_key_hex) =
        sign_res.map_err(|e| format!("failed to sign verify-gate bundle: {e}"))?;
    let bundle = crate::audit::AuditProofBundleV1 {
        schema_version: 1,
        offline_only: true,
        key_id: key_id.to_owned(),
        verifying_key_hex,
        envelope,
    };
    let serialized = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    crate::diag::write_bundle_nofollow(out_path, serialized.as_bytes())
}

fn check_gate_sarif(
    args: &VerifyGateArgs,
    controls: &mut Vec<GateControlResult>,
    disposition: &mut Disposition,
    evidence_pins: &mut Vec<CasEvidencePin>,
    emitted_digests: &mut Vec<ContentDigest>,
) -> Result<(), String> {
    let Some(sarif_path) = args.sarif.as_deref() else {
        return Ok(());
    };
    let sarif_bytes = crate::audit::read_bounded_nofollow(
        sarif_path,
        srx_verify::MAX_SARIF_BYTES as u64,
        false,
        "--sarif",
    )?;
    let mut evidence_cas_blake3 = None;
    if let Some(cas_dir) = args.cas_dir.as_deref()
        && sarif_bytes.len() <= MAX_CAS_EVIDENCE_BYTES
    {
        let (digest, hex) = write_cas_evidence_blob(cas_dir, &sarif_bytes)?;
        evidence_pins.push(CasEvidencePin {
            control_id: "SRX-ASSURE-06".to_owned(),
            kind: "sarif_report".to_owned(),
            blake3_hex: hex.clone(),
            bytes: sarif_bytes.len() as u64,
        });
        emitted_digests.push(digest);
        evidence_cas_blake3 = Some(hex);
    }
    let confined =
        srx_sys::ConfinedDir::open(&args.repo).map_err(|e| format!("open repo failed: {e}"))?;
    let expected_oid = match args.tree_oid.as_deref().or(args.head.as_deref()) {
        Some(hex) => srx_vcs::parse_oid_hex(hex).map_err(|e| e.to_string())?,
        None => Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        },
    };
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    let res = if let (Some(att_path), Some(tr_path)) =
        (args.attestation.as_deref(), args.trust_root.as_deref())
    {
        let att_bytes = crate::audit::read_bounded_nofollow(
            att_path,
            srx_verify::MAX_SARIF_BYTES as u64,
            false,
            "--attestation",
        )?;
        let proof: srx_verify::SarifAttestationProof =
            serde_json::from_slice(&att_bytes).map_err(|e| format!("invalid attestation: {e}"))?;
        let tr_bytes =
            crate::audit::read_bounded_nofollow(tr_path, 256 * 1024, false, "--trust-root")?;
        let trust_root: srx_verify::TrustRoot =
            serde_json::from_slice(&tr_bytes).map_err(|e| format!("invalid trust-root: {e}"))?;
        let replay_path = args
            .replay_db
            .clone()
            .unwrap_or_else(|| default_state_dir().join("verify-replay.db"));
        let mut replay =
            srx_verify::SqliteNonceReplayStore::open(&replay_path).map_err(|e| e.to_string())?;
        srx_verify::ingest_sarif_bytes(
            &sarif_bytes,
            &confined,
            &expected_oid,
            now_ns,
            Some((&proof, &trust_root, 1, &mut replay)),
        )
    } else {
        srx_verify::ingest_sarif_bytes(&sarif_bytes, &confined, &expected_oid, now_ns, None)
    };
    match res {
        Ok(report) => controls.push(GateControlResult {
            control_id: "SRX-ASSURE-06".to_owned(),
            outcome: "pass".to_owned(),
            detail: format!(
                "findings={} cap={:?}",
                report.findings.len(),
                report.assurance_cap
            ),
            evidence_cas_blake3,
        }),
        Err(err) => {
            escalate_disposition(disposition, Disposition::Block);
            controls.push(GateControlResult {
                control_id: "SRX-ASSURE-06".to_owned(),
                outcome: "deny".to_owned(),
                detail: err.to_string(),
                evidence_cas_blake3,
            });
        }
    }
    Ok(())
}

fn check_gate_wasm(
    args: &VerifyGateArgs,
    wasm_bin_override: Option<&Path>,
    controls: &mut Vec<GateControlResult>,
    disposition: &mut Disposition,
    evidence_pins: &mut Vec<CasEvidencePin>,
    emitted_digests: &mut Vec<ContentDigest>,
) -> Result<(), String> {
    if args.wasm.is_empty() {
        return Ok(());
    }
    let bin = wasm_bin_override.map(Path::to_path_buf).or_else(|| {
        srx_sys::resolve_helper_bin_from(
            "srx-wasm",
            std::env::current_exe().ok().as_deref(),
            None,
            std::env::var_os("PATH").as_deref(),
        )
    });
    let Some(wasm_bin) = bin else {
        escalate_disposition(disposition, Disposition::Hold);
        controls.push(GateControlResult {
            control_id: "SRX-ASSURE-07".to_owned(),
            outcome: "hold".to_owned(),
            detail: "AvailabilityHold: srx-wasm binary not found".to_owned(),
            evidence_cas_blake3: None,
        });
        return Ok(());
    };
    let st_out = Command::new(&wasm_bin)
        .args(["--self-test", "--json"])
        .output();
    let st_ok = st_out
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|v| v.get("self_test_ok").and_then(Value::as_bool))
        .unwrap_or(false);
    if !st_ok {
        escalate_disposition(disposition, Disposition::Block);
        controls.push(GateControlResult {
            control_id: "SRX-ASSURE-07".to_owned(),
            outcome: "inert".to_owned(),
            detail: "UnknownReason::DetectorInert: srx-wasm self-test failed".to_owned(),
            evidence_cas_blake3: None,
        });
        return Ok(());
    }
    for path in &args.wasm {
        let safe = match validate_cli_path_arg(path, "--wasm") {
            Ok(s) => s,
            Err(err) => {
                escalate_disposition(disposition, Disposition::Block);
                controls.push(GateControlResult {
                    control_id: "SRX-ASSURE-07".to_owned(),
                    outcome: "deny".to_owned(),
                    detail: err,
                    evidence_cas_blake3: None,
                });
                continue;
            }
        };
        let mut evidence_cas_blake3 = None;
        if let Some(cas_dir) = args.cas_dir.as_deref()
            && let Ok(wasm_bytes) = crate::audit::read_bounded_nofollow(
                path,
                MAX_CAS_EVIDENCE_BYTES as u64,
                false,
                "--wasm",
            )
        {
            let (digest, hex) = write_cas_evidence_blob(cas_dir, &wasm_bytes)?;
            evidence_pins.push(CasEvidencePin {
                control_id: "SRX-ASSURE-07".to_owned(),
                kind: "wasm_module".to_owned(),
                blake3_hex: hex.clone(),
                bytes: wasm_bytes.len() as u64,
            });
            emitted_digests.push(digest);
            evidence_cas_blake3 = Some(hex);
        }
        let out = Command::new(&wasm_bin)
            .args(["--validate-module", &safe, "--json"])
            .output();
        let valid = out
            .as_ref()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
            .and_then(|v| v.get("valid").and_then(Value::as_bool))
            .unwrap_or(false);
        if valid {
            controls.push(GateControlResult {
                control_id: "SRX-ASSURE-07".to_owned(),
                outcome: "pass".to_owned(),
                detail: format!("valid wasm module: {safe}"),
                evidence_cas_blake3,
            });
        } else {
            escalate_disposition(disposition, Disposition::Block);
            let detail = out
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_else(|| "srx-wasm invocation failed".to_owned());
            controls.push(GateControlResult {
                control_id: "SRX-ASSURE-07".to_owned(),
                outcome: "deny".to_owned(),
                detail,
                evidence_cas_blake3,
            });
        }
    }
    Ok(())
}

/// Adds the `srx-verify` and `srx-oracle` receipts and seals the disposition.
fn check_gate_ship(
    args: &VerifyGateArgs,
    controls: &mut Vec<GateControlResult>,
    disposition: &mut Disposition,
    evidence_pins: &mut Vec<CasEvidencePin>,
    emitted_digests: &mut Vec<ContentDigest>,
) -> Result<Option<ShipSubject>, String> {
    let Some(db) = args.ship.oracle_db.as_deref() else {
        return Ok(None);
    };
    let (Some(suite), Some(task), Some(cmd)) = (
        args.ship.oracle_suite.as_deref(),
        args.ship.oracle_task.as_deref(),
        args.ship.oracle_cmd.as_deref(),
    ) else {
        return Err("--oracle-db needs --oracle-suite, --oracle-task, and --oracle-cmd".to_owned());
    };
    // Keep the probe budget when an earlier control already refuses the tree.
    if *disposition < Disposition::ShipEligible {
        for control_id in ["SHIP-VERIFY", "SHIP-ORACLE"] {
            controls.push(GateControlResult {
                control_id: control_id.to_owned(),
                outcome: "skipped".to_owned(),
                detail: "not run: an earlier control failed".to_owned(),
                evidence_cas_blake3: None,
            });
        }
        return Ok(None);
    }
    let receipts = ShipTools::resolve().collect(&ShipRequest {
        repo: &args.repo,
        db,
        suite,
        task,
        cmd,
        args: &args.ship.oracle_args,
        probe_timeout_ms: args.ship.oracle_timeout_ms,
    });
    *disposition = seal(
        *disposition,
        receipts.tree,
        receipts.verify.receipt,
        receipts.oracle.receipt,
    );
    // An all-zero digest means that the tree was never hashed.
    let subject = (receipts.tree.0 != [0u8; 48])
        .then(|| ShipSubject::new(&receipts.tree.0, suite, task, cmd, &args.ship.oracle_args));
    for (control_id, kind, judged) in [
        ("SHIP-VERIFY", "verify_receipt", receipts.verify),
        ("SHIP-ORACLE", "oracle_receipt", receipts.oracle),
    ] {
        let mut evidence_cas_blake3 = None;
        if let Some(cas_dir) = args.cas_dir.as_deref()
            && !judged.output.is_empty()
        {
            let (digest, hex) = write_cas_evidence_blob(cas_dir, &judged.output)?;
            evidence_pins.push(CasEvidencePin {
                control_id: control_id.to_owned(),
                kind: kind.to_owned(),
                blake3_hex: hex.clone(),
                bytes: judged.output.len() as u64,
            });
            emitted_digests.push(digest);
            evidence_cas_blake3 = Some(hex);
        }
        controls.push(GateControlResult {
            control_id: control_id.to_owned(),
            outcome: judged.outcome().to_owned(),
            detail: judged.detail,
            evidence_cas_blake3,
        });
    }
    Ok(subject)
}

/// Evaluates `SRX-ASSURE-05..08` in-process (`srx-vcs`/`srx-verify`) and via `srx-wasm`.
/// With `--oracle-db` it also needs verify and oracle receipts ([`check_gate_ship`]).
pub fn evaluate_verify_gate(
    args: &VerifyGateArgs,
    wasm_bin_override: Option<&Path>,
) -> Result<VerifyGateReport, String> {
    if let Some(cas_dir) = args.cas_dir.as_deref() {
        validate_cas_dir_path(cas_dir)?;
    }
    let mut controls = Vec::new();
    let mut evidence_pins = Vec::new();
    let mut emitted_digests = Vec::new();
    let mut disposition = Disposition::ShipEligible;

    let inline_ok = check_inline_detector_liveness();
    let mut liveness_cas = None;
    if let Some(cas_dir) = args.cas_dir.as_deref() {
        let payload = json!({
            "control_id": "SRX-ASSURE-08",
            "inline_liveness_ok": inline_ok,
            "schema_ver": 1,
        });
        let jcs = srx_kernel::to_jcs(&payload).map_err(|e| e.to_string())?;
        let (digest, hex) = write_cas_evidence_blob(cas_dir, jcs.as_bytes())?;
        evidence_pins.push(CasEvidencePin {
            control_id: "SRX-ASSURE-08".to_owned(),
            kind: "liveness_evidence".to_owned(),
            blake3_hex: hex.clone(),
            bytes: jcs.len() as u64,
        });
        emitted_digests.push(digest);
        liveness_cas = Some(hex);
    }

    if !inline_ok {
        escalate_disposition(&mut disposition, Disposition::Block);
        controls.push(GateControlResult {
            control_id: "SRX-ASSURE-08".to_owned(),
            outcome: "inert".to_owned(),
            detail: "UnknownReason::DetectorInert".to_owned(),
            evidence_cas_blake3: liveness_cas,
        });
    } else {
        controls.push(GateControlResult {
            control_id: "SRX-ASSURE-08".to_owned(),
            outcome: "pass".to_owned(),
            detail: "inline liveness passed".to_owned(),
            evidence_cas_blake3: liveness_cas,
        });
    }

    if args.base.is_some() != args.head.is_some() {
        return Err("--base and --head must be provided together".to_owned());
    }
    if let (Some(base_hex), Some(head_hex)) = (args.base.as_deref(), args.head.as_deref()) {
        let base_oid = srx_vcs::parse_oid_hex(base_hex).map_err(|e| e.to_string())?;
        let head_oid = srx_vcs::parse_oid_hex(head_hex).map_err(|e| e.to_string())?;
        let reader = GixVcsReader::open(&args.repo).map_err(|e| e.to_string())?;
        match reader
            .scan_range_secrets(&base_oid, &head_oid, &RangeScanBudget::default())
            .map_err(|e| e.to_string())?
        {
            RangeScanOutcome::Clean => controls.push(GateControlResult {
                control_id: "SRX-ASSURE-05".to_owned(),
                outcome: "pass".to_owned(),
                detail: "range scan clean".to_owned(),
                evidence_cas_blake3: None,
            }),
            RangeScanOutcome::Hits(hits) => {
                escalate_disposition(&mut disposition, Disposition::Block);
                let rules: Vec<String> = hits.iter().map(|h| h.rule_id.clone()).collect();
                controls.push(GateControlResult {
                    control_id: "SRX-ASSURE-05".to_owned(),
                    outcome: "deny".to_owned(),
                    detail: format!("hits={} rules={}", hits.len(), rules.join(",")),
                    evidence_cas_blake3: None,
                });
            }
            RangeScanOutcome::ResourceExhausted {
                cap,
                scanned_blobs,
                scanned_bytes,
            } => {
                escalate_disposition(&mut disposition, Disposition::Hold);
                controls.push(GateControlResult {
                    control_id: "SRX-ASSURE-05".to_owned(),
                    outcome: "hold".to_owned(),
                    detail: format!("{cap:?} blobs={scanned_blobs} bytes={scanned_bytes}"),
                    evidence_cas_blake3: None,
                });
            }
        }
    }

    check_gate_sarif(
        args,
        &mut controls,
        &mut disposition,
        &mut evidence_pins,
        &mut emitted_digests,
    )?;
    check_gate_wasm(
        args,
        wasm_bin_override,
        &mut controls,
        &mut disposition,
        &mut evidence_pins,
        &mut emitted_digests,
    )?;
    // Last, because the seal reads the result of every other control.
    let subject = check_gate_ship(
        args,
        &mut controls,
        &mut disposition,
        &mut evidence_pins,
        &mut emitted_digests,
    )?;

    if args.cas_dir.is_some()
        && let Some(state_dir) = args.state_dir.as_deref()
        && !emitted_digests.is_empty()
    {
        ensure_private_dir(state_dir)?;
        let store = KernelStore::open(&state_dir.join("srx-kernel.db"))
            .map_err(|e| format!("open srx-kernel.db failed: {e}"))?;
        let owner_id = Uuid::now_v7();
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| {
                i64::try_from(d.as_nanos()).unwrap_or(i64::MAX).max(1)
            });
        for digest in &emitted_digests {
            store
                .pin_assurance_evidence_cas(*digest, owner_id, now_ns)
                .map_err(|e| format!("pin assurance evidence CAS digest failed: {e}"))?;
        }
    }

    let exit_code = match disposition {
        Disposition::ShipEligible | Disposition::Ship => 0,
        Disposition::Hold => HOLD_EXIT_CODE,
        Disposition::Block => 1,
    };
    let report = VerifyGateReport {
        schema_ver: 1,
        disposition,
        controls,
        exit_code,
        evidence_cas_pins: evidence_pins,
        subject,
    };
    if let (Some(out_path), Some(key_path)) =
        (args.bundle_out.as_deref(), args.signing_key.as_deref())
    {
        write_gate_bundle(&report, out_path, key_path, &args.key_id)?;
    }
    Ok(report)
}

fn run_verify_gate(args: VerifyGateArgs) -> Result<ExitCode, String> {
    let report = evaluate_verify_gate(&args, None)?;
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    let human = format!(
        "srx verify gate: disposition={:?} exit_code={} controls={}",
        report.disposition,
        report.exit_code,
        report.controls.len()
    );
    print_or_json(&val, args.json, &human)?;
    Ok(ExitCode::from(report.exit_code as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_status_and_path_validation() -> Result<(), String> {
        let status = collect_protocol_helper_status();
        assert_eq!(status["total"], PROTOCOL_HELPER_BINS.len());
        assert!(status["helpers"].is_object());
        assert_eq!(
            validate_cli_path_arg(Path::new("target/index.scip"), "--file")?,
            "target/index.scip"
        );
        assert!(validate_cli_path_arg(Path::new("../escape.scip"), "--file").is_err());
        assert!(validate_cli_path_arg(Path::new("bad\u{202e}.scip"), "--file").is_err());
        assert!(validate_cli_path_arg(Path::new(""), "--file").is_err());
        assert_eq!(sanitize_probe_line("ok\u{202e}\nsecond".as_bytes()), "ok");
        assert_eq!(
            format_protocol_surface_summary(&srx_proto::ProtocolSurfaceState::default()),
            "srx protocols surface: a2a=0 ag_ui=0 lsp_diags=0"
        );
        Ok(())
    }

    fn git_in(dir: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .current_dir(dir)
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn empty_gate_args(repo: PathBuf) -> VerifyGateArgs {
        VerifyGateArgs {
            repo,
            base: None,
            head: None,
            sarif: None,
            attestation: None,
            trust_root: None,
            tree_oid: None,
            replay_db: None,
            wasm: Vec::new(),
            bundle_out: None,
            signing_key: None,
            key_id: "org-gate-1".to_owned(),
            cas_dir: None,
            state_dir: None,
            ship: ShipArgs::default(),
            json: true,
        }
    }

    #[test]
    fn verify_gate_exit_codes_match_v_inv_04() -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("srx-gate-test-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        git_in(&dir, &["init", "-b", "main"])?;
        git_in(&dir, &["config", "user.name", "Test"])?;
        git_in(&dir, &["config", "user.email", "test@example.com"])?;
        std::fs::write(dir.join("a.txt"), b"clean\n")?;
        git_in(&dir, &["add", "."])?;
        git_in(&dir, &["commit", "-m", "c1"])?;
        let c1 = git_in(&dir, &["rev-parse", "HEAD"])?;
        std::fs::write(dir.join("b.txt"), b"still clean\n")?;
        git_in(&dir, &["add", "."])?;
        git_in(&dir, &["commit", "-m", "c2"])?;
        let c2 = git_in(&dir, &["rev-parse", "HEAD"])?;

        // 1. Clean range -> 0.
        let mut clean = empty_gate_args(dir.clone());
        clean.base = Some(c1.clone());
        clean.head = Some(c2.clone());
        assert_eq!(evaluate_verify_gate(&clean, None)?.exit_code, 0);

        // 2. Missing base OID -> HOLD (75).
        let mut hold = empty_gate_args(dir.clone());
        hold.base = Some("ab".repeat(20));
        hold.head = Some(c2.clone());
        assert_eq!(evaluate_verify_gate(&hold, None)?.exit_code, HOLD_EXIT_CODE);

        // 3. Secret hit in history -> Block (1).
        std::fs::write(dir.join("s.txt"), format!("{}0123456789abcdef\n", "ghp_"))?;
        git_in(&dir, &["add", "."])?;
        git_in(&dir, &["commit", "-m", "c3"])?;
        let c3 = git_in(&dir, &["rev-parse", "HEAD"])?;
        let mut hit = empty_gate_args(dir.clone());
        hit.base = Some(c2);
        hit.head = Some(c3);
        assert_eq!(evaluate_verify_gate(&hit, None)?.exit_code, 1);

        // 4. Forged/malformed SARIF -> Block (1).
        let bad_sarif = dir.join("bad.sarif");
        std::fs::write(
            &bad_sarif,
            br#"{"version":"2.1.0","version":"2.1.0","runs":[]}"#,
        )?;
        let mut sarif_args = empty_gate_args(dir.clone());
        sarif_args.sarif = Some(bad_sarif);
        assert_eq!(evaluate_verify_gate(&sarif_args, None)?.exit_code, 1);

        // 5. Failing wasm self-test binary -> DetectorInert -> Block (1, NOT 75).
        let mut inert_args = empty_gate_args(dir.clone());
        inert_args.wasm = vec![dir.join("dummy.wasm")];
        let inert_report = evaluate_verify_gate(&inert_args, Some(Path::new("/usr/bin/false")))?;
        assert_eq!(inert_report.exit_code, 1);
        assert!(
            inert_report
                .controls
                .iter()
                .any(|c| c.control_id == "SRX-ASSURE-07" && c.outcome == "inert")
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn verify_gate_bundle_verifies_offline() -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("srx-gate-bundle-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;

        let key_path = dir.join("gate.key");
        let seed_hex = "11".repeat(32);
        std::fs::write(&key_path, seed_hex.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let bundle_path = dir.join("gate-bundle.json");
        let mut args = empty_gate_args(dir.clone());
        args.bundle_out = Some(bundle_path.clone());
        args.signing_key = Some(key_path);
        let report = evaluate_verify_gate(&args, None)?;
        assert_eq!(report.exit_code, 0);

        let raw = std::fs::read(&bundle_path)?;
        let bundle: crate::audit::AuditProofBundleV1 = serde_json::from_slice(&raw)?;
        crate::audit::cmd_audit(crate::audit::AuditAction::VerifyBundle {
            path: bundle_path,
            verifying_key_hex: Some(bundle.verifying_key_hex),
            cas_dir: None,
            json: true,
            markdown: false,
        })?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn verify_gate_cas_dir_emits_pins_persists_kernel_db_and_verifies_bundle()
    -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-gate-cas-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;

        let cas_dir = dir.join("cas");
        let state_dir = dir.join("state");
        let sarif_path = dir.join("report.sarif");
        std::fs::write(
            &sarif_path,
            br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"srx-lint"}},"results":[]}]}"#,
        )?;
        let key_path = dir.join("gate.key");
        std::fs::write(&key_path, "22".repeat(32).as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let bundle_path = dir.join("gate-cas-bundle.json");
        let mut args = empty_gate_args(dir.clone());
        args.sarif = Some(sarif_path);
        args.cas_dir = Some(cas_dir.clone());
        args.state_dir = Some(state_dir.clone());
        args.bundle_out = Some(bundle_path.clone());
        args.signing_key = Some(key_path.clone());

        let report = evaluate_verify_gate(&args, None)?;
        assert_eq!(report.exit_code, 0);
        assert_eq!(report.evidence_cas_pins.len(), 2);
        assert!(
            report
                .controls
                .iter()
                .filter(|c| c.control_id == "SRX-ASSURE-08" || c.control_id == "SRX-ASSURE-06")
                .all(|c| c.evidence_cas_blake3.is_some())
        );

        // Confirm both BLAKE3 digests are stored on disk and pinned in srx-kernel.db::cas_pins.
        for pin in &report.evidence_cas_pins {
            let b3_hex = &pin.blake3_hex;
            assert_eq!(b3_hex.len(), 64);
            let mut raw_digest = [0u8; 32];
            for (idx, slot) in raw_digest.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&b3_hex[idx * 2..idx * 2 + 2], 16)?;
            }
            let blob_path = cas_dir.join(b3_hex);
            let blob = std::fs::read(&blob_path)?;
            assert_eq!(ContentDigest::compute(&blob).0, raw_digest);
        }
        let db_check = KernelStore::open(&state_dir.join("srx-kernel.db"))?;
        let row_cnt = db_check
            .sweep_expired_cas_pins(srx_store::ASSURANCE_EVIDENCE_CAS_OWNER_KIND, i64::MAX)?;
        assert_eq!(row_cnt, 2);
        drop(db_check);

        // Valid bundle + intact CAS dir verifies cleanly.
        let raw_bundle = std::fs::read(&bundle_path)?;
        let bundle: crate::audit::AuditProofBundleV1 = serde_json::from_slice(&raw_bundle)?;
        crate::audit::cmd_audit(crate::audit::AuditAction::VerifyBundle {
            path: bundle_path.clone(),
            verifying_key_hex: Some(bundle.verifying_key_hex.clone()),
            cas_dir: Some(cas_dir.clone()),
            json: true,
            markdown: false,
        })?;

        // Tamper 1 byte -> verify-bundle --cas-dir rejects.
        let victim_hex = report.evidence_cas_pins[0].blake3_hex.clone();
        let victim_path = cas_dir.join(&victim_hex);
        let orig_bytes = std::fs::read(&victim_path)?;
        let mut tampered = orig_bytes.clone();
        if let Some(first) = tampered.first_mut() {
            *first ^= 0xFF;
        }
        std::fs::write(&victim_path, &tampered)?;
        assert!(
            crate::audit::cmd_audit(crate::audit::AuditAction::VerifyBundle {
                path: bundle_path.clone(),
                verifying_key_hex: Some(bundle.verifying_key_hex.clone()),
                cas_dir: Some(cas_dir.clone()),
                json: true,
                markdown: false,
            })
            .is_err()
        );

        // Missing blob -> verify-bundle --cas-dir rejects.
        std::fs::remove_file(&victim_path)?;
        assert!(
            crate::audit::cmd_audit(crate::audit::AuditAction::VerifyBundle {
                path: bundle_path.clone(),
                verifying_key_hex: Some(bundle.verifying_key_hex.clone()),
                cas_dir: Some(cas_dir.clone()),
                json: true,
                markdown: false,
            })
            .is_err()
        );

        // Symlink blob -> verify-bundle --cas-dir rejects.
        #[cfg(unix)]
        {
            let ext_file = dir.join("ext-blob");
            std::fs::write(&ext_file, &orig_bytes)?;
            std::os::unix::fs::symlink(&ext_file, &victim_path)?;
            assert!(
                crate::audit::cmd_audit(crate::audit::AuditAction::VerifyBundle {
                    path: bundle_path.clone(),
                    verifying_key_hex: Some(bundle.verifying_key_hex.clone()),
                    cas_dir: Some(cas_dir.clone()),
                    json: true,
                    markdown: false,
                })
                .is_err()
            );
            let _ = std::fs::remove_file(&victim_path);
        }

        // Bundle emitted without --cas-dir fails closed if verify-bundle specifies --cas-dir.
        let no_cas_bundle = dir.join("gate-no-cas.json");
        let mut no_cas_args = empty_gate_args(dir.clone());
        no_cas_args.bundle_out = Some(no_cas_bundle.clone());
        no_cas_args.signing_key = Some(key_path);
        assert_eq!(evaluate_verify_gate(&no_cas_args, None)?.exit_code, 0);
        assert!(
            crate::audit::cmd_audit(crate::audit::AuditAction::VerifyBundle {
                path: no_cas_bundle,
                verifying_key_hex: Some(bundle.verifying_key_hex),
                cas_dir: Some(cas_dir),
                json: true,
                markdown: false,
            })
            .is_err()
        );

        // Traversal and BiDi paths in --cas-dir fail closed.
        let mut bad_trav = empty_gate_args(dir.clone());
        bad_trav.cas_dir = Some(PathBuf::from("../escape-cas"));
        assert!(evaluate_verify_gate(&bad_trav, None).is_err());

        let mut bad_bidi = empty_gate_args(dir.clone());
        bad_bidi.cas_dir = Some(dir.join("cas\u{202E}bad"));
        assert!(evaluate_verify_gate(&bad_bidi, None).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn oracle_experiment_and_relay_preview_check_arg_builders_validate_bounds() {
        let exp = build_oracle_experiment_args(
            Path::new("/tmp/oracle.db"),
            "suite-1",
            &["arm-a=/tmp/a".to_owned(), "arm-b=/tmp/b".to_owned()],
            "/usr/bin/true",
            &[],
            None,
            Some(5_000),
            None,
            true,
        )
        .unwrap_or_else(|e| panic!("exp args: {e}"));
        assert_eq!(exp[0], "experiment");
        assert!(exp.contains(&"--json".to_owned()));
        assert!(exp.contains(&"arm-a=/tmp/a".to_owned()));

        assert!(
            build_oracle_experiment_args(
                Path::new("../oracle.db"),
                "s",
                &["a=/tmp/a".to_owned()],
                "true",
                &[],
                None,
                None,
                None,
                false,
            )
            .is_err()
        );
        let too_many_arms: Vec<String> = (0..9).map(|i| format!("arm-{i}=/tmp/d{i}")).collect();
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "s",
                &too_many_arms,
                "true",
                &[],
                None,
                None,
                None,
                false,
            )
            .is_err()
        );

        let prev = build_relay_preview_check_args(
            "preview.example.com",
            &["f-0123456789abcdef01234567.preview.example.com=127.0.0.1:4443".to_owned()],
            Some(Path::new("/tmp/srx-preview-state")),
            Some("127.0.0.1"),
        )
        .unwrap_or_else(|e| panic!("prev args: {e}"));
        assert_eq!(prev[0], "serve");
        assert!(prev.contains(&"--preview-state-dir".to_owned()));
        assert!(prev.contains(&"--preview-backend-ip".to_owned()));
        assert_eq!(prev.last().map(String::as_str), Some("--dry-run"));

        let too_many_routes: Vec<String> = (0..65)
            .map(|i| format!("f-{i:024x}.preview.example.com=127.0.0.1:4443"))
            .collect();
        assert!(
            build_relay_preview_check_args("preview.example.com", &too_many_routes, None, None)
                .is_err()
        );

        assert_eq!(
            build_computer_args(&ComputerAction::SelfTest),
            vec!["--self-test"]
        );
        assert_eq!(
            build_computer_args(&ComputerAction::OverlayDemo { json: true }),
            vec!["overlay-demo", "--json"]
        );

        // Tightened oracle experiment validation.
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "-suite",
                &["a=/tmp/a".to_owned()],
                "true",
                &[],
                None,
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "s",
                &["dup=/tmp/a".to_owned(), "dup=/tmp/b".to_owned()],
                "true",
                &[],
                None,
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "s",
                &["a=/tmp/a".to_owned()],
                "true",
                &[],
                None,
                Some(0),
                None,
                false,
            )
            .is_err()
        );
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "s",
                &["a=/tmp/a".to_owned()],
                "true",
                &[],
                None,
                None,
                Some(0),
                false,
            )
            .is_err()
        );
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "s",
                &["a=/tmp/a".to_owned()],
                "true",
                &[],
                Some("-bad"),
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            build_oracle_experiment_args(
                Path::new("/tmp/oracle.db"),
                "s",
                &["a=/tmp/a".to_owned()],
                "true",
                &["ok\u{202e}".to_owned()],
                None,
                None,
                None,
                false,
            )
            .is_err()
        );

        // Tightened relay preview-check validation with static errors.
        let bad_zone = build_relay_preview_check_args("localhost\u{202e}", &[], None, None)
            .err()
            .unwrap_or_default();
        assert!(!bad_zone.is_empty() && !bad_zone.contains("localhost"));
        assert!(build_relay_preview_check_args("localhost", &[], None, None).is_err());
        assert!(build_relay_preview_check_args("-preview.example.com", &[], None, None).is_err());
        assert!(
            build_relay_preview_check_args(
                "preview.example.com",
                &["no-equals".to_owned()],
                None,
                None,
            )
            .is_err()
        );
        assert!(
            build_relay_preview_check_args(
                "preview.example.com",
                &[
                    "f-0123456789abcdef01234567.preview.example.com=127.0.0.1:4443".to_owned(),
                    "F-0123456789ABCDEF01234567.preview.example.com=127.0.0.1:4444".to_owned(),
                ],
                None,
                None,
            )
            .is_err()
        );
        assert!(
            build_relay_preview_check_args(
                "preview.example.com",
                &[],
                Some(Path::new("/tmp/bad/../dir")),
                None,
            )
            .is_err()
        );
        assert!(
            build_relay_preview_check_args("preview.example.com", &[], None, Some("not-an-ip"),)
                .is_err()
        );
    }

    #[test]
    fn reftable_in_process_check_passes() -> Result<(), String> {
        let rt = run_reftable_check(None)?;
        assert_eq!(rt["status"], "ok");
        assert_eq!(rt["version"], 2);
        assert_eq!(rt["algo"], "Sha256");
        Ok(())
    }

    #[test]
    fn sarif_in_process_check_passes() -> Result<(), String> {
        let sr = run_sarif_check()?;
        assert_eq!(sr["status"], "ok");
        assert_eq!(sr["schema"], "2.1.0");
        assert_eq!(sr["findings"], 1);
        assert_eq!(sr["traversal_blocked"], true);
        Ok(())
    }

    #[test]
    fn oauth_21_in_process_check_passes() -> Result<(), String> {
        let oa = run_oauth_check()?;
        assert_eq!(oa["status"], "ok");
        assert_eq!(oa["pkce_method"], "S256");
        assert_eq!(oa["airgap_blocked"], true);
        assert_eq!(oa["ssrf_blocked"], true);
        assert_eq!(oa["rfc9728_valid"], true);
        assert_eq!(oa["audience_bound"], true);
        Ok(())
    }

    #[test]
    fn bin_locks_in_process_check_passes() -> Result<(), String> {
        let bl = run_bin_locks_check()?;
        assert_eq!(bl["status"], "ok");
        assert_eq!(bl["schema_version"], srx_sandbox::BIN_LOCKS_SCHEMA_VERSION);
        assert_eq!(bl["tofu_auto_pinned"], true);
        assert_eq!(bl["repo_blocked"], true);
        assert_eq!(bl["drift_blocked"], true);
        Ok(())
    }

    #[test]
    fn bin_locks_cli_pin_list_verify_and_drift_roundtrip() -> Result<(), String> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-bin-locks-cli-{}-{stamp}", std::process::id()));
        let _ = srx_sys::remove_dir_all_nofollow(&dir, "bin-locks cli test");
        let res = (|| -> Result<(), String> {
            let state_dir = dir.join("state");
            let bin_dir = srx_sys::ensure_clean_dir(&dir.join("bin"), "bin-locks cli bin")
                .map_err(|e| format!("mkdir bin: {e}"))?;
            use srx_sys::OsFs;
            srx_sys::NativeFs
                .write_atomic_under(&bin_dir, "helper", b"cli-v1")
                .map_err(|e| format!("write helper: {e}"))?;
            let bin_path = dir.join("bin").join("helper");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod helper: {e}"))?;
            }
            let pinned = run_bin_locks_pin(&state_dir, "lsp:cli", &bin_path, true, 123)?;
            assert_eq!(pinned["status"], "pinned");
            let listed = run_bin_locks_list(&state_dir)?;
            assert_eq!(listed["count"], 1);
            let (ok_before, verified) = run_bin_locks_verify(&state_dir, Some("lsp:cli"))?;
            assert!(ok_before);
            assert_eq!(verified["checked"], 1);
            assert_eq!(verified["failed"], 0);
            srx_sys::NativeFs
                .write_atomic_under(&bin_dir, "helper", b"cli-v2-drift")
                .map_err(|e| format!("overwrite helper: {e}"))?;
            let (ok_after, drifted) = run_bin_locks_verify(&state_dir, None)?;
            assert!(!ok_after);
            assert_eq!(drifted["failed"], 1);
            assert!(run_bin_locks_verify(&state_dir, Some("missing:id")).is_err());
            Ok(())
        })();
        let _ = srx_sys::remove_dir_all_nofollow(&dir, "bin-locks cli test");
        res
    }

    #[test]
    fn interaction_queue_check_and_cli_parsers_work() -> Result<(), String> {
        let chk = run_interaction_queue_check()?;
        assert_eq!(chk["status"], "ok");
        assert_eq!(chk["provenance_sanitized"], true);
        assert_eq!(chk["non_interactive_blocked"], true);
        assert_eq!(chk["cedar_forbid_overrides_grant"], true);

        assert_eq!(
            parse_interaction_source("cedar", None)?,
            srx_proto::InteractionSource::CedarPolicy
        );
        assert_eq!(
            parse_interaction_source("acp-permission", Some("claude"))?,
            srx_proto::InteractionSource::AcpAgent {
                agent_name: "claude".to_owned(),
            }
        );
        assert_eq!(
            parse_interaction_source("mcp_elicitation", Some("github"))?,
            srx_proto::InteractionSource::McpElicitation {
                server_name: "github".to_owned(),
            }
        );
        assert_eq!(
            parse_interaction_source("mcp-sampling", Some("sqlite"))?,
            srx_proto::InteractionSource::McpSampling {
                server_name: "sqlite".to_owned(),
            }
        );
        assert!(parse_interaction_source("unknown", None).is_err());

        assert_eq!(
            parse_interaction_decision("allow-once")?,
            srx_proto::InteractionDecisionKind::AllowOnce
        );
        assert_eq!(
            parse_interaction_decision("allow_always")?,
            srx_proto::InteractionDecisionKind::AllowAlways
        );
        assert_eq!(
            parse_interaction_decision("deny")?,
            srx_proto::InteractionDecisionKind::Deny
        );
        assert!(parse_interaction_decision("maybe").is_err());
        Ok(())
    }
}

#[cfg(test)]
mod worker_cli_sanitize_tests {
    use super::*;
    use srx_proto::EgressTier;

    #[test]
    fn sanitize_worker_human_field_strips_ansi_osc_controls_and_bidi() {
        let dirty = "\x1b[31mready\x1b[0m\x1b]52;c;ZGF0YQ==\x07\nnext\u{202E}\u{3164}\u{200B}ok";
        assert_eq!(sanitize_worker_human_field(dirty), "ready nextok");
    }

    #[test]
    fn sanitize_worker_human_field_bounds_utf8_length() {
        let long = "é".repeat(400);
        let sanitized = sanitize_worker_human_field(&long);
        assert!(sanitized.len() <= MAX_WORKER_HUMAN_FIELD_BYTES);
        assert!(!sanitized.is_empty());
    }

    #[test]
    fn worker_human_formatters_neutralize_untrusted_rpc_strings() {
        let idx = IndexStatusResp {
            worker_found: true,
            db_present: true,
            chunks: 3,
            vecs: 9,
            status_line: "\x1b[2Jspoof\r\nline".to_owned(),
        };
        let idx_line = format_index_status_human(&idx);
        assert!(!idx_line.contains('\x1b'));
        assert!(!idx_line.contains('\n'));
        assert!(idx_line.contains("(spoof line)"));

        let ver = VerifyStatusResp {
            worker_found: true,
            worker_version: Some("\x1b[31m\u{3164}".to_owned()),
            cache_db_present: false,
            advisory_db_present: true,
        };
        assert!(format_verify_status_human(&ver).contains("version=none"));

        let probe = RelayProbeResp {
            ok: true,
            worker_found: true,
            egress_tier: EgressTier::AirgapLocal,
            summary: "ok\x1b]0;title\x1b\\\u{202E}!".to_owned(),
        };
        let probe_line = format_relay_probe_human(&probe);
        assert!(!probe_line.contains('\x1b'));
        assert!(!probe_line.contains('\u{202E}'));
        assert!(probe_line.contains("(ok!)"));
    }
}
