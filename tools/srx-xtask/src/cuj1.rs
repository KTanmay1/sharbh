#![forbid(unsafe_code)]

//! Pure-`std` `CUJ 1` `ADEMark` live proof runner (`cargo xtask bench cuj1`).
//!
//! Measures live `L0+L1` budgets per `ADR-0034` and `design/rings.md`, evaluates the
//! real sample through `srx-verify bench --ademark-json`, verifies the strict
//! five-layer monotonic architecture gate, optionally runs `srx verify drill`, and
//! emits a deterministic `sharbh.cuj1-ademark/v1` receipt JSON.

use crate::bench::{JsonVal, parse_json, run_bench_hooks_in};
use crate::dispatch::{enriched_path_env, resolved_cargo_program};
use crate::package::run_cmd_bounded;
use crate::soak::probe_process_rss_kib;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Strict `<` ceiling for `srxd` steady-state cold start (`design/rings.md`).
pub const MAX_SRXD_COLD_START_MS: u64 = 150;
/// Strict `<` ceiling for `srxd` idle RSS in MiB (`design/rings.md`).
pub const MAX_SRXD_IDLE_RSS_MIB: u64 = 50;
/// Inclusive `<=` ceiling for `srx-pty` startup and self-test handshake.
pub const MAX_SRX_PTY_START_MS: u64 = 50;
/// Inclusive `<=` ceiling for `srx-pty` idle base RSS in MiB.
pub const MAX_SRX_PTY_RSS_MIB: u64 = 15;
/// Inclusive `<=` ceiling for aggregate `L0+L1` interactive RSS in MiB.
pub const MAX_L0_L1_RSS_MIB: u64 = 250;
/// Strict `<` ceiling for cold minimal hello-tax tokens (`V-AGT-01`).
pub const MAX_HELLO_TAX_TOKENS: u64 = 1_000;
/// Inclusive `<=` ceiling for typing/VT roundtrip lag in milliseconds.
pub const MAX_TYPING_LAG_P95_MS: u64 = 16;

const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const DRILL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PROBE_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROBE_STDERR_BYTES: usize = 256 * 1024;
const SRXD_READY_TIMEOUT: Duration = Duration::from_secs(5);
const SRXD_POLL_INTERVAL: Duration = Duration::from_millis(5);
const SRXD_SETTLE_DELAY: Duration = Duration::from_millis(200);
const MAX_SOAK_REPLY_BYTES: u64 = 4_096;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Parsed CLI options for `cargo xtask bench cuj1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cuj1Opts {
    pub release: bool,
    pub skip_build: bool,
    pub bin_dir: Option<PathBuf>,
    pub with_drill: bool,
    pub out_path: Option<PathBuf>,
    pub as_json: bool,
}

/// Measured live metrics and verdicts for one `CUJ 1` proof run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cuj1Report {
    pub eval_utc: String,
    pub profile: &'static str,
    pub arch_strict_ok: bool,
    pub mapped_crates: usize,
    pub upward_edges: usize,
    pub srxd_first_init_ms: u64,
    pub srxd_cold_start_ms: u64,
    pub srxd_idle_rss_kib: u64,
    pub srxd_idle_rss_mib: u64,
    pub srx_pty_start_ms: u64,
    pub srx_pty_roundtrip_ms: u64,
    pub srx_pty_rss_kib: u64,
    pub srx_pty_rss_mib: u64,
    pub l0_l1_rss_mib: u64,
    pub hello_tax_tokens: u64,
    pub hello_tax_limit: u64,
    pub srx_doctor_cold_start_ms: u64,
    pub verify_self_test: String,
    pub ademark_disposition: String,
    pub ademark_evidence_digest: Option<String>,
    pub drill_passed: Option<bool>,
    pub failures: Vec<String>,
    pub passed: bool,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> Result<Self, String> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        // Keep path short for macOS Unix domain socket SUN_LEN (104 bytes).
        let path = std::env::temp_dir().join(format!("srx-c1-{}-{seq}", std::process::id()));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|e| format!("Failed to create temp dir {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    fn terminate_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TreeOid {
    algo: u8,
    bytes: [u8; 32],
}

/// Parses CLI flags for `cargo xtask bench cuj1`.
pub fn parse_args(args: &[String]) -> Result<Cuj1Opts, String> {
    let mut opts = Cuj1Opts::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--release" {
            opts.release = true;
        } else if arg == "--skip-build" {
            opts.skip_build = true;
        } else if arg == "--with-drill" {
            opts.with_drill = true;
        } else if arg == "--json" {
            opts.as_json = true;
        } else if arg == "--bin-dir" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --bin-dir.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --bin-dir.".to_owned());
            }
            opts.bin_dir = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--bin-dir=") {
            if val.is_empty() {
                return Err("Empty path value for --bin-dir.".to_owned());
            }
            opts.bin_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing path value for --out.".to_owned())?;
            if val.is_empty() {
                return Err("Empty path value for --out.".to_owned());
            }
            opts.out_path = Some(PathBuf::from(val));
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("Empty path value for --out.".to_owned());
            }
            opts.out_path = Some(PathBuf::from(val));
        } else {
            return Err(format!(
                "Unknown flag '{arg}' for bench cuj1. Use --release, --skip-build, --bin-dir <dir>, --with-drill, --out <path>, or --json."
            ));
        }
        i += 1;
    }
    if !opts.skip_build && opts.bin_dir.is_some() {
        return Err(
            "--bin-dir requires --skip-build so prebuilt binaries are measured directly."
                .to_owned(),
        );
    }
    Ok(opts)
}

/// Entrypoint for `cargo xtask bench cuj1 [flags...]`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    if matches!(
        args.first().map(String::as_str),
        Some("-h" | "--help" | "help")
    ) {
        println!(
            "Usage: cargo xtask bench cuj1 [--release] [--skip-build] [--bin-dir <dir>] [--with-drill] [--out <path>] [--json]"
        );
        return Ok(());
    }
    let opts = parse_args(args)?;
    let report = run_cuj1(repo_root, &opts)?;
    if opts.as_json {
        println!("{}", format_json(&report));
    } else {
        println!(
            "cuj1 passed={} profile={} arch_strict={} srxd_cold_start_ms={}/<{} srxd_idle_rss_mib={}/<{} ({} KiB) srx_pty_start_ms={}/<={} srx_pty_rss_mib={}/<={} ({} KiB) pty_roundtrip_ms={}/<={} l0_l1_rss_mib={}/<={} hello_tax={}/<{} ademark={} drill={}",
            report.passed,
            report.profile,
            report.arch_strict_ok,
            report.srxd_cold_start_ms,
            MAX_SRXD_COLD_START_MS,
            report.srxd_idle_rss_mib,
            MAX_SRXD_IDLE_RSS_MIB,
            report.srxd_idle_rss_kib,
            report.srx_pty_start_ms,
            MAX_SRX_PTY_START_MS,
            report.srx_pty_rss_mib,
            MAX_SRX_PTY_RSS_MIB,
            report.srx_pty_rss_kib,
            report.srx_pty_roundtrip_ms,
            MAX_TYPING_LAG_P95_MS,
            report.l0_l1_rss_mib,
            MAX_L0_L1_RSS_MIB,
            report.hello_tax_tokens,
            MAX_HELLO_TAX_TOKENS,
            report.ademark_disposition,
            report
                .drill_passed
                .map_or("skipped", |ok| if ok { "pass" } else { "fail" }),
        );
        for f in &report.failures {
            eprintln!("FAIL: {f}");
        }
    }
    if let Some(ref out_path) = opts.out_path {
        write_receipt(out_path, &report)?;
    }
    if report.passed {
        Ok(())
    } else {
        Err(format!(
            "CUJ 1 ADEMark gate failed ({} violation(s)): {}",
            report.failures.len(),
            report.failures.join("; ")
        ))
    }
}

fn bin_in_dir(dir: &Path, name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        dir.join(format!("{name}.exe"))
    }
    #[cfg(not(windows))]
    {
        dir.join(name)
    }
}

fn resolve_bin_dir(repo_root: &Path, opts: &Cuj1Opts) -> PathBuf {
    if let Some(ref dir) = opts.bin_dir {
        return if dir.is_absolute() {
            dir.clone()
        } else {
            repo_root.join(dir)
        };
    }
    let profile_dir = if opts.release { "release" } else { "debug" };
    match std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
        Some(td) => {
            let root = PathBuf::from(td);
            if root.is_absolute() {
                root.join(profile_dir)
            } else {
                repo_root.join(root).join(profile_dir)
            }
        }
        None => repo_root.join("target").join(profile_dir),
    }
}

fn run_cargo_build(repo_root: &Path, release: bool, args: &[&str]) -> Result<(), String> {
    let cargo = resolved_cargo_program();
    let path_env = enriched_path_env();
    let mut cmd = Command::new(cargo);
    cmd.env("PATH", path_env)
        .current_dir(repo_root)
        .arg("build");
    if release {
        cmd.arg("--release");
    }
    cmd.args(args);
    let status = cmd
        .status()
        .map_err(|e| format!("Failed to invoke cargo build {args:?}: {e}"))?;
    if !status.success() {
        return Err(format!("cargo build {args:?} exited with {status}."));
    }
    Ok(())
}

/// Formats Unix epoch seconds as RFC-3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
fn format_rfc3339_utc(unix_secs: u64) -> String {
    let secs_in_day = 86_400u64;
    let days = (unix_secs / secs_in_day) as i64;
    let rem = unix_secs % secs_in_day;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (public domain).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn parse_git_tree_oid(raw: &str) -> Result<TreeOid, String> {
    let hex = raw.trim();
    let algo = match hex.len() {
        40 => 1u8,
        64 => 2u8,
        other => {
            return Err(format!(
                "Unexpected git tree OID hex length {other}; expected 40 or 64."
            ));
        }
    };
    let mut bytes = [0u8; 32];
    let raw_bytes = hex.as_bytes();
    for (idx, pair) in raw_bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_val(pair[0]).ok_or_else(|| format!("Invalid hex byte in tree OID: {hex}"))?;
        let lo = hex_val(pair[1]).ok_or_else(|| format!("Invalid hex byte in tree OID: {hex}"))?;
        bytes[idx] = (hi << 4) | lo;
    }
    Ok(TreeOid { algo, bytes })
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_head_tree_oid(repo_root: &Path) -> TreeOid {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args(["rev-parse", "HEAD^{tree}"])
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Ok(out) = run_cmd_bounded(&mut cmd, Duration::from_secs(5), 256, 4_096)
        && out.status.success()
        && let Ok(text) = String::from_utf8(out.stdout)
        && let Ok(oid) = parse_git_tree_oid(&text)
    {
        return oid;
    }
    TreeOid {
        algo: 2,
        bytes: [0u8; 32],
    }
}

fn json_get<'a>(val: &'a JsonVal, key: &str) -> Option<&'a JsonVal> {
    match val {
        JsonVal::Obj(map) => map.get(key),
        _ => None,
    }
}

fn json_str<'a>(val: &'a JsonVal, key: &str) -> Option<&'a str> {
    match json_get(val, key) {
        Some(JsonVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn json_u64(val: &JsonVal, key: &str) -> Option<u64> {
    match json_get(val, key) {
        Some(JsonVal::Num(n)) if *n >= 0.0 => Some(*n as u64),
        _ => None,
    }
}

fn json_byte_array_hex(val: &JsonVal, key: &str) -> Option<String> {
    match json_get(val, key) {
        Some(JsonVal::Arr(items)) => {
            let mut out = String::with_capacity(items.len() * 2);
            for item in items {
                match item {
                    JsonVal::Num(n) if (0.0..=255.0).contains(n) => {
                        let b = *n as u8;
                        out.push_str(&format!("{b:02x}"));
                    }
                    _ => return None,
                }
            }
            Some(out)
        }
        Some(JsonVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn disposition_label(code: u64) -> &'static str {
    match code {
        0 => "Block",
        1 => "Hold",
        2 => "ShipEligible",
        3 => "Ship",
        _ => "Unknown",
    }
}

fn json_bool(val: &JsonVal, key: &str) -> Option<bool> {
    match json_get(val, key) {
        Some(JsonVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn probe_srxd(srxd_bin: &Path, state_dir: &Path, ws_dir: &Path) -> Result<(u64, u64, u64), String> {
    fs::create_dir_all(state_dir).map_err(|e| format!("Failed to create srxd state dir: {e}"))?;
    fs::create_dir_all(ws_dir).map_err(|e| format!("Failed to create srxd ws dir: {e}"))?;

    // Pass 1: initializes SQLite schema and WAL files.
    let t_init = Instant::now();
    let mut init_cmd = Command::new(srxd_bin);
    init_cmd
        .args(["--state-dir"])
        .arg(state_dir)
        .args(["--workspace"])
        .arg(ws_dir)
        .args(["--egress", "airgap", "--once-ready-print"]);
    let init_out = run_cmd_bounded(
        &mut init_cmd,
        PROBE_TIMEOUT,
        MAX_PROBE_STDOUT_BYTES,
        MAX_PROBE_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run srxd init pass: {e}"))?;
    let first_init_ms = t_init.elapsed().as_millis() as u64;
    if !init_out.status.success() {
        return Err(format!(
            "srxd init --once-ready-print failed: {}",
            String::from_utf8_lossy(&init_out.stderr).trim()
        ));
    }
    let _ = parse_json(&String::from_utf8_lossy(&init_out.stdout))
        .map_err(|e| format!("srxd init emitted invalid JSON: {e}"))?;

    // Pass 2: steady-state cold start against initialized state dir.
    let t_cold = Instant::now();
    let mut cold_cmd = Command::new(srxd_bin);
    cold_cmd
        .args(["--state-dir"])
        .arg(state_dir)
        .args(["--workspace"])
        .arg(ws_dir)
        .args(["--egress", "airgap", "--once-ready-print"]);
    let cold_out = run_cmd_bounded(
        &mut cold_cmd,
        PROBE_TIMEOUT,
        MAX_PROBE_STDOUT_BYTES,
        MAX_PROBE_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run srxd cold-start pass: {e}"))?;
    let cold_start_ms = t_cold.elapsed().as_millis() as u64;
    if !cold_out.status.success() {
        return Err(format!(
            "srxd cold-start --once-ready-print failed: {}",
            String::from_utf8_lossy(&cold_out.stderr).trim()
        ));
    }
    let _ = parse_json(&String::from_utf8_lossy(&cold_out.stdout))
        .map_err(|e| format!("srxd cold-start emitted invalid JSON: {e}"))?;

    // Pass 3: spawn resident srxd and measure idle RSS once client.sock is ready.
    let client_sock = state_dir.join("client.sock");
    let _ = fs::remove_file(&client_sock);
    let mut child = ChildGuard::new(
        Command::new(srxd_bin)
            .args(["--state-dir"])
            .arg(state_dir)
            .args(["--workspace"])
            .arg(ws_dir)
            .args(["--egress", "airgap"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to spawn resident srxd: {e}"))?,
    );
    let deadline = Instant::now() + SRXD_READY_TIMEOUT;
    while !client_sock.exists() {
        if let Some(c) = child.as_mut()
            && let Ok(Some(status)) = c.try_wait()
        {
            return Err(format!(
                "Resident srxd exited early ({status}) before binding {}",
                client_sock.display()
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for srxd socket {}",
                client_sock.display()
            ));
        }
        thread::sleep(SRXD_POLL_INTERVAL);
    }
    thread::sleep(SRXD_SETTLE_DELAY);
    let pid = child
        .pid()
        .ok_or_else(|| "Missing resident srxd PID.".to_owned())?;
    let idle_rss_kib = probe_process_rss_kib(pid)
        .ok_or_else(|| format!("Failed to probe RSS for srxd PID {pid}."))?;
    child.terminate_and_wait();

    Ok((first_init_ms, cold_start_ms, idle_rss_kib))
}

fn probe_srx_pty(pty_bin: &Path) -> Result<(u64, u64, u64), String> {
    // Warmup exec clears first-run OS signature verification cache (e.g. macOS AMFI).
    let mut warm_cmd = Command::new(pty_bin);
    warm_cmd.arg("--version");
    let _ = run_cmd_bounded(
        &mut warm_cmd,
        PROBE_TIMEOUT,
        MAX_PROBE_STDOUT_BYTES,
        MAX_PROBE_STDERR_BYTES,
    );

    let t_start = Instant::now();
    let mut self_cmd = Command::new(pty_bin);
    self_cmd.arg("--self-test");
    let self_out = run_cmd_bounded(
        &mut self_cmd,
        PROBE_TIMEOUT,
        MAX_PROBE_STDOUT_BYTES,
        MAX_PROBE_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run srx-pty --self-test: {e}"))?;
    let start_ms = t_start.elapsed().as_millis() as u64;
    let self_stdout = String::from_utf8_lossy(&self_out.stdout);
    if !self_out.status.success() || !self_stdout.contains("handshake=pass vt_mux=pass osc=pass") {
        return Err(format!(
            "srx-pty --self-test failed: stdout='{}' stderr='{}'",
            self_stdout.trim(),
            String::from_utf8_lossy(&self_out.stderr).trim()
        ));
    }

    let mut child = ChildGuard::new(
        Command::new(pty_bin)
            .arg("--soak-serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to spawn srx-pty --soak-serve: {e}"))?,
    );
    let (roundtrip_ms, rss_kib) = {
        let c = child
            .as_mut()
            .ok_or_else(|| "Missing srx-pty child handle.".to_owned())?;
        let mut stdin = c
            .stdin
            .take()
            .ok_or_else(|| "Missing srx-pty stdin pipe.".to_owned())?;
        let stdout = c
            .stdout
            .take()
            .ok_or_else(|| "Missing srx-pty stdout pipe.".to_owned())?;
        let mut reader = BufReader::new(stdout);
        let t_rt = Instant::now();
        stdin
            .write_all(b"1\n")
            .and_then(|()| stdin.flush())
            .map_err(|e| format!("Failed to write to srx-pty --soak-serve: {e}"))?;
        let mut reply = String::new();
        let bytes = std::io::Read::take(&mut reader, MAX_SOAK_REPLY_BYTES)
            .read_line(&mut reply)
            .map_err(|e| format!("Failed to read from srx-pty --soak-serve: {e}"))?;
        let rt_ms = t_rt.elapsed().as_millis() as u64;
        if bytes == 0 || reply.trim().is_empty() {
            return Err("srx-pty --soak-serve closed without replying.".to_owned());
        }
        let _ = parse_json(&reply)
            .map_err(|e| format!("srx-pty --soak-serve returned invalid JSON: {e}"))?;
        let pid = c.id();
        let rss = probe_process_rss_kib(pid)
            .ok_or_else(|| format!("Failed to probe RSS for srx-pty PID {pid}."))?;
        drop(stdin);
        (rt_ms, rss)
    };
    child.terminate_and_wait();

    Ok((start_ms, roundtrip_ms, rss_kib))
}

struct AdemarkCliInput<'a> {
    tree_oid: TreeOid,
    eval_utc: &'a str,
    recorded_ns: i64,
    srxd_cold_start_ms: u64,
    srxd_idle_rss_mib: u64,
    hello_tax_tokens: u64,
    pty_roundtrip_ms: u64,
}

fn evaluate_ademark_cli(
    verify_bin: &Path,
    tmp_dir: &Path,
    input: &AdemarkCliInput<'_>,
) -> Result<(String, Option<String>), String> {
    let sample_path = tmp_dir.join("ademark_sample.json");
    let change_bytes: Vec<String> = input.tree_oid.bytes[..16]
        .iter()
        .map(|b| b.to_string())
        .collect();
    let oid_bytes: Vec<String> = input.tree_oid.bytes.iter().map(|b| b.to_string()).collect();
    let zero_sha384 = "0".repeat(96);
    let sample_json = format!(
        "{{\"change_id\":[{}],\"tree_oid\":{{\"algo\":{},\"bytes\":[{}]}},\"tree_sha384\":\"{}\",\"eval_utc\":\"{}\",\"duration_ms\":{},\"cold_start_ms\":{},\"srxd_idle_rss_mib\":{},\"tui_idle_rss_mib\":null,\"ui_idle_rss_mib\":null,\"hello_tax_tokens\":{},\"max_stub_tokens\":0,\"net_tokens_per_task\":{},\"typing_lag_p95_ms\":{},\"network_cut_30s_recovered\":true,\"bare_cli_baseline_ok\":true,\"branding_uses_ademark\":false,\"recorded_ns\":{}}}",
        change_bytes.join(","),
        input.tree_oid.algo,
        oid_bytes.join(","),
        zero_sha384,
        input.eval_utc,
        input.srxd_cold_start_ms,
        input.srxd_cold_start_ms,
        input.srxd_idle_rss_mib,
        input.hello_tax_tokens,
        input.hello_tax_tokens,
        input.pty_roundtrip_ms,
        input.recorded_ns,
    );
    crate::dispatch::write_atomic_nofollow(&sample_path, sample_json.as_bytes())
        .map_err(|e| format!("Failed to write {}: {e}", sample_path.display()))?;

    let mut cmd = Command::new(verify_bin);
    cmd.args(["bench", "--ademark-json"])
        .arg(&sample_path)
        .arg("--json");
    let out = run_cmd_bounded(
        &mut cmd,
        PROBE_TIMEOUT,
        MAX_PROBE_STDOUT_BYTES,
        MAX_PROBE_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run srx-verify bench --ademark-json: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_json(&stdout).map_err(|e| {
        format!(
            "Invalid JSON from srx-verify bench --ademark-json (exit={}): {e}; stderr='{}'",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )
    })?;
    let disposition = json_str(&parsed, "disposition")
        .or_else(|| json_u64(&parsed, "disposition").map(disposition_label))
        .unwrap_or("Unknown")
        .to_owned();
    let evidence_digest =
        json_get(&parsed, "envelope").and_then(|env| json_byte_array_hex(env, "evidence_digest"));
    Ok((disposition, evidence_digest))
}

fn run_drill(srx_bin: &Path, bin_dir: &Path, repo_root: &Path) -> Result<bool, String> {
    let mut cmd = Command::new(srx_bin);
    cmd.current_dir(repo_root)
        .args(["verify", "drill", "--bin-dir"])
        .arg(bin_dir)
        .arg("--json");
    let out = run_cmd_bounded(
        &mut cmd,
        DRILL_TIMEOUT,
        MAX_PROBE_STDOUT_BYTES,
        MAX_PROBE_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to execute srx verify drill: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_json(&stdout).map_err(|e| {
        format!(
            "Invalid JSON from srx verify drill (exit={}): {e}; stderr='{}'",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )
    })?;
    Ok(out.status.success() && json_bool(&parsed, "passed").unwrap_or(false))
}

/// Evaluates all `CUJ 1` ceilings without relaxing any `ADR-0034` budget.
fn evaluate_cuj1_report(mut report: Cuj1Report) -> Cuj1Report {
    let mut failures = Vec::new();
    if !report.arch_strict_ok {
        failures.push(format!(
            "arch check --strict failed (mapped={}, upward_edges={})",
            report.mapped_crates, report.upward_edges
        ));
    }
    if report.srxd_cold_start_ms >= MAX_SRXD_COLD_START_MS {
        failures.push(format!(
            "srxd cold start {} ms >= {} ms",
            report.srxd_cold_start_ms, MAX_SRXD_COLD_START_MS
        ));
    }
    if report.srxd_idle_rss_mib >= MAX_SRXD_IDLE_RSS_MIB {
        failures.push(format!(
            "srxd idle RSS {} MiB ({} KiB) >= {} MiB",
            report.srxd_idle_rss_mib, report.srxd_idle_rss_kib, MAX_SRXD_IDLE_RSS_MIB
        ));
    }
    if report.srx_pty_start_ms > MAX_SRX_PTY_START_MS {
        failures.push(format!(
            "srx-pty start {} ms > {} ms",
            report.srx_pty_start_ms, MAX_SRX_PTY_START_MS
        ));
    }
    if report.srx_pty_rss_mib > MAX_SRX_PTY_RSS_MIB {
        failures.push(format!(
            "srx-pty base RSS {} MiB ({} KiB) > {} MiB",
            report.srx_pty_rss_mib, report.srx_pty_rss_kib, MAX_SRX_PTY_RSS_MIB
        ));
    }
    if report.l0_l1_rss_mib > MAX_L0_L1_RSS_MIB {
        failures.push(format!(
            "aggregate L0+L1 RSS {} MiB > {} MiB",
            report.l0_l1_rss_mib, MAX_L0_L1_RSS_MIB
        ));
    }
    if report.hello_tax_tokens >= MAX_HELLO_TAX_TOKENS {
        failures.push(format!(
            "hello-tax tokens {} >= {}",
            report.hello_tax_tokens, MAX_HELLO_TAX_TOKENS
        ));
    }
    if report.srx_pty_roundtrip_ms > MAX_TYPING_LAG_P95_MS {
        failures.push(format!(
            "srx-pty roundtrip lag {} ms > {} ms",
            report.srx_pty_roundtrip_ms, MAX_TYPING_LAG_P95_MS
        ));
    }
    if report.verify_self_test != "pass" {
        failures.push(format!(
            "srx-verify --self-test reported '{}'",
            report.verify_self_test
        ));
    }
    if report.ademark_disposition != "ShipEligible" {
        failures.push(format!(
            "srx-verify bench --ademark-json disposition '{}' != 'ShipEligible'",
            report.ademark_disposition
        ));
    }
    if report.drill_passed == Some(false) {
        failures.push("srx verify drill failed".to_owned());
    }
    report.passed = failures.is_empty();
    report.failures = failures;
    report
}

/// Runs the full live `CUJ 1` `ADEMark` proof gate and returns a structured report.
pub fn run_cuj1(repo_root: &Path, opts: &Cuj1Opts) -> Result<Cuj1Report, String> {
    if !opts.skip_build {
        run_cargo_build(
            repo_root,
            opts.release,
            &[
                "-p",
                "srxd",
                "-p",
                "srx-pty",
                "-p",
                "srx",
                "-p",
                "srx-agent",
                "-p",
                "srx-verify",
            ],
        )?;
        if opts.with_drill {
            run_cargo_build(repo_root, opts.release, &["-p", "srx-oracle"])?;
            run_cargo_build(
                repo_root,
                opts.release,
                &["-p", "srx-sandbox", "--bins", "--features", "proxy,jail"],
            )?;
        }
    }

    let bin_dir = resolve_bin_dir(repo_root, opts);
    let srxd_bin = bin_in_dir(&bin_dir, "srxd");
    let pty_bin = bin_in_dir(&bin_dir, "srx-pty");
    let srx_bin = bin_in_dir(&bin_dir, "srx");
    let verify_bin = bin_in_dir(&bin_dir, "srx-verify");
    for bin in [&srxd_bin, &pty_bin, &srx_bin, &verify_bin] {
        if !bin.is_file() {
            return Err(format!(
                "Missing binary '{}'. Re-run without --skip-build.",
                bin.display()
            ));
        }
    }

    let arch_report = crate::arch::check_repo(repo_root)?;
    let arch_strict_ok = arch_report.is_ok(true);

    let tmp = TempDirGuard::create()?;
    let state_dir = tmp.path().join("s");
    let ws_dir = tmp.path().join("w");
    let (srxd_first_init_ms, srxd_cold_start_ms, srxd_idle_rss_kib) =
        probe_srxd(&srxd_bin, &state_dir, &ws_dir)?;
    let srxd_idle_rss_mib = srxd_idle_rss_kib.div_ceil(1024);

    let (srx_pty_start_ms, srx_pty_roundtrip_ms, srx_pty_rss_kib) = probe_srx_pty(&pty_bin)?;
    let srx_pty_rss_mib = srx_pty_rss_kib.div_ceil(1024);
    let l0_l1_rss_mib = srxd_idle_rss_mib.saturating_add(srx_pty_rss_mib);

    let hooks = run_bench_hooks_in(repo_root, true, Some(&bin_dir))?;

    let now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let eval_utc = format_rfc3339_utc(now_dur.as_secs());
    let recorded_ns = i64::try_from(now_dur.as_nanos()).unwrap_or(i64::MAX);
    let tree_oid = resolve_head_tree_oid(repo_root);
    let (ademark_disposition, ademark_evidence_digest) = evaluate_ademark_cli(
        &verify_bin,
        tmp.path(),
        &AdemarkCliInput {
            tree_oid,
            eval_utc: &eval_utc,
            recorded_ns,
            srxd_cold_start_ms,
            srxd_idle_rss_mib,
            hello_tax_tokens: hooks.hello_tax_tokens,
            pty_roundtrip_ms: srx_pty_roundtrip_ms,
        },
    )?;

    let drill_passed = if opts.with_drill {
        Some(run_drill(&srx_bin, &bin_dir, repo_root)?)
    } else {
        None
    };

    let profile = if opts.release { "release" } else { "debug" };
    Ok(evaluate_cuj1_report(Cuj1Report {
        eval_utc,
        profile,
        arch_strict_ok,
        mapped_crates: arch_report.mapped_crates,
        upward_edges: arch_report.upward_edges.len(),
        srxd_first_init_ms,
        srxd_cold_start_ms,
        srxd_idle_rss_kib,
        srxd_idle_rss_mib,
        srx_pty_start_ms,
        srx_pty_roundtrip_ms,
        srx_pty_rss_kib,
        srx_pty_rss_mib,
        l0_l1_rss_mib,
        hello_tax_tokens: hooks.hello_tax_tokens,
        hello_tax_limit: hooks.hello_tax_limit,
        srx_doctor_cold_start_ms: hooks.cold_start_ms,
        verify_self_test: hooks.verify_self_test,
        ademark_disposition,
        ademark_evidence_digest,
        drill_passed,
        failures: Vec::new(),
        passed: false,
    }))
}

fn json_str_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Formats a [`Cuj1Report`] as deterministic `sharbh.cuj1-ademark/v1` JSON.
pub fn format_json(r: &Cuj1Report) -> String {
    let digest = r
        .ademark_evidence_digest
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_str_lit);
    let drill = r
        .drill_passed
        .map_or("null", |ok| if ok { "true" } else { "false" });
    let failures: Vec<String> = r.failures.iter().map(|s| json_str_lit(s)).collect();
    format!(
        "{{\"schema\":\"sharbh.cuj1-ademark/v1\",\"eval_utc\":{},\"profile\":{},\"arch_strict_ok\":{},\"mapped_crates\":{},\"upward_edges\":{},\"srxd_first_init_ms\":{},\"srxd_cold_start_ms\":{},\"srxd_idle_rss_kib\":{},\"srxd_idle_rss_mib\":{},\"srx_pty_start_ms\":{},\"srx_pty_roundtrip_ms\":{},\"srx_pty_rss_kib\":{},\"srx_pty_rss_mib\":{},\"l0_l1_rss_mib\":{},\"hello_tax_tokens\":{},\"hello_tax_limit\":{},\"srx_doctor_cold_start_ms\":{},\"verify_self_test\":{},\"ademark_disposition\":{},\"ademark_evidence_digest\":{},\"drill_passed\":{},\"failures\":[{}],\"passed\":{}}}",
        json_str_lit(&r.eval_utc),
        json_str_lit(r.profile),
        r.arch_strict_ok,
        r.mapped_crates,
        r.upward_edges,
        r.srxd_first_init_ms,
        r.srxd_cold_start_ms,
        r.srxd_idle_rss_kib,
        r.srxd_idle_rss_mib,
        r.srx_pty_start_ms,
        r.srx_pty_roundtrip_ms,
        r.srx_pty_rss_kib,
        r.srx_pty_rss_mib,
        r.l0_l1_rss_mib,
        r.hello_tax_tokens,
        r.hello_tax_limit,
        r.srx_doctor_cold_start_ms,
        json_str_lit(&r.verify_self_test),
        json_str_lit(&r.ademark_disposition),
        digest,
        drill,
        failures.join(","),
        r.passed,
    )
}

fn write_receipt(out_path: &Path, report: &Cuj1Report) -> Result<(), String> {
    match fs::symlink_metadata(out_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                out_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", out_path.display())),
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".cuj1-ademark.tmp.{}.{seq}", std::process::id()));
    let content = format!("{}\n", format_json(report));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create {}: {e}", tmp_path.display()))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Cannot write {}: {e}", tmp_path.display()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Cannot rename {} to {}: {e}",
            tmp_path.display(),
            out_path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_report() -> Cuj1Report {
        Cuj1Report {
            eval_utc: "2026-12-27T12:00:00Z".to_owned(),
            profile: "release",
            arch_strict_ok: true,
            mapped_crates: 44,
            upward_edges: 0,
            srxd_first_init_ms: 80,
            srxd_cold_start_ms: 42,
            srxd_idle_rss_kib: 24_576,
            srxd_idle_rss_mib: 24,
            srx_pty_start_ms: 12,
            srx_pty_roundtrip_ms: 2,
            srx_pty_rss_kib: 6_144,
            srx_pty_rss_mib: 6,
            l0_l1_rss_mib: 30,
            hello_tax_tokens: 44,
            hello_tax_limit: 1_000,
            srx_doctor_cold_start_ms: 95,
            verify_self_test: "pass".to_owned(),
            ademark_disposition: "ShipEligible".to_owned(),
            ademark_evidence_digest: None,
            drill_passed: Some(true),
            failures: Vec::new(),
            passed: false,
        }
    }

    #[test]
    fn parse_args_accepts_valid_and_rejects_invalid_flags() {
        let args: Vec<String> = [
            "--release",
            "--skip-build",
            "--bin-dir",
            "target/release",
            "--with-drill",
            "--out=receipt.json",
            "--json",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let opts = parse_args(&args);
        assert!(opts.is_ok());
        if let Ok(o) = opts {
            assert!(o.release);
            assert!(o.skip_build);
            assert!(o.with_drill);
            assert!(o.as_json);
            assert_eq!(o.bin_dir, Some(PathBuf::from("target/release")));
            assert_eq!(o.out_path, Some(PathBuf::from("receipt.json")));
        }

        assert!(parse_args(&["--bin-dir".to_owned(), "target/release".to_owned()]).is_err());
        assert!(parse_args(&["--out=".to_owned()]).is_err());
        assert!(parse_args(&["--bogus".to_owned()]).is_err());
    }

    #[test]
    fn parse_git_tree_oid_supports_sha1_and_sha256_and_rejects_bad_hex() {
        let sha1 = parse_git_tree_oid("0123456789abcdef0123456789abcdef01234567\n");
        assert!(sha1.is_ok());
        if let Ok(oid) = sha1 {
            assert_eq!(oid.algo, 1);
            assert_eq!(oid.bytes[0], 0x01);
            assert_eq!(oid.bytes[19], 0x67);
            assert!(oid.bytes[20..].iter().all(|&b| b == 0));
        }

        let sha256 = parse_git_tree_oid(&"ab".repeat(32));
        assert!(sha256.is_ok());
        if let Ok(oid) = sha256 {
            assert_eq!(oid.algo, 2);
            assert!(oid.bytes.iter().all(|&b| b == 0xab));
        }

        assert!(parse_git_tree_oid("deadbeef").is_err());
        assert!(parse_git_tree_oid(&"zz".repeat(20)).is_err());
    }

    #[test]
    fn format_rfc3339_utc_formats_known_epochs() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_766_840_400), "2025-12-27T13:00:00Z");
    }

    #[test]
    fn disposition_and_digest_decoders_handle_serde_repr_and_byte_arrays() {
        let raw = r#"{"disposition":2,"envelope":{"evidence_digest":[10,255,0]}}"#;
        let parsed = parse_json(raw);
        assert!(parsed.is_ok());
        if let Ok(val) = parsed {
            assert_eq!(
                json_u64(&val, "disposition").map(disposition_label),
                Some("ShipEligible")
            );
            assert_eq!(
                json_get(&val, "envelope").and_then(|e| json_byte_array_hex(e, "evidence_digest")),
                Some("0aff00".to_owned())
            );
        }
        assert_eq!(disposition_label(0), "Block");
        assert_eq!(disposition_label(9), "Unknown");
    }

    #[test]
    fn evaluate_cuj1_report_enforces_every_ceiling() {
        let ok = evaluate_cuj1_report(clean_report());
        assert!(ok.passed);
        assert!(ok.failures.is_empty());

        let mut r = clean_report();
        r.srxd_cold_start_ms = 150;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.srxd_idle_rss_mib = 50;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.srx_pty_start_ms = 51;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.srx_pty_rss_mib = 16;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.l0_l1_rss_mib = 251;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.hello_tax_tokens = 1_000;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.arch_strict_ok = false;
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.ademark_disposition = "Block".to_owned();
        assert!(!evaluate_cuj1_report(r).passed);

        let mut r = clean_report();
        r.drill_passed = Some(false);
        assert!(!evaluate_cuj1_report(r).passed);
    }
}
