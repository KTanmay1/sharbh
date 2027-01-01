//! Verify and oracle receipts for the `Ship` verdict of `srx verify gate`.
//!
//! `srx` runs `srx-verify` and `srx-oracle` as processes. Each result becomes one
//! [`Receipt`]. A tool that is absent, slow, broken, or unreadable gives
//! [`Receipt::Missing`]. [`srx_policy::ship::seal`] turns the receipts into a verdict.

use crate::workers::sanitize_probe_line;
use serde_json::Value;
use srx_policy::ship::Receipt;
use srx_proto::Sha384Digest;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// Time that one tool may use. The holdout run also gets the probe timeout.
const TOOL_MARGIN: Duration = Duration::from_secs(120);
/// Largest receipt that one tool may write.
const MAX_STDOUT_BYTES: usize = 256 * 1024;
const MAX_STDERR_BYTES: usize = 4096;
/// Time to read the pipes after a tool exits.
const DRAIN_GRACE: Duration = Duration::from_secs(2);
const POLL_PERIOD: Duration = Duration::from_millis(10);

/// The candidate tree and the holdout that judges it.
pub(crate) struct ShipRequest<'a> {
    pub repo: &'a Path,
    pub db: &'a Path,
    pub suite: &'a str,
    pub task: &'a str,
    pub cmd: &'a str,
    pub args: &'a [String],
    pub probe_timeout_ms: u64,
}

/// The helper binaries and their time limit.
pub(crate) struct ShipTools {
    verify: Option<PathBuf>,
    oracle: Option<PathBuf>,
    margin: Duration,
}

/// One receipt, why it has that value, and the raw tool output.
pub(crate) struct Judged {
    pub receipt: Receipt,
    pub detail: String,
    pub output: Vec<u8>,
}

impl Judged {
    fn new(receipt: Receipt, detail: impl Into<String>) -> Self {
        Self {
            receipt,
            detail: detail.into(),
            output: Vec::new(),
        }
    }

    fn missing(detail: impl Into<String>) -> Self {
        Self::new(Receipt::Missing, detail)
    }

    /// Gate control outcome.
    pub(crate) fn outcome(&self) -> &'static str {
        match self.receipt {
            Receipt::Pass(_) => "pass",
            Receipt::Fail => "deny",
            Receipt::Missing => "hold",
        }
    }
}

/// Both receipts and the custody digest of the candidate tree.
pub(crate) struct ShipReceipts {
    pub tree: Sha384Digest,
    pub verify: Judged,
    pub oracle: Judged,
}

/// Exit state and bounded output of one tool run.
struct ToolRun {
    success: bool,
    status: String,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl ToolRun {
    /// The receipt object, or `None` for empty, malformed, or duplicate-key output.
    fn json(&self) -> Option<Value> {
        srx_policy::parse_json_no_duplicate_keys(&self.stdout, srx_policy::MAX_JSON_DEPTH).ok()
    }

    fn unreadable(&self, tool: &str) -> String {
        format!(
            "{tool} gave no usable receipt ({}): {}",
            self.status,
            sanitize_probe_line(&self.stderr)
        )
    }
}

impl ShipTools {
    /// Finds the helpers beside `srx` or in `SRX_LIBEXEC_DIR`. A verdict does
    /// not take a helper from `PATH`.
    pub(crate) fn resolve() -> Self {
        let exe = std::env::current_exe().ok();
        let libexec = std::env::var_os("SRX_LIBEXEC_DIR").filter(|dir| !dir.is_empty());
        let find = |name: &str| {
            srx_sys::resolve_helper_bin_from(
                name,
                exe.as_deref(),
                libexec.as_deref().map(Path::new),
                None,
            )
        };
        Self {
            verify: find("srx-verify"),
            oracle: find("srx-oracle"),
            margin: TOOL_MARGIN,
        }
    }

    /// Runs `srx-verify`, then the holdout, and binds both to one tree digest.
    pub(crate) fn collect(&self, request: &ShipRequest<'_>) -> ShipReceipts {
        let start = std::fs::canonicalize(request.repo)
            .map_err(|e| format!("repo unavailable: {e}"))
            .and_then(|repo| self.custody(&repo).map(|tree| (repo, tree)));
        let (repo, tree) = match start {
            Ok(start) => start,
            Err(why) => {
                return ShipReceipts {
                    tree: Sha384Digest([0u8; 48]),
                    verify: Judged::missing(format!("not run: {why}")),
                    oracle: Judged::missing(format!("not run: {why}")),
                };
            }
        };
        let verify = self.unchanged(&repo, tree, "srx-verify", self.run_verify(&repo, tree));
        // Probes are scarce, so spend one only after a verify pass.
        let oracle = if !matches!(verify.receipt, Receipt::Pass(_)) {
            Judged::missing("not run: no verify pass")
        } else if let Err(why) = outside_tree(&repo, request.cmd) {
            Judged::missing(why)
        } else {
            let judged = self.run_holdout(&repo, request);
            self.unchanged(&repo, tree, "srx-oracle", judged)
        };
        ShipReceipts {
            tree,
            verify,
            oracle,
        }
    }

    /// Custody digest of `repo`, as `srx-oracle` computes it.
    fn custody(&self, repo: &Path) -> Result<Sha384Digest, String> {
        let oracle = self
            .oracle
            .as_deref()
            .ok_or("srx-oracle binary not found")?;
        let args = [
            "hash".into(),
            "--json".into(),
            "--workspace".into(),
            repo.into(),
        ];
        let run = run_tool(oracle, &args, self.margin)?;
        run.json()
            .filter(|_| run.success)
            .and_then(|json| digest(&json, "tree_sha384"))
            .ok_or_else(|| run.unreadable("srx-oracle hash"))
    }

    /// Lowers `judged` when the tree no longer has the digest `tree`.
    fn unchanged(&self, repo: &Path, tree: Sha384Digest, tool: &str, judged: Judged) -> Judged {
        let lowered = match self.custody(repo) {
            Ok(after) if after == tree => return judged,
            Ok(_) => Judged::new(Receipt::Fail, format!("the tree changed during {tool}")),
            Err(_) if judged.receipt == Receipt::Fail => return judged,
            Err(why) => Judged::missing(format!("cannot hash the tree after {tool}: {why}")),
        };
        Judged {
            output: judged.output,
            ..lowered
        }
    }

    fn run_verify(&self, repo: &Path, tree: Sha384Digest) -> Judged {
        let Some(verify) = self.verify.as_deref() else {
            return Judged::missing("srx-verify binary not found");
        };
        let args = [
            "run".into(),
            "--full".into(),
            "--json".into(),
            "--workspace".into(),
            repo.into(),
        ];
        match run_tool(verify, &args, self.margin) {
            Ok(run) => {
                let judged = judge_verify(&run, tree);
                Judged {
                    output: run.stdout,
                    ..judged
                }
            }
            Err(why) => Judged::missing(why),
        }
    }

    fn run_holdout(&self, repo: &Path, request: &ShipRequest<'_>) -> Judged {
        let Some(oracle) = self.oracle.as_deref() else {
            return Judged::missing("srx-oracle binary not found");
        };
        let timeout_ms = request.probe_timeout_ms;
        let mut args: Vec<OsString> = vec![
            "eval".into(),
            "--json".into(),
            "--db".into(),
            request.db.into(),
            "--workspace".into(),
            repo.into(),
            "--suite".into(),
            request.suite.into(),
            "--task".into(),
            request.task.into(),
            "--cmd".into(),
            request.cmd.into(),
            "--timeout-ms".into(),
            timeout_ms.to_string().into(),
        ];
        for arg in request.args {
            args.push("--arg".into());
            args.push(arg.into());
        }
        args.push("--require-binding".into());
        let deadline = self
            .margin
            .saturating_add(Duration::from_millis(timeout_ms));
        match run_tool(oracle, &args, deadline) {
            Ok(run) => {
                let judged = judge_holdout(&run, request.suite);
                Judged {
                    output: run.stdout,
                    ..judged
                }
            }
            Err(why) => Judged::missing(why),
        }
    }
}

/// The candidate must not supply the program that judges it. `srx-oracle` finds a
/// bare name on its fixed `PATH`. A path must be absolute and outside `repo`.
fn outside_tree(repo: &Path, cmd: &str) -> Result<(), &'static str> {
    let program = Path::new(cmd);
    let bare = !cmd.contains(std::path::is_separator);
    let outside = program.is_absolute()
        && std::fs::canonicalize(program).is_ok_and(|real| !real.starts_with(repo));
    if bare || outside {
        Ok(())
    } else {
        Err("the holdout must be a bare name or an absolute path outside the tree")
    }
}

fn judge_verify(run: &ToolRun, tree: Sha384Digest) -> Judged {
    let json = run.json();
    let verdict = json.as_ref().and_then(|j| j.get("verdict")?.as_str());
    let blocked = json.as_ref().and_then(|j| j.get("blocked")?.as_bool());
    // A scan that skipped a file says nothing about that file.
    let complete = json.as_ref().and_then(|j| j.get("complete")?.as_bool());
    match (verdict, blocked) {
        (Some("pass"), Some(false)) if run.success && complete == Some(true) => {
            Judged::new(Receipt::Pass(tree), "srx-verify run passed")
        }
        (Some("pass"), Some(false)) if run.success => {
            Judged::missing("srx-verify did not scan the whole tree")
        }
        (Some("block"), _) => Judged::new(Receipt::Fail, "srx-verify run blocked the tree"),
        _ => Judged::missing(run.unreadable("srx-verify")),
    }
}

fn judge_holdout(run: &ToolRun, suite: &str) -> Judged {
    let unreadable = || Judged::missing(run.unreadable("srx-oracle"));
    let Some(json) = run.json() else {
        return unreadable();
    };
    if json.get("suite_id").and_then(Value::as_str) != Some(suite) {
        return unreadable();
    }
    if json.get("binding_mismatch").and_then(Value::as_bool) == Some(true) {
        return Judged::new(
            Receipt::Fail,
            "the holdout program does not match the suite binding",
        );
    }
    let read_only = json.get("read_only_verified").and_then(Value::as_bool);
    let pre = digest(&json, "pre_tree_sha384");
    let post = digest(&json, "post_tree_sha384");
    let binding_verified = json.get("suite_binding_verified").and_then(Value::as_bool);
    let program_digest = hex32(&json, "holdout_program_sha256");
    let binding_digest = hex32(&json, "suite_binding_sha256");
    match (
        json.get("verdict").and_then(Value::as_str),
        read_only,
        pre,
        post,
    ) {
        (Some("Fail"), ..) => Judged::new(Receipt::Fail, "the holdout failed"),
        (Some("Pass"), Some(read_only), Some(pre), Some(post)) => {
            if binding_verified == Some(false) {
                Judged::new(
                    Receipt::Fail,
                    "srx-oracle did not verify suite program binding",
                )
            } else if binding_verified != Some(true)
                || program_digest.is_none()
                || binding_digest.is_none()
            {
                unreadable()
            } else if !read_only || pre != post {
                Judged::new(Receipt::Fail, "the holdout changed the tree")
            } else if run.success {
                Judged::new(Receipt::Pass(pre), "the holdout passed")
            } else {
                unreadable()
            }
        }
        _ => unreadable(),
    }
}

/// Reads a 64-character hexadecimal SHA-256 member.
fn hex32(json: &Value, member: &str) -> Option<[u8; 32]> {
    let hex = json.get(member)?.as_str()?.as_bytes();
    if hex.len() != 64 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Reads a 96-character hexadecimal SHA-384 member.
fn digest(json: &Value, member: &str) -> Option<Sha384Digest> {
    let hex = json.get(member)?.as_str()?.as_bytes();
    if hex.len() != 96 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 48];
    for (byte, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(Sha384Digest(out))
}

/// Reads at most `cap + 1` bytes on a thread, then discards the rest.
fn drain(pipe: Option<impl Read + Send + 'static>, cap: usize) -> Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    if let Some(mut pipe) = pipe {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
            if (&mut pipe).take(limit).read_to_end(&mut kept).is_ok()
                && std::io::copy(&mut pipe, &mut std::io::sink()).is_ok()
            {
                let _ = send.send(kept);
            }
        });
    }
    receive
}

/// Ends the tool and, on Unix, every process that it left in its group.
fn stop_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let group = rustix::process::Pid::from_child(child);
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs one tool with a deadline and an output cap.
fn run_tool(bin: &Path, args: &[OsString], deadline: Duration) -> Result<ToolRun, String> {
    let name = bin
        .file_name()
        .map_or_else(|| "tool".into(), |n| n.to_string_lossy());
    let mut command = Command::new(bin);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command
        .spawn()
        .map_err(|e| format!("{name} did not start: {e}"))?;
    let stdout = drain(child.stdout.take(), MAX_STDOUT_BYTES);
    let stderr = drain(child.stderr.take(), MAX_STDERR_BYTES);
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < deadline => std::thread::sleep(POLL_PERIOD),
            Ok(None) => {
                stop_tree(&mut child);
                return Err(format!("{name} timed out after {} s", deadline.as_secs()));
            }
            Err(e) => {
                stop_tree(&mut child);
                return Err(format!("{name} wait failed: {e}"));
            }
        }
    };
    // No process of the run may change the tree after this point.
    stop_tree(&mut child);
    let stdout = stdout
        .recv_timeout(DRAIN_GRACE)
        .map_err(|_| format!("{name} output was not readable"))?;
    if stdout.len() > MAX_STDOUT_BYTES {
        return Err(format!("{name} output exceeds {MAX_STDOUT_BYTES} bytes"));
    }
    Ok(ToolRun {
        success: status.success(),
        status: status.to_string(),
        stdout,
        stderr: stderr.recv_timeout(DRAIN_GRACE).unwrap_or_default(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use srx_policy::ship::seal;
    use srx_proto::Disposition;
    use std::os::unix::fs::PermissionsExt;

    const SUITE: &str = "release";

    fn tree_hex(byte: &str) -> String {
        byte.repeat(48)
    }

    fn scratch(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-ship-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn write_tool(
        dir: &Path,
        name: &str,
        body: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\n[ \"$1\" = warm ] && exit 0\n{body}\n"),
        )?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        // A concurrent fork can hold the write descriptor for a moment (ETXTBSY).
        for _ in 0..200 {
            if Command::new(&path).arg("warm").status().is_ok() {
                return Ok(path);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(format!("cannot execute {}", path.display()).into())
    }

    fn emit(json: &str, code: i32) -> String {
        format!("echo '{json}'\nexit {code}")
    }

    fn verify_pass() -> String {
        emit(r#"{"verdict":"pass","blocked":false,"complete":true}"#, 0)
    }

    fn eval_json(verdict: &str, suite: &str, read_only: bool, pre: &str, post: &str) -> String {
        let pin = "11".repeat(32);
        format!(
            r#"{{"suite_id":"{suite}","verdict":"{verdict}","read_only_verified":{read_only},"suite_binding_verified":true,"holdout_program_sha256":"{pin}","suite_binding_sha256":"{pin}","pre_tree_sha384":"{}","post_tree_sha384":"{}"}}"#,
            tree_hex(pre),
            tree_hex(post)
        )
    }

    fn eval_pass() -> String {
        emit(&eval_json("Pass", SUITE, true, "aa", "aa"), 0)
    }

    /// Fake `srx-oracle`: `hash` reports tree `aa`, `eval` runs `eval` and leaves a marker.
    fn oracle_body(dir: &Path, eval: &str) -> String {
        format!(
            "if [ \"$1\" = hash ]; then echo '{{\"tree_sha384\":\"{}\"}}'; exit 0; fi\n\
             : > '{}'\n{eval}",
            tree_hex("aa"),
            dir.join("eval-ran").display()
        )
    }

    fn run(
        dir: &Path,
        verify: Option<&str>,
        oracle: Option<&str>,
    ) -> Result<ShipReceipts, Box<dyn std::error::Error>> {
        let tools = ShipTools {
            verify: verify
                .map(|body| write_tool(dir, "srx-verify", body))
                .transpose()?,
            oracle: oracle
                .map(|body| write_tool(dir, "srx-oracle", body))
                .transpose()?,
            margin: Duration::from_secs(2),
        };
        let request = ShipRequest {
            repo: dir,
            db: &dir.join("oracle.db"),
            suite: SUITE,
            task: "task-1",
            cmd: "true",
            args: &[],
            probe_timeout_ms: 1,
        };
        Ok(tools.collect(&request))
    }

    fn sealed(receipts: &ShipReceipts) -> Disposition {
        seal(
            Disposition::ShipEligible,
            receipts.tree,
            receipts.verify.receipt,
            receipts.oracle.receipt,
        )
    }

    #[test]
    fn two_passing_tools_give_two_receipts_for_the_tree() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = scratch("pass")?;
        let receipts = run(
            &dir,
            Some(&verify_pass()),
            Some(&oracle_body(&dir, &eval_pass())),
        )?;
        let tree = Sha384Digest([0xaa; 48]);
        assert_eq!(receipts.tree, tree);
        assert_eq!(receipts.verify.receipt, Receipt::Pass(tree));
        assert_eq!(receipts.oracle.receipt, Receipt::Pass(tree));
        assert_eq!(sealed(&receipts), Disposition::ShipEligible);
        assert!(!receipts.verify.output.is_empty());
        assert!(!receipts.oracle.output.is_empty());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn an_absent_tool_is_missing_and_holds() -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch("absent")?;
        let oracle = oracle_body(&dir, &eval_pass());
        for receipts in [
            run(&dir, None, Some(&oracle))?,
            run(&dir, Some(&verify_pass()), None)?,
        ] {
            assert_eq!(receipts.oracle.receipt, Receipt::Missing);
            assert_eq!(sealed(&receipts), Disposition::Hold);
        }
        assert!(
            !dir.join("eval-ran").exists(),
            "no probe without a verify pass"
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_broken_verify_run_never_passes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch("verify")?;
        let oracle = oracle_body(&dir, &eval_pass());
        for (body, expected) in [
            ("kill -9 $$".to_owned(), Receipt::Missing),
            ("sleep 60".to_owned(), Receipt::Missing),
            (emit("not json", 0), Receipt::Missing),
            ("exit 0".to_owned(), Receipt::Missing),
            (
                emit(
                    r#"{"verdict":"block","blocked":true,"verdict":"pass","blocked":false,"complete":true}"#,
                    0,
                ),
                Receipt::Missing,
            ),
            (
                emit(r#"{"verdict":"pass","complete":true}"#, 0),
                Receipt::Missing,
            ),
            // A pass that does not cover the whole tree is no receipt.
            (
                emit(r#"{"verdict":"pass","blocked":false}"#, 0),
                Receipt::Missing,
            ),
            (
                emit(r#"{"verdict":"pass","blocked":false,"complete":false}"#, 0),
                Receipt::Missing,
            ),
            (
                emit(r#"{"verdict":"pass","blocked":true,"complete":true}"#, 0),
                Receipt::Missing,
            ),
            (
                emit(r#"{"verdict":"pass","blocked":false,"complete":true}"#, 1),
                Receipt::Missing,
            ),
            (
                emit(r#"{"verdict":"block","blocked":true}"#, 1),
                Receipt::Fail,
            ),
        ] {
            let started = Instant::now();
            let receipts = run(&dir, Some(&body), Some(&oracle))?;
            assert_eq!(receipts.verify.receipt, expected, "{body}");
            assert_eq!(receipts.oracle.receipt, Receipt::Missing, "{body}");
            assert!(started.elapsed() < Duration::from_secs(20), "{body}");
        }
        assert!(
            !dir.join("eval-ran").exists(),
            "no probe without a verify pass"
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_broken_oracle_run_never_passes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch("oracle")?;
        let verify = verify_pass();
        for (eval, expected) in [
            ("kill -9 $$".to_owned(), Receipt::Missing),
            ("sleep 60".to_owned(), Receipt::Missing),
            (emit("not json", 0), Receipt::Missing),
            ("exit 0".to_owned(), Receipt::Missing),
            (
                emit(&eval_json("Pass", SUITE, true, "aa", "aa"), 1),
                Receipt::Missing,
            ),
            (
                emit(&eval_json("Pass", "other", true, "aa", "aa"), 0),
                Receipt::Missing,
            ),
            (
                emit(&eval_json("Unknown", SUITE, true, "aa", "aa"), 1),
                Receipt::Missing,
            ),
            (
                emit(&eval_json("Fail", SUITE, true, "aa", "aa"), 1),
                Receipt::Fail,
            ),
            (
                emit(&eval_json("Pass", SUITE, false, "aa", "aa"), 0),
                Receipt::Fail,
            ),
            (
                emit(&eval_json("Pass", SUITE, true, "aa", "bb"), 0),
                Receipt::Fail,
            ),
            (
                emit(
                    &format!(
                        r#"{{"suite_id":"{SUITE}","verdict":"Pass","read_only_verified":true,"suite_binding_verified":false,"holdout_program_sha256":"{}","suite_binding_sha256":"{}","pre_tree_sha384":"{}","post_tree_sha384":"{}"}}"#,
                        "11".repeat(32),
                        "11".repeat(32),
                        tree_hex("aa"),
                        tree_hex("aa")
                    ),
                    0,
                ),
                Receipt::Fail,
            ),
            (
                emit(
                    &format!(
                        r#"{{"suite_id":"{SUITE}","verdict":"Pass","read_only_verified":true,"pre_tree_sha384":"{}","post_tree_sha384":"{}"}}"#,
                        tree_hex("aa"),
                        tree_hex("aa")
                    ),
                    0,
                ),
                Receipt::Missing,
            ),
            (
                emit(
                    &format!(
                        r#"{{"suite_id":"{SUITE}","verdict":"Fail","read_only_verified":false,"suite_binding_verified":false,"binding_mismatch":true}}"#
                    ),
                    1,
                ),
                Receipt::Fail,
            ),
        ] {
            let started = Instant::now();
            let receipts = run(&dir, Some(&verify), Some(&oracle_body(&dir, &eval)))?;
            assert_eq!(receipts.oracle.receipt, expected, "{eval}");
            assert_ne!(sealed(&receipts), Disposition::ShipEligible, "{eval}");
            assert!(started.elapsed() < Duration::from_secs(20), "{eval}");
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_holdout_program_in_the_candidate_tree_is_refused() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = scratch("in-tree")?;
        let inside = write_tool(&dir, "check.sh", "exit 0")?;
        let inside = inside.display().to_string();
        let oracle = oracle_body(&dir, &eval_pass());
        for cmd in [
            "./check.sh",
            "sub/check.sh",
            inside.as_str(),
            "/no/such/holdout",
        ] {
            let tools = ShipTools {
                verify: Some(write_tool(&dir, "srx-verify", &verify_pass())?),
                oracle: Some(write_tool(&dir, "srx-oracle", &oracle)?),
                margin: Duration::from_secs(2),
            };
            let receipts = tools.collect(&ShipRequest {
                repo: &dir,
                db: &dir.join("oracle.db"),
                suite: SUITE,
                task: "task-1",
                cmd,
                args: &[],
                probe_timeout_ms: 1,
            });
            assert_eq!(receipts.oracle.receipt, Receipt::Missing, "{cmd}");
        }
        assert!(
            !dir.join("eval-ran").exists(),
            "no probe for a refused holdout"
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_pass_for_another_tree_blocks() -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch("other-tree")?;
        let eval = emit(&eval_json("Pass", SUITE, true, "bb", "bb"), 0);
        let receipts = run(&dir, Some(&verify_pass()), Some(&oracle_body(&dir, &eval)))?;
        assert_eq!(sealed(&receipts), Disposition::Block);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_tree_change_during_either_run_blocks() -> Result<(), Box<dyn std::error::Error>> {
        // The custody digest changes at the second hash (after verify), then at the
        // third hash (after the holdout).
        for stable_hashes in [1, 2] {
            let dir = scratch("mutated")?;
            let count = dir.join("hashes");
            let oracle = format!(
                "if [ \"$1\" = hash ]; then echo x >> '{count}'\n\
                 if [ $(wc -l < '{count}') -le {stable_hashes} ]; then echo '{{\"tree_sha384\":\"{aa}\"}}'\n\
                 else echo '{{\"tree_sha384\":\"{bb}\"}}'; fi; exit 0; fi\n{eval}",
                count = count.display(),
                aa = tree_hex("aa"),
                bb = tree_hex("bb"),
                eval = eval_pass(),
            );
            let receipts = run(&dir, Some(&verify_pass()), Some(&oracle))?;
            assert_eq!(sealed(&receipts), Disposition::Block, "{stable_hashes}");
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }
}
