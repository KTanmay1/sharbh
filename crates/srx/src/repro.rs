//! `srx reproduce` and `srx twin` CLI subcommands (`RFC-C1`, `design/repro.md`).
//!
//! Displays Developer Vocabulary by default (`incident replay`, `privacy scrub`,
//! `replay mismatch`, `scrub error`, `historical regression check`, `assumption changed`).
//! Engine identifiers appear only under `--verbose` or `--json`.

use clap::Subcommand;
use srx_proto::{
    EXT_CAP_TWIN_V1, EgressTier, MAX_REPRO_SLICE_BYTES, MAX_TWIN_SKELETON_BYTES,
    ReproBundleIngestReq, ReproInspectResp, ReproOutcome, ReproRunOfflineReq, ReproShadowReplayReq,
    ReproShadowReplayResp, ScrubMode, SocketPlane, TwinBackendKind, TwinReplayStepReq,
    TwinReplayStepResp, TwinSnapshotDiffReq, TwinSnapshotDiffResp, TwinSpawnReq, TwinSpawnResp,
    TwinTeardownReq, TwinTeardownResp, is_invisible_or_control, rpc_kind,
};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_TWIN_INPUT_BYTES: usize = 1024 * 1024;
const MAX_TWIN_JSON_DEPTH: usize = 32;
const FORBIDDEN_DUMP_KEYS: &[&str] = &["heapdump", "coredump", "rawdump", "dbdump", "envdump"];
const SENSITIVE_HEADER_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "private-token",
    "api-key",
];

fn sanitize_terminal_field(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() || is_invisible_or_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn read_regular_bytes_capped(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    srx_sys::read_regular_file_capped(path, max_bytes as u64, label).map_err(|e| {
        format!(
            "read {label} '{}': {e}",
            sanitize_terminal_field(&path.to_string_lossy(), 256)
        )
    })
}

fn read_regular_text_capped(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    let bytes = read_regular_bytes_capped(path, max_bytes, label)?;
    String::from_utf8(bytes).map_err(|e| format!("{label} is not valid UTF-8: {e}"))
}

fn write_twin_skeleton_atomic(dest: &Path, contents: &str) -> Result<(), String> {
    let dest_str = dest.to_string_lossy();
    if dest.as_os_str().is_empty() || dest_str.chars().any(is_invisible_or_control) {
        return Err(
            "destination path is empty or contains forbidden control/invisible chars".to_owned(),
        );
    }
    if let Ok(meta) = fs::symlink_metadata(dest)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("destination exists and is a symlink or non-regular file".to_owned());
    }
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "stat destination parent '{}': {e}",
            sanitize_terminal_field(&parent.to_string_lossy(), 256)
        )
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err("destination parent is a symlink or not a directory".to_owned());
    }
    let file_name = dest
        .file_name()
        .ok_or_else(|| "destination path is missing a file name".to_owned())?;
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        Uuid::now_v7()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(srx_sys::UNIX_O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path).map_err(|e| {
        format!(
            "create temp file '{}': {e}",
            sanitize_terminal_field(&tmp_path.to_string_lossy(), 256)
        )
    })?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(contents.as_bytes())
            .map_err(|e| format!("write temp skeleton: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp skeleton: {e}"))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename skeleton into destination: {e}"));
    }
    Ok(())
}

fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), String> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(format!(
                        "OTLP JSON exceeds max nesting depth of {max_depth}"
                    ));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn sanitize_and_check_twin_json(
    val: &mut serde_json::Value,
    redactions: &mut u32,
) -> Result<(), String> {
    match val {
        serde_json::Value::String(s) => {
            if s.chars().any(is_invisible_or_control) {
                return Err(
                    "OTLP JSON string contains forbidden control or invisible chars".to_owned(),
                );
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                sanitize_and_check_twin_json(item, redactions)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k.chars().any(is_invisible_or_control) {
                    return Err(
                        "OTLP JSON key contains forbidden control or invisible chars".to_owned(),
                    );
                }
                let normalized: String = k
                    .chars()
                    .filter(|&c| c != '_' && c != '-')
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if FORBIDDEN_DUMP_KEYS.contains(&normalized.as_str()) {
                    return Err(format!(
                        "OTLP JSON contains forbidden raw dump key '{}'",
                        sanitize_terminal_field(k, 64)
                    ));
                }
                let lower_k = k.to_ascii_lowercase();
                if SENSITIVE_HEADER_KEYS.contains(&lower_k.as_str()) {
                    *v = serde_json::Value::String("[REDACTED]".to_owned());
                    *redactions = redactions.saturating_add(1);
                    continue;
                }
                sanitize_and_check_twin_json(v, redactions)?;
            }
            Ok(())
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Ok(())
        }
    }
}

#[cfg(unix)]
use crate::client::{rpc_call_structured, rpc_call_structured_with_ext_caps};
#[cfg(unix)]
use crate::{default_state_dir, print_or_json};

/// Subcommands under `srx reproduce`.
#[derive(Debug, Clone, Subcommand)]
pub enum ReproduceAction {
    /// Slice and privacy-scrub a causal JSON/NDJSON trace for one `trace_id`.
    Slice {
        #[arg(long)]
        trace_id: String,
        #[arg(long, default_value = "sharbh")]
        repo: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 0)]
        turn_seq: u64,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run deterministic offline replay for one incident reproducer.
    Run {
        repro_id: String,
        #[arg(long, default_value_t = 3)]
        repeat: u8,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect one incident reproducer or list recent reproducers.
    Inspect {
        repro_id: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run historical regression check across a stratified shadow corpus.
    Shadow {
        #[arg(long)]
        review: String,
        #[arg(long, default_value = "sharbh")]
        repo: String,
        #[arg(long)]
        base: String,
        #[arg(long)]
        head: String,
        #[arg(long = "tape")]
        tapes: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx twin`.
#[derive(Debug, Clone, Subcommand)]
pub enum TwinAction {
    /// Show the first replay mismatch point (*"Why Did It Not Fail?"*).
    DiffDivergence {
        repro_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Scrub an exported `OTLP` JSON error batch into a `<= 4 KiB` live incident twin skeleton.
    Ingest {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Spawn a sealed `AirgapLocal` live incident twin (`CMD_MN_TWIN_SPAWN`).
    Spawn {
        #[arg(long)]
        repro: String,
        #[arg(long)]
        skeleton: PathBuf,
        #[arg(long, default_value = "auto")]
        backend: String,
        #[arg(long, default_value_t = 512)]
        memory_mib: u32,
        #[arg(long, default_value = "sharbh")]
        repo: String,
        #[arg(long)]
        base: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run one bounded replay step inside a live incident twin (`CMD_MN_TWIN_REPLAY_STEP`).
    Step {
        twin_id: String,
        #[arg(long, default_value_t = 1)]
        step_seq: u64,
        #[arg(long)]
        command: String,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long, default_value_t = 10_000)]
        timeout_ms: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Diff base and candidate live incident twin snapshots (`CMD_MN_TWIN_SNAPSHOT_DIFF`).
    Diff {
        #[arg(long)]
        base_twin: String,
        #[arg(long)]
        candidate_twin: String,
        #[arg(long)]
        skeleton_blake3: String,
        #[arg(long)]
        repro: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Stop and tear down a live incident twin (`CMD_MN_TWIN_TEARDOWN`).
    Stop {
        twin_id: String,
        #[arg(long, default_value = "operator requested stop")]
        reason: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Formats one [`ReproInspectResp`] using Developer Vocabulary (default) or engine terms (`verbose`).
pub fn format_repro_inspect(resp: &ReproInspectResp, verbose: bool) -> String {
    let id = Uuid::from_bytes(resp.repro_id);
    let outcome = if verbose {
        resp.outcome.as_str()
    } else {
        resp.outcome.dev_label()
    };
    let scrub = if verbose {
        resp.scrub_mode.as_str()
    } else {
        resp.scrub_mode.dev_label()
    };
    let decayed = if resp.proof_decayed {
        if verbose {
            "proof_decayed=true"
        } else {
            "assumption changed"
        }
    } else {
        "assumptions intact"
    };
    let mut lines = vec![
        format!("incident replay: {id}"),
        format!("trace: {}", sanitize_terminal_field(&resp.trace_id, 128)),
        format!("repo: {}", sanitize_terminal_field(&resp.repo_id, 128)),
        format!("status: {outcome}"),
        format!("scrub: {scrub}"),
        format!("fidelity: {decayed}"),
    ];
    if let Some(div) = &resp.divergence {
        let label = if verbose {
            "divergence"
        } else {
            "replay mismatch"
        };
        lines.push(format!(
            "{label}: turn={} span={} reason={}",
            div.turn_seq,
            sanitize_terminal_field(&div.span_key, 128),
            sanitize_terminal_field(&div.reason, 256)
        ));
    }
    lines.join("\n")
}

/// Formats a [`ReproShadowReplayResp`] using Developer Vocabulary or engine terms.
pub fn format_shadow_replay(resp: &ReproShadowReplayResp, verbose: bool) -> String {
    let heading = if verbose {
        "counterfactual_diff_digest"
    } else {
        "historical regression check"
    };
    let mut hex = String::with_capacity(64);
    for b in &resp.counterfactual_diff_digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!(
        "{heading}: {hex}\nidentical: {}\ndiverged: {}\nscrub errors: {}",
        resp.identical_count, resp.diverged_count, resp.infra_error_count
    )
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let clean = raw.trim();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid {label} hex: {e}"))?;
    }
    Ok(out)
}

/// Executes `srx reproduce`.
pub fn cmd_reproduce(
    action: ReproduceAction,
    global_json: bool,
    verbose: bool,
) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (action, global_json, verbose);
        return Err("srx reproduce requires Unix domain sockets".to_owned());
    }
    #[cfg(unix)]
    match action {
        ReproduceAction::Slice {
            trace_id,
            repo,
            input,
            turn_seq,
            state_dir,
            json,
        } => {
            let raw_slice_bytes =
                read_regular_bytes_capped(&input, MAX_REPRO_SLICE_BYTES, "repro input")?;
            let req = ReproBundleIngestReq {
                trace_id,
                repo_id: repo,
                session_id: *Uuid::now_v7().as_bytes(),
                turn_seq,
                raw_slice_bytes,
                scrub_mode: ScrubMode::PseudonymizedEphemeral,
                declassification_receipt_b64: None,
                canary_tokens: Vec::new(),
            };
            req.validate()?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: ReproInspectResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_REPRO_BUNDLE_INGEST,
                &req,
            )
            .map_err(|e| e.to_string())?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                global_json || json,
                &format_repro_inspect(&resp, verbose),
            )
        }
        ReproduceAction::Run {
            repro_id,
            repeat,
            state_dir,
            json,
        } => {
            let id = crate::review::parse_hex_or_uuid_16(&repro_id, "repro_id")?;
            let req = ReproRunOfflineReq {
                repro_id: id,
                repeat_count: repeat,
            };
            req.validate()?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: ReproInspectResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_REPRO_RUN_OFFLINE,
                &req,
            )
            .map_err(|e| e.to_string())?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                global_json || json,
                &format_repro_inspect(&resp, verbose),
            )?;
            if matches!(
                resp.outcome,
                ReproOutcome::TwinInfraDiverged | ReproOutcome::NonDeterministicFlaky
            ) {
                return Err(format!(
                    "incident replay ended with {}",
                    resp.outcome.dev_label()
                ));
            }
            Ok(())
        }
        ReproduceAction::Inspect {
            repro_id,
            repo,
            limit,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            if let Some(id_str) = repro_id {
                let id = crate::review::parse_hex_or_uuid_16(&id_str, "repro_id")?;
                let payload = serde_json::json!({ "repro_id": id });
                let resp: ReproInspectResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_REPRO_INSPECT,
                    &payload,
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                print_or_json(
                    &val,
                    global_json || json,
                    &format_repro_inspect(&resp, verbose),
                )
            } else {
                let payload = serde_json::json!({ "repo_id": repo, "limit": limit });
                let resp: serde_json::Value = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_REPRO_INSPECT,
                    &payload,
                )
                .map_err(|e| e.to_string())?;
                let pretty = serde_json::to_string_pretty(&resp).unwrap_or_default();
                print_or_json(&resp, global_json || json, &pretty)
            }
        }
        ReproduceAction::Shadow {
            review,
            repo,
            base,
            head,
            tapes,
            state_dir,
            json,
        } => {
            let review_id = crate::review::parse_hex_or_uuid_16(&review, "review_id")?;
            let base_oid = parse_hex_32(&base, "base_oid")?;
            let head_oid = parse_hex_32(&head, "head_oid")?;
            let mut corpus_tape_digests = Vec::with_capacity(tapes.len());
            for t in &tapes {
                corpus_tape_digests.push(parse_hex_32(t, "tape_digest")?);
            }
            let req = ReproShadowReplayReq {
                review_id,
                repo_id: repo,
                base_oid,
                head_oid,
                corpus_tape_digests,
                intentional_delta_mask: None,
            };
            req.validate()?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: ReproShadowReplayResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                rpc_kind::CMD_REPRO_SHADOW_REPLAY,
                &req,
            )
            .map_err(|e| e.to_string())?;
            let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            print_or_json(
                &val,
                global_json || json,
                &format_shadow_replay(&resp, verbose),
            )
        }
    }
}

fn parse_twin_backend(raw: &str) -> Result<TwinBackendKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(TwinBackendKind::Auto),
        "mandrh" => Ok(TwinBackendKind::Mandrh),
        "tier1" | "tier1microvm" | "microvm" => Ok(TwinBackendKind::Tier1MicroVm),
        other => Err(format!(
            "unsupported twin backend '{}' (expected auto, mandrh, or tier1)",
            sanitize_terminal_field(other, 64)
        )),
    }
}

/// Scrubs raw `OTLP` JSON text into a `<= 4 KiB` twin skeleton using `L0` policy scrubbers.
pub fn scrub_twin_skeleton_json(raw: &str) -> Result<(String, [u8; 32], usize), String> {
    if raw.len() > MAX_TWIN_INPUT_BYTES {
        return Err(format!(
            "OTLP input ({} bytes) exceeds maximum of {MAX_TWIN_INPUT_BYTES} bytes",
            raw.len()
        ));
    }
    precheck_json_depth(raw.as_bytes(), MAX_TWIN_JSON_DEPTH)?;
    let mut val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid OTLP JSON: {e}"))?;
    let mut redactions = 0u32;
    sanitize_and_check_twin_json(&mut val, &mut redactions)?;
    let scrubbed = srx_policy::redact_json_with(&val, &mut |s| {
        let (clean, hits) = srx_policy::scrub_text_value(s);
        redactions = redactions.saturating_add(hits as u32);
        (clean, hits as u32)
    })
    .0;
    let out = serde_json::to_string(&scrubbed).map_err(|e| format!("encode skeleton: {e}"))?;
    if out.len() > MAX_TWIN_SKELETON_BYTES {
        return Err(format!(
            "scrubbed live incident twin skeleton ({} bytes) exceeds {MAX_TWIN_SKELETON_BYTES} bytes",
            out.len()
        ));
    }
    if out.chars().any(is_invisible_or_control) {
        return Err("scrubbed skeleton contains forbidden control or invisible chars".to_owned());
    }
    let matcher = srx_policy::LinearSecretMatcher::new();
    if !matcher.find_matches(out.as_bytes()).is_empty() {
        return Err("scrubbed skeleton still contains secret material".to_owned());
    }
    let digest = *blake3::hash(out.as_bytes()).as_bytes();
    Ok((out, digest, redactions as usize))
}

fn hex_32_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Formats a twin snapshot diff summary in Developer Vocabulary or engine terms.
pub fn format_twin_diff(resp: &TwinSnapshotDiffResp, verbose: bool) -> String {
    let status = if verbose {
        resp.verdict.as_str()
    } else {
        resp.verdict.dev_label()
    };
    let safe_keys: Vec<String> = resp
        .changed_keys
        .iter()
        .map(|k| sanitize_terminal_field(k, 128))
        .collect();
    format!(
        "live incident twin diff: {status}\ndigest: {}\nproof decayed: {}\nchanged keys: {}",
        hex_32_lower(&resp.counterfactual_diff_digest),
        if resp.proof_decayed {
            "assumption changed"
        } else {
            "intact"
        },
        safe_keys.join(", ")
    )
}

/// Executes `srx twin`.
pub fn cmd_twin(action: TwinAction, global_json: bool, verbose: bool) -> Result<(), String> {
    match action {
        TwinAction::DiffDivergence {
            repro_id,
            state_dir,
            json,
        } => cmd_reproduce(
            ReproduceAction::Inspect {
                repro_id: Some(repro_id),
                repo: None,
                limit: 1,
                state_dir,
                json,
            },
            global_json,
            verbose,
        ),
        TwinAction::Ingest { input, out, json } => {
            let raw = read_regular_text_capped(&input, MAX_TWIN_INPUT_BYTES, "OTLP input")?;
            let (skeleton, digest, redactions) = scrub_twin_skeleton_json(&raw)?;
            if let Some(dest) = &out {
                write_twin_skeleton_atomic(dest, &skeleton)?;
            }
            let digest_hex = hex_32_lower(&digest);
            let val = serde_json::json!({
                "label": "live incident twin",
                "skeleton_blake3": digest_hex,
                "bytes": skeleton.len(),
                "redactions": redactions,
                "output": out.as_ref().map(|p| p.display().to_string()),
            });
            let human = format!(
                "live incident twin skeleton scrubbed\nblake3: {digest_hex}\nbytes: {}\nredactions: {redactions}",
                skeleton.len()
            );
            print_or_json(&val, global_json || json, &human)
        }
        TwinAction::Spawn {
            repro,
            skeleton,
            backend,
            memory_mib,
            repo,
            base,
            state_dir,
            json,
        } => {
            #[cfg(not(unix))]
            {
                let _ = (
                    repro, skeleton, backend, memory_mib, repo, base, state_dir, json,
                );
                return Err("srx twin spawn requires Unix domain sockets".to_owned());
            }
            #[cfg(unix)]
            {
                let raw = read_regular_text_capped(&skeleton, MAX_TWIN_INPUT_BYTES, "skeleton")?;
                let (clean_skel, digest, _) = scrub_twin_skeleton_json(&raw)?;
                let req = TwinSpawnReq {
                    repro_id: crate::review::parse_hex_or_uuid_16(&repro, "repro_id")?,
                    skeleton_blake3: digest,
                    skeleton_json: Some(clean_skel),
                    backend: parse_twin_backend(&backend)?,
                    memory_mib,
                    egress_tier: EgressTier::AirgapLocal,
                    repo_id: repo,
                    base_oid: base,
                };
                req.validate().map_err(|e| e.to_string())?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let (resp, _caps): (TwinSpawnResp, Vec<String>) =
                    rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_MN_TWIN_SPAWN,
                        &req,
                        &[EXT_CAP_TWIN_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "live incident twin spawned: {}\nbackend: {}\nmemory: {} MiB\nprng reseeded: {}",
                    Uuid::from_bytes(resp.twin_id),
                    resp.backend_used.as_str(),
                    resp.memory_mib,
                    resp.prng_reseeded
                );
                print_or_json(&val, global_json || json, &human)
            }
        }
        TwinAction::Step {
            twin_id,
            step_seq,
            command,
            args,
            timeout_ms,
            state_dir,
            json,
        } => {
            #[cfg(not(unix))]
            {
                let _ = (
                    twin_id, step_seq, command, args, timeout_ms, state_dir, json,
                );
                return Err("srx twin step requires Unix domain sockets".to_owned());
            }
            #[cfg(unix)]
            {
                let req = TwinReplayStepReq {
                    twin_id: crate::review::parse_hex_or_uuid_16(&twin_id, "twin_id")?,
                    step_seq,
                    command,
                    args,
                    timeout_ms,
                };
                req.validate().map_err(|e| e.to_string())?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let (resp, _caps): (TwinReplayStepResp, Vec<String>) =
                    rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_MN_TWIN_REPLAY_STEP,
                        &req,
                        &[EXT_CAP_TWIN_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "live incident twin step {}: exit={} infra_diverged={} detail={}",
                    resp.step_seq,
                    resp.exit_code,
                    resp.infra_diverged,
                    sanitize_terminal_field(&resp.detail, 256)
                );
                print_or_json(&val, global_json || json, &human)
            }
        }
        TwinAction::Diff {
            base_twin,
            candidate_twin,
            skeleton_blake3,
            repro,
            state_dir,
            json,
        } => {
            #[cfg(not(unix))]
            {
                let _ = (
                    base_twin,
                    candidate_twin,
                    skeleton_blake3,
                    repro,
                    state_dir,
                    json,
                );
                return Err("srx twin diff requires Unix domain sockets".to_owned());
            }
            #[cfg(unix)]
            {
                let req = TwinSnapshotDiffReq {
                    base_twin_id: crate::review::parse_hex_or_uuid_16(&base_twin, "base_twin")?,
                    candidate_twin_id: crate::review::parse_hex_or_uuid_16(
                        &candidate_twin,
                        "candidate_twin",
                    )?,
                    repro_id: repro
                        .as_deref()
                        .map(|r| crate::review::parse_hex_or_uuid_16(r, "repro_id"))
                        .transpose()?,
                    skeleton_blake3: parse_hex_32(&skeleton_blake3, "skeleton_blake3")?,
                };
                req.validate().map_err(|e| e.to_string())?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let (resp, _caps): (TwinSnapshotDiffResp, Vec<String>) =
                    rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_MN_TWIN_SNAPSHOT_DIFF,
                        &req,
                        &[EXT_CAP_TWIN_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                print_or_json(&val, global_json || json, &format_twin_diff(&resp, verbose))
            }
        }
        TwinAction::Stop {
            twin_id,
            reason,
            force,
            state_dir,
            json,
        } => {
            #[cfg(not(unix))]
            {
                let _ = (twin_id, reason, force, state_dir, json);
                return Err("srx twin stop requires Unix domain sockets".to_owned());
            }
            #[cfg(unix)]
            {
                let req = TwinTeardownReq {
                    twin_id: crate::review::parse_hex_or_uuid_16(&twin_id, "twin_id")?,
                    reason,
                    force_sigkill: force,
                };
                req.validate().map_err(|e| e.to_string())?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let (resp, _caps): (TwinTeardownResp, Vec<String>) =
                    rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_MN_TWIN_TEARDOWN,
                        &req,
                        &[EXT_CAP_TWIN_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let status = if verbose {
                    resp.terminated_state.as_str()
                } else {
                    resp.terminated_state.dev_label()
                };
                let human = format!(
                    "live incident twin stopped: {status} (released_lease={}, unpinned_cas={})",
                    resp.released_lease, resp.unpinned_cas
                );
                print_or_json(&val, global_json || json, &human)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::{DivergencePoint, FidelityBadge};

    #[test]
    fn two_vocabulary_formatting_switches_cleanly() {
        let resp = ReproInspectResp {
            repro_id: [1u8; 16],
            trace_id: "trace-9".to_owned(),
            repo_id: "sharbh".to_owned(),
            linked_turn_id: [2u8; 16],
            tape_cas_blake3: [3u8; 32],
            outcome: ReproOutcome::TapeDiverged,
            scrub_mode: ScrubMode::PseudonymizedEphemeral,
            fidelity: FidelityBadge {
                captured_boundaries: vec!["http".to_owned()],
                stubbed_boundaries: vec!["tz:UTC".to_owned()],
                dropped_fields: 2,
                airgap_only: true,
            },
            divergence: Some(DivergencePoint {
                turn_seq: 0,
                span_key: "http.post".to_owned(),
                reason: "body mismatch".to_owned(),
            }),
            proof_decayed: true,
            created_ns: 100,
        };
        let dev = format_repro_inspect(&resp, false);
        assert!(dev.contains("incident replay"));
        assert!(dev.contains("replay mismatch"));
        assert!(dev.contains("privacy scrub"));
        assert!(dev.contains("assumption changed"));

        let eng = format_repro_inspect(&resp, true);
        assert!(eng.contains("TapeDiverged"));
        assert!(eng.contains("PseudonymizedEphemeral"));
        assert!(eng.contains("proof_decayed=true"));
    }

    #[test]
    fn twin_skeleton_scrub_and_diff_vocabulary() -> Result<(), Box<dyn std::error::Error>> {
        let (clean, digest, hits) =
            scrub_twin_skeleton_json(r#"{"msg":"sk-1234567890abcdefghijklmnop"}"#)?;
        assert!(hits >= 1);
        assert!(!clean.contains("sk-1234567890abcdefghijklmnop"));
        assert_ne!(digest, [0u8; 32]);

        let huge = format!(
            r#"{{"pad":"{}"}}"#,
            "x".repeat(MAX_TWIN_SKELETON_BYTES + 32)
        );
        assert!(scrub_twin_skeleton_json(&huge).is_err());

        let diff = TwinSnapshotDiffResp {
            verdict: srx_proto::TwinDiffVerdict::TwinInfraDiverged,
            counterfactual_diff_digest: [7u8; 32],
            base_digest: [1u8; 32],
            candidate_digest: [2u8; 32],
            proof_decayed: true,
            changed_keys: vec!["vm.gen".to_owned()],
            detail: "infra".to_owned(),
        };
        let dev = format_twin_diff(&diff, false);
        assert!(dev.contains("live incident twin diff: infra diverged"));
        assert!(dev.contains("assumption changed"));
        assert!(format_twin_diff(&diff, true).contains("TwinInfraDiverged"));
        Ok(())
    }

    #[test]
    fn twin_skeleton_scrub_blocks_depth_dump_keys_ctrl_and_redacts_headers()
    -> Result<(), Box<dyn std::error::Error>> {
        let too_big = format!(r#"{{"p":"{}"}}"#, "a".repeat(MAX_TWIN_INPUT_BYTES + 16));
        assert!(scrub_twin_skeleton_json(&too_big).is_err());

        let deep = format!(
            "{}1{}",
            "[".repeat(MAX_TWIN_JSON_DEPTH + 1),
            "]".repeat(MAX_TWIN_JSON_DEPTH + 1)
        );
        assert!(scrub_twin_skeleton_json(&deep).is_err());

        for bad in [
            r#"{"heap_dump":"abc"}"#,
            r#"{"core-dump":"abc"}"#,
            r#"{"envdump":"abc"}"#,
            r#"{"msg":"bad\u001b[31m"}"#,
            r#"{"msg":"bad\u202e"}"#,
            r#"{"bad\u001bkey":"ok"}"#,
        ] {
            assert!(
                scrub_twin_skeleton_json(bad).is_err(),
                "expected rejected skeleton: {bad}"
            );
        }

        let (clean, _, hits) = scrub_twin_skeleton_json(
            r#"{"authorization":"Bearer abc","cookie":"sid=123","x-api-key":"k99","ok":"yes"}"#,
        )?;
        assert!(hits >= 3);
        assert!(!clean.contains("Bearer abc"));
        assert!(!clean.contains("sid=123"));
        assert!(!clean.contains("k99"));
        assert!(clean.contains("[REDACTED]"));

        let backend_err = match parse_twin_backend("bad\x1b[31m\u{202E}") {
            Err(e) => e,
            Ok(_) => panic!("expected invalid backend"),
        };
        assert!(!backend_err.contains('\x1b'));
        assert!(!backend_err.contains('\u{202E}'));

        let diff = TwinSnapshotDiffResp {
            verdict: srx_proto::TwinDiffVerdict::TwinInfraDiverged,
            counterfactual_diff_digest: [7u8; 32],
            base_digest: [1u8; 32],
            candidate_digest: [2u8; 32],
            proof_decayed: false,
            changed_keys: vec!["k\x1b[31m\u{202E}".to_owned()],
            detail: "ok".to_owned(),
        };
        let rendered = format_twin_diff(&diff, false);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn twin_file_io_rejects_symlinks_and_writes_0600_atomic()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = std::env::temp_dir().join(format!(
            "srx-repro-hard-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        fs::create_dir_all(&dir)?;
        let real = dir.join("real.json");
        let link = dir.join("link.json");
        fs::write(&real, r#"{"ok":true}"#)?;
        symlink(&real, &link)?;

        assert!(read_regular_text_capped(&link, MAX_TWIN_INPUT_BYTES, "test").is_err());
        assert!(write_twin_skeleton_atomic(&link, r#"{"ok":true}"#).is_err());

        let dest = dir.join("out.json");
        write_twin_skeleton_atomic(&dest, r#"{"ok":true}"#)?;
        let mode = fs::symlink_metadata(&dest)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let oversized = dir.join("big.json");
        fs::write(&oversized, "x".repeat(MAX_TWIN_INPUT_BYTES + 1))?;
        assert!(read_regular_text_capped(&oversized, MAX_TWIN_INPUT_BYTES, "test").is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
