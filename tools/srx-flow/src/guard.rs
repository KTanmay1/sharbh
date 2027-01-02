pub use crate::bootstrap::is_bootstrap_protected_path;
use crate::lock::{FlowLock, now_epoch_secs, read_regular_utf8_capped};
use crate::worktree::{
    GH_CMD_TIMEOUT, GIT_CMD_TIMEOUT, MAX_CMD_STDERR_BYTES, MAX_CMD_STDOUT_BYTES, PROBE_CMD_TIMEOUT,
    common_git_dir, git_output, git_output_user_scope, hardened_git_cmd, primary_worktree_path,
    read_meta_field, run_command_bounded,
};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

pub const REQUIRED_SHARBH_EMAIL: &str = "sarvex.jatasra@gmail.com";

pub const REQUIRED_CITIER1_JOBS: &[&str] = &["ubuntu-latest", "supply-chain"];

pub const ALLOWED_SKIPPED_JOBS: &[&str] = &[
    "macos-latest",
    "windows-latest",
    "pqc-archive (ubuntu-latest)",
    "pqc-archive (macos-latest)",
    "track-b-sn (ubuntu-latest)",
    "track-b-sn (macos-latest)",
    "android-native-check",
    "native-live-gateway-e2e",
    "live-daemon-e2e",
    "apple-xcframework-and-ios",
    "tdd-replay",
];

const IDENTITY_OVERRIDE_VARS: &[&str] = &["GIT_CONFIG_PARAMETERS"];

const IDENTITY_OVERRIDE_CONFIG_KEYS: &[&str] = &[
    "user.name",
    "user.email",
    "user.signingkey",
    "author.name",
    "author.email",
    "committer.name",
    "committer.email",
    "commit.gpgsign",
    "core.hookspath",
    "include.path",
];

const SECRET_PREFIXES: &[(&str, &str)] = &[
    ("Bearer ", "Bearer [REDACTED]"),
    ("SRX-PQC-WRAP1:", "SRX-PQC-WRAP1:[REDACTED]"),
    ("SRX-PQC-SK1:", "SRX-PQC-SK1:[REDACTED]"),
    ("github_pat_", "github_pat_[REDACTED]"),
    ("glpat-", "glpat-[REDACTED]"),
    ("sk-proj-", "sk-proj-[REDACTED]"),
    ("sk-ant-", "sk-ant-[REDACTED]"),
    ("sk-live-", "sk-live-[REDACTED]"),
    ("sk_live_", "sk_live_[REDACTED]"),
    ("rk_live_", "rk_live_[REDACTED]"),
    ("ghp_", "ghp_[REDACTED]"),
    ("gho_", "gho_[REDACTED]"),
    ("ghs_", "ghs_[REDACTED]"),
    ("ghu_", "ghu_[REDACTED]"),
    ("ghr_", "ghr_[REDACTED]"),
    ("npm_", "npm_[REDACTED]"),
    ("hf_", "hf_[REDACTED]"),
    ("AIza", "AIza[REDACTED]"),
    ("xoxb-", "xoxb-[REDACTED]"),
    ("xoxp-", "xoxp-[REDACTED]"),
    ("xoxa-", "xoxa-[REDACTED]"),
    ("xoxs-", "xoxs-[REDACTED]"),
    ("xoxe-", "xoxe-[REDACTED]"),
    ("AKIA", "AKIA[REDACTED]"),
    ("ASIA", "ASIA[REDACTED]"),
    ("sk-", "sk-[REDACTED]"),
];

fn find_private_key_header_end(after_begin: &str) -> Option<usize> {
    for marker in ["PRIVATE KEY-----", "PRIVATE KEY BLOCK-----"] {
        if let Some(pos) = after_begin.find(marker) {
            return Some(pos + marker.len());
        }
    }
    None
}

/// Detect high-confidence private key blocks and API token prefixes without email/variable PII false positives.
pub fn scan_credentials(input: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut cursor = input;
    while let Some(begin) = cursor.find("-----BEGIN ") {
        let after_begin = &cursor[begin..];
        if let Some(head_end) = find_private_key_header_end(after_begin) {
            hits.push("Private key block detected".to_owned());
            cursor = &after_begin[head_end..];
            continue;
        }
        cursor = &after_begin["-----BEGIN ".len()..];
    }

    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < input.len() {
        let rest = &input[i..];
        let at_boundary = i == 0
            || !matches!(
                bytes[i - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        if at_boundary {
            for &(prefix, _) in SECRET_PREFIXES {
                if let Some(after) = rest.strip_prefix(prefix) {
                    let body_len = after
                        .char_indices()
                        .take_while(|&(_, c)| {
                            !c.is_whitespace()
                                && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '&')
                        })
                        .map(|(idx, c)| idx + c.len_utf8())
                        .last()
                        .unwrap_or(0);
                    if body_len > 0 {
                        hits.push(format!("Credential prefix '{prefix}' detected"));
                        i += prefix.len() + body_len;
                        break;
                    }
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// Redact common API tokens, private keys, and credentials per K-INV-12.
pub fn redact_secrets(input: &str) -> String {
    let mut pem_scrubbed = String::with_capacity(input.len());
    let mut cursor = input;
    while let Some(begin) = cursor.find("-----BEGIN ") {
        pem_scrubbed.push_str(&cursor[..begin]);
        let after_begin = &cursor[begin..];
        if let Some(head_end) = find_private_key_header_end(after_begin) {
            let body = &after_begin[head_end..];
            if let Some(end_marker) = body.find("-----END ")
                && let Some(end_tail) = body[end_marker..].find("-----")
                && let Some(final_dash) = body[end_marker + end_tail + 5..].find("-----")
            {
                pem_scrubbed.push_str("[REDACTED PRIVATE KEY]");
                cursor = &body[end_marker + end_tail + 5 + final_dash + 5..];
                continue;
            }
            pem_scrubbed.push_str("[REDACTED PRIVATE KEY]");
            cursor = "";
            break;
        }
        pem_scrubbed.push_str("-----BEGIN ");
        cursor = &after_begin["-----BEGIN ".len()..];
    }
    pem_scrubbed.push_str(cursor);
    let input = pem_scrubbed.as_str();

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < input.len() {
        let rest = &input[i..];
        let at_boundary = i == 0
            || !matches!(
                bytes[i - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        let mut matched = false;
        if at_boundary {
            for &(prefix, replacement) in SECRET_PREFIXES {
                if let Some(after) = rest.strip_prefix(prefix) {
                    let body_len = after
                        .char_indices()
                        .take_while(|&(_, c)| {
                            !c.is_whitespace()
                                && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '&')
                        })
                        .map(|(idx, c)| idx + c.len_utf8())
                        .last()
                        .unwrap_or(0);
                    if body_len > 0 {
                        out.push_str(replacement);
                        i += prefix.len() + body_len;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched && let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Escape a UTF-8 string strictly for RFC-8259 JSON string literals.
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoGuardMode {
    Off,
    Warn,
    Deny,
}

impl CargoGuardMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    Warn { message: String },
    Deny { reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookPayload {
    pub target: Option<PathBuf>,
    pub command: Option<String>,
    pub session: Option<String>,
}

fn normalize_lexical_abs(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

const MAX_HOOK_PAYLOAD_DEPTH: usize = 16;

fn is_invisible_or_control(c: char) -> bool {
    c.is_control() || crate::worktree::is_bidi_override(c)
}

fn canonicalize_with_ancestor_fallback(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut cur = path;
    let mut tail = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let parent = cur.parent()?;
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut joined = canon_parent;
            for seg in tail.into_iter().rev() {
                joined.push(seg);
            }
            return Some(joined);
        }
        cur = parent;
    }
    None
}

fn expand_room_a_variants(room_a_dir: &Path) -> Vec<PathBuf> {
    let raw = room_a_dir.to_string_lossy();
    if !room_a_dir.is_absolute()
        || room_a_dir.as_os_str().is_empty()
        || raw.chars().any(is_invisible_or_control)
    {
        return Vec::new();
    }
    let norm = normalize_lexical_abs(room_a_dir);
    if norm == Path::new("/") || norm.as_os_str().is_empty() {
        return Vec::new();
    }
    let mut variants = vec![norm.clone()];
    if let Some(canon) = canonicalize_with_ancestor_fallback(&norm)
        && canon != norm
        && canon != Path::new("/")
    {
        variants.push(canon);
    }
    variants
}

fn resolve_target_for_room_a(repo: &Path, target: &Path) -> Vec<PathBuf> {
    let mut bases = Vec::new();
    if target.is_absolute() {
        bases.push(target.to_path_buf());
    } else {
        let repo_joined = repo.join(target);
        bases.push(repo_joined);
        if let Ok(cwd) = std::env::current_dir() {
            let cwd_joined = cwd.join(target);
            if !bases.contains(&cwd_joined) {
                bases.push(cwd_joined);
            }
        }
    }
    let mut candidates = Vec::new();
    for base in bases {
        let norm = normalize_lexical_abs(&base);
        if !candidates.contains(&norm) {
            candidates.push(norm);
        }
        if let Some(canon) = canonicalize_with_ancestor_fallback(&base)
            && !candidates.contains(&canon)
        {
            candidates.push(canon);
        }
    }
    candidates
}

fn path_has_room_a_prefix(candidate: &Path, variant: &Path) -> bool {
    if candidate.starts_with(variant) {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let mut c_it = candidate.components();
        for v in variant.components() {
            let Some(c) = c_it.next() else {
                return false;
            };
            let vs = v.as_os_str().to_string_lossy();
            let cs = c.as_os_str().to_string_lossy();
            if !vs.eq_ignore_ascii_case(&cs) {
                return false;
            }
        }
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

fn has_managed_marker(start: &Path) -> bool {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".srx").join("flow.yaml").is_file() || dir.join(".srx-worktree.meta").is_file()
        {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn is_managed_cargo_repo(repo: &Path, target_path: Option<&Path>) -> bool {
    if has_managed_marker(repo) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(repo)
        && has_managed_marker(&canon)
    {
        return true;
    }
    if let Some(target) = target_path {
        if has_managed_marker(target) {
            return true;
        }
        if let Ok(canon) = std::fs::canonicalize(target)
            && has_managed_marker(&canon)
        {
            return true;
        }
    }
    false
}

fn split_shell_segments(input: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if in_double {
            cur.push(ch);
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            ';' | '\n' => {
                let trimmed = cur.trim();
                if !trimmed.is_empty() {
                    segments.push(trimmed.to_owned());
                }
                cur.clear();
            }
            '&' => {
                if chars.peek() == Some(&'&') {
                    chars.next();
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        segments.push(trimmed.to_owned());
                    }
                    cur.clear();
                } else {
                    cur.push(ch);
                }
            }
            '|' => {
                if chars.peek() == Some(&'|') {
                    chars.next();
                }
                let trimmed = cur.trim();
                if !trimmed.is_empty() {
                    segments.push(trimmed.to_owned());
                }
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        segments.push(trimmed.to_owned());
    }
    segments
}

fn tokenize_shell_segment(seg: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in seg.chars() {
        if escaped {
            cur.push(ch);
            in_token = true;
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            in_token = true;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            in_token = true;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            in_token = true;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            other => {
                cur.push(other);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn is_env_assignment(token: &str) -> Option<(&str, &str)> {
    let (name, val) = token.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((name, val))
}

fn is_cargo_binary(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    lower == "cargo"
        || lower == "cargo.exe"
        || lower.ends_with("/cargo")
        || lower.ends_with("/cargo.exe")
        || lower.ends_with("\\cargo")
        || lower.ends_with("\\cargo.exe")
}

/// Detect a raw `cargo` invocation that should use `srx-flow cargo` or `srx-flow xtask`.
/// Returns `(subcommand, replacement_command, inline_override)`.
fn detect_raw_cargo_command(command_text: &str) -> Option<(String, String, bool)> {
    let clean: String = command_text
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !is_invisible_or_control(*c))
        .collect();
    for seg in split_shell_segments(&clean) {
        let tokens = tokenize_shell_segment(&seg);
        let mut idx = 0usize;
        let mut inline_override = false;
        while idx < tokens.len() {
            let tok = tokens[idx].as_str();
            if let Some((var, val)) = is_env_assignment(tok) {
                if var == "SRX_ALLOW_RAW_CARGO" && val == "1" {
                    inline_override = true;
                }
                idx += 1;
                continue;
            }
            if matches!(
                tok,
                "exec" | "env" | "time" | "/usr/bin/time" | "nohup" | "nice"
            ) {
                idx += 1;
                continue;
            }
            break;
        }
        let Some(cmd_word) = tokens.get(idx) else {
            continue;
        };
        if !is_cargo_binary(cmd_word) {
            continue;
        }
        let mut sub_idx = idx + 1;
        if tokens.get(sub_idx).is_some_and(|t| t.starts_with('+')) {
            sub_idx += 1;
        }
        while let Some(tok) = tokens.get(sub_idx) {
            if matches!(
                tok.as_str(),
                "--offline" | "--frozen" | "--locked" | "--quiet" | "-q" | "--verbose" | "-v"
            ) {
                sub_idx += 1;
                continue;
            }
            break;
        }
        let Some(subcmd) = tokens.get(sub_idx).map(String::as_str) else {
            continue;
        };
        if matches!(
            subcmd,
            "metadata"
                | "fmt"
                | "tree"
                | "locate-project"
                | "version"
                | "--version"
                | "-V"
                | "help"
                | "--help"
                | "-h"
                | "verify-project"
                | "pkgid"
                | "read-manifest"
                | "update"
                | "fetch"
                | "vendor"
                | "search"
                | "install"
        ) {
            continue;
        }
        if matches!(
            subcmd,
            "build"
                | "b"
                | "test"
                | "t"
                | "clippy"
                | "check"
                | "c"
                | "run"
                | "r"
                | "xtask"
                | "bench"
        ) {
            let rest = &tokens[sub_idx + 1..];
            let replacement = if subcmd == "xtask" {
                if rest.is_empty() {
                    "srx-flow xtask".to_owned()
                } else {
                    format!("srx-flow xtask {}", rest.join(" "))
                }
            } else if rest.is_empty() {
                format!("srx-flow cargo {subcmd}")
            } else {
                format!("srx-flow cargo {subcmd} {}", rest.join(" "))
            };
            return Some((subcmd.to_owned(), replacement, inline_override));
        }
    }
    None
}

/// Evaluate the raw-`cargo` PreToolUse guardrail inside managed Vyuha repositories.
pub fn eval_cargo_guard_command(
    repo: &Path,
    target_path: Option<&Path>,
    command_text: &str,
    mode: CargoGuardMode,
    allow_override_env: bool,
) -> GuardDecision {
    if mode == CargoGuardMode::Off || !is_managed_cargo_repo(repo, target_path) {
        return GuardDecision::Allow;
    }
    let Some((subcmd, replacement, inline_override)) = detect_raw_cargo_command(command_text)
    else {
        return GuardDecision::Allow;
    };
    if allow_override_env || inline_override {
        return GuardDecision::Warn {
            message: format!(
                "Raw `cargo {subcmd}` allowed via SRX_ALLOW_RAW_CARGO=1. Preferred: {replacement}"
            ),
        };
    }
    match mode {
        CargoGuardMode::Off => GuardDecision::Allow,
        CargoGuardMode::Warn => GuardDecision::Warn {
            message: format!(
                "Raw `cargo {subcmd}` inside managed worktree creates local target/ bloat. Run: {replacement} (or set SRX_ALLOW_RAW_CARGO=1)."
            ),
        },
        CargoGuardMode::Deny => GuardDecision::Deny {
            reason: format!(
                "Raw `cargo {subcmd}` is blocked in managed worktrees. Run: {replacement} (or set SRX_ALLOW_RAW_CARGO=1)."
            ),
        },
    }
}

pub fn resolve_cargo_guard_mode() -> CargoGuardMode {
    if let Ok(raw) = env::var("SRX_CARGO_GUARD")
        && let Some(mode) = CargoGuardMode::parse(&raw)
    {
        return mode;
    }
    if let Ok(Some(cfg)) = crate::config::load_host_config()
        && let Some(mode) = CargoGuardMode::parse(&cfg.guardrails.cargo_guard)
    {
        return mode;
    }
    CargoGuardMode::Warn
}

/// Evaluate best-effort PreToolUse checkout and Room A isolation guard.
/// Denies Room A path or command references first when `room_a_dir` is set.
/// Never claims fail-closed Cedar security on BYO CLI harnesses.
pub fn eval_hook_guard_with_room_a(
    repo: &Path,
    target_path: Option<&Path>,
    command_text: Option<&str>,
    session_id: Option<&str>,
    guard_primary: bool,
    room_a_dir: Option<&Path>,
) -> GuardDecision {
    if let Some(ra_dir) = room_a_dir {
        let ra_variants = expand_room_a_variants(ra_dir);
        if ra_variants.is_empty() {
            return GuardDecision::Deny {
                reason: "Invalid SRX_ROOM_A_DIR configuration; Room B guard failed closed."
                    .to_owned(),
            };
        }
        if let Some(target) = target_path {
            for cand in resolve_target_for_room_a(repo, target) {
                for variant in &ra_variants {
                    if path_has_room_a_prefix(&cand, variant) {
                        return GuardDecision::Deny {
                            reason: format!(
                                "Room B session cannot access SRX_ROOM_A_DIR ({}).",
                                variant.display()
                            ),
                        };
                    }
                }
            }
        }
        if let Some(cmd) = command_text {
            let clean_cmd: String = cmd
                .chars()
                .filter(|c| !is_invisible_or_control(*c))
                .collect();
            if clean_cmd.contains("SRX_ROOM_A_DIR") {
                return GuardDecision::Deny {
                    reason: "Room B shell command cannot reference SRX_ROOM_A_DIR.".to_owned(),
                };
            }
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let clean_cmd_cmp = clean_cmd.to_ascii_lowercase();
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let clean_cmd_cmp = clean_cmd;
            for variant in &ra_variants {
                let vstr = variant.to_string_lossy();
                if !vstr.is_empty() {
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    let hit = clean_cmd_cmp.contains(&vstr.to_ascii_lowercase());
                    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                    let hit = clean_cmd_cmp.contains(vstr.as_ref());
                    if hit {
                        return GuardDecision::Deny {
                            reason: format!(
                                "Room B shell command cannot reference SRX_ROOM_A_DIR ({vstr})."
                            ),
                        };
                    }
                }
            }
        }
    }

    let cargo_decision = command_text
        .map(|cmd| {
            eval_cargo_guard_command(
                repo,
                target_path,
                cmd,
                resolve_cargo_guard_mode(),
                env::var("SRX_ALLOW_RAW_CARGO").ok().as_deref() == Some("1"),
            )
        })
        .unwrap_or(GuardDecision::Allow);
    if matches!(cargo_decision, GuardDecision::Deny { .. }) {
        return cargo_decision;
    }

    let Some(target) = target_path else {
        return cargo_decision;
    };
    let canonical_target = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());

    // 1. Check whether target lives inside another session's locked worktree.
    if let Some(wt_root) = find_worktree_meta_ancestor(&canonical_target)
        && let Some(owner) = read_meta_field(&wt_root, "owner")
    {
        let current = session_id.unwrap_or("");
        if !owner.is_empty() && owner != "unassigned" && !current.is_empty() && owner != current {
            return GuardDecision::Deny {
                reason: format!(
                    "Target {} belongs to active worktree owner '{owner}'. Create your own worktree with `cargo xtask flow start <slug>`.",
                    canonical_target.display()
                ),
            };
        }
    }

    // 2. Optionally guard direct writes to the primary main checkout.
    if guard_primary && let Ok(primary) = primary_worktree_path(repo) {
        let canonical_primary = std::fs::canonicalize(&primary).unwrap_or(primary);
        if canonical_target.starts_with(&canonical_primary)
            && !is_under_git_metadata(&canonical_target, &canonical_primary)
        {
            return GuardDecision::Deny {
                reason: format!(
                    "Direct writes to primary checkout {} are blocked while SRX_FLOW_GUARD=1. Use `cargo xtask flow start <slug>`.",
                    canonical_primary.display()
                ),
            };
        }
    }

    cargo_decision
}

/// Evaluate best-effort PreToolUse checkout guard.
/// Never claims fail-closed Cedar security on BYO CLI harnesses.
pub fn eval_hook_guard(
    repo: &Path,
    target_path: Option<&Path>,
    session_id: Option<&str>,
    guard_primary: bool,
) -> GuardDecision {
    let room_a = env::var_os("SRX_ROOM_A_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    eval_hook_guard_with_room_a(
        repo,
        target_path,
        None,
        session_id,
        guard_primary,
        room_a.as_deref(),
    )
}

pub fn format_guard_output(runtime: &str, decision: &GuardDecision) -> (i32, String) {
    match decision {
        GuardDecision::Allow | GuardDecision::Warn { .. } => match runtime {
            "antigravity" => (0, "{}".to_owned()),
            "grok" | "cursor" => (0, "{\"permission\":\"allow\"}".to_owned()),
            _ => (0, String::new()),
        },
        GuardDecision::Deny { reason } => {
            let escaped = escape_json_str(reason);
            match runtime {
                "antigravity" => (
                    0,
                    format!("{{\"decision\":\"deny\",\"reason\":\"{escaped}\"}}"),
                ),
                "grok" => (
                    2,
                    format!(
                        "{{\"decision\":\"deny\",\"permission\":\"deny\",\"reason\":\"{escaped}\"}}"
                    ),
                ),
                "cursor" => (
                    2,
                    format!("{{\"permission\":\"deny\",\"reason\":\"{escaped}\"}}"),
                ),
                _ => (2, format!("DENY: {reason}")),
            }
        }
    }
}

/// Extract target path, shell command, and session id from a runtime hook JSON payload.
pub fn parse_hook_payload_full(raw: &str) -> HookPayload {
    let Ok(value) = crate::json::parse_json(raw) else {
        return HookPayload::default();
    };
    let session = value
        .get_opt_str("sessionId")
        .or_else(|| value.get_opt_str("session_id"))
        .or_else(|| value.get_opt_str("conversation_id"));
    let target = hook_payload_field(
        &value,
        &[
            "path",
            "Path",
            "file_path",
            "filePath",
            "target",
            "target_file",
            "targetFile",
            "TargetFile",
            "AbsolutePath",
            "directory",
            "SearchPath",
            "DirectoryPath",
        ],
        0,
    )
    .map(PathBuf::from);
    let command = hook_payload_field(
        &value,
        &["command", "CommandLine", "cmd", "command_line"],
        0,
    );
    HookPayload {
        target,
        command,
        session,
    }
}

/// Extract a guard target path and session id from a runtime hook JSON payload.
pub fn parse_hook_payload(raw: &str) -> (Option<PathBuf>, Option<String>) {
    let parsed = parse_hook_payload_full(raw);
    (parsed.target, parsed.session)
}

fn hook_payload_field(
    value: &crate::json::JsonValue,
    keys: &[&str],
    depth: usize,
) -> Option<String> {
    if depth > MAX_HOOK_PAYLOAD_DEPTH {
        return None;
    }
    for key in keys {
        if let Some(found) = value.get_opt_str(key) {
            return Some(found);
        }
    }
    for nest in [
        "toolInput",
        "tool_input",
        "input",
        "arguments",
        "args",
        "parameters",
    ] {
        if let Some(inner) = value.get(nest)
            && let Some(found) = hook_payload_field(inner, keys, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

/// Check env vars and identity for commits.
/// Explicitly allows XDG_CONFIG_HOME, GIT_CONFIG_NOSYSTEM, and GIT_CONFIG_GLOBAL
/// so desktop dotfiles, CI isolation, and srx-vcs subprocesses stay compatible.
pub fn check_commit_env_with<F>(
    repo: &Path,
    require_worktree: bool,
    get_env: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<String>,
{
    for var in IDENTITY_OVERRIDE_VARS {
        if let Some(val) = get_env(var)
            && !val.trim().is_empty()
        {
            return Err(format!(
                "IDENTITY_OVERRIDE: unset {var} before committing. Use repo-local git config instead."
            ));
        }
    }

    // Fail closed when repo-local user.email is missing or empty.
    let repo_email = git_output(repo, &["config", "--get", "user.email"])
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if repo_email.is_empty() {
        return Err(
            "user.email is missing or empty. Run `git config user.email <your-email>`.".to_owned(),
        );
    }

    // Enforce pinned email strictly when user.signingkey matches the configured principal in .srx/allowed_signers.
    let policy_identity = crate::config::load_host_config()
        .ok()
        .flatten()
        .and_then(|hc| {
            let repo_cfg = crate::config::load_repo_config(repo).ok().flatten();
            crate::config::resolve_repo_policy(repo, repo_cfg.as_ref(), &hc)
                .map(|(_, p)| (p.git_email.clone(), p.signer_principal.clone()))
        });
    let (required_email, required_principal) = match &policy_identity {
        Some((email, principal)) => (email.as_str(), principal.as_str()),
        None => (REQUIRED_SHARBH_EMAIL, "sarvex@sharbh"),
    };
    let using_founder_key = is_using_signing_key_for_principal(repo, required_principal);
    if using_founder_key && repo_email != required_email {
        if policy_identity.is_none() {
            return Err(format!(
                "user.email is '{repo_email}'; expected '{required_email}' for the founder signing key."
            ));
        }
        return Err(format!(
            "user.email is '{repo_email}'; expected '{required_email}' for signer '{required_principal}'."
        ));
    }

    // Git exports GIT_AUTHOR_EMAIL / GIT_COMMITTER_EMAIL into pre-commit hooks from repo config.
    // Fail closed on whitespace-only values or spoofed overrides disagreeing with user.email.
    let expected_email = if using_founder_key {
        required_email
    } else {
        repo_email.as_str()
    };
    for var in ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL", "EMAIL"] {
        if let Some(val) = get_env(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "IDENTITY_OVERRIDE: {var} is empty or whitespace-only."
                ));
            }
            if trimmed != expected_email {
                return Err(format!(
                    "IDENTITY_OVERRIDE: {var} is '{trimmed}'; expected '{expected_email}'."
                ));
            }
        }
    }

    if let Some(count_raw) = get_env("GIT_CONFIG_COUNT") {
        let count = count_raw
            .trim()
            .parse::<usize>()
            .map_err(|_| "IDENTITY_OVERRIDE: invalid GIT_CONFIG_COUNT value.".to_owned())?;
        if count > 256 {
            return Err("IDENTITY_OVERRIDE: GIT_CONFIG_COUNT exceeds limit.".to_owned());
        }
        for i in 0..count {
            let key_var = format!("GIT_CONFIG_KEY_{i}");
            if let Some(key) = get_env(&key_var) {
                let lower = key.trim().to_ascii_lowercase();
                if IDENTITY_OVERRIDE_CONFIG_KEYS.contains(&lower.as_str())
                    || (lower.starts_with("includeif.") && lower.ends_with(".path"))
                {
                    return Err(format!(
                        "IDENTITY_OVERRIDE: {key_var} overrides '{key}'. Remove the override."
                    ));
                }
            }
        }
    }

    if require_worktree {
        let top = git_output(repo, &["rev-parse", "--show-toplevel"])?;
        let primary = primary_worktree_path(repo)?;
        let c_top = std::fs::canonicalize(PathBuf::from(top.trim()))
            .unwrap_or_else(|_| PathBuf::from(top.trim()));
        let c_pri = std::fs::canonicalize(&primary).unwrap_or(primary);
        if c_top == c_pri {
            return Err(
                "Direct commits in the primary checkout are blocked. Run `cargo xtask flow start <slug>`."
                    .to_owned(),
            );
        }
    }

    Ok(())
}

const MAX_SIGNING_KEY_FILE_BYTES: u64 = 64 * 1024;

#[cfg(test)]
fn founder_signing_key_matches(signers_path: &Path, signing_key: &str) -> bool {
    signing_key_matches_principal(signers_path, signing_key, "sarvex@sharbh")
}

fn signing_key_matches_principal(signers_path: &Path, signing_key: &str, principal: &str) -> bool {
    let key = signing_key.trim();
    if key.is_empty() || principal.trim().is_empty() {
        return false;
    }
    let Ok(signers) = read_regular_utf8_capped(signers_path, MAX_SIGNING_KEY_FILE_BYTES) else {
        return false;
    };
    let key_payload = if let Some(b64) = key.split_whitespace().nth(1) {
        b64.to_owned()
    } else {
        let expanded = if let Some(rest) = key.strip_prefix("~/") {
            env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(rest))
                .unwrap_or_else(|| PathBuf::from(key))
        } else {
            PathBuf::from(key)
        };
        let pub_path = if expanded.extension().is_some_and(|e| e == "pub") {
            expanded
        } else {
            PathBuf::from(format!("{}.pub", expanded.display()))
        };
        let Ok(pub_text) = read_regular_utf8_capped(&pub_path, MAX_SIGNING_KEY_FILE_BYTES) else {
            return false;
        };
        let Some(b64) = pub_text.split_whitespace().nth(1) else {
            return false;
        };
        b64.to_owned()
    };
    signers.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#') && t.contains(principal) && t.contains(&key_payload)
    })
}

/// Report whether the effective `user.signingkey` matches `principal` in `.srx/allowed_signers`.
///
/// The read keeps the user global config in scope, because the rules keep `user.signingkey` in
/// `~/.gitconfig` and a plain `git commit` signs with that key. A repo-local read misses it.
fn is_using_signing_key_for_principal(repo: &Path, principal: &str) -> bool {
    let Ok(signing_key) = git_output_user_scope(repo, &["config", "--get", "user.signingkey"])
    else {
        return false;
    };
    signing_key_matches_principal(&repo.join(".srx/allowed_signers"), &signing_key, principal)
}

pub fn check_commit_env(repo: &Path, require_worktree: bool) -> Result<(), String> {
    check_commit_env_with(repo, require_worktree, |k| env::var(k).ok())
}

fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn split_json_objects(raw: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    let mut start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'{' {
            if depth == 0 {
                start = Some(i);
            }
            depth += 1;
        } else if b == b'}' {
            if depth == 0 {
                return Err("malformed JSON check-runs payload: unmatched '}'".to_owned());
            }
            depth -= 1;
            if depth == 0
                && let Some(s) = start.take()
            {
                out.push(&raw[s..=i]);
            }
        }
        i += 1;
    }
    if depth != 0 || in_str {
        return Err("malformed JSON check-runs payload: truncated object".to_owned());
    }
    Ok(out)
}

/// Evaluate paginated GitHub `check-runs` JSON output fail-closed against `REQUIRED_CITIER1_JOBS`.
pub fn evaluate_check_runs_json(raw_paginated: &str) -> Result<(), String> {
    let trimmed = raw_paginated.trim();
    if trimmed.is_empty() {
        return Err("empty check-runs response from gh api.".to_owned());
    }
    let pages = split_json_objects(trimmed)?;
    if pages.is_empty() {
        return Err("no JSON objects found in gh api check-runs response.".to_owned());
    }
    let mut jobs: BTreeMap<String, (String, String)> = BTreeMap::new();
    for page in pages {
        let parsed = crate::json::parse_json(page)
            .map_err(|e| format!("failed to parse check-runs JSON: {e}"))?;
        let Some(runs) = parsed.get_array("check_runs") else {
            return Err("check-runs payload missing 'check_runs' array.".to_owned());
        };
        for run in runs {
            let name = run.get_str("name").unwrap_or("").to_owned();
            let status = run.get_str("status").unwrap_or("").to_owned();
            let conclusion = run.get_str("conclusion").unwrap_or("").to_owned();
            if name.is_empty() {
                continue;
            }
            jobs.insert(name, (status, conclusion));
        }
    }
    if jobs.is_empty() {
        return Err("no check runs recorded for staging tip.".to_owned());
    }
    for (name, (status, conclusion)) in &jobs {
        if status != "completed" {
            return Err(format!(
                "check run '{name}' is not completed (status={status})."
            ));
        }
        if conclusion == "success" {
            continue;
        }
        if conclusion == "skipped" && ALLOWED_SKIPPED_JOBS.contains(&name.as_str()) {
            continue;
        }
        return Err(format!(
            "check run '{name}' did not pass (conclusion={conclusion})."
        ));
    }
    for &req in REQUIRED_CITIER1_JOBS {
        match jobs.get(req) {
            Some((status, conclusion)) if status == "completed" && conclusion == "success" => {}
            Some((status, conclusion)) => {
                return Err(format!(
                    "required CiTier 1 job '{req}' did not succeed (status={status}, conclusion={conclusion})."
                ));
            }
            None => {
                return Err(format!(
                    "required CiTier 1 job '{req}' is missing on staging tip."
                ));
            }
        }
    }
    Ok(())
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ls_remote_staging_tip(repo: &Path) -> Result<String, String> {
    let mut cmd = hardened_git_cmd(repo);
    cmd.args(["ls-remote", "origin", crate::queue::VERIFIED_REF]);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GIT_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to query remote staging ref: {e}"))?;
    if !out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&out.stderr));
        return Err(format!("git ls-remote failed: {}", stderr.trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let tip = text
        .lines()
        .find_map(|line| line.split_whitespace().next())
        .unwrap_or("")
        .to_owned();
    if !is_hex_oid(&tip) {
        return Err(format!(
            "remote {} is missing or invalid; run `cargo xtask flow stage-push` first.",
            crate::queue::VERIFIED_REF
        ));
    }
    Ok(tip)
}

fn fetch_check_runs_via_gh(repo: &Path, staging_tip: &str) -> Result<String, String> {
    let target = crate::issue::resolve_target_repo(repo, None)?;
    let ep = format!("repos/{target}/commits/{staging_tip}/check-runs");
    let mut cmd = Command::new("gh");
    cmd.args(["api", "--paginate", &ep]);
    let out = run_command_bounded(
        &mut cmd,
        None,
        GH_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to invoke gh api (fail-closed): {e}"))?;
    if !out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&out.stderr));
        return Err(format!(
            "gh api check-runs failed (fail-closed): {}",
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Validate `pre-push` hook stdin lines with injectable environment and remote lookups.
pub fn check_pre_push_with<FEnv, FLsRemote, FGh>(
    repo: &Path,
    stdin_text: &str,
    env_get: FEnv,
    ls_remote: FLsRemote,
    fetch_checks: FGh,
) -> Result<(), String>
where
    FEnv: Fn(&str) -> Option<String>,
    FLsRemote: Fn(&Path) -> Result<String, String>,
    FGh: Fn(&Path, &str) -> Result<String, String>,
{
    check_commit_env_with(repo, false, &env_get)?;
    let stage_push_env = env_get("SRX_STAGE_PUSH").as_deref() == Some("1");
    for line in stdin_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local_ref = cols[0];
        let local_oid = cols[1];
        let remote_ref = cols[2];
        let remote_oid = cols[3];

        // Legacy local staging namespace is unconditionally blocked from remote push.
        if remote_ref.starts_with("refs/refinery/staging/")
            || local_ref.starts_with("refs/refinery/staging/")
        {
            return Err(format!(
                "Pushing legacy staging ref ({local_ref} -> {remote_ref}) is blocked."
            ));
        }
        if remote_ref == crate::queue::VERIFIED_REF {
            let lock_held = common_git_dir(repo)
                .map(|common| FlowLock::is_held(&common))
                .unwrap_or(false);
            if !stage_push_env && !lock_held {
                return Err(format!(
                    "Direct push to {} is blocked. Run `cargo xtask flow stage-push` instead.",
                    crate::queue::VERIFIED_REF
                ));
            }
            if is_zero_oid(local_oid) {
                return Err(format!(
                    "Deletion of {} is blocked by pre-push guard.",
                    crate::queue::VERIFIED_REF
                ));
            }
            continue;
        }
        if remote_ref.starts_with("refs/heads/refinery/")
            || local_ref.starts_with("refs/heads/refinery/")
        {
            return Err(format!(
                "Pushing Refinery ref ({local_ref} -> {remote_ref}) is blocked. Use `cargo xtask flow stage-push` or `promote-execute`."
            ));
        }
        if remote_ref != "refs/heads/main" {
            continue;
        }
        if is_zero_oid(local_oid) {
            return Err("Deletion of refs/heads/main is blocked by pre-push guard.".to_owned());
        }
        if !is_zero_oid(remote_oid) {
            let mut ff_cmd = hardened_git_cmd(repo);
            ff_cmd.args(["merge-base", "--is-ancestor", remote_oid, local_oid]);
            let ff_ok = run_command_bounded(
                &mut ff_cmd,
                None,
                GIT_CMD_TIMEOUT,
                4_096,
                MAX_CMD_STDERR_BYTES,
            )
            .map(|o| o.status.success())
            .unwrap_or(false);
            if !ff_ok {
                return Err(
                    "Non-fast-forward push to refs/heads/main is blocked. Rebase onto origin/main first."
                        .to_owned(),
                );
            }
        }

        let enforce_staging = env_get("SRX_STAGING_PRE_PUSH").as_deref() == Some("enforce");
        let staging_check: Result<(), String> = (|| {
            let staging_tip = ls_remote(repo)?;
            if !is_hex_oid(&staging_tip) {
                return Err("remote staging tip is not a valid commit OID.".to_owned());
            }
            let local_tree = git_output(
                repo,
                &["rev-parse", "--verify", &format!("{local_oid}^{{tree}}")],
            )
            .map_err(|e| format!("failed to resolve local tree OID: {e}"))?
            .trim()
            .to_owned();
            let staging_tree = git_output(
                repo,
                &["rev-parse", "--verify", &format!("{staging_tip}^{{tree}}")],
            )
            .map_err(|_| {
                format!(
                    "remote staging tip {staging_tip} is not available locally; fetch origin refinery/verified first."
                )
            })?
            .trim()
            .to_owned();
            if local_tree != staging_tree {
                return Err(format!(
                    "local tree_oid ({local_tree}) does not match verified staging tree_oid ({staging_tree})."
                ));
            }
            if !is_zero_oid(remote_oid) {
                let local_parent =
                    git_output(repo, &["rev-parse", "--verify", &format!("{local_oid}^")])
                        .map_err(|e| format!("failed to resolve promoted commit parent: {e}"))?
                        .trim()
                        .to_owned();
                if local_parent != remote_oid {
                    return Err(format!(
                        "promoted base_oid ({local_parent}) does not match remote main ({remote_oid})."
                    ));
                }
                let mut anc_cmd = hardened_git_cmd(repo);
                anc_cmd.args(["merge-base", "--is-ancestor", remote_oid, &staging_tip]);
                let anc_ok = run_command_bounded(
                    &mut anc_cmd,
                    None,
                    GIT_CMD_TIMEOUT,
                    4_096,
                    MAX_CMD_STDERR_BYTES,
                )
                .map(|o| o.status.success())
                .unwrap_or(false);
                if !anc_ok {
                    return Err(format!(
                        "remote main ({remote_oid}) is not an ancestor of staging tip ({staging_tip})."
                    ));
                }
            }
            let checks_raw = fetch_checks(repo, &staging_tip)?;
            evaluate_check_runs_json(&checks_raw)
        })();
        if let Err(msg) = staging_check {
            if enforce_staging {
                return Err(msg);
            }
            eprintln!(
                "WARN [PRE-PUSH staging-warn-window]: {msg} (set SRX_STAGING_PRE_PUSH=enforce to fail closed)"
            );
        }
    }
    Ok(())
}

/// Validate `pre-push` hook stdin lines against force-push, deletion, and unverified `main` pushes.
pub fn check_pre_push(repo: &Path, stdin_text: &str) -> Result<(), String> {
    check_pre_push_with(
        repo,
        stdin_text,
        |k| env::var(k).ok(),
        ls_remote_staging_tip,
        fetch_check_runs_via_gh,
    )
}

/// Validate `reference-transaction` hook stdin lines during the `prepared` phase.
pub fn check_ref_transaction(phase: &str, stdin_text: &str) -> Result<(), String> {
    if phase != "prepared" {
        return Ok(());
    }
    for line in stdin_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let new_val = cols[1];
        let ref_name = cols[2];
        if ref_name == "refs/heads/main" && is_zero_oid(new_val) {
            return Err(
                "Deletion of refs/heads/main is blocked by reference-transaction guard.".to_owned(),
            );
        }
    }
    Ok(())
}

const MAX_GUARD_WALK_DEPTH: usize = 64;

fn any_rs_newer_than(dir: &Path, bin_mtime: SystemTime) -> bool {
    any_rs_newer_than_depth(dir, bin_mtime, 0)
}

fn any_rs_newer_than_depth(dir: &Path, bin_mtime: SystemTime, depth: usize) -> bool {
    if depth > MAX_GUARD_WALK_DEPTH {
        return true;
    }
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if any_rs_newer_than_depth(&path, bin_mtime, depth + 1) {
                return true;
            }
        } else if ft.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(meta) = std::fs::symlink_metadata(&path)
            && let Ok(mtime) = meta.modified()
            && mtime > bin_mtime
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `bin_path` exists and is at least as new as `Cargo.toml` and all `src/**/*.rs` files.
pub fn is_prebuilt_fresh(bin_path: &Path, crate_dir: &Path) -> bool {
    if !bin_path.is_file() {
        return false;
    }
    let Ok(bin_mtime) = std::fs::metadata(bin_path).and_then(|m| m.modified()) else {
        return false;
    };
    let manifest = crate_dir.join("Cargo.toml");
    if manifest.is_file()
        && let Ok(mtime) = std::fs::metadata(&manifest).and_then(|m| m.modified())
        && mtime > bin_mtime
    {
        return false;
    }
    let src_dir = crate_dir.join("src");
    !(src_dir.is_dir() && any_rs_newer_than(&src_dir, bin_mtime))
}

/// Parse `gh version X.Y.Z ...` into `(major, minor, patch)`.
pub fn parse_gh_semver(version_line: &str) -> Option<(u64, u64, u64)> {
    let token = version_line
        .split_whitespace()
        .find(|t| t.as_bytes().first().is_some_and(|b| b.is_ascii_digit()))?;
    let mut parts = token.trim_start_matches('v').split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = patch_digits.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn run_doctor(repo: &Path) -> String {
    run_doctor_checked(repo).0
}

pub fn run_doctor_checked(repo: &Path) -> (String, bool) {
    let mut lines = Vec::new();
    let mut ok = true;
    let ts = now_epoch_secs();
    lines.push(format!("srx-flow doctor (epoch={ts})"));

    let mut gh_available = false;
    for tool in ["git", "cargo", "sccache", "gh"] {
        let mut ver_cmd = Command::new(tool);
        ver_cmd.arg("--version");
        let status = run_command_bounded(&mut ver_cmd, None, PROBE_CMD_TIMEOUT, 4_096, 4_096)
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("ok")
                    .to_owned()
            });
        match status {
            Some(ver) if tool == "gh" => match parse_gh_semver(&ver) {
                Some(v) if v >= (2, 65, 0) => {
                    gh_available = true;
                    lines.push(format!("  [ok] gh: {ver}"));
                }
                Some(v) => {
                    ok = false;
                    lines.push(format!(
                        "  [error] gh: {}.{}.{} < required 2.65.0 ({ver})",
                        v.0, v.1, v.2
                    ));
                }
                None => {
                    gh_available = true;
                    lines.push(format!("  [warn] gh: could not parse semver from '{ver}'"));
                }
            },
            Some(ver) => lines.push(format!("  [ok] {tool}: {ver}")),
            None if tool == "sccache" => {
                lines.push("  [info] sccache: not installed (optional Interop cache)".to_owned());
            }
            None if tool == "gh" => {
                lines.push(
                    "  [warn] gh: not installed (required for GitHub issue/PR commands)".to_owned(),
                );
            }
            None => {
                ok = false;
                lines.push(format!("  [missing] {tool}: not found on PATH"));
            }
        }
    }

    if gh_available {
        let mut auth_cmd = Command::new("gh");
        auth_cmd.args(["auth", "status"]);
        let auth_ok = run_command_bounded(
            &mut auth_cmd,
            None,
            PROBE_CMD_TIMEOUT,
            MAX_CMD_STDERR_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .is_ok_and(|o| o.status.success());
        if !auth_ok {
            lines.push("  [warn] gh auth: unauthenticated or offline (AirgapLocal)".to_owned());
        } else if let Ok(target) = crate::issue::resolve_target_repo(repo, None) {
            let mut label_cmd = Command::new("gh");
            label_cmd.args([
                "label", "list", "--repo", &target, "--json", "name", "--limit", "100",
            ]);
            match run_command_bounded(
                &mut label_cmd,
                None,
                GH_CMD_TIMEOUT,
                MAX_CMD_STDOUT_BYTES,
                MAX_CMD_STDERR_BYTES,
            ) {
                Ok(out) if out.status.success() => {
                    let raw = String::from_utf8_lossy(&out.stdout);
                    if let Ok(crate::json::JsonValue::Array(arr)) = crate::json::parse_json(&raw) {
                        let names: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.get_str("name").map(str::to_owned))
                            .collect();
                        for req in crate::issue::WORKFLOW_LABELS {
                            if !names.iter().any(|n| n == req) {
                                ok = false;
                                lines.push(format!(
                                    "  [error] label '{req}' missing in {target} (run Phase 0 setup)"
                                ));
                            }
                        }
                        if names.iter().any(|n| n.eq_ignore_ascii_case("under-review")) {
                            ok = false;
                            lines.push(format!(
                                "  [error] banned label 'under-review' exists in {target}"
                            ));
                        } else if crate::issue::WORKFLOW_LABELS
                            .iter()
                            .all(|req| names.iter().any(|n| n == req))
                        {
                            lines.push(format!("  [ok] labels: workflow labels clean in {target}"));
                        }
                    }
                }
                _ => {
                    lines.push(format!(
                        "  [warn] labels: could not query {target} (offline/AirgapLocal)"
                    ));
                }
            }
            if let Some((owner, _)) = target.split_once('/') {
                let ep = format!("/orgs/{owner}/issue-types");
                let mut types_cmd = Command::new("gh");
                types_cmd.args(["api", &ep]);
                match run_command_bounded(
                    &mut types_cmd,
                    None,
                    GH_CMD_TIMEOUT,
                    MAX_CMD_STDOUT_BYTES,
                    MAX_CMD_STDERR_BYTES,
                ) {
                    Ok(out) if out.status.success() => {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        if let Ok(crate::json::JsonValue::Array(arr)) =
                            crate::json::parse_json(&raw)
                        {
                            let types: Vec<String> = arr
                                .iter()
                                .filter_map(|v| v.get_str("name").map(str::to_owned))
                                .collect();
                            for req in ["Bug", "Feature"] {
                                if !types.iter().any(|t| t == req) {
                                    ok = false;
                                    lines.push(format!(
                                        "  [error] org issue-type '{req}' missing in {owner}"
                                    ));
                                }
                            }
                            if types.iter().any(|t| t == "Bug")
                                && types.iter().any(|t| t == "Feature")
                            {
                                lines.push(format!(
                                    "  [ok] issue-types: Bug and Feature active in {owner}"
                                ));
                            }
                        }
                    }
                    _ => {
                        lines.push(format!(
                            "  [warn] issue-types: could not query {owner} (offline/AirgapLocal)"
                        ));
                    }
                }
            }
        }
    }

    if let Ok(home) = env::var("HOME") {
        let bin_dir = PathBuf::from(home).join(".local").join("bin");
        for bin in [
            "srx-xtask",
            "srx-flow",
            "srx-docgen",
            "srx-track",
            "srx-research",
            "srx-dossier",
        ] {
            let path = bin_dir.join(bin);
            if path.is_file() {
                let crate_dir = repo.join("tools").join(bin);
                if crate_dir.is_dir() && !is_prebuilt_fresh(&path, &crate_dir) {
                    lines.push(format!(
                        "  [stale] installed: {} (rebuild with: cargo install --path tools/{bin} --locked --force --root ~/.local)",
                        path.display()
                    ));
                } else {
                    lines.push(format!("  [ok] installed: {}", path.display()));
                }
            } else {
                lines.push(format!(
                    "  [info] not installed: {} (run cargo install --path tools/{bin} --locked --root ~/.local)",
                    path.display()
                ));
            }
        }
    }

    match crate::config::load_repo_config(repo) {
        Ok(Some(cfg)) => lines.push(format!(
            "  [ok] repo config: {} (repo_id={}, landing_mode={})",
            crate::config::REPO_FLOW_CONFIG_REL,
            cfg.repo_id,
            cfg.landing_mode.as_str()
        )),
        Ok(None) => lines.push(format!(
            "  [info] repo config: {} not found",
            crate::config::REPO_FLOW_CONFIG_REL
        )),
        Err(e) => {
            ok = false;
            lines.push(format!("  [error] repo config: {e}"));
        }
    }

    match crate::config::load_host_config() {
        Ok(Some(cfg)) => lines.push(format!(
            "  [ok] host config: state_root={} budget_gib={} free_floor_gib={}",
            cfg.state_root.display(),
            cfg.budget_gib,
            cfg.free_floor_gib
        )),
        Ok(None) => lines.push(
            "  [info] host config: ~/.config/srx/flow.yaml not found (run `srx-flow doctor --fix`)"
                .to_owned(),
        ),
        Err(e) => {
            ok = false;
            lines.push(format!("  [error] host config: {e}"));
        }
    }

    // Signing keys live in the user global config per the rules; read them with that scope.
    // Read `core.hooksPath` without `-c core.hooksPath=/dev/null` so doctor prints the real value.
    for (label, args, user_scope) in [
        ("user.email", &["config", "--get", "user.email"][..], false),
        ("gpg.format", &["config", "--get", "gpg.format"][..], true),
        (
            "commit.gpgsign",
            &["config", "--get", "commit.gpgsign"][..],
            true,
        ),
    ] {
        let read = if user_scope {
            git_output_user_scope(repo, args)
        } else {
            git_output(repo, args)
        };
        let val = read.unwrap_or_else(|_| "<unset>".to_owned());
        lines.push(format!("  [git] {label}={}", val.trim()));
    }
    let hooks_path_val = {
        #[cfg(windows)]
        const NULL_DEV: &str = "NUL";
        #[cfg(not(windows))]
        const NULL_DEV: &str = "/dev/null";
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(repo)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "protocol.ext.allow=never",
                "config",
                "--get",
                "core.hooksPath",
            ])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", NULL_DEV)
            .env("GIT_TERMINAL_PROMPT", "0");
        run_command_bounded(&mut cmd, None, GIT_CMD_TIMEOUT, 4_096, MAX_CMD_STDERR_BYTES)
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "<unset>".to_owned())
    };
    lines.push(format!("  [git] core.hooksPath={hooks_path_val}"));

    match crate::worktree::resolve_worktree_root(repo) {
        Ok(root) => lines.push(format!("  [ok] worktree_root={}", root.display())),
        Err(e) => {
            ok = false;
            lines.push(format!("  [error] worktree_root: {e}"));
        }
    }

    if let Ok(common) = crate::worktree::common_git_dir(repo) {
        let holder =
            crate::lock::FlowLock::try_read_holder(&common).unwrap_or_else(|| "none".to_owned());
        lines.push(format!("  [lock] {holder}"));
    }

    if let Ok(Some(id)) = crate::doors::self_rendered_repo(repo) {
        lines.push(format!(
            "  [info] agents: {id} renders its own agent files (run `cargo xtask agents check`)"
        ));
    } else {
        match crate::doors::check_doors(repo) {
            Ok(issues) if issues.is_empty() => {
                let count = crate::doors::list_doors(repo).map(|d| d.len()).unwrap_or(0);
                lines.push(format!("  [ok] agents: {count} doors synced"));
            }
            Ok(issues) => {
                lines.push(format!("  [warn] agents: {} drift issue(s)", issues.len()));
            }
            Err(_) => {
                lines.push("  [info] agents: .agents/doors not found".to_owned());
            }
        }
    }

    (lines.join("\n"), ok)
}

/// Create missing managed state directories and initialize default host config without overwriting.
pub fn run_doctor_fix(repo: &Path) -> (String, bool) {
    let mut actions = Vec::new();
    let mut ok = true;

    if let Some(cfg_path) = crate::config::default_host_config_path()
        && !cfg_path.exists()
    {
        if let Some(parent) = cfg_path.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            ok = false;
            actions.push(format!("  [error] mkdir {}: {e}", parent.display()));
        } else {
            let yaml = crate::config::default_host_config_yaml();
            match crate::lock::write_regular_atomic(&cfg_path, &yaml) {
                Ok(()) => actions.push(format!(
                    "  [fix] created default host config: {}",
                    cfg_path.display()
                )),
                Err(e) => {
                    ok = false;
                    actions.push(format!("  [error] write {}: {e}", cfg_path.display()));
                }
            }
        }
    }

    let state_root = crate::config::load_host_config()
        .ok()
        .flatten()
        .map(|c| c.state_root)
        .unwrap_or_else(crate::config::default_state_root);
    for sub in ["slots", "tools-target", "ra", "leases"] {
        let dir = state_root.join(sub);
        if !dir.exists() {
            match std::fs::create_dir_all(&dir) {
                Ok(()) => actions.push(format!("  [fix] created directory: {}", dir.display())),
                Err(e) => {
                    ok = false;
                    actions.push(format!("  [error] mkdir {}: {e}", dir.display()));
                }
            }
        }
    }
    if crate::worktree::is_gitignored(repo, ".vscode/settings.json") {
        let repo_id = crate::config::effective_repo_id(repo);
        match crate::worktree::write_rust_analyzer_settings(repo, &state_root, &repo_id) {
            Ok(p) => actions.push(format!(
                "  [fix] configured rust-analyzer targetDir: {}",
                p.display()
            )),
            Err(e) => {
                ok = false;
                actions.push(format!("  [error] rust-analyzer settings: {e}"));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut tm_cmd = Command::new("tmutil");
        tm_cmd.arg("addexclusion").arg(&state_root);
        match run_command_bounded(&mut tm_cmd, None, PROBE_CMD_TIMEOUT, 4_096, 4_096) {
            Ok(out) if out.status.success() => actions.push(format!(
                "  [fix] excluded from Time Machine: {}",
                state_root.display()
            )),
            Ok(out) => actions.push(format!(
                "  [info] tmutil addexclusion skipped: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => actions.push(format!("  [info] tmutil addexclusion skipped: {e}")),
        }
    }

    let (report, check_ok) = run_doctor_checked(repo);
    if actions.is_empty() {
        (report, ok && check_ok)
    } else {
        (format!("{}\n{report}", actions.join("\n")), ok && check_ok)
    }
}

fn find_worktree_meta_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if cur.join(".srx-worktree.meta").is_file() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

fn is_under_git_metadata(target: &Path, primary: &Path) -> bool {
    target.starts_with(primary.join(".git"))
}

#[cfg(test)]
mod guard_walk_tests {
    use super::{
        MAX_GUARD_WALK_DEPTH, any_rs_newer_than, any_rs_newer_than_depth,
        founder_signing_key_matches,
    };
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn any_rs_newer_than_skips_symlink_cycles_and_bounds_depth() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-guard-{}-{nanos}", std::process::id()));
        let sub = dir.join("nested");
        let _ = fs::create_dir_all(&sub);
        let _ = fs::write(sub.join("lib.rs"), "pub fn ok() {}\n");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&dir, sub.join("loop"));
        }

        assert!(any_rs_newer_than(&dir, UNIX_EPOCH));
        let future = SystemTime::now() + Duration::from_secs(3600);
        assert!(!any_rs_newer_than(&dir, future));
        assert!(any_rs_newer_than_depth(
            &dir,
            future,
            MAX_GUARD_WALK_DEPTH + 1
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn founder_signing_key_matches_rejects_symlinks_and_accepts_regular_files() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-guard-key-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let signers = dir.join("allowed_signers");
        let key_pub = dir.join("founder.pub");
        let _ = fs::write(
            &signers,
            "sarvex@sharbh ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST\n",
        );
        let _ = fs::write(
            &key_pub,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST sarvex\n",
        );

        assert!(founder_signing_key_matches(
            &signers,
            &key_pub.to_string_lossy()
        ));

        #[cfg(unix)]
        {
            let sym_signers = dir.join("sym_signers");
            let sym_pub = dir.join("sym_founder.pub");
            let _ = std::os::unix::fs::symlink(&signers, &sym_signers);
            let _ = std::os::unix::fs::symlink(&key_pub, &sym_pub);
            assert!(!founder_signing_key_matches(
                &sym_signers,
                &key_pub.to_string_lossy()
            ));
            assert!(!founder_signing_key_matches(
                &signers,
                &sym_pub.to_string_lossy()
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hook_payload_and_room_a_guard_block_paths_symlinks_and_commands() {
        let claude = super::parse_hook_payload_full(
            r#"{"session_id":"s1","tool_input":{"file_path":"/Volumes/RoomA/opencode/src/index.ts"}}"#,
        );
        assert_eq!(claude.session.as_deref(), Some("s1"));
        assert_eq!(
            claude.target.as_deref(),
            Some(std::path::Path::new("/Volumes/RoomA/opencode/src/index.ts"))
        );

        let agy = super::parse_hook_payload_full(
            r#"{"conversation_id":"c1","toolInput":{"CommandLine":"cat $SRX_ROOM_A_DIR/manifest.yaml"}}"#,
        );
        assert_eq!(agy.session.as_deref(), Some("c1"));
        assert_eq!(
            agy.command.as_deref(),
            Some("cat $SRX_ROOM_A_DIR/manifest.yaml")
        );

        let codex =
            super::parse_hook_payload_full(r#"{"arguments":{"cmd":"rg foo /Volumes/RoomA/zed"}}"#);
        assert_eq!(codex.command.as_deref(), Some("rg foo /Volumes/RoomA/zed"));

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-guard-room-a-{}-{nanos}", std::process::id()));
        let room_a = base.join("room-a");
        let room_b = base.join("room-b");
        let _ = fs::create_dir_all(&room_a);
        let _ = fs::create_dir_all(&room_b);
        let secret = room_a.join("secret.rs");
        let _ = fs::write(&secret, "secret\n");

        assert!(matches!(
            super::eval_hook_guard_with_room_a(
                &room_b,
                Some(&secret),
                None,
                None,
                false,
                Some(&room_a)
            ),
            super::GuardDecision::Deny { .. }
        ));
        assert!(matches!(
            super::eval_hook_guard_with_room_a(
                &room_b,
                None,
                Some("cat $SRX_ROOM_A_DIR/x"),
                None,
                false,
                Some(&room_a)
            ),
            super::GuardDecision::Deny { .. }
        ));
        let cmd_abs = format!("grep foo {}", room_a.display());
        assert!(matches!(
            super::eval_hook_guard_with_room_a(
                &room_b,
                None,
                Some(&cmd_abs),
                None,
                false,
                Some(&room_a)
            ),
            super::GuardDecision::Deny { .. }
        ));
        #[cfg(unix)]
        {
            let link = room_b.join("sneaky-link");
            let _ = std::os::unix::fs::symlink(&secret, &link);
            assert!(matches!(
                super::eval_hook_guard_with_room_a(
                    &room_b,
                    Some(&link),
                    None,
                    None,
                    false,
                    Some(&room_a)
                ),
                super::GuardDecision::Deny { .. }
            ));
        }
        assert_eq!(
            super::eval_hook_guard_with_room_a(
                &room_b,
                Some(&room_b.join("main.rs")),
                Some("cargo test"),
                None,
                false,
                Some(&room_a)
            ),
            super::GuardDecision::Allow
        );

        // Relative path traversal from Room B into Room A is denied.
        assert!(matches!(
            super::eval_hook_guard_with_room_a(
                &room_b,
                Some(std::path::Path::new("../room-a/secret.rs")),
                None,
                None,
                false,
                Some(&room_a)
            ),
            super::GuardDecision::Deny { .. }
        ));
        // Multi-level non-existent path through a symlink into Room A is denied.
        #[cfg(unix)]
        {
            let dir_link = room_b.join("dir-link");
            let _ = std::os::unix::fs::symlink(&room_a, &dir_link);
            let deep = dir_link.join("deep").join("nested").join("new.rs");
            assert!(matches!(
                super::eval_hook_guard_with_room_a(
                    &room_b,
                    Some(&deep),
                    None,
                    None,
                    false,
                    Some(&room_a)
                ),
                super::GuardDecision::Deny { .. }
            ));
        }
        // Shell expansion variants and BiDi-split env references are denied.
        for bad_cmd in [
            "echo ${SRX_ROOM_A_DIR:-fallback}",
            "printenv SRX_ROOM_A_DIR",
            "cat SRX_ROOM_\u{200B}A_DIR/secret.rs",
        ] {
            assert!(
                matches!(
                    super::eval_hook_guard_with_room_a(
                        &room_b,
                        None,
                        Some(bad_cmd),
                        None,
                        false,
                        Some(&room_a)
                    ),
                    super::GuardDecision::Deny { .. }
                ),
                "expected deny for cmd: {bad_cmd:?}"
            );
        }
        // Invalid SRX_ROOM_A_DIR fails closed instead of allowing.
        for bad_ra in ["relative/room-a", "/"] {
            assert!(matches!(
                super::eval_hook_guard_with_room_a(
                    &room_b,
                    Some(&room_b.join("main.rs")),
                    Some("cargo test"),
                    None,
                    false,
                    Some(std::path::Path::new(bad_ra))
                ),
                super::GuardDecision::Deny { .. }
            ));
        }
        // Deeply nested hook JSON stops at MAX_HOOK_PAYLOAD_DEPTH without overflowing.
        let nested_json = format!(
            "{}{{\"path\":\"/tmp/deep\"}}{}",
            "{\"input\":".repeat(super::MAX_HOOK_PAYLOAD_DEPTH + 4),
            "}".repeat(super::MAX_HOOK_PAYLOAD_DEPTH + 4)
        );
        let parsed_deep = super::parse_hook_payload_full(&nested_json);
        assert!(parsed_deep.target.is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0034_flow_guard_covers_canonical_invisible_ranges() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{17B4}',
            '\u{180E}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0001}',
        ] {
            assert!(
                super::is_invisible_or_control(ch),
                "flow guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!super::is_invisible_or_control('a'));
    }

    #[test]
    fn cargo_guard_enforces_modes_allowlist_and_exact_replacements() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("srx-guard-cargo-{}-{nanos}", std::process::id()));
        let managed = base.join("managed");
        let unmanaged = base.join("other");
        let _ = fs::create_dir_all(managed.join(".srx"));
        let _ = fs::create_dir_all(&unmanaged);
        let _ = fs::write(managed.join(".srx/flow.yaml"), "schema_version: 1\n");

        // Unmanaged repos pass untouched even in Deny mode.
        assert_eq!(
            super::eval_cargo_guard_command(
                &unmanaged,
                None,
                "cargo test",
                super::CargoGuardMode::Deny,
                false
            ),
            super::GuardDecision::Allow
        );

        // Off mode allows raw cargo inside managed repos.
        assert_eq!(
            super::eval_cargo_guard_command(
                &managed,
                None,
                "cargo build --workspace",
                super::CargoGuardMode::Off,
                false
            ),
            super::GuardDecision::Allow
        );

        // Warn mode emits exact replacement command.
        match super::eval_cargo_guard_command(
            &managed,
            None,
            "cargo test -p srx-proto",
            super::CargoGuardMode::Warn,
            false,
        ) {
            super::GuardDecision::Warn { message } => {
                assert!(message.contains("Run: srx-flow cargo test -p srx-proto"));
            }
            other => panic!("expected Warn, got {other:?}"),
        }

        // Deny mode blocks cargo subcommands and maps xtask accurately.
        match super::eval_cargo_guard_command(
            &managed,
            None,
            "cargo xtask docs check",
            super::CargoGuardMode::Deny,
            false,
        ) {
            super::GuardDecision::Deny { reason } => {
                assert!(reason.contains("Run: srx-flow xtask docs check"));
            }
            other => panic!("expected Deny for xtask, got {other:?}"),
        }

        // Chained commands, wrappers, and +toolchain still get caught.
        match super::eval_cargo_guard_command(
            &managed,
            None,
            "cd crates && env FOO=1 cargo +nightly clippy -p srx-proto",
            super::CargoGuardMode::Deny,
            false,
        ) {
            super::GuardDecision::Deny { reason } => {
                assert!(reason.contains("Run: srx-flow cargo clippy -p srx-proto"));
            }
            other => panic!("expected Deny for chained cargo, got {other:?}"),
        }

        // Overrides allow with warning notice (env and inline).
        assert!(matches!(
            super::eval_cargo_guard_command(
                &managed,
                None,
                "cargo test",
                super::CargoGuardMode::Deny,
                true
            ),
            super::GuardDecision::Warn { .. }
        ));
        assert!(matches!(
            super::eval_cargo_guard_command(
                &managed,
                None,
                "SRX_ALLOW_RAW_CARGO=1 cargo test",
                super::CargoGuardMode::Deny,
                false
            ),
            super::GuardDecision::Warn { .. }
        ));

        // Allowlisted subcommands, wrappers, and quoted strings stay allowed.
        for ok_cmd in [
            "cargo metadata --format-version 1",
            "cargo fmt --all -- --check",
            "srx-flow cargo test -p srx-proto",
            "echo \"cargo test\"",
            "git commit -m \"fix: handle cargo build output\"",
        ] {
            assert_eq!(
                super::eval_cargo_guard_command(
                    &managed,
                    None,
                    ok_cmd,
                    super::CargoGuardMode::Deny,
                    false
                ),
                super::GuardDecision::Allow,
                "unexpected block for: {ok_cmd}"
            );
        }

        // format_guard_output keeps JSON runners happy on Warn.
        let warn = super::GuardDecision::Warn {
            message: "hint".to_owned(),
        };
        assert_eq!(
            super::format_guard_output("antigravity", &warn),
            (0, "{}".to_owned())
        );
        assert_eq!(
            super::format_guard_output("grok", &warn),
            (0, "{\"permission\":\"allow\"}".to_owned())
        );
        assert_eq!(
            super::format_guard_output("cursor", &warn),
            (0, "{\"permission\":\"allow\"}".to_owned())
        );
        assert_eq!(
            super::format_guard_output("claude", &warn),
            (0, String::new())
        );

        let _ = fs::remove_dir_all(&base);
    }
}
