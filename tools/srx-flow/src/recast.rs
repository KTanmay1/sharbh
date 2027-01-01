use crate::guard::{redact_secrets, scan_credentials};
use crate::json::{JsonValue, parse_json};
use crate::lock::{parse_rfc3339_epoch_secs, read_regular_utf8_capped, write_regular_atomic};
use crate::queue::emit_event;
use crate::report::{redact_local_paths, scan_secret_residue, sha256_hex};
use crate::worktree::{common_git_dir, is_bidi_override, validate_slug};
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions, TryLockError};
use std::path::{Component, Path, PathBuf};

pub const RECAST_RECEIPT_SCHEMA: &str = "sharbh.recast-receipt/v1";
pub const RECAST_VERIFY_SCHEMA: &str = "srx.recast.verify/v1";
pub const MAX_SPEC_BYTES: u64 = 65_536;
pub const MAX_ORACLE_BYTES: u64 = 65_536;
pub const MAX_RECEIPT_BYTES: u64 = 16_384;
pub const MAX_ORACLE_CASES: usize = 64;

const REQUIRED_SPEC_HEADINGS: &[&str] = &[
    "## Overview",
    "## Observable Behavior",
    "## Inputs and Outputs",
    "## Edge Cases",
    "## Invariants",
];

const RECEIPT_ALLOWED_KEYS: &[&str] = &[
    "schema",
    "run_id",
    "spec_sha256",
    "oracle_sha256",
    "upstream_repo",
    "upstream_sha",
    "license_spdx",
    "license_digest_sha256",
    "approved_noassertion",
    "room_a_closed_utc",
];

const CITATION_ROOTS: &[&str] = &[
    "src/",
    "crates/",
    "lib/",
    "pkg/",
    "internal/",
    "cmd/",
    "app/",
];

const FALLBACK_RUN_ID: &str = "recast-invalid";

#[derive(Debug, Clone)]
pub struct RecastVerifyOptions {
    pub repo: PathBuf,
    pub bundle_dir: PathBuf,
    pub room_a_dir: Option<PathBuf>,
    pub copy_to: Option<PathBuf>,
    pub confirm_spec_sha256: Option<String>,
    /// Optional explicit Room A probe roots (used by tests to isolate from host mounts).
    pub probe_roots_override: Option<Vec<PathBuf>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecastDiagnostic {
    pub code: &'static str,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecastVerifyReport {
    pub ok: bool,
    pub run_id: Option<String>,
    pub receipt_sha256: Option<String>,
    pub spec_sha256: Option<String>,
    pub oracle_sha256: Option<String>,
    pub copied_to: Option<String>,
    pub diagnostics: Vec<RecastDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecastVerifyError {
    PolicyDenied(Box<RecastVerifyReport>),
    Runtime(String),
}

struct ParsedReceipt {
    run_id: String,
    spec_sha256: String,
    oracle_sha256: String,
}

fn is_bidi_or_invisible(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202F}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn sanitize_diag_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek().copied() == Some('\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control() || is_bidi_or_invisible(c) {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn push_diag(
    diags: &mut Vec<RecastDiagnostic>,
    repo: &Path,
    code: &'static str,
    file: &str,
    line: Option<usize>,
    message: String,
) {
    let (path_clean, _) = redact_local_paths(&message, repo);
    let safe_msg = sanitize_diag_text(&redact_secrets(&path_clean), 512);
    diags.push(RecastDiagnostic {
        code,
        file: file.to_owned(),
        line,
        message: safe_msg,
    });
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_run_id(id: &str) -> bool {
    (3..=48).contains(&id.len()) && validate_slug(id).is_ok()
}

fn is_owner_only_mode(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.mode() & 0o077) == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn read_bundle_file(
    bundle_dir: &Path,
    name: &str,
    max_bytes: u64,
    repo: &Path,
    diags: &mut Vec<RecastDiagnostic>,
) -> Option<String> {
    let path = bundle_dir.join(name);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                name,
                None,
                format!("cannot stat {name}: {e}"),
            );
            return None;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            name,
            None,
            format!("{name} must be a regular non-symlink file"),
        );
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                name,
                None,
                format!("{name} must not have hard links"),
            );
            return None;
        }
    }
    if !is_owner_only_mode(&meta) {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            name,
            None,
            format!("{name} must use owner-only permissions (0600)"),
        );
        return None;
    }
    if meta.len() > max_bytes {
        push_diag(
            diags,
            repo,
            "RECAST:SIZE_LIMIT",
            name,
            None,
            format!("{name} size {} exceeds cap {max_bytes} bytes", meta.len()),
        );
        return None;
    }
    match read_regular_utf8_capped(&path, max_bytes) {
        Ok(text) => Some(text),
        Err(e) => {
            let code = if e.contains("exceeds") {
                "RECAST:SIZE_LIMIT"
            } else {
                "RECAST:BUNDLE_INVALID"
            };
            push_diag(diags, repo, code, name, None, e);
            None
        }
    }
}

fn check_bundle_dir(bundle_dir: &Path, repo: &Path, diags: &mut Vec<RecastDiagnostic>) -> bool {
    let meta = match fs::symlink_metadata(bundle_dir) {
        Ok(m) => m,
        Err(e) => {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                ".",
                None,
                format!("cannot stat bundle directory: {e}"),
            );
            return false;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            ".",
            None,
            "bundle path must be a regular non-symlink directory".to_owned(),
        );
        return false;
    }
    if !is_owner_only_mode(&meta) {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            ".",
            None,
            "bundle directory must use owner-only permissions (0700)".to_owned(),
        );
        return false;
    }
    true
}

fn collect_probe_roots(opts: &RecastVerifyOptions) -> Vec<PathBuf> {
    if let Some(roots) = &opts.probe_roots_override {
        return roots.clone();
    }
    let mut roots = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Some(dir) = &opts.room_a_dir {
        push_unique(dir.clone());
    }
    if let Ok(env_dir) = env::var("SRX_ROOM_A_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed));
        }
    }
    let home_dir = env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    if let Some(home) = home_dir {
        push_unique(PathBuf::from(home).join("Knowledge").join("room-a"));
    }
    #[cfg(target_os = "macos")]
    if let Ok(rd) = fs::read_dir("/Volumes") {
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("RoomA") {
                push_unique(entry.path());
            }
        }
    }
    roots
}

fn is_dir_nonempty(path: &Path) -> bool {
    let Ok(mut rd) = fs::read_dir(path) else {
        return false;
    };
    rd.next().is_some()
}

fn probe_lock_held(lock_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::lock::unix_o_nofollow() | crate::lock::unix_o_nonblock());
    }
    let Ok(file) = opts.open(lock_path) else {
        return false;
    };
    matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

fn probe_room_a_root(root: &Path, repo: &Path, diags: &mut Vec<RecastDiagnostic>) {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            push_diag(
                diags,
                repo,
                "RECAST:ROOM_A_OPEN",
                "room-a",
                None,
                format!("cannot inspect Room A path {}: {e}", root.display()),
            );
            return;
        }
    };
    if meta.file_type().is_symlink() {
        push_diag(
            diags,
            repo,
            "RECAST:ROOM_A_OPEN",
            "room-a",
            None,
            format!("Room A path {} is a symlink", root.display()),
        );
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty())
            && let Ok(pm) = fs::symlink_metadata(parent)
            && meta.dev() != pm.dev()
        {
            push_diag(
                diags,
                repo,
                "RECAST:ROOM_A_OPEN",
                "room-a",
                None,
                format!(
                    "Room A volume {} is mounted on a separate device; unmount before verify",
                    root.display()
                ),
            );
            return;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            push_diag(
                diags,
                repo,
                "RECAST:ROOM_A_OPEN",
                "room-a",
                None,
                format!("Room A path {} is a reparse point", root.display()),
            );
            return;
        }
    }
    if probe_lock_held(&root.join(".labs-sync.lock")) {
        push_diag(
            diags,
            repo,
            "RECAST:ROOM_A_OPEN",
            "room-a",
            None,
            format!(
                "Room A lock file is actively held in {}; close labs-sync first",
                root.display()
            ),
        );
    }
    for sub in ["repos", "adhoc"] {
        let sub_path = root.join(sub);
        if let Ok(sm) = fs::symlink_metadata(&sub_path)
            && (sm.file_type().is_symlink()
                || (sm.file_type().is_dir() && is_dir_nonempty(&sub_path)))
        {
            push_diag(
                diags,
                repo,
                "RECAST:ROOM_A_OPEN",
                "room-a",
                None,
                format!(
                    "Room A checkout directory {} is not empty; run labs-sync close",
                    sub_path.display()
                ),
            );
        }
    }
}

fn require_nonempty_clean_str<'a>(
    obj: &'a JsonValue,
    key: &str,
    repo: &Path,
    diags: &mut Vec<RecastDiagnostic>,
) -> Option<&'a str> {
    let Some(val) = obj.get_str(key) else {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            format!("missing or non-string field '{key}'"),
        );
        return None;
    };
    if val.trim().is_empty()
        || val
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            format!("invalid characters or empty value in field '{key}'"),
        );
        return None;
    }
    Some(val)
}

fn check_hex_field(
    obj: &JsonValue,
    key: &str,
    expected_len: usize,
    repo: &Path,
    diags: &mut Vec<RecastDiagnostic>,
) -> Option<String> {
    let val = require_nonempty_clean_str(obj, key, repo, diags)?;
    if !is_lower_hex_len(val, expected_len) || val.bytes().all(|b| b == b'0') {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            format!("{key} must be {expected_len} non-zero lowercase hex characters"),
        );
        return None;
    }
    Some(val.to_owned())
}

fn parse_and_validate_receipt(
    raw: &str,
    repo: &Path,
    diags: &mut Vec<RecastDiagnostic>,
) -> Option<ParsedReceipt> {
    let value = match parse_json(raw) {
        Ok(v) => v,
        Err(e) => {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                "receipt.json",
                None,
                format!("invalid JSON in receipt.json: {e}"),
            );
            return None;
        }
    };
    let JsonValue::Object(entries) = &value else {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            "receipt.json root must be a JSON object".to_owned(),
        );
        return None;
    };
    let mut bad = false;
    for (key, _) in entries {
        if !RECEIPT_ALLOWED_KEYS.contains(&key.as_str()) {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                "receipt.json",
                None,
                format!("unknown field '{key}' in receipt.json"),
            );
            bad = true;
        }
    }
    if require_nonempty_clean_str(&value, "schema", repo, diags) != Some(RECAST_RECEIPT_SCHEMA) {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            format!("schema must equal '{RECAST_RECEIPT_SCHEMA}'"),
        );
        bad = true;
    }
    let run_id = require_nonempty_clean_str(&value, "run_id", repo, diags).and_then(|id| {
        if is_valid_run_id(id) {
            Some(id.to_owned())
        } else {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                "receipt.json",
                None,
                "run_id must match ^[a-z0-9][a-z0-9-]{2,47}$".to_owned(),
            );
            None
        }
    });
    let spec_sha = check_hex_field(&value, "spec_sha256", 64, repo, diags);
    let oracle_sha = check_hex_field(&value, "oracle_sha256", 64, repo, diags);
    let lic_digest = check_hex_field(&value, "license_digest_sha256", 64, repo, diags);
    let upstream_sha = check_hex_field(&value, "upstream_sha", 40, repo, diags);
    let upstream_repo = require_nonempty_clean_str(&value, "upstream_repo", repo, diags);
    let license_spdx = require_nonempty_clean_str(&value, "license_spdx", repo, diags);
    let approved_noassertion = value.get_bool("approved_noassertion");
    if approved_noassertion.is_none() {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            "missing or non-boolean field 'approved_noassertion'".to_owned(),
        );
        bad = true;
    }
    if license_spdx.is_some_and(|l| l.eq_ignore_ascii_case("NOASSERTION"))
        && approved_noassertion != Some(true)
    {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "receipt.json",
            None,
            "NOASSERTION license requires approved_noassertion=true".to_owned(),
        );
        bad = true;
    }
    if let Some(ts) = require_nonempty_clean_str(&value, "room_a_closed_utc", repo, diags) {
        if let Err(e) = parse_rfc3339_epoch_secs(ts) {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                "receipt.json",
                None,
                format!("invalid room_a_closed_utc timestamp: {e}"),
            );
            bad = true;
        }
    } else {
        bad = true;
    }
    if bad
        || lic_digest.is_none()
        || upstream_sha.is_none()
        || upstream_repo.is_none()
        || license_spdx.is_none()
    {
        return None;
    }
    Some(ParsedReceipt {
        run_id: run_id?,
        spec_sha256: spec_sha?,
        oracle_sha256: oracle_sha?,
    })
}

fn parse_opening_fence(line: &str) -> Option<(u8, usize, &str)> {
    let bytes = line.as_bytes();
    let mut spaces = 0usize;
    while spaces < bytes.len() && bytes[spaces] == b' ' {
        spaces += 1;
    }
    if spaces > 3 || spaces >= bytes.len() {
        return None;
    }
    let ch = bytes[spaces];
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let mut count = 0usize;
    while spaces + count < bytes.len() && bytes[spaces + count] == ch {
        count += 1;
    }
    if count < 3 {
        return None;
    }
    let rest = &line[spaces + count..];
    if ch == b'`' && rest.as_bytes().contains(&b'`') {
        return None;
    }
    Some((ch, count, rest.trim()))
}

fn is_closing_fence(line: &str, f_char: u8, min_len: usize) -> bool {
    let bytes = line.as_bytes();
    let mut spaces = 0usize;
    while spaces < bytes.len() && bytes[spaces] == b' ' {
        spaces += 1;
    }
    if spaces > 3 || spaces >= bytes.len() || bytes[spaces] != f_char {
        return false;
    }
    let mut count = 0usize;
    while spaces + count < bytes.len() && bytes[spaces + count] == f_char {
        count += 1;
    }
    if count < min_len {
        return false;
    }
    bytes[spaces + count..]
        .iter()
        .all(|&b| b == b' ' || b == b'\t')
}

fn has_html_code_tag(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for tag in ["<pre", "<code", "</pre", "</code"] {
        let mut start = 0usize;
        while let Some(rel) = lower[start..].find(tag) {
            let abs = start + rel;
            let after = abs + tag.len();
            if after >= bytes.len() {
                return true;
            }
            let next = bytes[after];
            if next == b'>' || next == b'/' || next.is_ascii_whitespace() {
                return true;
            }
            start = after;
        }
    }
    false
}

fn has_word_copyright(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = "copyright";
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(needle) {
        let abs = start + rel;
        let end = abs + needle.len();
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = end;
    }
    false
}

fn has_source_citation(line: &str) -> bool {
    let bytes = line.as_bytes();
    for root in CITATION_ROOTS {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(root) {
            let abs = start + rel;
            let left_ok = abs == 0
                || !matches!(
                    bytes[abs - 1],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'/'
                );
            if left_ok && matches_path_ext_line(&bytes[abs + root.len()..]) {
                return true;
            }
            start = abs + root.len();
        }
    }
    false
}

fn matches_path_ext_line(tail: &[u8]) -> bool {
    let mut i = 0usize;
    while i < tail.len()
        && matches!(
            tail[i],
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'/' | b'-'
        )
    {
        i += 1;
    }
    if i >= tail.len() || tail[i] != b':' {
        return false;
    }
    let path_part = &tail[..i];
    let Some(dot) = path_part.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    if dot == 0 || dot + 1 >= path_part.len() {
        return false;
    }
    let ext = &path_part[dot + 1..];
    if !ext.iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    tail[i + 1..].first().is_some_and(u8::is_ascii_digit)
}

fn scan_shared_line(
    file: &str,
    line_no: usize,
    line: &str,
    repo: &Path,
    diags: &mut Vec<RecastDiagnostic>,
) {
    let lower = line.to_ascii_lowercase();
    if has_html_code_tag(&lower) {
        push_diag(
            diags,
            repo,
            "RECAST:CODE_BLOCK",
            file,
            Some(line_no),
            "HTML <pre> or <code> tags are denied".to_owned(),
        );
    }
    if lower.contains("<system>")
        || lower.contains("</system>")
        || lower.contains("you are a ")
        || lower.contains("assistant:")
        || line.contains("{{")
        || line.contains("{%")
    {
        push_diag(
            diags,
            repo,
            "RECAST:PROMPT_SENTINEL",
            file,
            Some(line_no),
            "prompt sentinel or template marker is denied".to_owned(),
        );
    }
    if lower.contains("spdx-license-identifier:") || has_word_copyright(&lower) {
        push_diag(
            diags,
            repo,
            "RECAST:LICENSE_HEADER",
            file,
            Some(line_no),
            "license header or copyright line is denied".to_owned(),
        );
    }
    if has_source_citation(line) {
        push_diag(
            diags,
            repo,
            "RECAST:SOURCE_CITATION",
            file,
            Some(line_no),
            "upstream source file:line citation is denied".to_owned(),
        );
    }
    if line.chars().any(is_bidi_or_invisible) {
        push_diag(
            diags,
            repo,
            "RECAST:BIDI",
            file,
            Some(line_no),
            "BiDi override or invisible control character is denied".to_owned(),
        );
    }
}

fn scan_credentials_combined(
    file: &str,
    raw: &str,
    repo: &Path,
    diags: &mut Vec<RecastDiagnostic>,
) {
    let mut hits = BTreeSet::new();
    for h in scan_credentials(raw) {
        hits.insert(h);
    }
    for h in scan_secret_residue(raw) {
        hits.insert(h);
    }
    for hit in hits {
        push_diag(diags, repo, "RECAST:CREDENTIAL", file, None, hit);
    }
}

fn scan_spec(raw: &str, repo: &Path, diags: &mut Vec<RecastDiagnostic>) {
    let mut active_fence: Option<(u8, usize)> = None;
    let mut seen_headings = BTreeSet::new();
    for (idx, full_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = full_line.strip_suffix('\r').unwrap_or(full_line);
        scan_shared_line("spec.md", line_no, line, repo, diags);
        if let Some((f_char, f_len)) = active_fence {
            if is_closing_fence(line, f_char, f_len) {
                active_fence = None;
            }
            continue;
        }
        if let Some((f_char, f_len, info)) = parse_opening_fence(line) {
            let lang = info.split_whitespace().next().unwrap_or("");
            if !lang.eq_ignore_ascii_case("mermaid") {
                push_diag(
                    diags,
                    repo,
                    "RECAST:CODE_BLOCK",
                    "spec.md",
                    Some(line_no),
                    "only mermaid fenced blocks are allowed in spec.md".to_owned(),
                );
            }
            active_fence = Some((f_char, f_len));
            continue;
        }
        let trimmed = line.trim();
        if REQUIRED_SPEC_HEADINGS.contains(&trimmed) {
            seen_headings.insert(trimmed);
        }
    }
    if active_fence.is_some() {
        push_diag(
            diags,
            repo,
            "RECAST:CODE_BLOCK",
            "spec.md",
            None,
            "unclosed fenced block in spec.md".to_owned(),
        );
    }
    for heading in REQUIRED_SPEC_HEADINGS {
        if !seen_headings.contains(heading) {
            push_diag(
                diags,
                repo,
                "RECAST:BUNDLE_INVALID",
                "spec.md",
                None,
                format!("missing required heading '{heading}'"),
            );
        }
    }
    scan_credentials_combined("spec.md", raw, repo, diags);
}

fn scan_oracle(raw: &str, repo: &Path, diags: &mut Vec<RecastDiagnostic>) {
    if raw.trim().is_empty() {
        push_diag(
            diags,
            repo,
            "RECAST:BUNDLE_INVALID",
            "oracle.yaml",
            None,
            "oracle.yaml cannot be empty".to_owned(),
        );
        return;
    }
    let mut case_count = 0usize;
    for (idx, full_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = full_line.strip_suffix('\r').unwrap_or(full_line);
        if parse_opening_fence(line).is_some() {
            push_diag(
                diags,
                repo,
                "RECAST:CODE_BLOCK",
                "oracle.yaml",
                Some(line_no),
                "fenced blocks are denied in oracle.yaml".to_owned(),
            );
        }
        scan_shared_line("oracle.yaml", line_no, line, repo, diags);
        let trimmed = line.trim_start();
        if trimmed.starts_with("- id:") || trimmed.starts_with("- id ") {
            case_count += 1;
        }
    }
    if case_count > MAX_ORACLE_CASES {
        push_diag(
            diags,
            repo,
            "RECAST:SIZE_LIMIT",
            "oracle.yaml",
            None,
            format!("oracle.yaml has {case_count} cases; cap is {MAX_ORACLE_CASES}"),
        );
    }
    scan_credentials_combined("oracle.yaml", raw, repo, diags);
}

fn validate_copy_target(rel: &Path) -> Result<String, String> {
    let comps: Vec<Component<'_>> = rel.components().collect();
    if comps.len() != 3 {
        return Err("--copy-to must match plan/recast/<key>".to_owned());
    }
    let (Some(a), Some(b), Some(c)) = (
        comps[0].as_os_str().to_str(),
        comps[1].as_os_str().to_str(),
        comps[2].as_os_str().to_str(),
    ) else {
        return Err("--copy-to must contain valid UTF-8 path segments".to_owned());
    };
    if !matches!(comps[0], Component::Normal(_))
        || !matches!(comps[1], Component::Normal(_))
        || !matches!(comps[2], Component::Normal(_))
        || a != "plan"
        || b != "recast"
    {
        return Err("--copy-to must match plan/recast/<key>".to_owned());
    }
    validate_slug(c)?;
    Ok(c.to_owned())
}

fn ensure_no_symlink_chain(repo: &Path, key: &str) -> Result<PathBuf, String> {
    let plan = repo.join("plan");
    let recast = plan.join("recast");
    let target = recast.join(key);
    for dir in [&plan, &recast, &target] {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "copy path {} must be a regular non-symlink directory",
                dir.display()
            ));
        }
    }
    Ok(target)
}

fn is_contamination_code(code: &str) -> bool {
    matches!(
        code,
        "RECAST:CODE_BLOCK"
            | "RECAST:PROMPT_SENTINEL"
            | "RECAST:LICENSE_HEADER"
            | "RECAST:SOURCE_CITATION"
            | "RECAST:BIDI"
            | "RECAST:CREDENTIAL"
            | "RECAST:SIZE_LIMIT"
    )
}

fn emit_recast_event(repo: &Path, run_id: Option<&str>, event: &str, attribution: &str) {
    let Ok(common) = common_git_dir(repo) else {
        return;
    };
    let slug = run_id.unwrap_or(FALLBACK_RUN_ID);
    let (path_clean, _) = redact_local_paths(attribution, repo);
    let safe_attr = redact_secrets(&path_clean);
    let _ = emit_event(&common, 0, slug, event, &safe_attr);
}

fn validate_copy_options(
    opts: &RecastVerifyOptions,
    spec_sha256: Option<&str>,
    diags: &mut Vec<RecastDiagnostic>,
) -> Option<String> {
    let rel = opts.copy_to.as_ref()?;
    let key = match validate_copy_target(rel) {
        Ok(k) => Some(k),
        Err(e) => {
            push_diag(
                diags,
                &opts.repo,
                "RECAST:BUNDLE_INVALID",
                "copy-to",
                None,
                e,
            );
            None
        }
    };
    match (opts.confirm_spec_sha256.as_deref(), spec_sha256) {
        (Some(confirm), Some(actual))
            if is_lower_hex_len(confirm, 64) && ct_eq_str(confirm, actual) => {}
        (Some(_), _) => push_diag(
            diags,
            &opts.repo,
            "RECAST:RECEIPT_MISMATCH",
            "spec.md",
            None,
            "--confirm-spec-sha256 does not match spec.md SHA-256".to_owned(),
        ),
        (None, _) => push_diag(
            diags,
            &opts.repo,
            "RECAST:RECEIPT_MISMATCH",
            "spec.md",
            None,
            "--copy-to requires --confirm-spec-sha256 <64-hex>".to_owned(),
        ),
    }
    key
}

/// Run offline Room B preflight verification on a staged recast bundle.
pub fn verify_recast(opts: &RecastVerifyOptions) -> Result<RecastVerifyReport, RecastVerifyError> {
    if opts.copy_to.is_none() && opts.confirm_spec_sha256.is_some() {
        return Err(RecastVerifyError::Runtime(
            "--confirm-spec-sha256 requires --copy-to <plan/recast/key>".to_owned(),
        ));
    }

    let mut diags = Vec::new();
    let mut spec_raw = None;
    let mut oracle_raw = None;
    let mut receipt_raw = None;
    if check_bundle_dir(&opts.bundle_dir, &opts.repo, &mut diags) {
        spec_raw = read_bundle_file(
            &opts.bundle_dir,
            "spec.md",
            MAX_SPEC_BYTES,
            &opts.repo,
            &mut diags,
        );
        oracle_raw = read_bundle_file(
            &opts.bundle_dir,
            "oracle.yaml",
            MAX_ORACLE_BYTES,
            &opts.repo,
            &mut diags,
        );
        receipt_raw = read_bundle_file(
            &opts.bundle_dir,
            "receipt.json",
            MAX_RECEIPT_BYTES,
            &opts.repo,
            &mut diags,
        );
    }

    for root in collect_probe_roots(opts) {
        probe_room_a_root(&root, &opts.repo, &mut diags);
    }

    let parsed_receipt = receipt_raw
        .as_deref()
        .and_then(|raw| parse_and_validate_receipt(raw, &opts.repo, &mut diags));
    let receipt_sha256 = receipt_raw
        .as_deref()
        .and_then(|r| sha256_hex(r.as_bytes()).ok());
    let spec_sha256 = spec_raw
        .as_deref()
        .and_then(|r| sha256_hex(r.as_bytes()).ok());
    let oracle_sha256 = oracle_raw
        .as_deref()
        .and_then(|r| sha256_hex(r.as_bytes()).ok());
    let mut run_id = None;
    if let Some(receipt) = &parsed_receipt {
        run_id = Some(receipt.run_id.clone());
        if spec_sha256.as_deref() != Some(receipt.spec_sha256.as_str()) {
            push_diag(
                &mut diags,
                &opts.repo,
                "RECAST:RECEIPT_MISMATCH",
                "spec.md",
                None,
                "spec.md SHA-256 does not match receipt.json".to_owned(),
            );
        }
        if oracle_sha256.as_deref() != Some(receipt.oracle_sha256.as_str()) {
            push_diag(
                &mut diags,
                &opts.repo,
                "RECAST:RECEIPT_MISMATCH",
                "oracle.yaml",
                None,
                "oracle.yaml SHA-256 does not match receipt.json".to_owned(),
            );
        }
    }

    if let Some(raw) = &spec_raw {
        scan_spec(raw, &opts.repo, &mut diags);
    }
    if let Some(raw) = &oracle_raw {
        scan_oracle(raw, &opts.repo, &mut diags);
    }
    let copy_key = validate_copy_options(opts, spec_sha256.as_deref(), &mut diags);

    if !diags.is_empty() {
        let event = if diags.iter().any(|d| is_contamination_code(d.code)) {
            "recast_contamination_fail"
        } else {
            "recast_room_b_preflight_deny"
        };
        let codes = diags
            .iter()
            .map(|d| d.code)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",");
        emit_recast_event(&opts.repo, run_id.as_deref(), event, &codes);
        return Err(RecastVerifyError::PolicyDenied(Box::new(
            RecastVerifyReport {
                ok: false,
                run_id,
                receipt_sha256,
                spec_sha256,
                oracle_sha256,
                copied_to: None,
                diagnostics: diags,
            },
        )));
    }

    let mut copied_to = None;
    if let (Some(key), Some(spec), Some(oracle)) =
        (copy_key, spec_raw.as_deref(), oracle_raw.as_deref())
    {
        let dest = ensure_no_symlink_chain(&opts.repo, &key).map_err(RecastVerifyError::Runtime)?;
        fs::create_dir_all(&dest).map_err(|e| {
            RecastVerifyError::Runtime(format!("failed to create {}: {e}", dest.display()))
        })?;
        write_regular_atomic(&dest.join("spec.md"), spec).map_err(RecastVerifyError::Runtime)?;
        write_regular_atomic(&dest.join("oracle.yaml"), oracle)
            .map_err(RecastVerifyError::Runtime)?;
        copied_to = Some(format!("plan/recast/{key}"));
    }

    emit_recast_event(
        &opts.repo,
        run_id.as_deref(),
        "recast_room_b_preflight_pass",
        "Ok",
    );
    Ok(RecastVerifyReport {
        ok: true,
        run_id,
        receipt_sha256,
        spec_sha256,
        oracle_sha256,
        copied_to,
        diagnostics: Vec::new(),
    })
}

/// Format a verification report as canonical `srx.recast.verify/v1` JSON without `upstream_sha`.
pub fn format_verify_report_json(report: &RecastVerifyReport) -> String {
    let mut obj = JsonValue::empty_object();
    obj.set("schema", JsonValue::String(RECAST_VERIFY_SCHEMA.to_owned()));
    obj.set("ok", JsonValue::Bool(report.ok));
    obj.set("run_id", JsonValue::opt_string(report.run_id.as_deref()));
    obj.set(
        "receipt_sha256",
        JsonValue::opt_string(report.receipt_sha256.as_deref()),
    );
    obj.set(
        "spec_sha256",
        JsonValue::opt_string(report.spec_sha256.as_deref()),
    );
    obj.set(
        "oracle_sha256",
        JsonValue::opt_string(report.oracle_sha256.as_deref()),
    );
    obj.set(
        "copied_to",
        JsonValue::opt_string(report.copied_to.as_deref()),
    );
    let diag_items = report
        .diagnostics
        .iter()
        .map(|d| {
            let mut item = JsonValue::empty_object();
            item.set("code", JsonValue::String(d.code.to_owned()));
            item.set("file", JsonValue::String(d.file.clone()));
            item.set(
                "line",
                match d.line {
                    Some(n) => JsonValue::Int(n as i64),
                    None => JsonValue::Null,
                },
            );
            item.set("message", JsonValue::String(d.message.clone()));
            item
        })
        .collect();
    obj.set("diagnostics", JsonValue::Array(diag_items));
    obj.to_pretty_string()
}

/// Format a verification report as concise ASD-STE100 human output.
pub fn format_verify_report_human(report: &RecastVerifyReport) -> String {
    let mut out = String::new();
    if report.ok {
        let run = report.run_id.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "OK: recast bundle '{run}' passed Room B checks.\n"
        ));
        if let Some(sha) = &report.spec_sha256 {
            out.push_str(&format!("  spec_sha256: {sha}\n"));
        }
        if let Some(sha) = &report.oracle_sha256 {
            out.push_str(&format!("  oracle_sha256: {sha}\n"));
        }
        if let Some(sha) = &report.receipt_sha256 {
            out.push_str(&format!("  receipt_sha256: {sha}\n"));
        }
        if let Some(dest) = &report.copied_to {
            out.push_str(&format!("  copied_to: {dest}\n"));
        }
        return out;
    }
    out.push_str("DENY: recast bundle failed Room B checks.\n");
    for d in &report.diagnostics {
        let loc = match d.line {
            Some(n) => format!("{}:{n}", d.file),
            None => d.file.clone(),
        };
        out.push_str(&format!("  [{}] {loc}: {}\n", d.code, d.message));
    }
    out
}
